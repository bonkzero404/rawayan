//! The client side of relay sessions (SPEC §12.4 to §12.6).
//!
//! [`Relays`](crate::relay_client::Relays) is one per endpoint: it drains the
//! endpoint's [`Overlay`](rawayan::Overlay), maps each virtual address to
//! `(relay, NodeId)` and hands the datagram to that relay's session as a Send.
//! Each [`RelayClient`](crate::relay_client::RelayClient) is one session, kept up
//! with reconnects, that injects every Recv into the overlay.

use std::collections::HashMap;
use std::fmt;
use std::future::{Future, pending};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use rawayan::Overlay;
use rawayan::proto::random::{OsRandom, Random};
use rawayan::rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::id::{NodeId, SecretKey, SignContext};
use crate::punch::PunchShared;
use crate::tls::{self, Allowlist};
use crate::vaddr::{Peer, VaddrTable};
use crate::wire::reflect::{Reply, Request};
use crate::wire::relay::{Frame, MAX_PUBLISH};
use crate::wire::stun;
use crate::wire::upgrade;
use crate::wire::ws::{self, Opcode, POLICY_VIOLATION, PROTOCOL_ERROR};

/// TCP, TLS, upgrade, Auth and Ready must finish within this.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The relay pings every 30 s; this long without a frame ends the session.
const SILENCE: Duration = Duration::from_secs(90);
/// A write that cannot finish in this long ends the session.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Addresses one session keeps for its relay.
const MAX_TARGETS: usize = 4;
/// A younger connection is not left: the relay refuses the takeover (SPEC §12.4).
const MOVE_AFTER: Duration = Duration::from_secs(10);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Between two checks of a named address that does not answer; short in tests.
const RECHECK: Duration = if cfg!(test) {
    Duration::from_secs(1)
} else {
    BACKOFF_MAX
};
/// Datagrams waiting for a session, as many as the overlay queues.
const OUT_QUEUE: usize = 256;
/// Bytes batched into one TLS write.
const WRITE_BATCH: usize = 64 << 10;
const READ_CHUNK: usize = 4096;
/// More buffered input than this is a relay bug or an attack: a complete
/// upgrade head or frame is always decoded before the next read.
const READ_LIMIT: usize = upgrade::MAX_LEN + ws::MAX_FRAME + READ_CHUNK;
const REFLECT_TRIES: usize = 3;
const REFLECT_WAIT: Duration = Duration::from_secs(1);
/// Reflector requests waiting for a reply, across all sessions.
const MAX_WAITERS: usize = 16;
const NORMAL_CLOSE: u16 = 1000;
/// Sessions started by dials that run at once. A NodeAddr names its relay, so
/// peers choose these; [`Relays::connect`] sessions do not count.
pub const MAX_DIALED: usize = 16;

/// A relay to dial: its pinned NodeId and its TCP address, written
/// `<node-id>@<host>:<port>` with an IPv6 host in brackets (SPEC §12.4).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayAddr {
    /// The key the relay must prove in TLS.
    pub node_id: NodeId,
    /// A DNS name or an IP literal, without brackets.
    pub host: String,
    /// The TCP port.
    pub port: u16,
}

/// Text that is not `<node-id>@<host>:<port>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelayAddrError;

impl fmt::Display for RelayAddrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("relay address is not <node-id>@<host>:<port>")
    }
}

impl std::error::Error for RelayAddrError {}

impl FromStr for RelayAddr {
    type Err = RelayAddrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (id, rest) = s.split_once('@').ok_or(RelayAddrError)?;
        let (host, port) = rest.rsplit_once(':').ok_or(RelayAddrError)?;
        let host = match host.strip_prefix('[') {
            Some(h) => h.strip_suffix(']').filter(|h| h.contains(':')),
            None => Some(host).filter(|h| !h.contains(':')),
        }
        .ok_or(RelayAddrError)?;
        let valid = |b: u8| b.is_ascii_graphic() && !b"@[]/".contains(&b);
        if host.is_empty() || host.len() > 253 || !host.bytes().all(valid) {
            return Err(RelayAddrError);
        }
        Ok(Self {
            node_id: id.parse().map_err(|_| RelayAddrError)?,
            host: host.to_owned(),
            port: port.parse().map_err(|_| RelayAddrError)?,
        })
    }
}

impl fmt::Display for RelayAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "{}@[{}]:{}", self.node_id, self.host, self.port)
        } else {
            write!(f, "{}@{}:{}", self.node_id, self.host, self.port)
        }
    }
}

/// The relay sessions of one endpoint and the virtual addresses of the peers
/// reached through them. Clones share everything.
///
/// It takes over [`Overlay::recv`] and [`Overlay::recv_raw`]; nothing else may
/// read them. Its tasks end when the endpoint is dropped, and a session a
/// dial started ends with its last handle.
#[derive(Clone)]
pub struct Relays {
    inner: Arc<Inner>,
}

struct Inner {
    key: SecretKey,
    overlay: Overlay,
    table: Arc<Mutex<VaddrTable>>,
    waiters: Arc<Mutex<Vec<Waiter>>>,
    sessions: Mutex<HashMap<[u8; 32], Held>>,
    /// Dialed session tasks still running, at most [`MAX_DIALED`].
    dialed: Arc<AtomicUsize>,
    allow: Option<Arc<Allowlist>>,
}

/// How [`Relays`] holds a session.
enum Held {
    /// From [`Relays::connect`]: kept until the endpoint ends.
    Kept(RelayClient),
    /// From [`Relays::dial`]: the connections using it keep it.
    Dialed(Weak<Client>),
}

impl Held {
    fn get(&self) -> Option<RelayClient> {
        match self {
            Self::Kept(c) => Some(c.clone()),
            Self::Dialed(w) => w.upgrade().map(|inner| RelayClient { inner }),
        }
    }
}

/// Counts one running dialed session task in [`Inner::dialed`].
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl fmt::Debug for Relays {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relays")
            .field("node_id", &self.inner.key.node_id())
            .finish_non_exhaustive()
    }
}

impl Relays {
    /// Starts routing `overlay` for the node `key`. Call it inside the tokio runtime.
    pub fn new(key: SecretKey, overlay: Overlay) -> Self {
        Self::start(key, overlay, None)
    }

    /// Like [`Relays::new`], and drops every Initial from a NodeId `allow`
    /// refuses unless a connection holds its virtual address (SPEC §12.3).
    pub fn with_allowlist(key: SecretKey, overlay: Overlay, allow: Arc<Allowlist>) -> Self {
        Self::start(key, overlay, Some(allow))
    }

    fn start(key: SecretKey, overlay: Overlay, allow: Option<Arc<Allowlist>>) -> Self {
        let inner = Arc::new(Inner {
            key,
            overlay: overlay.clone(),
            table: Arc::default(),
            waiters: Arc::default(),
            sessions: Mutex::default(),
            dialed: Arc::default(),
            allow,
        });
        tokio::spawn(send_overlay(Arc::clone(&inner)));
        tokio::spawn(match_replies(overlay, Arc::clone(&inner.waiters)));
        Self { inner }
    }

    /// The session with `relay`, started on first use and kept up from then on.
    /// A kept session for the same NodeId is returned whatever its address.
    /// A dialed one is taken over if it was started at this address, which
    /// then becomes its only address, unfiltered.
    pub fn connect(&self, relay: &RelayAddr) -> RelayClient {
        let mut sessions = lock(&self.inner.sessions);
        let key = *relay.node_id.as_bytes();
        let known = sessions.get(&key).and_then(|h| match h {
            Held::Kept(c) => Some(c.clone()),
            Held::Dialed(_) => h.get().filter(|c| c.relay() == relay),
        });
        let c = known.unwrap_or_else(|| RelayClient::start(relay.clone(), &self.inner, None, None));
        if c.relay() == relay {
            c.inner.targets.send_if_modified(|list| {
                let only =
                    matches!(list.as_slice(), [t] if t.relay == *relay && t.filter.is_none());
                if !only {
                    *list = vec![Target {
                        relay: relay.clone(),
                        filter: None,
                    }];
                }
                !only
            });
        }
        sessions.insert(key, Held::Kept(c.clone()));
        c
    }

    /// The session a dial through `relay` uses, which ends with the last
    /// handle to it. There is one per relay NodeId, and `relay` joins the
    /// addresses it tries (SPEC §12.6); a kept session is returned unchanged.
    /// `None` while [`MAX_DIALED`] run.
    ///
    /// `filter` is set for an address a discovery record named, and limits
    /// where it may lead until the application names it too.
    pub(crate) fn dial(
        &self,
        relay: &RelayAddr,
        filter: Option<Weak<PunchShared>>,
    ) -> Option<RelayClient> {
        let mut sessions = lock(&self.inner.sessions);
        let key = *relay.node_id.as_bytes();
        if let Some(h) = sessions.get(&key) {
            if let Some(c) = h.get() {
                if matches!(h, Held::Dialed(_)) {
                    let new = Target {
                        relay: relay.clone(),
                        filter,
                    };
                    c.inner
                        .targets
                        .send_if_modified(|list| add_target(list, new));
                }
                return Some(c);
            }
        }
        sessions.retain(|_, h| h.get().is_some());
        let dialed = &self.inner.dialed;
        if dialed.load(Ordering::Acquire) >= MAX_DIALED {
            return None;
        }
        dialed.fetch_add(1, Ordering::AcqRel);
        let slot = Slot(Arc::clone(dialed));
        let c = RelayClient::start(relay.clone(), &self.inner, Some(slot), filter);
        sessions.insert(key, Held::Dialed(Arc::downgrade(&c.inner)));
        Some(c)
    }

    /// The session that carries the virtual address `addr`, if it still runs.
    pub(crate) fn session(&self, addr: SocketAddr) -> Option<RelayClient> {
        let (relay, _) = lock(&self.inner.table).peer(addr)?;
        lock(&self.inner.sessions).get(&relay)?.get()
    }

    /// The virtual address that reaches `node` through `relay`. `None` when all
    /// 1024 addresses are pinned.
    pub fn addr(&self, relay: &NodeId, node: &NodeId) -> Option<SocketAddr> {
        lock(&self.inner.table).addr((*relay.as_bytes(), *node.as_bytes()))
    }

    /// Keeps `addr` from eviction while a connection uses it; call
    /// [`Relays::unpin`] once per pin when it ends. False for an address the
    /// table does not hold.
    pub fn pin(&self, addr: SocketAddr) -> bool {
        lock(&self.inner.table).pin(addr)
    }

    /// Undoes one [`Relays::pin`].
    pub fn unpin(&self, addr: SocketAddr) {
        lock(&self.inner.table).unpin(addr);
    }
}

/// Sends every overlay datagram to the session of its relay; a full or
/// missing session drops it.
async fn send_overlay(inner: Arc<Inner>) {
    while let Some((to, datagram)) = inner.overlay.recv().await {
        let Some((relay, node)) = lock(&inner.table).peer(to) else {
            continue;
        };
        if let Some(c) = lock(&inner.sessions).get(&relay).and_then(Held::get) {
            let _ = c.inner.out.try_send((node, datagram));
        }
    }
    // The endpoint is gone: dropping the handles stops the sessions.
    lock(&inner.sessions).clear();
}

/// A reflector or STUN request waiting for its reply.
struct Waiter {
    from: SocketAddr,
    /// The reflector nonce, or the STUN transaction ID.
    nonce: [u8; 12],
    /// The key that tags a reflector reply; `None` for a STUN request.
    udp_key: Option<[u8; 32]>,
    reply: oneshot::Sender<SocketAddr>,
}

/// Matches diverted datagrams to waiting reflector requests by source, tag and nonce.
async fn match_replies(overlay: Overlay, waiters: Arc<Mutex<Vec<Waiter>>>) {
    while let Some((from, datagram)) = overlay.recv_raw().await {
        answer(&mut lock(&waiters), from, &datagram);
    }
}

/// Completes the waiter whose request `datagram` answers: sent to `from`,
/// with its nonce and a valid tag, or for a STUN request its transaction ID.
/// Returns whether one matched.
fn answer(waiters: &mut Vec<Waiter>, from: SocketAddr, datagram: &[u8]) -> bool {
    let found = waiters.iter().enumerate().find_map(|(i, w)| {
        if w.from != from {
            return None;
        }
        let addr = match &w.udp_key {
            Some(key) => Reply::decode(datagram, key)
                .ok()
                .filter(|r| r.nonce == w.nonce)
                .map(|r| r.addr),
            None => stun::parse_reply(datagram, &w.nonce).ok(),
        };
        addr.map(|a| (i, a))
    });
    let Some((i, addr)) = found else {
        return false;
    };
    let _ = waiters.swap_remove(i).reply.send(addr);
    true
}

/// One address a session may reach its relay at.
#[derive(Clone)]
struct Target {
    relay: RelayAddr,
    /// `None` when the application named the address.
    filter: Option<Weak<PunchShared>>,
}

/// Adds `new` to a session's addresses and says whether they changed. The
/// application's go to the front, a record's ahead of the older records'; past
/// [`MAX_TARGETS`] the last one gives way, so a record never displaces the application's.
fn add_target(list: &mut Vec<Target>, new: Target) -> bool {
    let at = list.iter().position(|t| t.relay == new.relay);
    let named = |t: &Target| t.filter.is_none();
    if named(&new) {
        if at == Some(0) && list.first().is_some_and(named) {
            return false;
        }
        if let Some(i) = at {
            list.remove(i);
        }
        list.insert(0, new);
    } else {
        let first_record = list.iter().position(|t| !named(t)).unwrap_or(list.len());
        if at.is_some() || first_record >= MAX_TARGETS {
            return false;
        }
        list.insert(first_record, new);
    }
    list.truncate(MAX_TARGETS);
    true
}

/// Whether the application has since put another address first than `began`,
/// its first one when the round started.
fn overtaken(list: &[Target], began: Option<&RelayAddr>) -> bool {
    list.first()
        .is_some_and(|t| t.filter.is_none() && Some(&t.relay) != began)
}

/// One relay session: authenticated, reconnected with backoff when it drops.
/// Clones share the session. [`Relays`] keeps a handle to every session
/// [`Relays::connect`] started, so such a session ends when the endpoint is
/// dropped, not when the last clone is.
#[derive(Clone)]
pub struct RelayClient {
    inner: Arc<Client>,
}

/// From [`RelayClient::downgrade`]: the session ends while this lives.
pub(crate) struct WeakRelayClient(Weak<Client>);

impl WeakRelayClient {
    /// The session, `None` once it has ended.
    pub(crate) fn upgrade(&self) -> Option<RelayClient> {
        self.0.upgrade().map(|inner| RelayClient { inner })
    }
}

struct Client {
    /// The address the session was started with.
    relay: RelayAddr,
    node_id: [u8; 32],
    /// `(destination NodeId, datagram)` for the session task.
    out: mpsc::Sender<([u8; 32], Vec<u8>)>,
    record: watch::Sender<Option<Vec<u8>>>,
    /// The addresses of the relay, in the order the session tries them.
    targets: watch::Sender<Vec<Target>>,
    /// The reflector key of the session, `None` while not authenticated.
    key: watch::Receiver<Option<Key>>,
    overlay: Overlay,
    waiters: Arc<Mutex<Vec<Waiter>>>,
}

/// What Ready and KeyUpdate tell the client about the reflector.
#[derive(Clone, Copy)]
struct Key {
    /// Which authenticated connection of the session sent it, from 1.
    connection: u64,
    epoch: u32,
    udp_key: [u8; 32],
    reflectors: [SocketAddr; 2],
}

impl fmt::Debug for RelayClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayClient")
            .field("relay", &self.inner.relay)
            .field("epoch", &self.epoch())
            .finish_non_exhaustive()
    }
}

impl RelayClient {
    fn start(
        relay: RelayAddr,
        relays: &Inner,
        slot: Option<Slot>,
        filter: Option<Weak<PunchShared>>,
    ) -> Self {
        let (out, rx) = mpsc::channel(OUT_QUEUE);
        let (record, record_rx) = watch::channel(None);
        let (key_tx, key) = watch::channel(None);
        let (targets, targets_rx) = watch::channel(vec![Target {
            relay: relay.clone(),
            filter,
        }]);
        let node_id = *relays.key.node_id().as_bytes();
        tokio::spawn(run(Session {
            relay_id: relay.node_id,
            secret: relays.key.clone(),
            overlay: relays.overlay.clone(),
            table: Arc::clone(&relays.table),
            allow: relays.allow.clone(),
            rx,
            record: record_rx,
            targets: targets_rx,
            key: key_tx,
            connections: 0,
            _slot: slot,
        }));
        Self {
            inner: Arc::new(Client {
                relay,
                node_id,
                out,
                record,
                targets,
                key,
                overlay: relays.overlay.clone(),
                waiters: Arc::clone(&relays.waiters),
            }),
        }
    }

    /// The relay this session was started with. A dialed one may since be
    /// connected at another of its addresses.
    pub fn relay(&self) -> &RelayAddr {
        &self.inner.relay
    }

    /// A handle that does not keep the session up.
    pub(crate) fn downgrade(&self) -> WeakRelayClient {
        WeakRelayClient(Arc::downgrade(&self.inner))
    }

    /// The epoch of the newest reflector key, `None` while not authenticated.
    pub fn epoch(&self) -> Option<u32> {
        self.inner.key.borrow().map(|k| k.epoch)
    }

    /// The relay's first reflector address, `None` while not authenticated.
    pub(crate) fn reflector(&self) -> Option<SocketAddr> {
        self.inner
            .key
            .borrow()
            .and_then(|k| k.reflectors.first().copied())
    }

    /// The number of the authenticated connection, which rises on every
    /// reconnect, and its newest reflector epoch. `None` while not authenticated.
    pub(crate) fn link(&self) -> Option<(u64, u32)> {
        self.inner.key.borrow().map(|k| (k.connection, k.epoch))
    }

    /// Waits until the session is authenticated. False when it has stopped.
    pub async fn wait_ready(&self) -> bool {
        self.inner
            .key
            .clone()
            .wait_for(Option::is_some)
            .await
            .is_ok()
    }

    /// Sends `record`, a signed discovery record (SPEC §12.8), as a Publish
    /// frame now if the session is up and again after every reconnect, since
    /// a restarted relay has lost it. Fails above 253 bytes.
    pub fn publish(&self, record: &[u8]) -> io::Result<()> {
        if record.is_empty() || record.len() > MAX_PUBLISH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a record is 1 to 253 bytes",
            ));
        }
        self.inner.record.send_replace(Some(record.to_vec()));
        Ok(())
    }

    /// Asks the relay's two reflector ports for the address this endpoint's
    /// UDP socket is seen from (SPEC §12.5), with the newest key. Each
    /// reflector address is diverted from the core for good, and the reply
    /// must come from it and carry the request's nonce and a valid tag.
    pub async fn reflect(&self) -> io::Result<[SocketAddr; 2]> {
        let (key, local) = self.reflect_key()?;
        let mut out = [SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0); 2];
        for (slot, to) in out.iter_mut().zip(key.reflectors) {
            *slot = self.reflect_one(&key, socket_family(to, local)).await?;
        }
        Ok(out)
    }

    /// [`Self::reflect`] with each port asked on its own: a port that does
    /// not answer leaves `None` and keeps the other port's address.
    pub(crate) async fn reflect_each(&self) -> [Option<SocketAddr>; 2] {
        let Ok((key, local)) = self.reflect_key() else {
            return [None; 2];
        };
        let mut out = [None; 2];
        for (slot, to) in out.iter_mut().zip(key.reflectors) {
            *slot = self.reflect_one(&key, socket_family(to, local)).await.ok();
        }
        out
    }

    fn reflect_key(&self) -> io::Result<(Key, SocketAddr)> {
        let key = (*self.inner.key.borrow()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "relay session not ready")
        })?;
        Ok((key, self.inner.overlay.local_addr()?))
    }

    async fn reflect_one(&self, key: &Key, to: SocketAddr) -> io::Result<SocketAddr> {
        let (node_id, epoch, udp_key) = (self.inner.node_id, key.epoch, key.udp_key);
        self.exchange(to, Some(udp_key), |nonce| {
            Request {
                node_id,
                epoch,
                nonce: *nonce,
            }
            .encode(&udp_key)
            .to_vec()
        })
        .await
    }

    /// Asks the STUN server at `server` (RFC 5389) for the address this
    /// endpoint's UDP socket is seen from, as the relay's reflector does. The
    /// server address is diverted from the core for good, so a QUIC peer at
    /// the same address stops working; the reply must come from it and carry
    /// the request's transaction ID. An IPv4 server can answer on either kind
    /// of socket, an IPv6 server only on an IPv6 socket.
    pub async fn stun(&self, server: SocketAddr) -> io::Result<SocketAddr> {
        let local = self.inner.overlay.local_addr()?;
        if server.is_ipv6() && local.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an IPv6 STUN server needs an IPv6 socket",
            ));
        }
        self.exchange(socket_family(server, local), None, |tid| {
            stun::encode_request(tid).to_vec()
        })
        .await
    }

    /// Sends `request(nonce)` to `to` from the QUIC socket and waits for the
    /// reply the waiter matches. It sends the same request up to
    /// [`REFLECT_TRIES`] times, so a slow answer to an earlier try still counts.
    async fn exchange(
        &self,
        to: SocketAddr,
        udp_key: Option<[u8; 32]>,
        request: impl Fn(&[u8; 12]) -> Vec<u8>,
    ) -> io::Result<SocketAddr> {
        let c = &self.inner;
        if !c.overlay.divert(to) {
            return Err(io::Error::other("8 addresses are already diverted"));
        }
        let mut nonce = [0u8; 12];
        OsRandom.fill(&mut nonce);
        let (reply, mut rx) = oneshot::channel();
        {
            let mut waiters = lock(&c.waiters);
            waiters.retain(|w| !w.reply.is_closed());
            if waiters.len() >= MAX_WAITERS {
                return Err(io::Error::other("too many reflector requests waiting"));
            }
            waiters.push(Waiter {
                from: to,
                nonce,
                udp_key,
                reply,
            });
        }
        let datagram = request(&nonce);
        for _ in 0..REFLECT_TRIES {
            c.overlay.send_raw(to, &datagram).await?;
            if let Ok(Ok(addr)) = timeout(REFLECT_WAIT, &mut rx).await {
                return Ok(addr);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "no reflector reply",
        ))
    }
}

/// `to` as a socket bound to `local` reports its datagrams: a dual-stack IPv6
/// socket sees an IPv4 peer as `::ffff:a.b.c.d`, and divert and the waiters
/// compare addresses exactly.
fn socket_family(to: SocketAddr, local: SocketAddr) -> SocketAddr {
    match (to, local) {
        (SocketAddr::V4(v4), SocketAddr::V6(_)) => {
            SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
        }
        _ => to,
    }
}

/// What the session task owns. [`RelayClient`] holds the other ends, so the
/// task stops once every handle is gone.
struct Session {
    relay_id: NodeId,
    secret: SecretKey,
    overlay: Overlay,
    table: Arc<Mutex<VaddrTable>>,
    allow: Option<Arc<Allowlist>>,
    rx: mpsc::Receiver<([u8; 32], Vec<u8>)>,
    record: watch::Receiver<Option<Vec<u8>>>,
    targets: watch::Receiver<Vec<Target>>,
    key: watch::Sender<Option<Key>>,
    connections: u64,
    _slot: Option<Slot>,
}

/// How a connection ended.
enum End {
    /// Lost, timed out, or closed by the relay.
    Lost,
    /// The relay broke the protocol; the client closes with this status.
    Refuse(u16),
    /// Every handle is gone.
    Stop,
    /// The application named an address to use instead.
    Move,
}

impl From<io::Error> for End {
    fn from(_: io::Error) -> Self {
        Self::Lost
    }
}

async fn run(mut s: Session) {
    let mut backoff = BACKOFF_MIN;
    loop {
        let mut ready = false;
        let end = s.round(&mut ready).await;
        s.key.send_replace(None);
        match end {
            End::Stop => return,
            End::Move => {
                backoff = BACKOFF_MIN;
                continue;
            }
            End::Lost | End::Refuse(_) => {}
        }
        if ready {
            backoff = BACKOFF_MIN;
        }
        let [b] = {
            let mut b = [0u8; 1];
            OsRandom.fill(&mut b);
            b
        };
        // Up to half again at random, so clients of a restarted relay spread out.
        let wait = backoff + backoff * u32::from(b) / 510;
        tokio::select! {
            () = sleep(wait) => backoff = (backoff * 2).min(BACKOFF_MAX),
            // A new or newly named address may connect at once.
            Ok(()) = s.targets.changed() => backoff = BACKOFF_MIN,
            () = s.key.closed() => return,
        }
    }
}

impl Session {
    /// Tries addresses in order, at most [`MAX_TARGETS`], until one connection
    /// has been up. Once a named one got through TLS, records' are left out.
    async fn round(&mut self, ready: &mut bool) -> End {
        let began = (self.targets.borrow().first())
            .filter(|t| t.filter.is_none())
            .map(|t| t.relay.clone());
        let mut tried: Vec<RelayAddr> = Vec::new();
        let mut relay_reached = false;
        // Bounded, so records that keep arriving cannot hold off the first address.
        for _ in 0..MAX_TARGETS {
            let next = {
                let list = self.targets.borrow_and_update();
                // Named between two attempts, so neither of them saw it.
                if overtaken(&list, began.as_ref()) {
                    return End::Move;
                }
                // A record's address leads to the same relay, and could take the session over first.
                let open = |t: &&Target| {
                    !(relay_reached && t.filter.is_some()) && !tried.contains(&t.relay)
                };
                list.iter().find(open).cloned()
            };
            let Some(target) = next else { break };
            tried.push(target.relay.clone());
            let mut tls = false;
            let end = self
                .connection(&target, began.as_ref(), &mut tls, ready)
                .await;
            if *ready || !matches!(end, End::Lost) {
                return end;
            }
            relay_reached |= tls && target.filter.is_none();
        }
        End::Lost
    }

    /// One connection, from TCP connect to its end. Sets `ready` once Ready arrived.
    async fn connection(
        &mut self,
        target: &Target,
        began: Option<&RelayAddr>,
        tls: &mut bool,
        ready: &mut bool,
    ) -> End {
        let mut targets = self.targets.clone();
        let connected = tokio::select! {
            c = timeout(CONNECT_TIMEOUT, self.handshake(target, tls)) => c,
            named = async { targets.wait_for(|l| overtaken(l, began)).await.map(drop) } => {
                return if named.is_ok() { End::Move } else { End::Stop };
            }
        };
        let Ok(Ok((mut reader, mut writer, mut key))) = connected else {
            return End::Lost;
        };
        *ready = true;
        self.connections = self.connections.saturating_add(1);
        key.connection = self.connections;
        self.key.send_replace(Some(key));
        // A task of its own: `serve` does not poll while a write blocks, and a
        // slow proxy could starve the check. Dropping the set aborts it.
        let mut check = JoinSet::new();
        if target.filter.is_some() {
            check.spawn(answering(
                self.targets.clone(),
                self.secret.clone(),
                target.clone(),
                Instant::now(),
            ));
        }
        let moved = async {
            // An empty set or a failed task is no answer.
            if !matches!(check.join_next().await, Some(Ok(()))) {
                pending::<()>().await;
            }
        };
        tokio::pin!(moved);
        let end = self.serve(&mut reader, &mut writer, moved).await;
        let code = match end {
            End::Refuse(code) => code,
            End::Stop | End::Move => NORMAL_CLOSE,
            End::Lost => return end,
        };
        let _ = timeout(WRITE_TIMEOUT, writer.close(code)).await;
        end
    }

    /// TCP, TLS pinned to the relay's key, the upgrade, Auth and Ready.
    /// Sets `tls` once the relay's key was proven, whatever follows.
    async fn handshake(
        &self,
        target: &Target,
        tls: &mut bool,
    ) -> io::Result<(Reader, Writer, Key)> {
        let relay = &target.relay;
        let stream = reach(&self.secret, target).await?;
        *tls = true;
        let ip = stream.get_ref().0.peer_addr()?.ip();
        let (rd, wr) = tokio::io::split(stream);
        let (mut nonce, mut mask) = ([0u8; 16], [0u8; 4]);
        OsRandom.fill(&mut nonce);
        OsRandom.fill(&mut mask);
        let mut reader = Reader {
            io: rd,
            buf: Vec::with_capacity(READ_CHUNK),
            consumed: 0,
        };
        let mut writer = Writer {
            io: wr,
            // Known limit: one random mask per connection, not per frame; the pinned TLS hides frames from any proxy RFC 6455 masking protects, so draw per frame only if a relay ever runs without TLS.
            mask,
            body: Vec::new(),
            out: Vec::new(),
        };
        match self
            .authenticate(&mut reader, &mut writer, relay, ip, &nonce)
            .await
        {
            Ok(key) => Ok((reader, writer, key)),
            Err(End::Refuse(code)) => {
                writer.close(code).await;
                Err(io::Error::other("relay broke the protocol"))
            }
            Err(_) => Err(io::ErrorKind::ConnectionAborted.into()),
        }
    }

    async fn authenticate(
        &self,
        reader: &mut Reader,
        writer: &mut Writer,
        relay: &RelayAddr,
        ip: IpAddr,
        nonce: &[u8; 16],
    ) -> Result<Key, End> {
        let host = if relay.host.contains(':') {
            format!("[{}]", relay.host)
        } else {
            relay.host.clone()
        };
        let (request, ws_key) = upgrade::request(&host, nonce).map_err(|_| End::Lost)?;
        writer.out.extend_from_slice(&request);
        writer.flush().await?;
        loop {
            match upgrade::parse_response(&reader.buf, &ws_key) {
                Ok(Some(len)) => {
                    reader.consumed = len;
                    break;
                }
                Ok(None) => reader.fill().await?,
                Err(_) => return Err(End::Lost),
            }
        }
        let range = reader.message(writer).await?;
        let challenge = match Frame::decode(reader.payload(range)) {
            Ok(Frame::Challenge { nonce }) => nonce,
            Ok(_) => return Err(End::Refuse(POLICY_VIOLATION)),
            Err(e) => return Err(End::Refuse(e.close_code())),
        };
        let relay_id = self.relay_id.as_bytes();
        let signed = [relay_id.as_slice(), &challenge].concat();
        let sig = self
            .secret
            .sign_with_context(SignContext::RelayAuth, &signed);
        writer.push(&Frame::Auth {
            node_id: *self.secret.node_id().as_bytes(),
            sig,
        });
        writer.flush().await?;
        let range = reader.message(writer).await?;
        // Only Ready may follow Auth; a KeyUpdate before it is refused like any other frame.
        match Frame::decode(reader.payload(range)) {
            Ok(Frame::Ready {
                epoch,
                udp_key,
                port_a,
                port_b,
            }) => Ok(Key {
                connection: 0,
                epoch,
                udp_key,
                reflectors: [SocketAddr::new(ip, port_a), SocketAddr::new(ip, port_b)],
            }),
            Ok(_) => Err(End::Refuse(POLICY_VIOLATION)),
            Err(e) => Err(End::Refuse(e.close_code())),
        }
    }

    /// The authenticated session: Recv into the overlay, overlay datagrams
    /// out as Send, KeyUpdate and Publish.
    async fn serve(
        &mut self,
        reader: &mut Reader,
        writer: &mut Writer,
        mut moved: Pin<&mut impl Future<Output = ()>>,
    ) -> End {
        let relay = *self.relay_id.as_bytes();
        let record = self.record.borrow_and_update().clone();
        if let Some(record) = record {
            writer.push(&Frame::Publish { record: &record });
            if writer.flush().await.is_err() {
                return End::Lost;
            }
        }
        let mut deadline = Instant::now() + SILENCE;
        loop {
            tokio::select! {
                () = &mut moved => return End::Move,
                frame = timeout_at(deadline, reader.frame()) => {
                    let Ok(frame) = frame else { return End::Lost };
                    let (opcode, range) = match frame {
                        Ok(f) => f,
                        Err(end) => return end,
                    };
                    deadline = Instant::now() + SILENCE;
                    let payload = reader.payload(range);
                    match opcode {
                        Opcode::Binary => {
                            if let Err(code) = self.on_frame(relay, payload) {
                                return End::Refuse(code);
                            }
                        }
                        Opcode::Ping => {
                            writer.control(Opcode::Pong, payload);
                            if writer.flush().await.is_err() {
                                return End::Lost;
                            }
                        }
                        Opcode::Pong => {}
                        Opcode::Close => return End::Lost,
                    }
                }
                datagram = self.rx.recv() => {
                    let Some((dst, datagram)) = datagram else { return End::Stop };
                    writer.push(&Frame::Send { dst, datagram: &datagram });
                    while writer.out.len() < WRITE_BATCH {
                        let Ok((dst, datagram)) = self.rx.try_recv() else { break };
                        writer.push(&Frame::Send { dst, datagram: &datagram });
                    }
                    if writer.flush().await.is_err() {
                        return End::Lost;
                    }
                }
                changed = self.record.changed() => {
                    if changed.is_err() {
                        return End::Stop;
                    }
                    let record = self.record.borrow_and_update().clone();
                    if let Some(record) = record {
                        writer.push(&Frame::Publish { record: &record });
                        if writer.flush().await.is_err() {
                            return End::Lost;
                        }
                    }
                }
            }
        }
    }

    /// Handles one relay frame after Ready; `Err` is the close status.
    fn on_frame(&self, relay: [u8; 32], msg: &[u8]) -> Result<(), u16> {
        match Frame::decode(msg) {
            Ok(Frame::Recv { src, datagram }) => {
                let from = admit(
                    &mut lock(&self.table),
                    self.allow.as_deref(),
                    (relay, src),
                    datagram,
                );
                if let Some(from) = from {
                    self.overlay.inject(from, datagram.to_vec());
                }
                Ok(())
            }
            Ok(Frame::KeyUpdate { epoch, udp_key }) => {
                let rose = self.key.send_if_modified(|key| match key {
                    Some(k) if epoch > k.epoch => {
                        k.epoch = epoch;
                        k.udp_key = udp_key;
                        true
                    }
                    _ => false,
                });
                if rose { Ok(()) } else { Err(POLICY_VIOLATION) }
            }
            Ok(Frame::PeerGone { .. }) => Ok(()),
            Ok(_) => Err(POLICY_VIOLATION),
            Err(e) => Err(e.close_code()),
        }
    }
}

/// TCP and TLS with the relay's pinned key to `target`.
async fn reach(secret: &SecretKey, target: &Target) -> io::Result<TlsStream<TcpStream>> {
    let relay = &target.relay;
    let host = (relay.host.as_str(), relay.port);
    let tcp = match &target.filter {
        // Filtered after the lookup, so a name that resolves inward is refused too.
        Some(punch) => {
            let found = lookup_host(host).await?;
            let allowed = punch.upgrade().map(|p| p.relay_addrs(found));
            TcpStream::connect(allowed.unwrap_or_default().as_slice()).await?
        }
        None => TcpStream::connect(host).await?,
    };
    tcp.set_nodelay(true)?;
    let config = tls::client_config(secret, relay.node_id, Vec::new()).map_err(io::Error::other)?;
    let name = ServerName::try_from(tls::SERVER_NAME)
        .map_err(io::Error::other)?
        .to_owned();
    TlsConnector::from(config).connect(name, tcp).await
}

/// Returns when a connection through `current`, up since `up`, should give way:
/// a record named its address, and one of the application's answers.
async fn answering(
    mut targets: watch::Receiver<Vec<Target>>,
    secret: SecretKey,
    current: Target,
    up: Instant,
) {
    sleep_until(up + MOVE_AFTER).await;
    let wanted = |list: &Vec<Target>| {
        let named_here = |t: &Target| t.relay == current.relay && t.filter.is_none();
        list.first().is_some_and(|t| t.filter.is_none()) && !list.iter().any(named_here)
    };
    loop {
        let named = targets.wait_for(wanted).await.map(|list| {
            let named = list.iter().filter(|t| t.filter.is_none());
            named.cloned().collect::<Vec<_>>()
        });
        let Ok(named) = named else {
            return pending().await;
        };
        for t in &named {
            let reached = timeout(CONNECT_TIMEOUT, reach(&secret, t)).await;
            if reached.is_ok_and(|r| r.is_ok()) && wanted(&targets.borrow()) {
                return;
            }
        }
        // The next check waits, unless another address comes first.
        let front = named.first().map(|t| &t.relay);
        let another = |l: &Vec<Target>| l.first().map(|t| &t.relay) != front;
        let _ = timeout(RECHECK, targets.wait_for(another)).await;
    }
}

/// The virtual address a relayed datagram enters the core from, or `None` to
/// drop it. The pre-filter drops a long-header Initial from a NodeId the
/// allowlist refuses on an address no connection has pinned, which saves the
/// handshake work. It is not the security check: the relay chooses `src`.
///
/// Only an Initial that passes adds an entry. Any other datagram from an unknown
/// source is dropped.
// Known limit: without an allowlist that fits the table, only the 32-bit counter bounds
// the indexes used. Reuse indexes if that ever matters.
fn admit(
    table: &mut VaddrTable,
    allow: Option<&Allowlist>,
    peer: Peer,
    datagram: &[u8],
) -> Option<SocketAddr> {
    // Long header form with packet type 0, an Initial in QUIC v1.
    let initial = datagram.first().is_some_and(|b| b & 0xb0 == 0x80);
    if !initial {
        return table.known(peer);
    }
    let refused = |a: &Allowlist| !NodeId::from_bytes(&peer.1).is_ok_and(|id| a.allows(&id));
    if allow.is_some_and(refused) && !table.is_pinned(peer) {
        return None;
    }
    table.addr(peer)
}

struct Reader {
    io: ReadHalf<TlsStream<TcpStream>>,
    buf: Vec<u8>,
    /// Bytes at the front of `buf` already handed out, dropped before the next frame.
    consumed: usize,
}

impl Reader {
    async fn fill(&mut self) -> Result<(), End> {
        if self.buf.len() > READ_LIMIT {
            return Err(End::Refuse(PROTOCOL_ERROR));
        }
        let mut chunk = [0u8; READ_CHUNK];
        let n = self.io.read(&mut chunk).await?;
        if n == 0 {
            return Err(End::Lost);
        }
        self.buf
            .extend_from_slice(chunk.get(..n).unwrap_or_default());
        Ok(())
    }

    /// The next WebSocket frame: its opcode and where its payload sits in `buf`.
    /// Cancel safe: a cancelled read loses no bytes.
    async fn frame(&mut self) -> Result<(Opcode, Range<usize>), End> {
        self.buf.drain(..self.consumed.min(self.buf.len()));
        self.consumed = 0;
        loop {
            match ws::decode(&mut self.buf, ws::Sender::Relay) {
                Ok(Some((frame, used))) => {
                    self.consumed = used;
                    let start = used.saturating_sub(frame.payload.len());
                    return Ok((frame.opcode, start..used));
                }
                Ok(None) => self.fill().await?,
                Err(e) => return Err(End::Refuse(e.close_code())),
            }
        }
    }

    /// The next binary message before Ready, answering pings on the way.
    async fn message(&mut self, writer: &mut Writer) -> Result<Range<usize>, End> {
        loop {
            let (opcode, range) = self.frame().await?;
            match opcode {
                Opcode::Binary => return Ok(range),
                Opcode::Ping => {
                    writer.control(Opcode::Pong, self.payload(range));
                    writer.flush().await?;
                }
                Opcode::Pong => {}
                Opcode::Close => return Err(End::Lost),
            }
        }
    }

    fn payload(&self, range: Range<usize>) -> &[u8] {
        self.buf.get(range).unwrap_or_default()
    }
}

/// Frames are encoded into `out`, reused across writes, and sent by `flush`.
struct Writer {
    io: WriteHalf<TlsStream<TcpStream>>,
    mask: [u8; 4],
    body: Vec<u8>,
    out: Vec<u8>,
}

impl Writer {
    /// Queues one relay frame; a datagram too long for a Send is dropped.
    fn push(&mut self, frame: &Frame<'_>) {
        self.body.clear();
        if frame.encode(&mut self.body).is_ok() {
            let _ = ws::encode(Opcode::Binary, &self.body, Some(self.mask), &mut self.out);
        }
    }

    fn control(&mut self, opcode: Opcode, payload: &[u8]) {
        let _ = ws::encode(opcode, payload, Some(self.mask), &mut self.out);
    }

    async fn flush(&mut self) -> io::Result<()> {
        let write = async {
            self.io.write_all(&self.out).await?;
            self.io.flush().await
        };
        let done = timeout(WRITE_TIMEOUT, write).await;
        self.out.clear();
        done.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
    }

    async fn close(&mut self, code: u16) {
        ws::encode_close(code, Some(self.mask), &mut self.out);
        if self.flush().await.is_ok() {
            let _ = self.io.shutdown().await;
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::tls::{Allow, Allowlist};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream as ServerTls;

    const LIMIT: Duration = Duration::from_secs(10);

    #[test]
    fn relay_addr_text() {
        let id = SecretKey::from_bytes(&[3; 32]).node_id();
        for (text, host) in [
            (format!("{id}@relay.example.org:443"), "relay.example.org"),
            (format!("{id}@192.0.2.1:443"), "192.0.2.1"),
            (format!("{id}@[2001:db8::1]:443"), "2001:db8::1"),
        ] {
            let a: RelayAddr = text.parse().unwrap();
            assert_eq!((a.node_id, a.host.as_str(), a.port), (id, host, 443));
            assert_eq!(a.to_string(), text);
        }
        for bad in [
            format!("{id}relay:443"),
            format!("{id}@relay"),
            format!("{id}@:443"),
            format!("{id}@relay:99999"),
            format!("{id}@2001:db8::1:443"),
            format!("{id}@[relay]:443"),
            format!("{id}@re lay:443"),
            "yyyy@relay:443".to_owned(),
        ] {
            assert_eq!(bad.parse::<RelayAddr>(), Err(RelayAddrError), "{bad}");
        }
    }

    /// A relay that runs the upgrade and Challenge, checks Auth, then sends
    /// whatever the test scripts. Client frames are read with [`Fake::next`].
    struct Fake {
        tls: ServerTls<TcpStream>,
        buf: Vec<u8>,
    }

    impl Fake {
        async fn accept(listener: &TcpListener, key: &SecretKey) -> Self {
            let allow = Arc::new(Allowlist::default());
            allow.set(Allow::Any);
            let config = tls::server_config(key, allow, Vec::new()).unwrap();
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
            let mut f = Self {
                tls,
                buf: Vec::new(),
            };
            let accept = loop {
                if let Some((accept, len)) = upgrade::parse_request(&f.buf).unwrap() {
                    f.buf.drain(..len);
                    break accept;
                }
                f.fill().await;
            };
            f.tls.write_all(&upgrade::response(&accept)).await.unwrap();
            f.send(&Frame::Challenge { nonce: [5; 32] }).await;
            let (op, msg) = f.next().await.unwrap();
            assert_eq!(op, Opcode::Binary);
            let Ok(Frame::Auth { node_id, sig }) = Frame::decode(&msg) else {
                panic!("want Auth");
            };
            let signed = [key.node_id().as_bytes().as_slice(), &[5; 32]].concat();
            assert!(NodeId::from_bytes(&node_id).unwrap().verify_with_context(
                SignContext::RelayAuth,
                &signed,
                &sig
            ));
            f
        }

        async fn fill(&mut self) -> bool {
            let mut tmp = [0u8; 4096];
            match self.tls.read(&mut tmp).await {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    true
                }
            }
        }

        async fn next(&mut self) -> Option<(Opcode, Vec<u8>)> {
            loop {
                if let Some((f, used)) = ws::decode(&mut self.buf, ws::Sender::Client).unwrap() {
                    let out = (f.opcode, f.payload.to_vec());
                    self.buf.drain(..used);
                    return Some(out);
                }
                if !self.fill().await {
                    return None;
                }
            }
        }

        async fn send(&mut self, frame: &Frame<'_>) {
            let mut body = Vec::new();
            frame.encode(&mut body).unwrap();
            let mut out = Vec::new();
            ws::encode(Opcode::Binary, &body, None, &mut out).unwrap();
            self.tls.write_all(&out).await.unwrap();
        }

        fn ready(epoch: u32) -> Frame<'static> {
            Frame::Ready {
                epoch,
                udp_key: [1; 32],
                port_a: 3478,
                port_b: 3479,
            }
        }

        /// The status of the client's close frame, `None` if it closed without one.
        async fn close_code(&mut self) -> Option<u16> {
            while let Some((op, payload)) = timeout(LIMIT, self.next()).await.unwrap() {
                if op == Opcode::Close {
                    return Some(u16::from_be_bytes([payload[0], payload[1]]));
                }
            }
            None
        }
    }

    async fn eventually(what: &str, check: impl Fn() -> bool) {
        timeout(LIMIT, async {
            while !check() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}"));
    }

    #[test]
    fn reflector_reply_needs_source_nonce_and_tag() {
        let refl: SocketAddr = "192.0.2.1:3478".parse().unwrap();
        let mapped: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let (reply, mut rx) = oneshot::channel();
        let mut waiters = vec![Waiter {
            from: refl,
            nonce: [4; 12],
            udp_key: Some([9; 32]),
            reply,
        }];
        let reply = |nonce, key| {
            Reply {
                nonce,
                addr: mapped,
            }
            .encode(&key)
        };
        let other: SocketAddr = "192.0.2.1:3479".parse().unwrap();
        assert!(!answer(&mut waiters, other, &reply([4; 12], [9; 32])));
        assert!(!answer(&mut waiters, refl, &reply([5; 12], [9; 32])));
        assert!(!answer(&mut waiters, refl, &reply([4; 12], [8; 32])));
        assert_eq!(waiters.len(), 1);
        assert!(answer(&mut waiters, refl, &reply([4; 12], [9; 32])));
        assert!(waiters.is_empty());
        assert_eq!(rx.try_recv(), Ok(mapped));
    }

    #[test]
    fn stun_reply_needs_source_and_transaction_id() {
        let server: SocketAddr = "192.0.2.9:3478".parse().unwrap();
        let mapped: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let (reply, mut rx) = oneshot::channel();
        let mut waiters = vec![Waiter {
            from: server,
            nonce: [4; 12],
            udp_key: None,
            reply,
        }];
        let other: SocketAddr = "192.0.2.9:3479".parse().unwrap();
        assert!(!answer(
            &mut waiters,
            other,
            &stun::encode_reply(&[4; 12], mapped)
        ));
        assert!(!answer(
            &mut waiters,
            server,
            &stun::encode_reply(&[5; 12], mapped)
        ));
        // A reflector reply is no STUN reply, and the other way round.
        let reflector = Reply {
            nonce: [4; 12],
            addr: mapped,
        };
        assert!(!answer(&mut waiters, server, &reflector.encode(&[9; 32])));
        assert_eq!(waiters.len(), 1);
        assert!(answer(
            &mut waiters,
            server,
            &stun::encode_reply(&[4; 12], mapped)
        ));
        assert!(waiters.is_empty());
        assert_eq!(rx.try_recv(), Ok(mapped));
        // A STUN reply does not complete a reflector waiter either.
        let (reply, mut rx) = oneshot::channel();
        let mut waiters = vec![Waiter {
            from: server,
            nonce: [4; 12],
            udp_key: Some([9; 32]),
            reply,
        }];
        assert!(!answer(
            &mut waiters,
            server,
            &stun::encode_reply(&[4; 12], mapped)
        ));
        assert_eq!(waiters.len(), 1);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_late_stun_reply_to_an_earlier_try_still_counts() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let relay: RelayAddr = format!("{}@127.0.0.1:1", relay_key.node_id())
            .parse()
            .unwrap();
        let client = relays.connect(&relay);
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let mapped: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        // The server answers the first request after 1.5 s, past REFLECT_WAIT.
        // Every try carries the same transaction ID, so the answer still matches.
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok((len, from)) = server.recv_from(&mut buf).await {
                let tid = buf[..len]
                    .get(8..20)
                    .and_then(|t| <[u8; 12]>::try_from(t).ok());
                if let Some(tid) = tid {
                    sleep(Duration::from_millis(1500)).await;
                    let _ = server
                        .send_to(&stun::encode_reply(&tid, mapped), from)
                        .await;
                }
            }
        });
        let got = timeout(LIMIT, client.stun(server_addr)).await.unwrap();
        assert_eq!(got.unwrap(), mapped);
    }

    #[tokio::test]
    async fn an_ipv6_stun_server_needs_an_ipv6_socket() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let relay: RelayAddr = format!("{}@127.0.0.1:1", relay_key.node_id())
            .parse()
            .unwrap();
        let client = relays.connect(&relay);
        let e = client.stun("[2001:db8::1]:3478".parse().unwrap()).await;
        assert_eq!(e.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn stun_takes_the_address_a_server_reports() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let relay: RelayAddr = format!("{}@127.0.0.1:1", relay_key.node_id())
            .parse()
            .unwrap();
        let client = relays.connect(&relay);
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let mapped: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            while let Ok((len, from)) = server.recv_from(&mut buf).await {
                let tid = buf[..len]
                    .get(8..20)
                    .and_then(|t| <[u8; 12]>::try_from(t).ok());
                if let Some(tid) = tid {
                    let _ = server
                        .send_to(&stun::encode_reply(&tid, mapped), from)
                        .await;
                }
            }
        });
        let got = timeout(LIMIT, client.stun(server_addr)).await.unwrap();
        assert_eq!(got.unwrap(), mapped);
    }

    #[test]
    fn prefilter_drops_initials_from_refused_peers_without_a_connection() {
        let relay = [9; 32];
        let id = |seed| *SecretKey::from_bytes(&[seed; 32]).node_id().as_bytes();
        let (a, b, c) = (id(1), id(2), id(3));
        let allow = Allowlist::default();
        allow.set(Allow::Only([NodeId::from_bytes(&a).unwrap()].into()));
        let mut table = VaddrTable::default();
        let (initial, handshake, short) = ([0xc3, 0, 0, 0, 1], [0xe3, 0, 0, 0, 1], [0x43, 1]);
        assert!(admit(&mut table, Some(&allow), (relay, a), &initial).is_some());
        assert_eq!(admit(&mut table, Some(&allow), (relay, b), &initial), None);
        // Anything but an Initial from an unknown source adds no entry.
        for datagram in [&handshake[..], &short, &[]] {
            assert_eq!(admit(&mut table, Some(&allow), (relay, b), datagram), None);
            assert_eq!(admit(&mut table, None, (relay, c), datagram), None);
        }
        assert_eq!(table.known((relay, b)), None);
        assert_eq!(table.known((relay, c)), None);
        // A dial adds the entry, and then the peer's replies find it.
        let to = table.addr((relay, b)).unwrap();
        for datagram in [&handshake[..], &short] {
            let got = admit(&mut table, Some(&allow), (relay, b), datagram);
            assert_eq!(got, Some(to));
        }
        assert_eq!(admit(&mut table, Some(&allow), (relay, b), &initial), None);
        // A connection holding the address, such as one we dialed, gets the peer's Initials.
        assert!(table.pin(to));
        assert_eq!(
            admit(&mut table, Some(&allow), (relay, b), &initial),
            Some(to)
        );
        // A src that is no valid key is refused like an unlisted one.
        assert_eq!(
            admit(&mut table, Some(&allow), (relay, [0; 32]), &initial),
            None
        );
        assert!(admit(&mut table, None, (relay, c), &initial).is_some());
    }

    #[tokio::test]
    async fn key_update_rules_and_reconnect() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let addr: RelayAddr = format!("{}@127.0.0.1:{port}", relay_key.node_id())
            .parse()
            .unwrap();
        let client = relays.connect(&addr);

        // A rising epoch replaces the key; a repeated one closes with 1008.
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Fake::ready(5)).await;
        assert!(timeout(LIMIT, client.wait_ready()).await.unwrap());
        assert_eq!(client.epoch(), Some(5));
        f.send(&Frame::KeyUpdate {
            epoch: 6,
            udp_key: [2; 32],
        })
        .await;
        eventually("KeyUpdate 6 not applied", || client.epoch() == Some(6)).await;
        assert_eq!(client.link(), Some((1, 6)));
        f.send(&Frame::KeyUpdate {
            epoch: 6,
            udp_key: [3; 32],
        })
        .await;
        assert_eq!(f.close_code().await, Some(POLICY_VIOLATION));
        eventually("session still up", || client.epoch().is_none()).await;

        // The client reconnects; a lower epoch is refused as well.
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Fake::ready(9)).await;
        eventually("no Ready after reconnect", || client.epoch() == Some(9)).await;
        // Discovery reflects again on a new connection, even within the same epoch.
        assert_eq!(client.link(), Some((2, 9)));
        f.send(&Frame::KeyUpdate {
            epoch: 8,
            udp_key: [3; 32],
        })
        .await;
        assert_eq!(f.close_code().await, Some(POLICY_VIOLATION));

        // A KeyUpdate before Ready closes the session.
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Frame::KeyUpdate {
            epoch: 10,
            udp_key: [3; 32],
        })
        .await;
        assert_eq!(f.close_code().await, Some(POLICY_VIOLATION));
        assert_eq!(client.epoch(), None);
    }

    #[tokio::test]
    async fn a_silent_reflector_port_keeps_the_other_ports_address() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let addr: RelayAddr = format!("{}@127.0.0.1:{port}", relay_key.node_id())
            .parse()
            .unwrap();
        let client = relays.connect(&addr);
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let answering = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Frame::Ready {
            epoch: 5,
            udp_key: [1; 32],
            port_a: silent.local_addr().unwrap().port(),
            port_b: answering.local_addr().unwrap().port(),
        })
        .await;
        assert!(timeout(LIMIT, client.wait_ready()).await.unwrap());
        tokio::spawn(async move {
            let mut buf = [0u8; 128];
            while let Ok((len, from)) = answering.recv_from(&mut buf).await {
                if let Ok(req) = Request::open(&buf[..len], |_, _| Some([1; 32])) {
                    let reply = Reply {
                        nonce: req.nonce,
                        addr: from,
                    };
                    let _ = answering.send_to(&reply.encode(&[1; 32]), from).await;
                }
            }
        });
        let local = ep.local_addr().unwrap();
        let out = timeout(LIMIT, client.reflect_each()).await.unwrap();
        assert_eq!(out, [None, Some(local)]);
        drop(f);
    }

    /// A TCP port on loopback that refuses connections.
    async fn closed_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn dialed_sessions_are_capped_and_end_with_their_last_handle() {
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let port = closed_port().await;
        let addr = |seed: u8| RelayAddr {
            node_id: SecretKey::from_bytes(&[seed; 32]).node_id(),
            host: "127.0.0.1".to_owned(),
            port,
        };
        let seeds = 10..10 + u8::try_from(MAX_DIALED).unwrap();
        let mut held: Vec<_> = seeds
            .map(|s| relays.dial(&addr(s), None).unwrap())
            .collect();
        assert!(
            relays.dial(&addr(100), None).is_none(),
            "one session past the cap"
        );
        // A relay already dialed is shared, not counted again.
        assert!(relays.dial(&addr(10), None).is_some());
        // Kept sessions do not count against the cap.
        relays.connect(&addr(101));
        assert!(lock(&relays.inner.sessions).len() <= MAX_DIALED + 1);
        held.pop();
        eventually("the dropped session still counts", || {
            relays.dial(&addr(100), None).is_some()
        })
        .await;
        drop(held);
        eventually("dropped sessions still run", || {
            relays.inner.dialed.load(Ordering::Acquire) == 0
        })
        .await;
    }

    #[tokio::test]
    async fn a_wrong_first_address_does_not_hold_the_relay() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = RelayAddr {
            node_id: relay_key.node_id(),
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
        };
        let bad = RelayAddr {
            port: closed_port().await,
            ..good.clone()
        };
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        // The first dial names a wrong address and stays alive, as a pending dial would.
        let first = relays.dial(&bad, None).unwrap();
        let second = relays.dial(&good, None).unwrap();
        assert!(Arc::ptr_eq(&first.inner, &second.inner));
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Fake::ready(1)).await;
        assert!(timeout(LIMIT, second.wait_ready()).await.unwrap());
        // Datagrams to the relay's peers go through the session that authenticated.
        let peer = SecretKey::from_bytes(&[2; 32]).node_id();
        let to = relays.addr(&good.node_id, &peer).unwrap();
        assert!(Arc::ptr_eq(
            &relays.session(to).unwrap().inner,
            &first.inner
        ));
        // Once authenticated, a later wrong address does not move it.
        let third = relays.dial(&bad, None).unwrap();
        assert!(Arc::ptr_eq(&first.inner, &third.inner));
        assert_eq!(third.link(), Some((1, 1)));
    }

    /// The filter of an endpoint on loopback; keep it alive while it is used.
    fn punch(ep: &rawayan::Endpoint, loopback: bool) -> Arc<PunchShared> {
        let runtime = tokio::runtime::Handle::current();
        let overlay = ep.overlay();
        Arc::new(PunchShared::new(
            &runtime,
            None,
            overlay,
            loopback,
            Vec::new(),
        ))
    }

    #[tokio::test]
    async fn a_filtered_session_stays_off_loopback_until_the_application_names_it() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let strict = punch(&ep, false);
        for (host, kept) in [
            ("127.0.0.1", false),
            ("127.0.0.1", true),
            ("localhost", false),
            ("localhost", true),
        ] {
            // Fresh per case, so no earlier session can reach it. Bound by name, since
            // Windows takes about 2 s to give up on a refused first address.
            let listener = TcpListener::bind((host, 0)).await.unwrap();
            let addr = RelayAddr {
                node_id: relay_key.node_id(),
                host: host.to_owned(),
                port: listener.local_addr().unwrap().port(),
            };
            let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
            let filtered = relays.dial(&addr, Some(Arc::downgrade(&strict))).unwrap();
            // Two attempts fit in this; the third is due no sooner than 3 s.
            let quiet = timeout(Duration::from_millis(1700), listener.accept()).await;
            assert!(quiet.is_err(), "{host} {kept}");
            let named = if kept {
                relays.connect(&addr)
            } else {
                relays.dial(&addr, None).unwrap()
            };
            let woken = timeout(Duration::from_millis(1200), listener.accept()).await;
            assert!(woken.is_ok(), "{host} {kept}");
            assert!(Arc::ptr_eq(&filtered.inner, &named.inner));
            assert_eq!(lock(&relays.inner.sessions).len(), 1);
            assert_eq!(relays.inner.dialed.load(Ordering::Acquire), 1);
        }
    }

    #[tokio::test]
    async fn a_dial_naming_another_address_keeps_the_filter() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let lenient = punch(&ep, true);
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let addr = RelayAddr {
            node_id: relay_key.node_id(),
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
        };
        let other = RelayAddr {
            host: "localhost".to_owned(),
            ..addr.clone()
        };
        let filtered = relays.dial(&addr, Some(Arc::downgrade(&lenient))).unwrap();
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Fake::ready(1)).await;
        assert!(timeout(LIMIT, filtered.wait_ready()).await.unwrap());
        let shared = relays.dial(&other, None).unwrap();
        assert!(Arc::ptr_eq(&filtered.inner, &shared.inner));
        let list = filtered.inner.targets.borrow();
        assert_eq!(list.len(), 2);
        assert!(list[0].relay == other && list[0].filter.is_none());
        assert!(list[1].relay == addr && list[1].filter.is_some());
    }

    #[test]
    fn a_records_address_never_displaces_the_applications() {
        let node_id = SecretKey::from_bytes(&[0x52; 32]).node_id();
        // Ports below 10 are the application's, the others a record's.
        let add = |list: &mut Vec<Target>, port: u16, named: bool| {
            let relay = RelayAddr {
                node_id,
                host: "relay.example".to_owned(),
                port,
            };
            let filter = (!named).then(Weak::new);
            add_target(list, Target { relay, filter })
        };
        let ports = |list: &[Target]| {
            list.iter()
                .map(|t| (t.relay.port, t.filter.is_none()))
                .collect::<Vec<_>>()
        };
        let (app, rec) = (true, false);
        let mut list = Vec::new();
        assert!(add(&mut list, 10, rec));
        assert!(add(&mut list, 1, app));
        assert!(add(&mut list, 11, rec));
        assert_eq!(ports(&list), [(1, app), (11, rec), (10, rec)]);
        // Nothing to change: listed already, or first and named already.
        assert!(!add(&mut list, 10, rec));
        assert!(!add(&mut list, 1, rec));
        assert!(!add(&mut list, 1, app));
        // Naming a record's address lifts it and moves it to the front.
        assert!(add(&mut list, 11, app));
        assert_eq!(ports(&list), [(11, app), (1, app), (10, rec)]);
        assert!(add(&mut list, 12, rec));
        // Full: the newest record's goes first, and the oldest gives way.
        assert!(add(&mut list, 13, rec));
        assert_eq!(ports(&list), [(11, app), (1, app), (13, rec), (12, rec)]);
        assert!(add(&mut list, 2, app));
        assert_eq!(ports(&list), [(2, app), (11, app), (1, app), (13, rec)]);
        assert!(add(&mut list, 3, app));
        assert_eq!(ports(&list), [(3, app), (2, app), (11, app), (1, app)]);
        assert!(!add(&mut list, 14, rec));
        // With only the application's, the last one goes.
        assert!(add(&mut list, 4, app));
        assert_eq!(ports(&list), [(4, app), (3, app), (2, app), (11, app)]);
    }

    /// A listener on loopback and the address of the test relay there.
    async fn relay_at(key: &SecretKey) -> (TcpListener, RelayAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = RelayAddr {
            node_id: key.node_id(),
            host: "127.0.0.1".to_owned(),
            port: listener.local_addr().unwrap().port(),
        };
        (listener, addr)
    }

    #[tokio::test]
    async fn a_named_address_interrupts_an_attempt_on_a_records_address() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let (silent, record) = relay_at(&relay_key).await;
        let (good, named) = relay_at(&relay_key).await;
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let lenient = punch(&ep, true);
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let first = relays
            .dial(&record, Some(Arc::downgrade(&lenient)))
            .unwrap();
        let _hung = timeout(LIMIT, silent.accept()).await.unwrap().unwrap();
        let second = relays.dial(&named, None).unwrap();
        // Well inside the 10 s the silent attempt would otherwise take.
        let mut f = timeout(LIMIT / 2, Fake::accept(&good, &relay_key))
            .await
            .unwrap();
        f.send(&Fake::ready(1)).await;
        assert!(timeout(LIMIT, second.wait_ready()).await.unwrap());
        assert!(Arc::ptr_eq(&first.inner, &second.inner));
        assert_eq!(lock(&relays.inner.sessions).len(), 1);
        assert_eq!(relays.inner.dialed.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn a_records_address_serves_when_the_named_one_fails() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let (working, record) = relay_at(&relay_key).await;
        let named = RelayAddr {
            port: closed_port().await,
            ..record.clone()
        };
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let lenient = punch(&ep, true);
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let client = relays.dial(&named, None).unwrap();
        let _same = relays
            .dial(&record, Some(Arc::downgrade(&lenient)))
            .unwrap();
        let mut f = Fake::accept(&working, &relay_key).await;
        f.send(&Fake::ready(1)).await;
        assert!(timeout(LIMIT, client.wait_ready()).await.unwrap());
    }

    #[tokio::test]
    async fn only_a_records_connection_moves_and_only_after_10_s() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let (by_record, record) = relay_at(&relay_key).await;
        let (by_name, named) = relay_at(&relay_key).await;
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let lenient = punch(&ep, true);
        // One session came through the record's address, the other through a named one.
        let moving = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let staying = Relays::new(SecretKey::from_bytes(&[2; 32]), ep.overlay());
        let a = moving
            .dial(&record, Some(Arc::downgrade(&lenient)))
            .unwrap();
        let mut fa = Fake::accept(&by_record, &relay_key).await;
        let (stay_listener, stay) = relay_at(&relay_key).await;
        let b = staying.dial(&stay, None).unwrap();
        let mut fb = Fake::accept(&stay_listener, &relay_key).await;
        let since = Instant::now();
        fa.send(&Fake::ready(1)).await;
        fb.send(&Fake::ready(1)).await;
        assert!(timeout(LIMIT, a.wait_ready()).await.unwrap());
        assert!(timeout(LIMIT, b.wait_ready()).await.unwrap());
        let _a = moving.dial(&named, None).unwrap();
        let (elsewhere, other) = relay_at(&relay_key).await;
        let _b = staying.dial(&other, None).unwrap();
        let check = timeout(LIMIT * 2, by_name.accept()).await;
        let (tcp, _) = check.expect("the named address was not checked").unwrap();
        assert!(since.elapsed() >= MOVE_AFTER, "{:?}", since.elapsed());
        assert!(tls_accept(tcp, &relay_key).await);
        let _moved = timeout(LIMIT, Fake::accept(&by_name, &relay_key))
            .await
            .unwrap();
        assert_eq!(fa.close_code().await, Some(NORMAL_CLOSE));
        let quiet = timeout(Duration::from_millis(500), elsewhere.accept()).await;
        assert!(quiet.is_err(), "a named connection moved");
        assert_eq!(b.link(), Some((1, 1)));
    }

    /// Whether a TLS handshake as the relay with `key` succeeds on `tcp`, which
    /// is then dropped.
    async fn tls_accept(tcp: TcpStream, key: &SecretKey) -> bool {
        let allow = Arc::new(Allowlist::default());
        allow.set(Allow::Any);
        let config = tls::server_config(key, allow, Vec::new()).unwrap();
        TlsAcceptor::from(config).accept(tcp).await.is_ok()
    }

    /// A session up through a record's address, for which the application then
    /// names another one, the listener returned last.
    struct OnRecord {
        relays: Relays,
        client: RelayClient,
        fake: Fake,
        named: TcpListener,
        _punch: Arc<PunchShared>,
        _ep: rawayan::Endpoint,
    }

    impl OnRecord {
        async fn new(key: &SecretKey) -> Self {
            let (by_record, record) = relay_at(key).await;
            let (named, addr) = relay_at(key).await;
            let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let lenient = punch(&ep, true);
            let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
            let client = relays
                .dial(&record, Some(Arc::downgrade(&lenient)))
                .unwrap();
            let mut fake = Fake::accept(&by_record, key).await;
            fake.send(&Fake::ready(1)).await;
            assert!(timeout(LIMIT, client.wait_ready()).await.unwrap());
            relays.dial(&addr, None).unwrap();
            Self {
                relays,
                client,
                fake,
                named,
                _punch: lenient,
                _ep: ep,
            }
        }

        /// The next connection to the named address, which the first time is
        /// due once the current one is 10 s old.
        async fn check(&self) -> TcpStream {
            let accepted = timeout(LIMIT * 2, self.named.accept()).await;
            accepted.expect("no check").unwrap().0
        }

        /// The first connection still carries frames.
        async fn still_up(&mut self) {
            self.fake
                .send(&Frame::KeyUpdate {
                    epoch: 2,
                    udp_key: [2; 32],
                })
                .await;
            let client = &self.client;
            eventually("frames stopped", || client.link() == Some((1, 2))).await;
        }
    }

    #[tokio::test]
    async fn a_record_session_moves_only_once_the_named_address_answers() {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let mut s = OnRecord::new(&key).await;
        // It fails the first check, so the connection stays.
        drop(s.check().await);
        let again = s.check().await;
        s.still_up().await;
        assert!(tls_accept(again, &key).await);
        let mut moved = timeout(LIMIT, Fake::accept(&s.named, &key)).await.unwrap();
        assert_eq!(s.fake.close_code().await, Some(NORMAL_CLOSE));
        moved.send(&Fake::ready(3)).await;
        let client = &s.client;
        eventually("not ready after the move", || client.link() == Some((2, 3))).await;
        assert_eq!(lock(&s.relays.inner.sessions).len(), 1);
    }

    #[tokio::test]
    async fn a_silent_named_address_does_not_stop_the_current_connection() {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let mut s = OnRecord::new(&key).await;
        let _hung = s.check().await;
        s.still_up().await;
    }

    #[tokio::test]
    async fn a_named_address_with_another_key_causes_no_move() {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let mut s = OnRecord::new(&key).await;
        let other = SecretKey::from_bytes(&[0x53; 32]);
        assert!(!tls_accept(s.check().await, &other).await);
        // The next check shows the last one was taken as failed.
        let _next = s.check().await;
        s.still_up().await;
    }

    #[tokio::test]
    async fn a_blocked_write_does_not_hold_up_the_check() {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let s = OnRecord::new(&key).await;
        // The fake reads nothing more, so writes block from 6 s until the 10 s
        // write limit ends the connection at 16 s or later. The check is due at 10 s.
        sleep(Duration::from_secs(6)).await;
        let out = s.client.inner.out.clone();
        tokio::spawn(async move { while out.send(([7; 32], vec![0; 1400])).await.is_ok() {} });
        let checked = async { tls_accept(s.check().await, &key).await };
        assert_eq!(timeout(Duration::from_secs(8), checked).await, Ok(true));
    }

    #[tokio::test]
    async fn an_older_named_address_that_answers_is_found_too() {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let mut s = OnRecord::new(&key).await;
        let dead = RelayAddr {
            node_id: key.node_id(),
            host: "127.0.0.1".to_owned(),
            port: closed_port().await,
        };
        s.relays.dial(&dead, None).unwrap();
        assert!(tls_accept(s.check().await, &key).await);
        let mut moved = timeout(LIMIT, Fake::accept(&s.named, &key)).await.unwrap();
        assert_eq!(s.fake.close_code().await, Some(NORMAL_CLOSE));
        moved.send(&Fake::ready(3)).await;
        let client = &s.client;
        eventually("not ready after the move", || client.link() == Some((2, 3))).await;
    }

    #[tokio::test]
    async fn records_that_keep_arriving_do_not_hold_off_the_first_address() {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let (named, addr) = relay_at(&key).await;
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let lenient = punch(&ep, true);
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let _client = relays.dial(&addr, None).unwrap();
        let mut attempt = timeout(LIMIT, named.accept()).await.unwrap().unwrap();
        let mut records = Vec::new();
        // Each attempt fails only once the next record's address is listed.
        for _ in 1..MAX_TARGETS {
            let (listener, record) = relay_at(&key).await;
            relays
                .dial(&record, Some(Arc::downgrade(&lenient)))
                .unwrap();
            drop(attempt);
            attempt = timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
            records.push(listener);
        }
        let (more, record) = relay_at(&key).await;
        relays
            .dial(&record, Some(Arc::downgrade(&lenient)))
            .unwrap();
        drop(attempt);
        tokio::select! {
            a = timeout(LIMIT, named.accept()) => assert!(a.is_ok(), "no new round"),
            _ = more.accept() => panic!("the round went past its bound"),
        }
    }

    #[tokio::test]
    async fn publish_is_sent_and_repeated_after_reconnect() {
        let relay_key = SecretKey::from_bytes(&[0x52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ep = rawayan::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let relays = Relays::new(SecretKey::from_bytes(&[1; 32]), ep.overlay());
        let addr: RelayAddr = format!("{}@127.0.0.1:{port}", relay_key.node_id())
            .parse()
            .unwrap();
        let client = relays.connect(&addr);
        assert!(client.publish(&[0; MAX_PUBLISH + 1]).is_err());
        assert!(client.publish(&[]).is_err());
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Fake::ready(1)).await;
        client.publish(b"record one").unwrap();
        let want = |msg: &[u8]| {
            Frame::decode(msg)
                == Ok(Frame::Publish {
                    record: b"record one",
                })
        };
        let (_, msg) = timeout(LIMIT, f.next()).await.unwrap().unwrap();
        assert!(want(&msg));
        drop(f);
        let mut f = Fake::accept(&listener, &relay_key).await;
        f.send(&Fake::ready(1)).await;
        let (_, msg) = timeout(LIMIT, f.next()).await.unwrap().unwrap();
        assert!(want(&msg));
    }
}
