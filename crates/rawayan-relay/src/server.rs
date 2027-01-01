//! TLS accept loop, WebSocket upgrade, Auth and forwarding (SPEC §12.4).

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rawayan_p2p::id::{NodeId, SecretKey, SignContext};
use rawayan_p2p::limit::{self, PrefixLimiter, Rate};
use rawayan_p2p::tls::{self, Allow, Allowlist};
use rawayan_p2p::wire::relay::Frame;
use rawayan_p2p::wire::{upgrade, ws};
use rawayan_proto::random::{OsRandom, Random};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use zeroize::Zeroizing;

use crate::Shared;
use crate::limits::{Bucket, FRAME_COST, Refused, Slots};
use crate::reflector;

const PING_INTERVAL: Duration = Duration::from_secs(30);
/// A session that sends nothing, pongs included, for this long is dropped.
const SILENCE: Duration = Duration::from_secs(90);
/// A NodeId's session is replaced at most once in this window.
const TAKEOVER_INTERVAL: Duration = Duration::from_secs(10);
const PEER_GONE_INTERVAL: Duration = Duration::from_secs(1);
/// How long a close frame may take to leave before the connection is dropped.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const NORMAL_CLOSURE: u16 = 1000;
/// Frames the writer sends in one batch before a flush.
const BATCH: usize = 32;

type Rd = ReadHalf<TlsStream<TcpStream>>;
type Wr = WriteHalf<TlsStream<TcpStream>>;

/// How a session ends, set by its reader, a takeover or the writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    Running,
    /// Send a close frame with this code.
    Close(u16),
    /// Drop the connection without a close frame.
    Drop,
}

/// One encoded WebSocket frame waiting for a writer. Until it is dropped its
/// bytes count toward `--queued-bytes` and it holds one of its session's
/// `--queue-frames` slots, also while it sits in the writer's batch.
struct Queued {
    frame: Vec<u8>,
    ledger: Arc<AtomicU64>,
    _slot: OwnedSemaphorePermit,
}

impl Drop for Queued {
    fn drop(&mut self) {
        self.ledger.fetch_sub(self.frame.len() as u64, Relaxed);
    }
}

/// What reaches a session's writer.
#[derive(Clone)]
struct Handle {
    queue: mpsc::Sender<Queued>,
    /// `--queue-frames` permits, one per [`Queued`] alive.
    slots: Arc<Semaphore>,
    stop: Arc<watch::Sender<Stop>>,
}

struct Entry {
    id: u64,
    since: Instant,
    handle: Handle,
}

/// A registered session: its handle, and the ends its writer reads.
struct Session {
    id: u64,
    handle: Handle,
    queue: mpsc::Receiver<Queued>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthError {
    Rate,
    Key,
    Signature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Forwarded {
    Queued,
    Dropped,
    NoSession,
}

/// The relay's session state, shared by every connection task.
pub(crate) struct Relay {
    shared: Arc<Shared>,
    acceptor: TlsAcceptor,
    id: NodeId,
    sessions: RwLock<HashMap<[u8; 32], Entry>>,
    /// Auth signature checks per /24 or /48.
    sig_checks: Mutex<PrefixLimiter>,
    /// The current reflector epoch; every writer sends KeyUpdate when it rises.
    epoch: watch::Sender<u32>,
    next_id: AtomicU64,
    ping_interval: Duration,
    silence: Duration,
}

/// Serves relay sessions on `--listen`.
pub(crate) async fn run(shared: &Arc<Shared>) -> io::Result<()> {
    let key = load_key(&shared.config.key)?;
    let listener = TcpListener::bind(shared.config.listen).await?;
    eprintln!(
        "rawayan-relay: relay {}@{}",
        key.node_id(),
        listener.local_addr()?
    );
    let relay = Arc::new(Relay::new(Arc::clone(shared), &key)?);
    tokio::spawn(tick_epochs(Arc::clone(&relay)));
    serve(listener, relay).await
}

/// Loads the 32-byte seed at `path`, or creates it with mode 0600.
fn load_key(path: &Path) -> io::Result<SecretKey> {
    let invalid =
        |what: &str| io::Error::new(io::ErrorKind::InvalidInput, format!("--key: {what}"));
    match std::fs::read(path) {
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                    return Err(invalid("the key file is open to group or others"));
                }
            }
            let seed: &[u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| invalid("want a 32-byte file"))?;
            Ok(SecretKey::from_bytes(seed))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(path)?.write_all(key.to_bytes().as_slice())?;
            Ok(key)
        }
        Err(e) => Err(e),
    }
}

/// Raises the epoch at each hour, checking at least once a minute so a clock
/// step is noticed.
async fn tick_epochs(relay: Arc<Relay>) {
    loop {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let wait = (3600 - secs % 3600).min(60);
        tokio::time::sleep(Duration::from_secs(wait)).await;
        relay.raise_epoch(reflector::epoch(SystemTime::now()));
    }
}

async fn serve(listener: TcpListener, relay: Arc<Relay>) -> io::Result<()> {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // Out of file descriptors, or a connection reset before accept.
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let m = &relay.shared.metrics;
        match relay.shared.conns.accept(peer.ip()) {
            Ok(slots) => {
                tokio::spawn(connection(Arc::clone(&relay), tcp, peer.ip(), slots));
            }
            Err(refused) => {
                let counter = match refused {
                    Refused::Conns => &m.refused_conns,
                    Refused::PreAuth => &m.refused_pre_auth,
                    Refused::Handshakes => &m.refused_handshakes,
                };
                counter.fetch_add(1, Relaxed);
            }
        }
    }
}

impl Relay {
    fn new(shared: Arc<Shared>, key: &SecretKey) -> io::Result<Self> {
        let allow = Arc::new(Allowlist::default());
        allow.set(Allow::Any);
        let config = tls::server_config(key, allow, Vec::new()).map_err(io::Error::other)?;
        let checks = shared.config.limits.sig_checks_per_prefix;
        let rate = Rate {
            per_sec: checks,
            burst: checks,
        };
        Ok(Self {
            acceptor: TlsAcceptor::from(config),
            id: key.node_id(),
            sessions: RwLock::default(),
            sig_checks: Mutex::new(PrefixLimiter::new(rate, None, Instant::now())),
            epoch: watch::channel(reflector::epoch(SystemTime::now())).0,
            next_id: AtomicU64::new(0),
            ping_interval: PING_INTERVAL,
            silence: SILENCE,
            shared,
        })
    }

    fn raise_epoch(&self, epoch: u32) {
        self.epoch.send_if_modified(|current| {
            let higher = epoch > *current;
            if higher {
                *current = epoch;
            }
            higher
        });
    }

    /// Checks an Auth: the rate for the source prefix first, so a flood costs
    /// no Ed25519 work, then the key, then the signature over the pinned
    /// relay id and this connection's nonce.
    fn check_auth(
        &self,
        node_id: &[u8; 32],
        sig: &[u8; 64],
        nonce: &[u8; 32],
        ip: IpAddr,
        now: Instant,
    ) -> Result<NodeId, AuthError> {
        let allowed = self
            .sig_checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allow(&limit::key_24_48(ip), 1, now);
        if !allowed {
            return Err(AuthError::Rate);
        }
        let node = NodeId::from_bytes(node_id).map_err(|_| AuthError::Key)?;
        let signed = [self.id.as_bytes().as_slice(), nonce].concat();
        if !node.verify_with_context(SignContext::RelayAuth, &signed, sig) {
            return Err(AuthError::Signature);
        }
        Ok(node)
    }

    /// Registers the session for `node`, replacing an older one at most once
    /// per [`TAKEOVER_INTERVAL`]. `None` when it is refused.
    fn register(&self, node: [u8; 32], now: Instant) -> Option<Session> {
        let limits = &self.shared.config.limits;
        let frames = usize::try_from(limits.queue_frames).unwrap_or(usize::MAX);
        let frames = frames.clamp(1, 1 << 20);
        let (queue_tx, queue) = mpsc::channel(frames);
        let handle = Handle {
            queue: queue_tx,
            slots: Arc::new(Semaphore::new(frames)),
            stop: Arc::new(watch::channel(Stop::Running).0),
        };
        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        match sessions.get(&node) {
            Some(old) if now.saturating_duration_since(old.since) < TAKEOVER_INTERVAL => {
                return None;
            }
            Some(old) => {
                old.handle.stop.send_replace(Stop::Close(NORMAL_CLOSURE));
            }
            None if sessions.len() as u64 >= limits.sessions => return None,
            None => {}
        }
        let id = self.next_id.fetch_add(1, Relaxed);
        let entry = Entry {
            id,
            since: now,
            handle: handle.clone(),
        };
        if sessions.insert(node, entry).is_none() {
            self.shared.metrics.sessions.fetch_add(1, Relaxed);
        }
        Some(Session { id, handle, queue })
    }

    fn unregister(&self, node: &[u8; 32], id: u64) {
        let mut sessions = self
            .sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if sessions.get(node).is_some_and(|e| e.id == id) {
            sessions.remove(node);
            self.shared.metrics.sessions.fetch_sub(1, Relaxed);
        }
    }

    /// `frame` as a queued item, or `None` when the whole relay already
    /// holds `--queued-bytes`.
    fn reserve(&self, frame: Vec<u8>, slot: OwnedSemaphorePermit) -> Option<Queued> {
        let ledger = &self.shared.metrics.queued_bytes;
        let len = frame.len() as u64;
        let before = ledger.fetch_add(len, Relaxed);
        if before.saturating_add(len) > self.shared.config.limits.queued_bytes {
            ledger.fetch_sub(len, Relaxed);
            return None;
        }
        Some(Queued {
            frame,
            ledger: Arc::clone(ledger),
            _slot: slot,
        })
    }

    /// Queues `frame` for a writer without waiting: a full queue drops it.
    fn enqueue(&self, to: &Handle, frame: Vec<u8>) -> bool {
        let Ok(slot) = Arc::clone(&to.slots).try_acquire_owned() else {
            return false;
        };
        self.reserve(frame, slot)
            .is_some_and(|item| to.queue.try_send(item).is_ok())
    }

    /// Queues `datagram` from `src` for `dst` as a Recv. The sender's rate is
    /// checked first; nothing here waits on the destination.
    fn forward(
        &self,
        src: &[u8; 32],
        dst: &[u8; 32],
        datagram: &[u8],
        bucket: &mut Bucket,
        now: Instant,
    ) -> Forwarded {
        let m = &self.shared.metrics;
        if !bucket.take((datagram.len() as u64).saturating_add(FRAME_COST), now) {
            m.dropped_rate.fetch_add(1, Relaxed);
            return Forwarded::Dropped;
        }
        let handle = {
            let sessions = self.sessions.read().unwrap_or_else(PoisonError::into_inner);
            sessions.get(dst).map(|e| e.handle.clone())
        };
        let Some(handle) = handle else {
            m.dropped_no_session.fetch_add(1, Relaxed);
            return Forwarded::NoSession;
        };
        let recv = Frame::Recv {
            src: *src,
            datagram,
        };
        if !encode(&recv).is_some_and(|frame| self.enqueue(&handle, frame)) {
            m.dropped_queue.fetch_add(1, Relaxed);
            return Forwarded::Dropped;
        }
        m.frames_forwarded.fetch_add(1, Relaxed);
        m.bytes_forwarded.fetch_add(datagram.len() as u64, Relaxed);
        Forwarded::Queued
    }
}

/// `frame` in an unmasked WebSocket binary frame.
fn encode(frame: &Frame<'_>) -> Option<Vec<u8>> {
    let mut body = Vec::with_capacity(48);
    frame.encode(&mut body).ok()?;
    let mut out = Vec::with_capacity(body.len() + 4);
    ws::encode(ws::Opcode::Binary, &body, None, &mut out).ok()?;
    Some(out)
}

/// Writes a close frame and shuts the stream, within [`CLOSE_TIMEOUT`].
async fn close<W: AsyncWrite + Unpin>(io: &mut W, code: u16) {
    let mut frame = Vec::with_capacity(4);
    ws::encode_close(code, None, &mut frame);
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
        io.write_all(&frame).await?;
        io.flush().await?;
        io.shutdown().await
    })
    .await;
}

/// Why a read ended.
enum ReadError {
    /// Close with this code.
    Code(u16),
    /// End of stream, an I/O error or silence.
    Gone,
}

/// Reads client WebSocket frames into a buffer that holds the largest one.
struct WsReader<R> {
    io: R,
    buf: Box<[u8]>,
    filled: usize,
    consumed: usize,
}

impl<R: AsyncRead + Unpin> WsReader<R> {
    fn new(io: R, size: u64) -> Self {
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        Self {
            io,
            buf: vec![0; size.clamp(ws::MAX_FRAME, 1 << 20)].into_boxed_slice(),
            filled: 0,
            consumed: 0,
        }
    }

    /// The next frame's opcode and where its unmasked payload sits in `buf`.
    /// Cancel safe: state changes only after a read completes.
    async fn next(&mut self, silence: Duration) -> Result<(ws::Opcode, Range<usize>), ReadError> {
        self.buf.copy_within(self.consumed..self.filled, 0);
        self.filled -= self.consumed;
        self.consumed = 0;
        loop {
            let window = self.buf.get_mut(..self.filled).unwrap_or_default();
            match ws::decode(window, ws::Sender::Client) {
                Ok(Some((frame, used))) => {
                    let start = used.saturating_sub(frame.payload.len());
                    let opcode = frame.opcode;
                    self.consumed = used;
                    return Ok((opcode, start..used));
                }
                Ok(None) => {}
                Err(e) => return Err(ReadError::Code(e.close_code())),
            }
            // The buffer holds a whole frame of the largest size, so it is never full here.
            let free = self
                .buf
                .get_mut(self.filled..)
                .filter(|f| !f.is_empty())
                .ok_or(ReadError::Code(ws::MESSAGE_TOO_BIG))?;
            match tokio::time::timeout(silence, self.io.read(free)).await {
                Ok(Ok(n)) if n > 0 => self.filled += n,
                _ => return Err(ReadError::Gone),
            }
        }
    }

    fn payload(&self, range: Range<usize>) -> &[u8] {
        self.buf.get(range).unwrap_or_default()
    }
}

async fn connection(relay: Arc<Relay>, tcp: TcpStream, ip: IpAddr, mut slots: Slots) {
    let start = tokio::time::Instant::now();
    let limits = &relay.shared.config.limits;
    let m = &relay.shared.metrics;
    let _ = tcp.set_nodelay(true);
    let tls_timeout = Duration::from_millis(limits.tls_timeout_ms);
    let tls = tokio::select! {
        tls = tokio::time::timeout(tls_timeout, relay.acceptor.accept(tcp)) => tls,
        () = slots.evicted() => return,
    };
    let Ok(Ok(tls)) = tls else {
        m.tls_failed.fetch_add(1, Relaxed);
        return;
    };
    // An eviction that raced the end of the handshake still wins.
    if !slots.end_handshake() {
        return;
    }
    let deadline = start + Duration::from_millis(limits.auth_timeout_ms);
    let (node, mut reader, mut writer) =
        match tokio::time::timeout_at(deadline, pre_auth(&relay, tls, ip)).await {
            Ok(Some(authed)) => authed,
            Ok(None) => return,
            Err(_) => {
                m.auth_failed_timeout.fetch_add(1, Relaxed);
                return;
            }
        };
    let node_id = *node.as_bytes();
    let Some(session) = relay.register(node_id, Instant::now()) else {
        m.auth_failed_busy.fetch_add(1, Relaxed);
        close(&mut writer, ws::POLICY_VIOLATION).await;
        return;
    };
    slots.end_pre_auth();
    let Session { id, handle, queue } = session;
    let task = tokio::spawn(write_session(
        Arc::clone(&relay),
        writer,
        node_id,
        queue,
        Arc::clone(&handle.stop),
    ));
    read_session(&relay, &node, ip, &mut reader, &handle).await;
    relay.unregister(&node_id, id);
    drop_if_running(&handle.stop);
    let _ = task.await;
}

/// Ends a running session without a close frame; a session already stopping keeps its reason.
fn drop_if_running(stop: &watch::Sender<Stop>) {
    stop.send_if_modified(|stop| {
        let running = *stop == Stop::Running;
        if running {
            *stop = Stop::Drop;
        }
        running
    });
}

/// The upgrade, Challenge and Auth. `None` after a refusal, which it has
/// already answered.
async fn pre_auth(
    relay: &Relay,
    mut tls: TlsStream<TcpStream>,
    ip: IpAddr,
) -> Option<(NodeId, WsReader<Rd>, Wr)> {
    let m = &relay.shared.metrics;
    let refused = || m.auth_failed_frame.fetch_add(1, Relaxed);
    let Some(accept) = read_upgrade(&mut tls).await else {
        refused();
        return None;
    };
    let mut nonce = [0u8; 32];
    OsRandom.fill(&mut nonce);
    let mut out = upgrade::response(&accept);
    let challenge = encode(&Frame::Challenge { nonce })?;
    out.extend_from_slice(&challenge);
    tls.write_all(&out).await.ok()?;
    tls.flush().await.ok()?;

    let (rd, mut wr) = tokio::io::split(tls);
    let mut reader = WsReader::new(rd, relay.shared.config.limits.read_buffer);
    let range = loop {
        match reader.next(relay.silence).await {
            Ok((ws::Opcode::Binary, range)) => break range,
            Ok((ws::Opcode::Ping | ws::Opcode::Pong, _)) => {}
            Ok((ws::Opcode::Close, _)) => {
                close(&mut wr, NORMAL_CLOSURE).await;
                return None;
            }
            Err(ReadError::Code(code)) => {
                refused();
                close(&mut wr, code).await;
                return None;
            }
            Err(ReadError::Gone) => return None,
        }
    };
    let auth = match Frame::decode(reader.payload(range)) {
        Ok(Frame::Auth { node_id, sig }) => Ok((node_id, sig)),
        Ok(_) => Err(ws::POLICY_VIOLATION),
        Err(e) => Err(e.close_code()),
    };
    let (node_id, sig) = match auth {
        Ok(auth) => auth,
        Err(code) => {
            refused();
            close(&mut wr, code).await;
            return None;
        }
    };
    match relay.check_auth(&node_id, &sig, &nonce, ip, Instant::now()) {
        Ok(node) => Some((node, reader, wr)),
        Err(e) => {
            let counter = match e {
                AuthError::Rate => &m.auth_failed_rate,
                AuthError::Key => &m.auth_failed_key,
                AuthError::Signature => &m.auth_failed_signature,
            };
            counter.fetch_add(1, Relaxed);
            close(&mut wr, ws::POLICY_VIOLATION).await;
            None
        }
    }
}

/// Reads the upgrade request and returns the `Sec-WebSocket-Accept` value.
/// A refusal with a status gets the 400 answer; any other closes silently.
async fn read_upgrade(tls: &mut TlsStream<TcpStream>) -> Option<[u8; 28]> {
    let mut head = vec![0u8; upgrade::MAX_LEN];
    let mut filled = 0;
    loop {
        let n = tls.read(head.get_mut(filled..)?).await.ok()?;
        if n == 0 {
            return None;
        }
        // Parse only once the blank line has arrived, so a head sent a byte at a
        // time costs one parse, not one per byte.
        let from = filled.saturating_sub(3);
        filled += n;
        let new = head.get(from..filled)?;
        if !new.windows(4).any(|w| w == b"\r\n\r\n") {
            if filled >= upgrade::MAX_LEN {
                return None;
            }
            continue;
        }
        match upgrade::parse_request(head.get(..filled)?) {
            // The client waits for the Challenge, so nothing may follow the head.
            Ok(Some((accept, len))) if len == filled => return Some(accept),
            Ok(Some(_)) => return None,
            Ok(None) => {}
            Err(e) => {
                if e.status().is_some() {
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, async {
                        tls.write_all(upgrade::BAD_REQUEST).await?;
                        tls.shutdown().await
                    })
                    .await;
                }
                return None;
            }
        }
    }
}

/// The reader task of an authenticated session. It never waits on a queue.
async fn read_session(
    relay: &Relay,
    node: &NodeId,
    ip: IpAddr,
    reader: &mut WsReader<Rd>,
    own: &Handle,
) {
    let limits = &relay.shared.config.limits;
    let rate = Rate {
        per_sec: limits.send_rate,
        burst: limits.send_burst,
    };
    let mut bucket = Bucket::new(rate, Instant::now());
    let mut last_gone: Option<Instant> = None;
    let mut stop = own.stop.subscribe();
    let end = |code| {
        own.stop.send_replace(Stop::Close(code));
    };
    loop {
        // A takeover may have stopped the session before this task subscribed.
        if *stop.borrow() != Stop::Running {
            return;
        }
        let next = tokio::select! {
            next = reader.next(relay.silence) => next,
            _ = stop.changed() => return,
        };
        let (opcode, range) = match next {
            Ok(frame) => frame,
            Err(ReadError::Code(code)) => return end(code),
            Err(ReadError::Gone) => return,
        };
        match opcode {
            ws::Opcode::Binary => {}
            ws::Opcode::Ping => {
                let mut pong = Vec::with_capacity(ws::MAX_CONTROL + 2);
                if ws::encode(ws::Opcode::Pong, reader.payload(range), None, &mut pong).is_ok() {
                    relay.enqueue(own, pong);
                }
                continue;
            }
            ws::Opcode::Pong => continue,
            ws::Opcode::Close => return end(NORMAL_CLOSURE),
        }
        let now = Instant::now();
        match Frame::decode(reader.payload(range)) {
            Ok(Frame::Send { dst, datagram }) => {
                let sent = relay.forward(node.as_bytes(), &dst, datagram, &mut bucket, now);
                let quiet = last_gone
                    .is_none_or(|t| now.saturating_duration_since(t) >= PEER_GONE_INTERVAL);
                if sent == Forwarded::NoSession && quiet {
                    last_gone = Some(now);
                    if let Some(frame) = encode(&Frame::PeerGone { node_id: dst }) {
                        relay.enqueue(own, frame);
                    }
                }
            }
            Ok(Frame::Publish { record }) => {
                let stored = relay
                    .shared
                    .records
                    .as_ref()
                    .is_some_and(|store| store.publish(record, node, ip));
                if stored {
                    relay.shared.metrics.records_published.fetch_add(1, Relaxed);
                }
            }
            // A second Auth, or a frame only the relay sends.
            Ok(_) => return end(ws::POLICY_VIOLATION),
            Err(e) => return end(e.close_code()),
        }
    }
}

/// The writer task of a session: Ready first, then queued frames, pings and
/// KeyUpdates, until the session stops.
async fn write_session<W: AsyncWrite + Unpin>(
    relay: Arc<Relay>,
    mut io: W,
    node_id: [u8; 32],
    mut queue: mpsc::Receiver<Queued>,
    halt: Arc<watch::Sender<Stop>>,
) {
    let mut stop = halt.subscribe();
    let keys = &relay.shared.keys;
    let [port_a, port_b] = relay.shared.config.reflector_ports;
    let mut epochs = relay.epoch.subscribe();
    let mut sent_epoch = *epochs.borrow_and_update();
    let ready = Frame::Ready {
        epoch: sent_epoch,
        udp_key: keys.udp_key(&node_id, sent_epoch),
        port_a,
        port_b,
    };
    let mut control = encode(&ready).unwrap_or_default();
    let mut batch: Vec<Queued> = Vec::with_capacity(BATCH);
    // A peer that stops reading must not hold its queue's bytes while it keeps its reads alive.
    let write_timeout = relay.ping_interval.saturating_mul(2);
    let first_ping = tokio::time::Instant::now() + relay.ping_interval;
    let mut ping = tokio::time::interval_at(first_ping, relay.ping_interval);
    ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        if *stop.borrow() != Stop::Running {
            break;
        }
        if !control.is_empty() || !batch.is_empty() {
            let write = async {
                io.write_all(&control).await?;
                for item in &batch {
                    io.write_all(&item.frame).await?;
                }
                io.flush().await
            };
            // A receiver that stops reading blocks the write; the timeout or the stop signal ends it.
            let written = tokio::select! {
                r = tokio::time::timeout(write_timeout, write) => matches!(r, Ok(Ok(()))),
                _ = stop.changed() => false,
            };
            control.clear();
            batch.clear();
            if !written {
                drop_if_running(&halt);
                break;
            }
        }
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() {
                    break;
                }
            }
            Ok(()) = epochs.changed() => {
                let epoch = *epochs.borrow_and_update();
                // Ready may already carry this epoch, and the client closes on a repeat.
                if epoch > sent_epoch {
                    sent_epoch = epoch;
                    let update = Frame::KeyUpdate {
                        epoch,
                        udp_key: keys.udp_key(&node_id, epoch),
                    };
                    control = encode(&update).unwrap_or_default();
                }
            }
            Some(item) = queue.recv() => {
                batch.push(item);
                while batch.len() < BATCH {
                    let Ok(item) = queue.try_recv() else { break };
                    batch.push(item);
                }
            }
            _ = ping.tick() => {
                let _ = ws::encode(ws::Opcode::Ping, &[], None, &mut control);
            }
        }
    }
    // Releases the queued bytes of frames that will never be written.
    queue.close();
    while queue.try_recv().is_ok() {}
    let stopped = *stop.borrow();
    if let Stop::Close(code) = stopped {
        close(&mut io, code).await;
    }
}

#[cfg(test)]
#[path = "relay_client_tests.rs"]
mod relay_client_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::client::{Client, auth_sig};
    use crate::{Config, Limits};
    use rawayan_p2p::wire::record::Record;
    use std::net::SocketAddr;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(10);

    fn key(i: u32) -> SecretKey {
        let mut seed = [9u8; 32];
        seed[..4].copy_from_slice(&i.to_be_bytes());
        SecretKey::from_bytes(&seed)
    }

    fn relay_key() -> SecretKey {
        SecretKey::from_bytes(&[0x52; 32])
    }

    fn relay_state(args: &str, limits: Limits) -> Relay {
        let args = format!("--key k --listen 127.0.0.1:0 {args}");
        let mut config = Config::parse(args.split_whitespace().map(String::from)).unwrap();
        config.limits = limits;
        Relay::new(Arc::new(Shared::new(config)), &relay_key()).unwrap()
    }

    async fn start(relay: Relay) -> (Arc<Relay>, SocketAddr) {
        let relay = Arc::new(relay);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(serve(listener, Arc::clone(&relay)));
        (relay, addr)
    }

    async fn started(limits: Limits) -> (Arc<Relay>, SocketAddr) {
        start(relay_state("", limits)).await
    }

    async fn connect(addr: SocketAddr, i: u32) -> Client {
        timeout(LIMIT, Client::connect(addr, relay_key().node_id(), &key(i)))
            .await
            .unwrap()
            .unwrap()
    }

    fn id(i: u32) -> [u8; 32] {
        *key(i).node_id().as_bytes()
    }

    /// Whether the relay closes `tcp` within `within`.
    async fn closed_within(tcp: &mut TcpStream, within: Duration) -> bool {
        let mut buf = [0u8; 64];
        matches!(
            timeout(within, tcp.read(&mut buf)).await,
            Ok(Ok(0) | Err(_))
        )
    }

    /// Waits for `done`, which a slow machine reaches later than a fast one.
    async fn eventually(done: impl Fn() -> bool) {
        timeout(LIMIT, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    /// [`eventually`], with `from` sending `datagram` to `dst` while it waits.
    async fn eventually_sending(
        from: &mut Client,
        dst: [u8; 32],
        datagram: &[u8],
        done: impl Fn() -> bool,
    ) {
        timeout(LIMIT, async {
            while !done() {
                for _ in 0..100 {
                    from.send(&Frame::Send { dst, datagram }).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn two_sessions_exchange_frames_with_src_stamped() {
        let (relay, addr) = started(Limits::default()).await;
        let mut a = connect(addr, 1).await;
        let mut b = connect(addr, 2).await;
        let (epoch, udp_key, ports) = a.ready.unwrap();
        assert_eq!(epoch, *relay.epoch.borrow());
        assert_eq!(udp_key, relay.shared.keys.udp_key(&id(1), epoch));
        assert_eq!(ports, relay.shared.config.reflector_ports);
        a.send(&Frame::Send {
            dst: id(2),
            datagram: b"hello b",
        })
        .await
        .unwrap();
        let msg = timeout(LIMIT, b.next()).await.unwrap().unwrap();
        assert_eq!(
            Frame::decode(&msg),
            Ok(Frame::Recv {
                src: id(1),
                datagram: b"hello b"
            })
        );
        b.send(&Frame::Send {
            dst: id(1),
            datagram: b"hello a",
        })
        .await
        .unwrap();
        let msg = timeout(LIMIT, a.next()).await.unwrap().unwrap();
        assert_eq!(
            Frame::decode(&msg),
            Ok(Frame::Recv {
                src: id(2),
                datagram: b"hello a"
            })
        );
        assert_eq!(relay.shared.metrics.frames_forwarded.load(Relaxed), 2);
        assert_eq!(relay.shared.metrics.sessions.load(Relaxed), 2);
    }

    /// Five Sends to an absent NodeId, then a marker sent to itself; frames
    /// are handled in order, so the marker ends the round. Returns the PeerGones.
    async fn peer_gone_round(a: &mut Client) -> usize {
        for _ in 0..5 {
            a.send(&Frame::Send {
                dst: id(99),
                datagram: b"x",
            })
            .await
            .unwrap();
        }
        a.send(&Frame::Send {
            dst: id(1),
            datagram: b"end",
        })
        .await
        .unwrap();
        let mut gone = 0;
        loop {
            let msg = timeout(LIMIT, a.next()).await.unwrap().unwrap();
            match Frame::decode(&msg).unwrap() {
                Frame::PeerGone { node_id } => {
                    assert_eq!(node_id, id(99));
                    gone += 1;
                }
                Frame::Recv {
                    datagram: b"end", ..
                } => return gone,
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn peer_gone_at_most_once_per_second() {
        let (_relay, addr) = started(Limits::default()).await;
        let mut a = connect(addr, 1).await;
        assert_eq!(peer_gone_round(&mut a).await, 1);
        assert_eq!(peer_gone_round(&mut a).await, 0);
        tokio::time::sleep(PEER_GONE_INTERVAL).await;
        assert_eq!(peer_gone_round(&mut a).await, 1);
    }

    #[tokio::test]
    async fn stalled_tls_handshake_closed_at_2_s() {
        let (relay, addr) = started(Limits::default()).await;
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let t0 = Instant::now();
        assert!(closed_within(&mut tcp, LIMIT).await);
        let took = t0.elapsed();
        assert!(
            took >= Duration::from_millis(1900) && took < Duration::from_secs(3),
            "{took:?}"
        );
        eventually(|| {
            relay.shared.metrics.tls_failed.load(Relaxed) == 1
                && relay.shared.conns.in_progress() == (0, 0)
        })
        .await;
    }

    #[tokio::test]
    async fn five_parallel_tls_handshakes_from_one_address_get_four() {
        let (relay, addr) = started(Limits::default()).await;
        let mut open = Vec::new();
        for _ in 0..4 {
            open.push(TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut fifth = TcpStream::connect(addr).await.unwrap();
        assert!(closed_within(&mut fifth, LIMIT).await);
        for tcp in &mut open {
            assert!(!closed_within(tcp, Duration::from_millis(100)).await);
        }
        assert_eq!(relay.shared.metrics.refused_handshakes.load(Relaxed), 1);

        // The total of 64 holds across addresses, so a 65th takes the oldest slot; one address stands in here.
        let limits = Limits {
            tls_timeout_ms: 600_000,
            tls_handshakes_per_addr: 1000,
            pre_auth_per_addr: 1000,
            conns_per_addr: 1000,
            ..Limits::default()
        };
        let (relay, addr) = started(limits).await;
        let mut open = Vec::new();
        for _ in 0..64 {
            open.push(TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _extra = TcpStream::connect(addr).await.unwrap();
        assert!(closed_within(&mut open[0], LIMIT).await);
        assert_eq!(relay.shared.conns.evicted(), 1);
        eventually(|| relay.shared.conns.in_progress() == (64, 64)).await;
    }

    #[tokio::test]
    async fn eight_before_auth_and_sixteen_connections_per_address() {
        let (relay, addr) = started(Limits::default()).await;
        let relay_id = relay_key().node_id();
        let mut waiting = Vec::new();
        for i in 0..8 {
            waiting.push(Client::upgraded(addr, relay_id, &key(i)).await.unwrap());
        }
        assert!(Client::upgraded(addr, relay_id, &key(8)).await.is_err());
        drop(waiting);
        eventually(|| relay.shared.conns.in_progress() == (0, 0)).await;
        let mut sessions = Vec::new();
        for i in 0..16 {
            sessions.push(connect(addr, i).await);
        }
        assert!(Client::connect(addr, relay_id, &key(16)).await.is_err());
        drop(sessions.pop());
        // The slot is free once the relay has seen the close.
        timeout(LIMIT, async {
            while Client::connect(addr, relay_id, &key(17)).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn no_auth_within_the_auth_timeout_is_closed() {
        let limits = Limits {
            auth_timeout_ms: 1000,
            ..Limits::default()
        };
        let (relay, addr) = started(limits).await;
        let t0 = Instant::now();
        let (mut c, _) = Client::upgraded(addr, relay_key().node_id(), &key(1))
            .await
            .unwrap();
        assert_eq!(timeout(LIMIT, c.closed()).await.unwrap(), None);
        let took = t0.elapsed();
        assert!(
            took >= Duration::from_millis(900) && took < Duration::from_secs(2),
            "{took:?}"
        );
        eventually(|| relay.shared.metrics.auth_failed_timeout.load(Relaxed) == 1).await;
    }

    #[tokio::test]
    async fn wrong_frames_close_the_session() {
        let (relay, addr) = started(Limits::default()).await;
        let relay_id = relay_key().node_id();
        // A Send before Auth.
        let (mut c, _) = Client::upgraded(addr, relay_id, &key(1)).await.unwrap();
        c.send(&Frame::Send {
            dst: id(2),
            datagram: b"x",
        })
        .await
        .unwrap();
        assert_eq!(timeout(LIMIT, c.closed()).await.unwrap(), Some(1008));
        // An Auth signed for another relay.
        let (mut c, nonce) = Client::upgraded(addr, relay_id, &key(1)).await.unwrap();
        let sig = auth_sig(&key(1), &key(50).node_id(), &nonce);
        c.send(&Frame::Auth {
            node_id: id(1),
            sig,
        })
        .await
        .unwrap();
        assert_eq!(timeout(LIMIT, c.closed()).await.unwrap(), Some(1008));
        assert_eq!(relay.shared.metrics.auth_failed_signature.load(Relaxed), 1);
        // A Publish body above 253 bytes, after Ready.
        let mut c = connect(addr, 1).await;
        let mut publish = vec![0x20];
        publish.extend_from_slice(&[0; 254]);
        c.send_ws(ws::Opcode::Binary, &publish).await.unwrap();
        assert_eq!(timeout(LIMIT, c.closed()).await.unwrap(), Some(1008));
        // A second Auth after Ready.
        let mut c = connect(addr, 2).await;
        c.send(&Frame::Auth {
            node_id: id(2),
            sig: [0; 64],
        })
        .await
        .unwrap();
        assert_eq!(timeout(LIMIT, c.closed()).await.unwrap(), Some(1008));
        // An unmasked client frame breaks RFC 6455.
        let mut c = connect(addr, 3).await;
        c.tls.write_all(&[0x82, 0x01, 0x11]).await.unwrap();
        assert_eq!(timeout(LIMIT, c.closed()).await.unwrap(), Some(1002));
    }

    #[tokio::test]
    async fn valid_publish_is_stored() {
        let relay = relay_state("--dns 127.0.0.1:0 --domain example.org", Limits::default());
        let (relay, addr) = start(relay).await;
        let mut c = connect(addr, 1).await;
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let record = Record {
            seq: 1,
            expires: u32::try_from(unix + 3600).unwrap(),
            relay_id: *relay_key().node_id().as_bytes(),
            relay_host: "relay.example.org".into(),
            relay_port: 443,
            direct: vec![],
        };
        let own = record.sign(&key(1), "example.org").unwrap();
        c.send(&Frame::Publish { record: &own }).await.unwrap();
        // The marker comes back once the Publish was handled.
        c.send(&Frame::Send {
            dst: id(1),
            datagram: b"end",
        })
        .await
        .unwrap();
        timeout(LIMIT, c.next()).await.unwrap().unwrap();
        let store = relay.shared.records.as_ref().unwrap();
        assert_eq!(store.stored(), 1);
        assert_eq!(relay.shared.metrics.records_published.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn a_spent_send_bucket_does_not_stop_a_publish() {
        let unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let own = Record {
            seq: 1,
            expires: u32::try_from(unix + 3600).unwrap(),
            relay_id: *relay_key().node_id().as_bytes(),
            relay_host: "relay.example.org".into(),
            relay_port: 443,
            direct: vec![],
        }
        .sign(&key(1), "example.org")
        .unwrap();
        // No refill, and room for one 1-byte Send.
        let limits = Limits {
            send_rate: 0,
            send_burst: 65,
            ..Limits::default()
        };
        let relay = relay_state("--dns 127.0.0.1:0 --domain example.org", limits);
        let (relay, addr) = start(relay).await;
        let mut a = connect(addr, 1).await;
        let _b = connect(addr, 2).await;
        for _ in 0..2 {
            a.send(&Frame::Send {
                dst: id(2),
                datagram: b"x",
            })
            .await
            .unwrap();
        }
        a.send(&Frame::Publish { record: &own }).await.unwrap();
        // The pong comes back once the frames before the ping were handled.
        a.send_ws(ws::Opcode::Ping, b"end").await.unwrap();
        let (opcode, _) = timeout(LIMIT, a.frame()).await.unwrap().unwrap();
        assert_eq!(opcode, ws::Opcode::Pong);
        assert_eq!(relay.shared.metrics.dropped_rate.load(Relaxed), 1);
        assert_eq!(relay.shared.records.as_ref().unwrap().stored(), 1);
    }

    #[tokio::test]
    async fn a_full_handshake_total_evicts_the_oldest_one() {
        let limits = Limits {
            tls_handshakes_total: 2,
            // Only an eviction closes a silent connection within this test.
            tls_timeout_ms: 600_000,
            ..Limits::default()
        };
        let (relay, addr) = started(limits).await;
        let mut first = TcpStream::connect(addr).await.unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        eventually(|| relay.shared.conns.in_progress().1 == 2).await;
        let _c = connect(addr, 1).await;
        assert!(closed_within(&mut first, LIMIT).await);
        assert!(!closed_within(&mut second, Duration::from_millis(100)).await);
        eventually(|| relay.shared.conns.in_progress() == (1, 1)).await;
        let text = crate::metrics::prometheus(&relay.shared);
        assert!(
            text.contains("rawayan_relay_handshakes_evicted 1\n"),
            "{text}"
        );
        assert!(text.contains("rawayan_relay_tls_failed 0\n"), "{text}");
    }

    #[tokio::test]
    async fn key_update_at_each_epoch_change() {
        let (relay, addr) = started(Limits::default()).await;
        let mut a = connect(addr, 1).await;
        let mut b = connect(addr, 2).await;
        let (epoch, _, _) = a.ready.unwrap();
        relay.raise_epoch(epoch + 1);
        for (c, i) in [(&mut a, 1), (&mut b, 2)] {
            let msg = timeout(LIMIT, c.next()).await.unwrap().unwrap();
            let want = Frame::KeyUpdate {
                epoch: epoch + 1,
                udp_key: relay.shared.keys.udp_key(&id(i), epoch + 1),
            };
            assert_eq!(Frame::decode(&msg), Ok(want));
        }
        // Neither the same epoch nor a lower one sends another.
        relay.raise_epoch(epoch + 1);
        relay.raise_epoch(epoch);
        a.send(&Frame::Send {
            dst: id(1),
            datagram: b"end",
        })
        .await
        .unwrap();
        let msg = timeout(LIMIT, a.next()).await.unwrap().unwrap();
        assert!(matches!(Frame::decode(&msg), Ok(Frame::Recv { .. })));
    }

    #[tokio::test]
    async fn pings_and_silent_sessions_dropped() {
        let mut relay = relay_state("", Limits::default());
        relay.ping_interval = Duration::from_millis(100);
        relay.silence = Duration::from_millis(500);
        let (relay, addr) = start(relay).await;
        let mut quiet = connect(addr, 1).await;
        let mut live = connect(addr, 2).await;
        let (opcode, _) = timeout(LIMIT, quiet.frame()).await.unwrap().unwrap();
        assert_eq!(opcode, ws::Opcode::Ping);
        // `next` answers each ping, so this session stays past two silences. It
        // runs beside the wait, or `live` would fall silent during it.
        let (dropped, frame) = tokio::join!(
            timeout(LIMIT, quiet.closed()),
            timeout(Duration::from_millis(1000), live.next()),
        );
        assert!(dropped.is_ok());
        assert!(frame.is_err());
        assert_eq!(relay.shared.metrics.sessions.load(Relaxed), 1);
    }

    #[tokio::test]
    async fn slow_receiver_never_blocks_the_sender() {
        let limits = Limits {
            send_rate: 1 << 40,
            send_burst: 1 << 40,
            ..Limits::default()
        };
        let (relay, addr) = started(limits).await;
        let mut a = connect(addr, 1).await;
        // B never reads, with a small receive buffer so the relay's writes to it stall.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let tcp = socket.connect(addr).await.unwrap();
        let _b = timeout(
            LIMIT,
            Client::connect_over(tcp, relay_key().node_id(), &key(2)),
        )
        .await
        .unwrap()
        .unwrap();
        let datagram = [7u8; 1472];
        for _ in 0..10_000 {
            a.send(&Frame::Send {
                dst: id(2),
                datagram: &datagram,
            })
            .await
            .unwrap();
        }
        a.send(&Frame::Send {
            dst: id(1),
            datagram: b"end",
        })
        .await
        .unwrap();
        let msg = timeout(LIMIT, a.next()).await.unwrap().unwrap();
        assert_eq!(
            Frame::decode(&msg),
            Ok(Frame::Recv {
                src: id(1),
                datagram: b"end"
            })
        );
        assert!(relay.shared.metrics.dropped_queue.load(Relaxed) > 0);
        // The batch B's writer is stuck on counts toward B's 32 frames.
        assert!(relay.shared.metrics.queued_bytes.load(Relaxed) <= 32 * 1509);
    }

    #[tokio::test]
    async fn receiver_that_never_reads_is_dropped_and_frees_its_bytes() {
        let mut relay = relay_state(
            "",
            Limits {
                send_rate: 1 << 40,
                send_burst: 1 << 40,
                // One stalled destination's 32 Recv frames of 1509 bytes fill the relay.
                queued_bytes: 32 * 1509,
                ..Limits::default()
            },
        );
        relay.ping_interval = Duration::from_millis(100);
        let (relay, addr) = start(relay).await;
        let mut a = connect(addr, 1).await;
        let mut c = connect(addr, 3).await;
        let mut d = connect(addr, 4).await;
        // B never reads; its session stays open, since the 90 s silence never passes here.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        let tcp = socket.connect(addr).await.unwrap();
        let _b = timeout(
            LIMIT,
            Client::connect_over(tcp, relay_key().node_id(), &key(2)),
        )
        .await
        .unwrap()
        .unwrap();
        let datagram = [7u8; 1472];
        for _ in 0..10_000 {
            a.send(&Frame::Send {
                dst: id(2),
                datagram: &datagram,
            })
            .await
            .unwrap();
        }
        // The write timeout needs a stalled write, and a slow run drops most of
        // the flood before it fills B's socket buffer: send until B is gone.
        eventually_sending(&mut a, id(2), &datagram, || {
            relay.shared.metrics.sessions.load(Relaxed) == 3
        })
        .await;

        c.send(&Frame::Send {
            dst: id(4),
            datagram: &datagram,
        })
        .await
        .unwrap();
        let msg = timeout(Duration::from_secs(1), d.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            Frame::decode(&msg),
            Ok(Frame::Recv {
                src: id(3),
                datagram: &datagram
            })
        );
        let m = &relay.shared.metrics;
        assert_eq!(m.sessions.load(Relaxed), 3);
        assert_eq!(m.queued_bytes.load(Relaxed), 0);
    }

    /// Hands out its bytes 1 to 7 at a time.
    struct Trickle {
        data: Vec<u8>,
        at: usize,
        rng: u64,
    }

    impl AsyncRead for Trickle {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            let n = (1 + self.rng % 7) as usize;
            let n = n.min(self.data.len() - self.at).min(buf.remaining());
            let at = self.at;
            buf.put_slice(&self.data[at..at + n]);
            self.at += n;
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn ws_reader_survives_any_split_and_garbage() {
        let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for round in 0..200 {
            let mut data = Vec::new();
            let mut sent = Vec::new();
            for _ in 0..20 {
                let len = (next() % (ws::MAX_BINARY as u64 + 1)) as usize;
                let payload: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                ws::encode(ws::Opcode::Binary, &payload, Some([1, 2, 3, 4]), &mut data).unwrap();
                sent.push(payload);
            }
            let trickle = Trickle {
                data,
                at: 0,
                rng: round + 1,
            };
            let mut reader = WsReader::new(trickle, 2048);
            for payload in &sent {
                let (opcode, range) = reader.next(LIMIT).await.ok().unwrap();
                assert_eq!(opcode, ws::Opcode::Binary);
                assert_eq!(reader.payload(range), &payload[..]);
            }
            assert!(matches!(reader.next(LIMIT).await, Err(ReadError::Gone)));
            // Random bytes end in a close code or the end of input, never a panic.
            let garbage: Vec<u8> = (0..4096).map(|_| next() as u8).collect();
            let mut reader = WsReader::new(
                Trickle {
                    data: garbage,
                    at: 0,
                    rng: round + 7,
                },
                2048,
            );
            while reader.next(LIMIT).await.is_ok() {}
        }
    }

    #[test]
    fn auth_checks() {
        let relay = relay_state("", Limits::default());
        let t0 = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let nonce = [4u8; 32];
        let good = auth_sig(&key(1), &relay.id, &nonce);
        assert_eq!(
            relay.check_auth(&id(1), &good, &nonce, ip, t0),
            Ok(key(1).node_id())
        );
        let other_relay = auth_sig(&key(1), &key(2).node_id(), &nonce);
        assert_eq!(
            relay.check_auth(&id(1), &other_relay, &nonce, ip, t0),
            Err(AuthError::Signature)
        );
        // A replay on a connection with another nonce.
        assert_eq!(
            relay.check_auth(&id(1), &good, &[5; 32], ip, t0),
            Err(AuthError::Signature)
        );
        // The identity point is a weak key.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        assert_eq!(
            relay.check_auth(&weak, &good, &nonce, ip, t0),
            Err(AuthError::Key)
        );
        // 200 checks per second per /24, the four above included; the rest are
        // refused before any signature work, even a valid one.
        let neighbour: IpAddr = "203.0.113.200".parse().unwrap();
        let passed = (0..300)
            .filter(|_| {
                relay.check_auth(&id(1), &[0; 64], &nonce, neighbour, t0) != Err(AuthError::Rate)
            })
            .count();
        assert_eq!(passed, 196);
        assert_eq!(
            relay.check_auth(&id(1), &good, &nonce, ip, t0),
            Err(AuthError::Rate)
        );
        // Another /24 has its own budget; two prefixes may share a bucket, so try eight.
        assert!((114..122).any(|c| {
            let other = IpAddr::from([203, 0, c, 7]);
            relay.check_auth(&id(1), &good, &nonce, other, t0).is_ok()
        }));
        assert!(
            relay
                .check_auth(&id(1), &good, &nonce, ip, t0 + Duration::from_secs(1))
                .is_ok()
        );
    }

    #[test]
    fn newest_auth_wins_at_most_once_per_10_s() {
        let limits = Limits {
            sessions: 2,
            ..Limits::default()
        };
        let relay = relay_state("", limits);
        let t0 = Instant::now();
        let first = relay.register(id(1), t0).unwrap();
        assert!(relay.register(id(1), t0 + Duration::from_secs(9)).is_none());
        assert_eq!(*first.handle.stop.borrow(), Stop::Running);
        let second = relay.register(id(1), t0 + TAKEOVER_INTERVAL).unwrap();
        assert_eq!(*first.handle.stop.borrow(), Stop::Close(NORMAL_CLOSURE));
        assert!(
            relay
                .register(id(1), t0 + Duration::from_secs(19))
                .is_none()
        );
        // The replaced session leaving does not remove its successor.
        relay.unregister(&id(1), first.id);
        assert_eq!(relay.shared.metrics.sessions.load(Relaxed), 1);
        // The session limit holds for new NodeIds, not for a takeover.
        assert!(relay.register(id(2), t0).is_some());
        assert!(relay.register(id(3), t0).is_none());
        assert!(
            relay
                .register(id(1), t0 + Duration::from_secs(30))
                .is_some()
        );
        relay.unregister(&id(1), second.id);
        assert_eq!(relay.shared.metrics.sessions.load(Relaxed), 2);
    }

    #[test]
    fn queues_drop_the_newest_and_cap_queued_bytes() {
        let unlimited = Rate {
            per_sec: 1 << 40,
            burst: 1 << 40,
        };
        let t0 = Instant::now();
        let relay = relay_state("", Limits::default());
        let mut dst = relay.register(id(2), t0).unwrap();
        let mut bucket = Bucket::new(unlimited, t0);
        let sent: Vec<_> = (0..40u8)
            .map(|i| relay.forward(&id(1), &id(2), &[i; 100], &mut bucket, t0))
            .collect();
        assert_eq!(sent.iter().filter(|&&f| f == Forwarded::Queued).count(), 32);
        assert!(sent[32..].iter().all(|&f| f == Forwarded::Dropped));
        for i in 0..32u8 {
            let item = dst.queue.try_recv().unwrap();
            let mut frame = item.frame.clone();
            let (msg, _) = ws::decode(&mut frame, ws::Sender::Relay).unwrap().unwrap();
            assert_eq!(
                Frame::decode(msg.payload),
                Ok(Frame::Recv {
                    src: id(1),
                    datagram: &[i; 100]
                })
            );
        }
        assert_eq!(relay.shared.metrics.queued_bytes.load(Relaxed), 0);
        // Frames a writer has taken but not written still fill the destination's queue.
        let taken: Vec<_> = (0..32u8)
            .map(|i| {
                relay.forward(&id(1), &id(2), &[i; 100], &mut bucket, t0);
                dst.queue.try_recv().unwrap()
            })
            .collect();
        assert_eq!(
            relay.forward(&id(1), &id(2), b"x", &mut bucket, t0),
            Forwarded::Dropped
        );
        drop(taken);
        assert_eq!(
            relay.forward(&id(1), &id(2), b"x", &mut bucket, t0),
            Forwarded::Queued
        );
        assert_eq!(
            relay.forward(&id(1), &id(3), b"x", &mut bucket, t0),
            Forwarded::NoSession
        );

        // Ten frames of 1472 bytes fill a 16 000-byte relay.
        let limits = Limits {
            queued_bytes: 16_000,
            ..Limits::default()
        };
        let relay = relay_state("", limits);
        let mut dsts: Vec<_> = (2..6).map(|i| relay.register(id(i), t0).unwrap()).collect();
        let queued = (0..40)
            .filter(|n| {
                let dst = id(2 + n % 4);
                relay.forward(&id(1), &dst, &[0; 1472], &mut bucket, t0) == Forwarded::Queued
            })
            .count();
        assert_eq!(queued, 10);
        assert!(relay.shared.metrics.queued_bytes.load(Relaxed) <= 16_000);
        drop(dsts[0].queue.try_recv().unwrap());
        assert_eq!(
            relay.forward(&id(1), &id(2), &[0; 1472], &mut bucket, t0),
            Forwarded::Queued
        );
        dsts.clear();
        assert_eq!(relay.shared.metrics.queued_bytes.load(Relaxed), 0);
    }

    #[test]
    fn send_rate_per_session() {
        let limits = Limits {
            queue_frames: 1000,
            ..Limits::default()
        };
        let relay = relay_state("", limits);
        let t0 = Instant::now();
        let _dst = relay.register(id(2), t0).unwrap();
        let rate = Rate {
            per_sec: relay.shared.config.limits.send_rate,
            burst: relay.shared.config.limits.send_burst,
        };
        let mut bucket = Bucket::new(rate, t0);
        let queued = (0..100)
            .filter(|_| {
                relay.forward(&id(1), &id(2), &[0; 1472], &mut bucket, t0) == Forwarded::Queued
            })
            .count();
        // 128 KiB of burst holds 85 full datagrams of 1472 + 64 bytes.
        assert_eq!(queued, 85);
        assert_eq!(relay.shared.metrics.dropped_rate.load(Relaxed), 15);
    }

    #[test]
    fn every_frame_costs_send_rate_beyond_its_length() {
        let relay = relay_state("", Limits::default());
        let t0 = Instant::now();
        let rate = Rate {
            per_sec: relay.shared.config.limits.send_rate,
            burst: relay.shared.config.limits.send_burst,
        };
        let mut bucket = Bucket::new(rate, t0);
        // NoSession comes after the rate check, so it counts the frames that passed it.
        let passed = (0..200_000)
            .filter(|_| {
                relay.forward(&id(1), &id(2), &[0], &mut bucket, t0) == Forwarded::NoSession
            })
            .count();
        // 128 KiB of burst over 1 byte of datagram plus 64 bytes per frame.
        assert_eq!(passed, 2016);
    }

    #[test]
    fn key_file_is_created_private_and_reloaded() {
        let dir = std::env::temp_dir().join(format!("rawayan-relay-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key");
        let made = load_key(&path).unwrap();
        assert_eq!(load_key(&path).unwrap().node_id(), made.node_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_key(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(&path, [1u8; 31]).unwrap();
        assert!(load_key(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
