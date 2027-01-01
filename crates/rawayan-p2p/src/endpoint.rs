//! The P2P endpoint: one QUIC socket, its relay sessions and dials by NodeId
//! (SPEC §12.2, §12.3, §12.7).

use std::fmt;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::ops::Deref;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use rawayan::proto::random::{OsRandom, Random};
use rawayan::rustls::{ClientConfig, ServerConfig};
use rawayan::{ConnectionError, EndpointConfig, Overlay};
use tokio::time::sleep;

use crate::discovery::{self, Discovery};
use crate::id::{NodeId, SecretKey};
use crate::punch::{self, PunchShared};
use crate::relay_client::{RelayAddr, RelayClient, Relays};
use crate::tls::{self, Allow, Allowlist};

/// How long a dial with a direct address waits before also trying the relay.
const RELAY_DELAY: Duration = Duration::from_millis(150);

/// Where a peer can be reached. Its identity is checked in TLS whichever path wins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeAddr {
    /// The key the peer must prove.
    pub node_id: NodeId,
    /// A relay the peer keeps a session with.
    pub relay: Option<RelayAddr>,
    /// UDP addresses of the peer; a dial tries the first one.
    pub direct: Vec<SocketAddr>,
}

/// Why [`Endpoint::connect`] failed.
#[derive(Debug)]
pub enum ConnectError {
    /// No direct address and no usable relay path: none was given, discovery
    /// found none, all 1024 virtual addresses are pinned, or
    /// [`MAX_DIALED`](crate::relay_client::MAX_DIALED) dialed relay sessions run.
    NoAddress,
    /// The client config could not be built.
    Tls(rawayan::rustls::Error),
    /// The QUIC endpoint refused to start the dial.
    Connect(rawayan::ConnectError),
    /// Every path failed; this is the last failure, a TLS alert when the
    /// peer proved another key.
    Handshake(ConnectionError),
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAddress => f.write_str("no address to reach the peer"),
            Self::Tls(e) => write!(f, "TLS setup failed: {e}"),
            Self::Connect(e) => write!(f, "dial refused: {e}"),
            Self::Handshake(e) => write!(f, "handshake failed: {e}"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Settings for an [`Endpoint`]; [`Builder::bind`] opens it.
#[derive(Debug, Default)]
pub struct Builder {
    secret_key: Option<SecretKey>,
    relay: Option<RelayAddr>,
    allow: Option<Allow>,
    bind_addr: Option<SocketAddr>,
    discovery: Option<Discovery>,
    test_loopback: bool,
    stun: Vec<SocketAddr>,
}

/// How many STUN servers a [`Builder`] keeps. With the relay's two reflector
/// addresses they stay within the 8 diverted addresses of SPEC §12.6.
pub const MAX_STUN_SERVERS: usize = 2;

impl Builder {
    /// Lets loopback addresses through the candidate filter (SPEC §12.7), for
    /// tests on one host only. A real node must never call it: any peer could
    /// then make it probe or dial its own loopback services.
    #[doc(hidden)]
    pub fn test_loopback(mut self) -> Self {
        self.test_loopback = true;
        self
    }

    /// This node's key. Without one, a fresh key is generated.
    pub fn secret_key(mut self, key: SecretKey) -> Self {
        self.secret_key = Some(key);
        self
    }

    /// The home relay: its session starts at bind, and discovery publishes through it.
    pub fn relay(mut self, relay: RelayAddr) -> Self {
        self.relay = Some(relay);
        self
    }

    /// A STUN server (RFC 5389) asked for an extra reflexive address next to
    /// the home relay's reflector (SPEC §12.5). Behind a NAT or ISP that picks
    /// the external IP by destination, each server sees another address, and a
    /// peer probes every candidate it gets. The server learns this node's
    /// address, so name only one you trust. Servers beyond
    /// [`MAX_STUN_SERVERS`] are ignored. It needs a home relay: without one
    /// they are not asked.
    pub fn stun(mut self, server: SocketAddr) -> Self {
        if self.stun.len() < MAX_STUN_SERVERS {
            self.stun.push(server);
        }
        self
    }

    /// Which peers may connect to this node. Without it nobody can (SPEC §12.3).
    pub fn allow(mut self, allow: Allow) -> Self {
        self.allow = Some(allow);
        self
    }

    /// The local UDP address, `0.0.0.0:0` by default. On Windows `[::]` takes IPv6 only.
    pub fn bind_addr(mut self, addr: SocketAddr) -> Self {
        self.bind_addr = Some(addr);
        self
    }

    /// Publishes this node's record and resolves peers dialed without addresses.
    pub fn discovery(mut self, discovery: Discovery) -> Self {
        self.discovery = Some(discovery);
        self
    }

    /// Opens the socket and starts the relay session. Call it inside the
    /// tokio runtime. The endpoint accepts nothing until a
    /// [`Router`](crate::Router) is spawned on it.
    pub async fn bind(self) -> io::Result<Endpoint> {
        let runtime = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let key = self.secret_key.unwrap_or_else(SecretKey::generate);
        let socket = UdpSocket::bind(self.bind_addr.unwrap_or(([0, 0, 0, 0], 0).into()))?;
        let mut reset_key = [0u8; 32];
        OsRandom.fill(&mut reset_key);
        let mut config = EndpointConfig::new(reset_key);
        config.transport = Arc::new(tls::transport_config());
        let ep = rawayan::Endpoint::new(socket, config, None)?;
        let allow = Arc::new(Allowlist::default());
        if let Some(rule) = self.allow {
            allow.set(rule);
        }
        let relays = Relays::with_allowlist(key.clone(), ep.overlay(), Arc::clone(&allow));
        let home = self.relay.map(|r| relays.connect(&r));
        if let (Some(d), Some(home)) = (&self.discovery, &home) {
            discovery::publish(d.clone(), home, key.clone());
        }
        let loopback = self.test_loopback || cfg!(test);
        let punch = Arc::new(PunchShared::new(
            &runtime,
            home,
            ep.overlay(),
            loopback,
            self.stun,
        ));
        Ok(Endpoint {
            inner: Arc::new(Inner {
                key,
                ep,
                allow,
                relays,
                punch,
                discovery: self.discovery,
                runtime,
                routed: AtomicBool::new(false),
            }),
        })
    }
}

/// A P2P endpoint. Clones share it; dropping the last one closes the socket
/// once its connections end. A spawned [`Router`](crate::Router) holds a
/// clone until it is shut down or dropped.
#[derive(Clone)]
pub struct Endpoint {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    key: SecretKey,
    pub(crate) ep: rawayan::Endpoint,
    allow: Arc<Allowlist>,
    relays: Relays,
    punch: Arc<PunchShared>,
    discovery: Option<Discovery>,
    pub(crate) runtime: tokio::runtime::Handle,
    /// Set by the first `Router::spawn`, so two routers never share the accept queue.
    pub(crate) routed: AtomicBool,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endpoint")
            .field("node_id", &self.node_id())
            .finish_non_exhaustive()
    }
}

impl Endpoint {
    /// Starts the settings for [`Builder::bind`].
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// This node's identity.
    pub fn node_id(&self) -> NodeId {
        self.inner.key.node_id()
    }

    /// Replaces the rule given to [`Builder::allow`]. It applies to the next
    /// handshake and to the relay pre-filter; accepted connections stay up.
    pub fn set_allow(&self, allow: Allow) {
        self.inner.allow.set(allow);
    }

    /// The local address of the UDP socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.ep.local_addr()
    }

    /// Moves to `socket`, for example after the network changed. Dialed
    /// connections migrate to it; accepted ones reach their clients again
    /// through the relay, and hole punching then sends the new address.
    pub fn rebind(&self, socket: UdpSocket) -> io::Result<()> {
        self.inner.ep.rebind(socket)
    }

    /// Dials `addr.node_id` offering `alpn`. With a direct address and a relay,
    /// the relay path starts 150 ms after the direct one; the first handshake
    /// to finish wins and the other closes with code 0. A NodeAddr with no
    /// address at all is looked up through discovery, if set, and the first of
    /// the record's direct addresses that passes the candidate filter is dialed.
    /// The record's relay host passes the same filter, where port 443 passes too.
    pub async fn connect(&self, addr: NodeAddr, alpn: &[u8]) -> Result<Connection, ConnectError> {
        let i = &self.inner;
        let mut relay = addr.relay;
        let mut direct = addr.direct.first().copied();
        let mut filter = None;
        if relay.is_none() && direct.is_none() {
            if let Some(d) = &i.discovery {
                if let Some(r) = discovery::resolve(d, addr.node_id.as_bytes()).await {
                    // The record names these, so they pass the candidate filter first.
                    filter = Some(Arc::downgrade(&i.punch));
                    direct = r.direct.iter().copied().find(|&a| i.punch.dialable(a));
                    relay = NodeId::from_bytes(&r.relay_id)
                        .ok()
                        .map(|node_id| RelayAddr {
                            node_id,
                            host: r.relay_host,
                            port: r.relay_port,
                        });
                }
            }
        }
        let relayed = relay.and_then(|r| {
            let to = i.relays.addr(&r.node_id, &addr.node_id)?;
            // Held here until `hold` takes its own handle, or the dialed session would end.
            let _session = i.relays.dial(&r, filter)?;
            self.hold(to)
        });
        let tls = tls::client_config(&i.key, addr.node_id, vec![alpn.to_vec()])
            .map_err(ConnectError::Tls)?;
        let conn = race(&i.ep, &tls, direct, relayed.as_ref().map(|p| p.addr)).await?;
        let conn = Connection::new(conn, relayed)
            .ok_or(ConnectError::Handshake(ConnectionError::LocallyClosed))?;
        Ok(self.punch(conn, true))
    }

    /// Pins the virtual address `addr` and keeps its relay session for as
    /// long as the guard lives, so the relay pre-filter lets that peer's
    /// Initials through. `None` for any other address.
    pub(crate) fn hold(&self, addr: SocketAddr) -> Option<Arc<Pinned>> {
        let relays = &self.inner.relays;
        (Overlay::is_virtual(addr) && relays.pin(addr)).then(|| {
            Arc::new(Pinned {
                relays: relays.clone(),
                addr,
                _session: relays.session(addr),
                _filter: Arc::clone(&self.inner.punch),
            })
        })
    }

    /// A server config offering exactly `alpns` to the peers the allowlist accepts.
    pub(crate) fn server_config(
        &self,
        alpns: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>, rawayan::rustls::Error> {
        tls::server_config(&self.inner.key, Arc::clone(&self.inner.allow), alpns)
    }

    /// Hands an established connection to the punching agent, which runs
    /// until the connection ends or its last handle is dropped.
    pub(crate) fn punch(&self, mut conn: Connection, client: bool) -> Connection {
        let i = &self.inner;
        let (raw, peer) = (conn.conn.clone(), conn.node_id);
        let agent = punch::start(&i.runtime, raw, peer, Arc::clone(&i.punch), client);
        conn._punch = Some(Arc::new(agent));
        conn
    }
}

/// The direct-then-relay race (SPEC §12.7 step 1).
async fn race(
    ep: &rawayan::Endpoint,
    tls: &Arc<ClientConfig>,
    direct: Option<SocketAddr>,
    relayed: Option<SocketAddr>,
) -> Result<rawayan::Connection, ConnectError> {
    let dial = |to| {
        ep.connect(Arc::clone(tls), to, tls::SERVER_NAME)
            .map_err(ConnectError::Connect)
    };
    let (Some(direct), Some(relayed)) = (direct, relayed) else {
        let to = direct.or(relayed).ok_or(ConnectError::NoAddress)?;
        return dial(to)?.await.map_err(ConnectError::Handshake);
    };
    let mut first = dial(direct)?;
    let early = tokio::select! {
        r = &mut first => Some(r),
        () = sleep(RELAY_DELAY) => None,
    };
    match early {
        Some(Ok(conn)) => return Ok(conn),
        Some(Err(_)) => return dial(relayed)?.await.map_err(ConnectError::Handshake),
        None => {}
    }
    let Ok(mut second) = dial(relayed) else {
        return first.await.map_err(ConnectError::Handshake);
    };
    // Dropping the losing `Connecting` closes it with code 0.
    tokio::select! {
        r = &mut first => match r {
            Ok(conn) => Ok(conn),
            Err(_) => second.await.map_err(ConnectError::Handshake),
        },
        r = &mut second => match r {
            Ok(conn) => Ok(conn),
            Err(_) => first.await.map_err(ConnectError::Handshake),
        },
    }
}

/// Unpins a virtual address, and lets its relay session end if it was
/// dialed, when the last connection handle using it is dropped.
pub(crate) struct Pinned {
    relays: Relays,
    addr: SocketAddr,
    _session: Option<RelayClient>,
    /// A filtered session needs this to reconnect, and the punch agent may end first.
    _filter: Arc<PunchShared>,
}

impl Drop for Pinned {
    fn drop(&mut self) {
        self.relays.unpin(self.addr);
    }
}

/// A connection to a peer whose NodeId TLS proved. It dereferences to
/// [`rawayan::Connection`] for streams, datagrams and paths; clones share it.
#[derive(Clone)]
pub struct Connection {
    conn: rawayan::Connection,
    node_id: NodeId,
    _relay: Option<Arc<Pinned>>,
    _punch: Option<Arc<punch::Stop>>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("remote_node_id", &self.node_id)
            .field("remote_address", &self.conn.remote_address())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// `None` when the peer proved no Ed25519 key, which the verifiers rule out.
    pub(crate) fn new(conn: rawayan::Connection, relay: Option<Arc<Pinned>>) -> Option<Self> {
        let node_id = conn
            .peer_certificates()
            .and_then(|certs| tls::node_id_from_spki(certs.first()?));
        let Some(node_id) = node_id else {
            conn.close(0, b"");
            return None;
        };
        Some(Self {
            conn,
            node_id,
            _relay: relay,
            _punch: None,
        })
    }

    /// The peer's NodeId, from the key it proved in TLS (SPEC §12.2).
    pub fn remote_node_id(&self) -> NodeId {
        self.node_id
    }
}

impl Deref for Connection {
    type Target = rawayan::Connection;

    fn deref(&self) -> &rawayan::Connection {
        &self.conn
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_held_relay_address_keeps_the_filter_without_the_endpoint() {
        let ep = Endpoint::builder().bind().await.unwrap();
        let id = ep.node_id();
        let held = ep.hold(ep.inner.relays.addr(&id, &id).unwrap()).unwrap();
        let punch = Arc::downgrade(&ep.inner.punch);
        drop(ep);
        assert!(punch.upgrade().is_some());
        drop(held);
        assert!(punch.upgrade().is_none());
    }

    #[test]
    fn stun_servers_stop_at_the_cap_and_keep_the_first_ones() {
        let mut builder = Builder::default();
        for port in 1000..1005 {
            builder = builder.stun(SocketAddr::from(([192, 0, 2, 1], port)));
        }
        assert_eq!(builder.stun.len(), MAX_STUN_SERVERS);
        assert_eq!(builder.stun.first().map(SocketAddr::port), Some(1000));
        assert_eq!(builder.stun.last().map(SocketAddr::port), Some(1001));
    }
}
