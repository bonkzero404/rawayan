use std::collections::{BTreeSet, HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::hash::{BuildHasherDefault, Hasher};
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket as StdSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use quinn_udp::{BATCH_SIZE, RecvMeta, UdpSocketState};
use rawayan_proto::conn::Transmit;
use rawayan_proto::ecn::EcnCodepoint;
use rawayan_proto::endpoint::{self as proto, ConnectionHandle, DatagramEvent, EndpointConfig};
use rawayan_proto::random::{OsRandom, Random};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::time::Sleep;

use crate::connection::{ConnRef, ConnState, Connecting};
use crate::overlay::{Overlay, OverlayState};

/// One receive slot holds a whole GRO batch.
const RX_BUF: usize = 1 << 16;
/// A GSO send stays below the 65507-byte IPv4 UDP payload limit.
const MAX_GSO_BYTES: usize = 65_000;
/// Datagrams read, and sends made, in one driver poll before it yields, so
/// neither direction starves the other or the runtime.
const RX_BUDGET: usize = 256;
/// While the driver keeps up, a receive pass ends once more than this many more connections have
/// something to service, so their applications answer before it decrypts the rest of a burst
/// for others. A few busy connections never split their batches this way.
const RX_CONNS: usize = 4;
/// A receive call that fills fewer slots shows the driver keeps up. Tests apply the bound to
/// every call, so the rest of a batch always waits for a later pass there.
const KEEPS_UP_BELOW: usize = if cfg!(test) {
    BATCH_SIZE + 1
} else {
    BATCH_SIZE / 2
};
// Tests spend it without hitting macOS's limit on a loopback burst, about 128 datagrams.
const TX_BUDGET: usize = if cfg!(test) { 16 } else { 256 };

/// Hashes a connection handle with one multiply. Handles count up inside this process and no peer
/// picks them, so SipHash's defence against chosen keys would only cost time on every stream call.
#[derive(Default)]
struct HandleHasher(u64);

impl Hasher for HandleHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(self.0.rotate_left(8) ^ u64::from(b));
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = n.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

type HandleMap<V> = HashMap<ConnectionHandle, V, BuildHasherDefault<HandleHasher>>;

// Known limit: one lock for every connection, held by the driver through its recv and send syscalls, so on a multi-thread runtime stream calls on other connections wait for a whole driver pass; release it around the syscalls once a many-connection benchmark shows the wait.
pub(crate) struct Shared {
    state: Mutex<State>,
}

/// The socket; [`Endpoint::rebind`] swaps in a new one.
pub(crate) struct Io {
    pub(crate) socket: UdpSocket,
    udp: UdpSocketState,
}

/// Kernel buffer size asked for each way. Linux defaults to 208 KiB, which a burst of
/// GRO batches or thousands of handshakes overflows.
const SOCKET_BUFFER: usize = 2 << 20;

impl Io {
    fn new(socket: StdSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let udp = UdpSocketState::new((&socket).into())?;
        // Best effort: Linux caps the size at net.core.rmem_max and reports it doubled; a larger size the caller set stays.
        if udp
            .recv_buffer_size((&socket).into())
            .is_ok_and(|n| n < SOCKET_BUFFER)
        {
            let _ = udp.set_recv_buffer_size((&socket).into(), SOCKET_BUFFER);
        }
        if udp
            .send_buffer_size((&socket).into())
            .is_ok_and(|n| n < SOCKET_BUFFER)
        {
            let _ = udp.set_send_buffer_size((&socket).into(), SOCKET_BUFFER);
        }
        let socket = UdpSocket::from_std(socket)?;
        Ok(Self { socket, udp })
    }
}

impl Shared {
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while locked leaves protocol state the core keeps consistent itself.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(crate) struct State {
    io: Arc<Io>,
    /// Segmentation offload is used where the socket supports it.
    gso: bool,
    ep: proto::Endpoint,
    /// Boxed, so growing the map moves pointers, not kilobytes of state per connection in one stall.
    conns: HandleMap<Box<ConnState>>,
    timers: BTreeSet<(Instant, ConnectionHandle)>,
    /// Connections the driver must visit: send, hand out events, rearm the timer.
    dirty: VecDeque<ConnectionHandle>,
    /// Server connections not yet taken by `accept`.
    incoming: VecDeque<ConnectionHandle>,
    accept: Vec<Waker>,
    idle: Vec<Waker>,
    driver: Option<Waker>,
    /// Some `Endpoint` handle is alive.
    open: bool,
    /// `Endpoint::close` ran: no new connections in either direction.
    closed: bool,
    /// Set by [`Endpoint::overlay`]; `None` keeps the overlay checks off the hot path.
    pub(crate) overlay: Option<Box<OverlayState>>,
}

impl State {
    pub(crate) fn io(&self) -> Arc<Io> {
        self.io.clone()
    }

    /// The driver has stopped or stops on its next pass.
    pub(crate) fn ended(&self) -> bool {
        !self.open && self.conns.is_empty()
    }

    pub(crate) fn conn(&mut self, h: ConnectionHandle) -> Option<&mut ConnState> {
        self.conns.get_mut(&h).map(|c| &mut **c)
    }

    /// Queues `h` for the driver's next pass.
    pub(crate) fn touch(&mut self, h: ConnectionHandle) {
        if let Some(c) = self.conns.get_mut(&h) {
            if !c.dirty {
                c.dirty = true;
                self.dirty.push_back(h);
            }
        }
    }

    pub(crate) fn wake_driver(&self) {
        if let Some(w) = &self.driver {
            w.wake_by_ref();
        }
    }

    /// Frees `h` once it is drained and no handle refers to it.
    pub(crate) fn reap(&mut self, h: ConnectionHandle) {
        if !self.conns.get(&h).is_some_and(|c| c.drained && !c.owned) {
            return;
        }
        if let Some(t) = self.conns.remove(&h).and_then(|c| c.timer) {
            self.timers.remove(&(t, h));
        }
        // Connections that drained before anyone accepted them leave stale handles.
        if self.incoming.len() > 2 * self.conns.len() + 16 {
            let conns = &self.conns;
            self.incoming.retain(|h| conns.contains_key(h));
        }
        if self.conns.is_empty() {
            wake_all(&mut self.idle);
            self.wake_driver();
        }
    }
}

pub(crate) fn register(list: &mut Vec<Waker>, cx: &Context<'_>) {
    if !list.iter().any(|w| w.will_wake(cx.waker())) {
        list.push(cx.waker().clone());
    }
}

pub(crate) fn wake_all(list: &mut Vec<Waker>) {
    for w in list.drain(..) {
        w.wake();
    }
}

/// Why [`Endpoint::connect`] failed.
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectError {
    /// [`Endpoint::close`] ran.
    EndpointClosed,
    /// `server_name` is not a valid DNS name or IP address.
    InvalidServerName,
    /// rustls refused the client config.
    Tls(rustls::Error),
    /// [`EndpointConfig::max_connections`] are open.
    TooManyConnections,
}

impl From<proto::ConnectError> for ConnectError {
    fn from(e: proto::ConnectError) -> Self {
        match e {
            proto::ConnectError::InvalidServerName => Self::InvalidServerName,
            proto::ConnectError::Tls(e) => Self::Tls(e),
            proto::ConnectError::TooManyConnections => Self::TooManyConnections,
        }
    }
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EndpointClosed => f.write_str("endpoint closed"),
            Self::InvalidServerName => f.write_str("invalid server name"),
            Self::Tls(e) => write!(f, "TLS setup failed: {e}"),
            Self::TooManyConnections => f.write_str("connection limit reached"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// A QUIC endpoint on one UDP socket. Clones share the socket and driver.
///
/// Dropping the last clone refuses connections not yet accepted; the driver
/// keeps serving the others until they close and drain.
#[derive(Clone)]
pub struct Endpoint {
    inner: Arc<EndpointRef>,
}

struct EndpointRef(Arc<Shared>);

impl Drop for EndpointRef {
    fn drop(&mut self) {
        let mut st = self.0.lock();
        st.open = false;
        let waiting: Vec<_> = st.incoming.drain(..).collect();
        for h in waiting {
            if let Some(c) = st.conn(h) {
                c.close(0, b"");
            }
            st.touch(h);
        }
        wake_all(&mut st.accept);
        st.wake_driver();
    }
}

impl Endpoint {
    /// Runs on `socket` in the current tokio runtime, which needs IO and time enabled.
    /// `server` set, or [`Endpoint::set_server_config`] called later: accepts
    /// connections too. Socket buffers below 2 MiB are raised to that, as far as the OS allows.
    pub fn new(
        socket: StdSocket,
        config: EndpointConfig,
        server: Option<Arc<rustls::ServerConfig>>,
    ) -> io::Result<Self> {
        let rt = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let io = Arc::new(Io::new(socket)?);
        let now = Instant::now();
        let ep = proto::Endpoint::new(Arc::new(config), server, Box::new(OsRandom), now);
        let state = State {
            io,
            gso: true,
            ep,
            conns: HandleMap::default(),
            timers: BTreeSet::new(),
            dirty: VecDeque::new(),
            incoming: VecDeque::new(),
            accept: Vec::new(),
            idle: Vec::new(),
            driver: None,
            open: true,
            closed: false,
            overlay: None,
        };
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
        });
        rt.spawn(Driver {
            shared: shared.clone(),
            backlog: Backlog::default(),
            rx: vec![0; RX_BUF * BATCH_SIZE],
            tx: Vec::new(),
            pending: None,
            settled: false,
            sleep: Box::pin(tokio::time::sleep(Duration::from_secs(3600))),
        });
        Ok(Self {
            inner: Arc::new(EndpointRef(shared)),
        })
    }

    /// A server on `addr` with a random reset key and default limits.
    /// On Windows `[::]` takes IPv6 only.
    pub fn server(addr: SocketAddr, tls: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        Self::new(StdSocket::bind(addr)?, default_config(), Some(tls))
    }

    /// A client on `addr` (port 0 picks one) with a random reset key.
    /// On Windows `[::]` takes IPv6 only.
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        Self::new(StdSocket::bind(addr)?, default_config(), None)
    }

    fn shared(&self) -> &Arc<Shared> {
        &self.inner.0
    }

    /// Turns off segmentation offload, which is on wherever the socket supports it. Netfilter NAT
    /// on the host left bad UDP checksums on segmented sends (Linux, `tx off`).
    pub fn disable_gso(&self) {
        self.shared().lock().gso = false;
    }

    /// Local address of the UDP socket.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.shared().lock().io.socket.local_addr()
    }

    /// Moves to `socket`, a new local address. Every client connection that
    /// can migrates to a fresh connection ID and validates the new path; the
    /// rest keep their ID and look to the peer like a NAT rebinding. Server
    /// connections on this endpoint are lost: a client drops packets from a
    /// server address it does not know (RFC 9000 §9).
    pub fn rebind(&self, socket: StdSocket) -> io::Result<()> {
        self.move_to(socket, false)
    }

    /// [`Endpoint::rebind`], with each client connection that has a
    /// [`Connection::preferred_address`](crate::Connection::preferred_address)
    /// moving to it, validated first (RFC 9000 §9.6).
    pub fn rebind_preferred(&self, socket: StdSocket) -> io::Result<()> {
        self.move_to(socket, true)
    }

    fn move_to(&self, socket: StdSocket, preferred: bool) -> io::Result<()> {
        let io = Arc::new(Io::new(socket)?);
        let mut st = self.shared().lock();
        st.io = io;
        let now = Instant::now();
        let all: Vec<_> = st.conns.keys().copied().collect();
        for h in all {
            if let Some(c) = st.conn(h) {
                // Refusals (a server side, no spare CID, migration disabled) still move the socket.
                if !preferred || c.conn.migrate_preferred(now).is_err() {
                    let _ = c.conn.migrate(now);
                }
            }
            st.touch(h);
        }
        st.wake_driver();
        Ok(())
    }

    /// Sets the TLS config for incoming connections, so a client endpoint
    /// starts accepting or a server changes its config. The next Initial that
    /// opens a connection uses it; open connections keep theirs.
    pub fn set_server_config(&self, tls: Arc<rustls::ServerConfig>) {
        self.shared().lock().ep.set_server_config(tls);
    }

    /// The relay path hook (SPEC §12.6). From the first call on, sends to
    /// virtual addresses go to [`Overlay::recv`] instead of the socket, and
    /// socket datagrams from virtual addresses are dropped. Every call
    /// returns a handle to the same queues.
    pub fn overlay(&self) -> Overlay {
        self.shared()
            .lock()
            .overlay
            .get_or_insert_with(Box::default);
        Overlay::new(self.shared().clone())
    }

    /// Starts a connection to `addr`; await the result for the handshake.
    pub fn connect(
        &self,
        tls: Arc<rustls::ClientConfig>,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let shared = self.shared();
        let mut st = shared.lock();
        if st.closed {
            return Err(ConnectError::EndpointClosed);
        }
        let (h, c) = st.ep.connect(Instant::now(), tls, addr, server_name)?;
        st.conns.insert(h, Box::new(ConnState::new(c, true)));
        st.touch(h);
        st.wake_driver();
        Ok(Connecting::new(ConnRef::new(shared.clone(), h)))
    }

    /// The next connection a peer opened, or `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<Connecting> {
        let shared = self.shared();
        poll_fn(|cx| {
            let mut st = shared.lock();
            if st.closed {
                return Poll::Ready(None);
            }
            while let Some(h) = st.incoming.pop_front() {
                if let Some(c) = st.conn(h) {
                    c.owned = true;
                    return Poll::Ready(Some(Connecting::new(ConnRef::new(shared.clone(), h))));
                }
            }
            register(&mut st.accept, cx);
            Poll::Pending
        })
        .await
    }

    /// Closes every connection with an application error and refuses new ones.
    pub fn close(&self, code: u64, reason: &[u8]) {
        let mut st = self.shared().lock();
        st.closed = true;
        st.incoming.clear();
        let all: Vec<_> = st.conns.keys().copied().collect();
        for h in all {
            if let Some(c) = st.conn(h) {
                c.close(code, reason);
            }
            st.touch(h);
        }
        wake_all(&mut st.accept);
        st.wake_driver();
    }

    /// Waits until every connection has drained, so closes reach the peers.
    pub async fn wait_idle(&self) {
        poll_fn(|cx| {
            let mut st = self.shared().lock();
            if st.conns.values().all(|c| c.drained) {
                return Poll::Ready(());
            }
            register(&mut st.idle, cx);
            Poll::Pending
        })
        .await;
    }
}

fn default_config() -> EndpointConfig {
    let mut reset_key = [0u8; 32];
    OsRandom.fill(&mut reset_key);
    EndpointConfig::new(reset_key)
}

/// Datagrams in `Driver::rx` that the last receive call read and no pass has handled yet.
struct Backlog {
    meta: [RecvMeta; BATCH_SIZE],
    /// Slots the receive call filled.
    filled: usize,
    /// The slot to handle next, and the offset of its next datagram.
    slot: usize,
    offset: usize,
    /// The receive call filled under `KEEPS_UP_BELOW` slots: the driver keeps up with the socket.
    keeps_up: bool,
}

impl Default for Backlog {
    fn default() -> Self {
        Self {
            meta: [RecvMeta::default(); BATCH_SIZE],
            filled: 0,
            slot: 0,
            offset: 0,
            keeps_up: false,
        }
    }
}

/// Reads the socket, fires timers and sends for every connection.
struct Driver {
    shared: Arc<Shared>,
    backlog: Backlog,
    rx: Vec<u8>,
    tx: Vec<u8>,
    /// Written to `tx` but refused by a full socket.
    pending: Option<Transmit>,
    /// The poll that began with unsent work has already yielded once.
    settled: bool,
    sleep: Pin<Box<Sleep>>,
}

impl Future for Driver {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        let shared = this.shared.clone();
        let mut st = shared.lock();
        if !st.driver.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            st.driver = Some(cx.waker().clone());
        }
        // An application write wakes the driver through tokio's LIFO slot, so it would run after
        // every single write and send one datagram per call. One yield lets the tasks already
        // queued write first, and their datagrams leave together in one GSO batch.
        if !this.settled && !st.dirty.is_empty() {
            this.settled = true;
            drop(st);
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        this.settled = false;
        let now = Instant::now();
        let io = st.io.clone();
        let mut more = this.recv(cx, &io, &mut st, now);
        while let Some(&(t, h)) = st.timers.first() {
            if t > now {
                break;
            }
            st.timers.pop_first();
            if let Some(c) = st.conn(h) {
                c.timer = None;
                c.conn.handle_timeout(now);
            }
            st.touch(h);
        }
        more |= this.flush(cx, &io, &mut st, now);
        if st.ended() {
            if let Some(ov) = &mut st.overlay {
                ov.wake();
            }
            return Poll::Ready(());
        }
        if let Some(&(t, _)) = st.timers.first() {
            this.sleep.as_mut().reset(t.into());
            more |= this.sleep.as_mut().poll(cx).is_ready();
        }
        drop(st);
        if more {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}

impl Driver {
    /// Handles up to `RX_BUDGET` datagrams, or, while the driver keeps up, until more than
    /// `RX_CONNS` more connections are dirty; true when it stopped with datagrams possibly left.
    fn recv(&mut self, cx: &mut Context<'_>, io: &Io, st: &mut State, now: Instant) -> bool {
        let mut handled = 0;
        // Injected datagrams take at most half the budget, so the socket is read every poll.
        while handled < RX_BUDGET / 2 {
            let Some((from, mut d)) = st.overlay.as_mut().and_then(|ov| ov.inbound.pop_front())
            else {
                break;
            };
            handled += 1;
            datagram(cx, io, st, now, from, None, &mut d);
        }
        let injected_left = st.overlay.as_ref().is_some_and(|ov| !ov.inbound.is_empty());
        let dirty_before = st.dirty.len();
        loop {
            let b = &mut self.backlog;
            while let Some(&m) = b.meta.get(b.slot).filter(|_| b.slot < b.filled) {
                let (stride, ecn) = (m.stride.max(1), m.ecn.map(from_udp_ecn));
                let (from, len, base) = (m.addr, m.len.min(RX_BUF), b.slot * RX_BUF);
                while b.offset < len {
                    let end = (b.offset + stride).min(len);
                    let d = self
                        .rx
                        .get_mut(base + b.offset..base + end)
                        .unwrap_or_default();
                    b.offset = end;
                    handled += 1;
                    // A datagram the overlay keeps still spends the budget, so a flood of them yields.
                    if st.overlay.as_mut().is_none_or(|ov| ov.admit(from, d)) {
                        datagram(cx, io, st, now, from, ecn, d);
                    }
                    if handled >= RX_BUDGET
                        || (b.keeps_up && st.dirty.len() > dirty_before + RX_CONNS)
                    {
                        return true;
                    }
                }
                b.slot += 1;
                b.offset = 0;
            }
            match io.socket.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(_)) | Poll::Pending => return injected_left,
            }
            let got = {
                let mut slots = self.rx.chunks_mut(RX_BUF);
                let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
                    std::array::from_fn(|_| IoSliceMut::new(slots.next().unwrap_or_default()));
                io.socket.try_io(Interest::READABLE, || {
                    io.udp
                        .recv((&io.socket).into(), &mut bufs, &mut self.backlog.meta)
                })
            };
            match got {
                Ok(n) => {
                    let b = &mut self.backlog;
                    (b.filled, b.slot, b.offset, b.keeps_up) = (n, 0, 0, n < KEEPS_UP_BELOW);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                // ICMP errors and the like: count them so a stream of errors still yields.
                Err(_) => {
                    handled += 1;
                    if handled >= RX_BUDGET {
                        return true;
                    }
                }
            }
        }
    }

    /// Sends for and services every dirty connection; true when the send
    /// budget ran out with the socket still open.
    fn flush(&mut self, cx: &mut Context<'_>, io: &Io, st: &mut State, now: Instant) -> bool {
        let mut blocked = false;
        if let Some(t) = self.pending {
            if poll_send(cx, io, &self.tx, &t).is_pending() {
                blocked = true;
            } else {
                self.pending = None;
            }
        }
        let gso = if st.gso { io.udp.max_gso_segments() } else { 1 };
        let mut sends = 0;
        let mut again = Vec::new();
        // The connection that spent the send budget, queued behind the ones it held up.
        let mut spender = None;
        while let Some(h) = st.dirty.pop_front() {
            let State {
                ep,
                conns,
                timers,
                idle,
                overlay,
                ..
            } = &mut *st;
            let Some(c) = conns.get_mut(&h) else {
                continue;
            };
            c.dirty = false;
            if !blocked {
                let segments = gso
                    .min(MAX_GSO_BYTES / c.conn.max_datagram_size().max(1))
                    .max(1);
                while sends < TX_BUDGET {
                    let Some(t) = c.conn.poll_transmit_batch(now, &mut self.tx, segments) else {
                        break;
                    };
                    sends += 1;
                    if overlay.as_mut().is_some_and(|ov| ov.send(&self.tx, &t)) {
                        continue;
                    }
                    if poll_send(cx, io, &self.tx, &t).is_pending() {
                        self.pending = Some(t);
                        blocked = true;
                    }
                    if blocked {
                        break;
                    }
                }
            }
            if !blocked && sends >= TX_BUDGET && spender.is_none() {
                spender = Some(h);
            } else if blocked || sends >= TX_BUDGET {
                again.push(h);
            }
            let was_drained = c.drained;
            c.drain(ep, h);
            if c.drained && !was_drained {
                wake_all(idle);
            }
            let next = c.conn.poll_timeout();
            if next != c.timer {
                if let Some(t) = c.timer {
                    timers.remove(&(t, h));
                }
                if let Some(t) = next {
                    timers.insert((t, h));
                }
                c.timer = next;
            }
            st.reap(h);
        }
        for h in again.into_iter().chain(spender) {
            st.touch(h);
        }
        !blocked && sends >= TX_BUDGET
    }
}

#[allow(clippy::too_many_arguments)]
fn datagram(
    cx: &mut Context<'_>,
    io: &Io,
    st: &mut State,
    now: Instant,
    from: SocketAddr,
    ecn: Option<EcnCodepoint>,
    data: &mut [u8],
) {
    match st.ep.handle(now, from, data) {
        Some(DatagramEvent::Known(h)) => {
            // One map lookup serves both the datagram and the dirty mark.
            if let Some(c) = st.conns.get_mut(&h) {
                c.conn.handle_datagram_ecn(now, from, ecn, data);
                if !c.dirty {
                    c.dirty = true;
                    st.dirty.push_back(h);
                }
            }
        }
        Some(DatagramEvent::New(h, c)) => {
            let mut c = *c;
            c.handle_datagram_ecn(now, from, ecn, data);
            if st.open && !st.closed {
                st.incoming.push_back(h);
                wake_all(&mut st.accept);
            } else {
                c.close(now, 0, b"");
            }
            st.conns.insert(h, Box::new(ConnState::new(c, false)));
            st.touch(h);
        }
        Some(DatagramEvent::Respond(bytes)) => {
            let t = Transmit {
                destination: from,
                size: bytes.len(),
                segment_size: None,
                ecn: None,
            };
            if st.overlay.as_mut().is_some_and(|ov| ov.send(&bytes, &t)) {
                return;
            }
            // Stateless replies are not worth waiting for a full socket.
            let _ = poll_send(cx, io, &bytes, &t);
        }
        None => {}
    }
}

/// Sends one transmit. Pending means the socket is full and the driver is
/// registered for it; any other error drops the datagrams and loss recovery resends.
fn poll_send(cx: &mut Context<'_>, io: &Io, buf: &[u8], t: &Transmit) -> Poll<()> {
    let contents = buf.get(..t.size).unwrap_or(buf);
    let transmit = quinn_udp::Transmit {
        destination: t.destination,
        ecn: t.ecn.map(to_udp_ecn),
        contents,
        segment_size: t.segment_size,
        src_ip: None,
    };
    loop {
        match io.socket.poll_send_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(_)) => return Poll::Ready(()),
            Poll::Pending => return Poll::Pending,
        }
        match io.socket.try_io(Interest::WRITABLE, || {
            io.udp.try_send((&io.socket).into(), &transmit)
        }) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            _ => return Poll::Ready(()),
        }
    }
}

fn from_udp_ecn(e: quinn_udp::EcnCodepoint) -> EcnCodepoint {
    match e {
        quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
    }
}

fn to_udp_ecn(e: EcnCodepoint) -> quinn_udp::EcnCodepoint {
    match e {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::*;

    const CA: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_ca.der");
    const LEAF: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf.der");
    const KEY: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf_key.pk8");

    fn tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let p = Arc::new(crate::tls::provider());
        let mut s = rustls::ServerConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(LEAF.to_vec())],
                PrivateKeyDer::Pkcs8(KEY.to_vec().into()),
            )
            .unwrap();
        s.alpn_protocols = vec![b"t".to_vec()];
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(CA.to_vec())).unwrap();
        let mut c = rustls::ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![b"t".to_vec()];
        (Arc::new(s), Arc::new(c))
    }

    #[tokio::test]
    async fn a_spent_send_budget_still_services_every_dirty_connection() {
        let (stls, ctls) = tls();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(local, stls).unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut keep = Vec::new();
            while let Some(c) = server.accept().await {
                keep.push(c.await);
            }
        });
        let client = Endpoint::client(local).unwrap();
        let mut conns = Vec::new();
        for _ in 0..TX_BUDGET + 40 {
            conns.push(
                client
                    .connect(ctls.clone(), addr, "localhost")
                    .unwrap()
                    .await
                    .unwrap(),
            );
        }
        // One pass by hand, with the spawned driver kept out by the lock.
        let shared = client.shared().clone();
        let mut st = shared.lock();
        let handles: Vec<_> = st.conns.keys().copied().collect();
        for &h in &handles {
            st.conn(h).unwrap().conn.ping();
            st.touch(h);
        }
        let last = *st.dirty.back().unwrap();
        // A timer only a visit re-arms.
        if let Some(t) = st.conn(last).unwrap().timer.take() {
            st.timers.remove(&(t, last));
        }
        let mut driver = Driver {
            shared: shared.clone(),
            backlog: Backlog::default(),
            rx: Vec::new(),
            tx: Vec::new(),
            pending: None,
            settled: false,
            sleep: Box::pin(tokio::time::sleep(Duration::from_secs(3600))),
        };
        let io = st.io.clone();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            driver.flush(&mut cx, &io, &mut st, Instant::now()),
            "budget not spent"
        );
        let c = st.conn(last).unwrap();
        assert!(c.timer.is_some() && c.timer == c.conn.poll_timeout());
    }

    // Linux only: macOS holds about 128 datagrams of a loopback burst, under the budget.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn datagrams_the_overlay_keeps_spend_the_receive_budget() {
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep = Endpoint::client(local).unwrap();
        let flood = std::net::UdpSocket::bind(local).unwrap();
        assert!(ep.overlay().divert(flood.local_addr().unwrap()));
        // A socket of its own, so the endpoint's driver never reads the flood first.
        let io = Io::new(std::net::UdpSocket::bind(local).unwrap()).unwrap();
        let to = io.socket.local_addr().unwrap();
        for _ in 0..RX_BUDGET + 16 {
            flood.send_to(b"x", to).unwrap();
        }
        io.socket.readable().await.unwrap();
        let shared = ep.shared().clone();
        let mut st = shared.lock();
        let mut driver = Driver {
            shared: shared.clone(),
            backlog: Backlog::default(),
            rx: vec![0; RX_BUF * BATCH_SIZE],
            tx: Vec::new(),
            pending: None,
            settled: false,
            sleep: Box::pin(tokio::time::sleep(Duration::from_secs(3600))),
        };
        let mut cx = Context::from_waker(Waker::noop());
        assert!(
            driver.recv(&mut cx, &io, &mut st, Instant::now()),
            "read past the budget"
        );
    }

    #[tokio::test]
    async fn a_burst_across_many_connections_loses_no_datagram() {
        let (stls, ctls) = tls();
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Endpoint::server(local, stls).unwrap();
        let addr = server.local_addr().unwrap();
        let client = Endpoint::client(local).unwrap();
        let limit = Duration::from_secs(10);
        // Many more connections than one receive pass serves.
        let mut conns = Vec::new();
        for _ in 0..64 {
            let connecting = client.connect(ctls.clone(), addr, "localhost").unwrap();
            let accepted = async { server.accept().await.unwrap().await };
            let (c, s) = tokio::time::timeout(limit, async { tokio::join!(connecting, accepted) })
                .await
                .unwrap();
            conns.push((c.unwrap(), s.unwrap()));
        }
        let mut tasks = tokio::task::JoinSet::new();
        for (c, s) in &conns {
            let s = s.clone();
            tasks.spawn(async move {
                let (mut send, mut recv) = s.accept_bi().await.unwrap();
                let got = recv.read_chunk().await.unwrap().unwrap();
                send.write_all(&got).await.unwrap();
                send.finish().unwrap();
            });
            let c = c.clone();
            tasks.spawn(async move {
                let (mut send, mut recv) = c.open_bi().await.unwrap();
                send.write_all(b"ping").await.unwrap();
                send.finish().unwrap();
                assert_eq!(&*recv.read_chunk().await.unwrap().unwrap(), b"ping");
            });
        }
        tokio::time::timeout(limit, async {
            while let Some(r) = tasks.join_next().await {
                r.unwrap();
            }
        })
        .await
        .unwrap();
        // Counted, not timed: a slow run fires probe timers with nothing lost.
        let arrived = |from: &crate::Connection, to: &crate::Connection| {
            // Read first, so a later datagram cannot stand in for a missing one.
            let received = to.stats().datagrams_received;
            received == from.stats().datagrams_sent
        };
        tokio::time::timeout(limit, async {
            while !conns.iter().all(|(c, s)| arrived(c, s) && arrived(s, c)) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a datagram was sent and never received");
        for (c, s) in &conns {
            for st in [c.stats(), s.stats()] {
                assert_eq!(st.packets_lost, 0, "{st:?}");
            }
        }
    }
}
