use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use rawayan_proto::conn::{
    Connection as Conn, ConnectionError, ConnectionStats, EndpointEvent, Event, PathError,
    SendDatagramError,
};
use rawayan_proto::endpoint::{ConnectionHandle, Endpoint as ProtoEndpoint};
use rawayan_proto::frame::Dir;
use rawayan_proto::stream::{StreamEvent, StreamHash, StreamId};

use crate::endpoint::{Shared, register, wake_all};
use crate::stream::{RecvStream, SendStream};

/// `Validated` and `Failed` waiting for [`Connection::path_event`]; the oldest goes when a new
/// one arrives. Only local `probe_path` calls raise them.
const MAX_PATH_EVENTS: usize = 32;
/// `PeerReflexive` waiting, as in the core; newer ones are dropped. At most one `Candidates` waits.
const MAX_REFLEXIVE_EVENTS: usize = 8;

/// A change on the connection's paths (SPEC §12.7), from [`Connection::path_event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEvent {
    /// A [`Connection::probe_path`] got its answer from the address and a 1200-byte round trip
    /// through it; [`Connection::switch_path`] may use it now.
    Validated(SocketAddr),
    /// A [`Connection::probe_path`] got no valid answer within 3 s, or the path left the table.
    Failed(SocketAddr),
    /// A PATH_CHALLENGE came from an address the connection does not know, with the P2P
    /// extension on. Filter it as a candidate before probing it (SPEC §12.7).
    PeerReflexive(SocketAddr),
    /// The peer sent a new candidate list; read it with [`Connection::peer_candidates`].
    Candidates,
}

/// Tasks waiting on one connection. A stream half has one owner, so it keeps one waker.
#[derive(Default)]
pub(crate) struct Wakers {
    /// The handshake or the close.
    state: Vec<Waker>,
    accept_bi: Vec<Waker>,
    accept_uni: Vec<Waker>,
    open_bi: Vec<Waker>,
    open_uni: Vec<Waker>,
    datagrams: Vec<Waker>,
    paths: Vec<Waker>,
    pub(crate) readers: HashMap<StreamId, Waker, StreamHash>,
    pub(crate) writers: HashMap<StreamId, Waker, StreamHash>,
}

impl Wakers {
    fn accept(&mut self, d: Dir) -> &mut Vec<Waker> {
        match d {
            Dir::Bidi => &mut self.accept_bi,
            Dir::Uni => &mut self.accept_uni,
        }
    }

    fn open(&mut self, d: Dir) -> &mut Vec<Waker> {
        match d {
            Dir::Bidi => &mut self.open_bi,
            Dir::Uni => &mut self.open_uni,
        }
    }

    fn all(&mut self) {
        for list in [
            &mut self.state,
            &mut self.accept_bi,
            &mut self.accept_uni,
            &mut self.open_bi,
            &mut self.open_uni,
            &mut self.datagrams,
            &mut self.paths,
        ] {
            wake_all(list);
        }
        for (_, w) in self.readers.drain().chain(self.writers.drain()) {
            w.wake();
        }
    }
}

/// Driver-side state of one connection.
pub(crate) struct ConnState {
    pub(crate) conn: Conn,
    pub(crate) timer: Option<Instant>,
    pub(crate) dirty: bool,
    /// A `ConnRef` exists; until then a server connection waits in `accept`.
    pub(crate) owned: bool,
    pub(crate) drained: bool,
    connected: bool,
    confirmed: bool,
    error: Option<ConnectionError>,
    pub(crate) wakers: Wakers,
    /// Counts refused 0-RTT attempts. Stream IDs start over after one, so a handle checks
    /// that this still matches the value from when it was made before it acts on its ID.
    pub(crate) epoch: u64,
    /// Send halves with a live handle, and how each ended once known:
    /// acknowledged in full, or stopped by the peer with a code.
    pub(crate) sent: HashMap<StreamId, Option<Result<(), u64>>, StreamHash>,
    path_events: VecDeque<PathEvent>,
}

impl ConnState {
    pub(crate) fn new(conn: Conn, owned: bool) -> Self {
        Self {
            conn,
            timer: None,
            dirty: false,
            owned,
            drained: false,
            connected: false,
            confirmed: false,
            error: None,
            wakers: Wakers::default(),
            epoch: 0,
            sent: HashMap::default(),
            path_events: VecDeque::new(),
        }
    }

    pub(crate) fn error(&self) -> Option<&ConnectionError> {
        self.error.as_ref()
    }

    /// Closes and shows the close to every handle now, not after the driver's next pass.
    pub(crate) fn close(&mut self, code: u64, reason: &[u8]) {
        // Already closed: the core's ConnectionLost, still queued, carries the real reason.
        if self.conn.is_closed() {
            return;
        }
        self.conn.close(Instant::now(), code, reason);
        if self.error.is_none() {
            self.error = Some(ConnectionError::LocallyClosed);
            self.wakers.all();
        }
    }

    /// Passes routing changes to the endpoint and wakes the tasks events are for.
    pub(crate) fn drain(&mut self, ep: &mut ProtoEndpoint, h: ConnectionHandle) {
        while let Some(e) = self.conn.poll_endpoint_event() {
            self.drained |= e == EndpointEvent::Drained;
            ep.handle_event(h, e);
        }
        let w = &mut self.wakers;
        while let Some(e) = self.conn.poll_event() {
            match e {
                Event::HandshakeComplete => {
                    self.connected = true;
                    wake_all(&mut w.state);
                }
                Event::ConnectionLost(e) => {
                    self.error.get_or_insert(e);
                    w.all();
                }
                Event::DatagramReceived => wake_all(&mut w.datagrams),
                Event::Stream(StreamEvent::Opened(d)) => wake_all(w.accept(d)),
                Event::Stream(StreamEvent::Available(d)) => wake_all(w.open(d)),
                Event::Stream(StreamEvent::Readable(id)) => {
                    if let Some(w) = w.readers.remove(&id) {
                        w.wake();
                    }
                }
                // `ref`: rustc 1.87 rejects a by-move `e @` next to the `id` bindings.
                Event::Stream(
                    ref e @ (StreamEvent::Finished(id) | StreamEvent::Stopped { id, .. }),
                ) => {
                    if let Some(end @ None) = self.sent.get_mut(&id) {
                        *end = Some(match e {
                            StreamEvent::Stopped { code, .. } => Err(*code),
                            _ => Ok(()),
                        });
                    }
                    if let Some(w) = w.writers.remove(&id) {
                        w.wake();
                    }
                }
                Event::Stream(StreamEvent::Writable(id)) => {
                    if let Some(w) = w.writers.remove(&id) {
                        w.wake();
                    }
                }
                // Streams opened for 0-RTT are gone; their readers and writers see ClosedStream.
                Event::ZeroRttRejected => {
                    self.epoch += 1;
                    self.sent.clear();
                    w.all();
                }
                // Known limit: NEW_TOKEN tokens are dropped, so a later connection may take a Retry round trip; keep them per server when Retry shows up in latency.
                Event::NewToken(_) => {}
                Event::HandshakeConfirmed => {
                    self.confirmed = true;
                    wake_all(&mut w.state);
                }
                Event::PathValidated(a) => {
                    push_path_event(&mut self.path_events, w, PathEvent::Validated(a));
                }
                Event::PathFailed(a) => {
                    push_path_event(&mut self.path_events, w, PathEvent::Failed(a));
                }
                Event::PeerReflexive(a) => {
                    push_path_event(&mut self.path_events, w, PathEvent::PeerReflexive(a));
                }
                Event::Candidates => {
                    push_path_event(&mut self.path_events, w, PathEvent::Candidates);
                }
            }
        }
        if self.drained && self.error.is_none() {
            self.error = Some(ConnectionError::TimedOut);
            w.all();
        }
    }
}

/// Keeps the core's caps on the peer-driven events, so they never push out a probe's outcome.
fn push_path_event(q: &mut VecDeque<PathEvent>, w: &mut Wakers, e: PathEvent) {
    let outcome = |e: &PathEvent| matches!(e, PathEvent::Validated(_) | PathEvent::Failed(_));
    match e {
        PathEvent::Candidates if q.contains(&e) => return,
        PathEvent::PeerReflexive(_)
            if q.iter()
                .filter(|e| matches!(e, PathEvent::PeerReflexive(_)))
                .count()
                >= MAX_REFLEXIVE_EVENTS =>
        {
            return;
        }
        _ if outcome(&e) && q.iter().filter(|e| outcome(e)).count() >= MAX_PATH_EVENTS => {
            if let Some(i) = q.iter().position(outcome) {
                q.remove(i);
            }
        }
        _ => {}
    }
    q.push_back(e);
    wake_all(&mut w.paths);
}

/// The one owner reference to a connection; dropping it closes the connection.
pub(crate) struct ConnRef {
    shared: Arc<Shared>,
    handle: ConnectionHandle,
}

impl ConnRef {
    /// The caller has set `owned` on the connection.
    pub(crate) fn new(shared: Arc<Shared>, handle: ConnectionHandle) -> Self {
        Self { shared, handle }
    }

    /// Runs `f` under the endpoint lock; `f` sets the flag when it queued
    /// something for the driver to send. `None` only if the state is gone,
    /// which this reference prevents.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut ConnState, &mut bool) -> R) -> Option<R> {
        let mut st = self.shared.lock();
        let mut wake = false;
        let r = st.conn(self.handle).map(|c| f(c, &mut wake));
        if wake {
            st.touch(self.handle);
            st.wake_driver();
        }
        r
    }

    /// Ready with `f`'s answer, or pending until the handshake or close moves on.
    fn poll_state<R>(
        &self,
        cx: &Context<'_>,
        f: impl FnOnce(&ConnState) -> Option<R>,
    ) -> Poll<Option<R>> {
        self.with(|c, _| match f(c) {
            Some(r) => Poll::Ready(Some(r)),
            None => {
                register(&mut c.wakers.state, cx);
                Poll::Pending
            }
        })
        .unwrap_or(Poll::Ready(None))
    }
}

impl Drop for ConnRef {
    fn drop(&mut self) {
        let mut st = self.shared.lock();
        if let Some(c) = st.conn(self.handle) {
            c.owned = false;
            c.close(0, b"");
        }
        st.touch(self.handle);
        st.reap(self.handle);
        st.wake_driver();
    }
}

/// A connection in its handshake. Await it for the [`Connection`];
/// dropping it closes the connection.
pub struct Connecting(Option<Arc<ConnRef>>);

impl Connecting {
    pub(crate) fn new(r: ConnRef) -> Self {
        Self(Some(Arc::new(r)))
    }

    /// Peer address; `None` once the connection has been taken from this handle.
    pub fn remote_address(&self) -> Option<SocketAddr> {
        self.0.as_ref()?.with(|c, _| c.conn.remote_address())
    }

    /// Client: with 0-RTT keys from a resumed session, the connection now, so
    /// streams opened before the handshake completes carry 0-RTT data;
    /// otherwise `Err(self)`. If the server refuses 0-RTT, those streams fail
    /// with `ClosedStream` and must be opened again; see
    /// [`Connection::zero_rtt_accepted`].
    pub fn into_0rtt(mut self) -> Result<Connection, Self> {
        let ready = self
            .0
            .as_ref()
            .and_then(|r| r.with(|c, _| c.conn.zero_rtt_available()))
            .unwrap_or(false);
        match self.0.take() {
            Some(r) if ready => Ok(Connection(r)),
            r => {
                self.0 = r;
                Err(self)
            }
        }
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let Some(r) = &self.0 else {
            return Poll::Ready(Err(ConnectionError::LocallyClosed));
        };
        let done = match r.poll_state(cx, |c| match &c.error {
            Some(e) => Some(Err(e.clone())),
            None => c.connected.then_some(Ok(())),
        }) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(r) => r.unwrap_or(Err(ConnectionError::LocallyClosed)),
        };
        Poll::Ready(done.and_then(|()| {
            self.0
                .take()
                .map(Connection)
                .ok_or(ConnectionError::LocallyClosed)
        }))
    }
}

/// An established connection. Clones share it; the last handle dropped,
/// streams included, closes it with code 0 and discards data the peer has not
/// acknowledged. [`SendStream::finished`] waits for that acknowledgement.
#[derive(Clone)]
pub struct Connection(Arc<ConnRef>);

impl Connection {
    /// Peer address the connection sends to now; `0.0.0.0:0` once it has drained and left the endpoint.
    pub fn remote_address(&self) -> SocketAddr {
        self.0
            .with(|c, _| c.conn.remote_address())
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    /// Smoothed RTT of the active path; zero once the connection has drained and left the endpoint.
    pub fn rtt(&self) -> Duration {
        self.0.with(|c, _| c.conn.rtt()).unwrap_or_default()
    }

    /// Counters and congestion state; all zero once the connection has drained and left the endpoint.
    pub fn stats(&self) -> ConnectionStats {
        self.0.with(|c, _| c.conn.stats()).unwrap_or_default()
    }

    /// The protocol ALPN settled on, if any.
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.0
            .with(|c, _| c.conn.alpn_protocol().map(<[u8]>::to_vec))
            .flatten()
    }

    /// The certificates the peer proved in the handshake, end entity first: one
    /// 44-byte SubjectPublicKeyInfo with raw public keys. `None` if the peer
    /// sent none or the connection has left the endpoint.
    pub fn peer_certificates(&self) -> Option<Vec<rustls::pki_types::CertificateDer<'static>>> {
        self.0
            .with(|c, _| c.conn.peer_certificates().map(<[_]>::to_vec))
            .flatten()
    }

    /// Closes with an application error code; `reason` is cut to 256 bytes.
    pub fn close(&self, code: u64, reason: &[u8]) {
        self.0.with(|c, wake| {
            c.close(code, reason);
            *wake = true;
        });
    }

    /// Client: whether the server took the 0-RTT data; false until the handshake completes.
    // Known limit: false also means "not known yet", and a connection from into_0rtt has no handshake future to wait on; return one with it if callers need to tell the two apart.
    pub fn zero_rtt_accepted(&self) -> bool {
        self.0
            .with(|c, _| c.conn.zero_rtt_accepted())
            .unwrap_or(false)
    }

    /// Client: where the server asked to be reached, once
    /// [`Endpoint::rebind_preferred`](crate::Endpoint::rebind_preferred) can move there.
    pub fn preferred_address(&self) -> Option<SocketAddr> {
        self.0.with(|c, _| c.conn.preferred_address()).flatten()
    }

    /// Starts a key update (RFC 9001 §6) now; false if one is still in progress
    /// or the handshake is not confirmed yet.
    pub fn force_key_update(&self) -> bool {
        self.0
            .with(|c, wake| {
                *wake = true;
                c.conn.force_key_update(Instant::now())
            })
            .unwrap_or(false)
    }

    /// Waits until the handshake is confirmed (RFC 9001 §4.1.2): at once on a server, on
    /// HANDSHAKE_DONE on a client. [`Self::probe_path`] and [`Self::set_local_candidates`]
    /// work from then on; an error means the connection ended first.
    pub async fn confirmed(&self) -> Result<(), ConnectionError> {
        poll_fn(|cx| {
            self.0.poll_state(cx, |c| match &c.error {
                Some(e) => Some(Err(e.clone())),
                None => c.confirmed.then_some(Ok(())),
            })
        })
        .await
        .unwrap_or(Err(ConnectionError::LocallyClosed))
    }

    /// Why the connection ended, once it has.
    pub async fn closed(&self) -> ConnectionError {
        poll_fn(|cx| self.0.poll_state(cx, |c| c.error.clone()))
            .await
            .unwrap_or(ConnectionError::LocallyClosed)
    }

    fn poll_open(
        &self,
        cx: &Context<'_>,
        d: Dir,
    ) -> Poll<Result<(StreamId, u64), ConnectionError>> {
        self.0
            .with(|c, wake| {
                if let Some(e) = &c.error {
                    return Poll::Ready(Err(e.clone()));
                }
                match c.conn.streams().open(d) {
                    Some(id) => {
                        c.sent.insert(id, None);
                        Poll::Ready(Ok((id, c.epoch)))
                    }
                    None => {
                        // The refusal queued STREAMS_BLOCKED.
                        *wake = true;
                        register(c.wakers.open(d), cx);
                        Poll::Pending
                    }
                }
            })
            .unwrap_or(Poll::Ready(Err(ConnectionError::LocallyClosed)))
    }

    fn poll_accept(
        &self,
        cx: &Context<'_>,
        d: Dir,
    ) -> Poll<Result<(StreamId, u64), ConnectionError>> {
        self.0
            .with(|c, _| {
                // Streams that arrived before a close are still the application's to read.
                if let Some(id) = c.conn.streams().accept(d) {
                    if d == Dir::Bidi {
                        c.sent.insert(id, None);
                    }
                    return Poll::Ready(Ok((id, c.epoch)));
                }
                if let Some(e) = &c.error {
                    return Poll::Ready(Err(e.clone()));
                }
                register(c.wakers.accept(d), cx);
                Poll::Pending
            })
            .unwrap_or(Poll::Ready(Err(ConnectionError::LocallyClosed)))
    }

    /// Opens a bidirectional stream, waiting while the peer's limit is reached.
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let (id, epoch) = poll_fn(|cx| self.poll_open(cx, Dir::Bidi)).await?;
        Ok((
            SendStream::new(self.0.clone(), id, epoch),
            RecvStream::new(self.0.clone(), id, epoch),
        ))
    }

    /// Opens a unidirectional stream, waiting while the peer's stream limit is reached.
    pub async fn open_uni(&self) -> Result<SendStream, ConnectionError> {
        let (id, epoch) = poll_fn(|cx| self.poll_open(cx, Dir::Uni)).await?;
        Ok(SendStream::new(self.0.clone(), id, epoch))
    }

    /// The next bidirectional stream the peer opened.
    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream), ConnectionError> {
        let (id, epoch) = poll_fn(|cx| self.poll_accept(cx, Dir::Bidi)).await?;
        Ok((
            SendStream::new(self.0.clone(), id, epoch),
            RecvStream::new(self.0.clone(), id, epoch),
        ))
    }

    /// The next unidirectional stream the peer opened.
    pub async fn accept_uni(&self) -> Result<RecvStream, ConnectionError> {
        let (id, epoch) = poll_fn(|cx| self.poll_accept(cx, Dir::Uni)).await?;
        Ok(RecvStream::new(self.0.clone(), id, epoch))
    }

    /// Queues an unreliable datagram (RFC 9221). The queue drops its oldest
    /// entries past 128 datagrams or 1 MiB.
    pub fn send_datagram(&self, data: Vec<u8>) -> Result<(), SendDatagramError> {
        self.0
            .with(|c, wake| {
                let r = c.conn.send_datagram(data);
                *wake = r.is_ok();
                r
            })
            .unwrap_or(Err(SendDatagramError::Closed))
    }

    /// The next datagram (RFC 9221). Queued datagrams come first; an error means the connection ended.
    pub async fn read_datagram(&self) -> Result<Vec<u8>, ConnectionError> {
        poll_fn(|cx| {
            self.0
                .with(|c, _| {
                    if let Some(d) = c.conn.recv_datagram() {
                        return Poll::Ready(Ok(d));
                    }
                    if let Some(e) = &c.error {
                        return Poll::Ready(Err(e.clone()));
                    }
                    register(&mut c.wakers.datagrams, cx);
                    Poll::Pending
                })
                .unwrap_or(Poll::Ready(Err(ConnectionError::LocallyClosed)))
        })
        .await
    }

    /// Largest payload [`Self::send_datagram`] takes now; `None` if the peer refuses datagrams.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.0.with(|c, _| c.conn.max_datagram_payload()).flatten()
    }

    /// Starts validating `addr` as a new path (SPEC §12.7): PATH_CHALLENGE at 0, 0.25, 0.5, 1
    /// and 2 s, then [`PathEvent::Validated`] or, 3 s after the call, [`PathEvent::Failed`].
    /// Validation takes a PATH_RESPONSE from `addr` itself and a padded 1200-byte round trip.
    /// Both sides may probe once the handshake is confirmed (see [`Self::confirmed`]); before
    /// that it returns `Err(NotConfirmed)`. A probe already running on `addr` is left alone.
    pub fn probe_path(&self, addr: SocketAddr) -> Result<(), PathError> {
        self.0
            .with(|c, wake| {
                let r = c.conn.probe_path(Instant::now(), addr);
                *wake = r.is_ok();
                r
            })
            .unwrap_or(Err(PathError::Closed))
    }

    /// Client: sends on `addr`, a path [`PathEvent::Validated`] reported, from now on; the
    /// server follows. The path left behind stays validated, so switching back needs no probe.
    pub fn switch_path(&self, addr: SocketAddr) -> Result<(), PathError> {
        self.0
            .with(|c, wake| {
                let r = c.conn.switch_path(addr);
                *wake = r.is_ok();
                r
            })
            .unwrap_or(Err(PathError::Closed))
    }

    /// Marks `addr`, normally the relay path, as the fallback: it is never evicted, and a
    /// client returns to it after two PTOs in a row on another path. A fallback that is not
    /// the active path needs [`Self::probe_path`] before it is used.
    pub fn set_fallback_path(&self, addr: SocketAddr) {
        self.0.with(|c, wake| {
            c.conn.set_fallback_path(addr);
            *wake = true;
        });
    }

    /// Sends our direct addresses in a CANDIDATES frame; only the first 8 are kept. It does not
    /// wait: before [`Self::confirmed`] it returns `Err(NotConfirmed)`, and `Err(NotNegotiated)`
    /// unless both sides sent `rawayan_p2p`. `round` must be above the one in the last call,
    /// since the peer ignores a round not above the last it processed.
    pub fn set_local_candidates(&self, round: u64, addrs: &[SocketAddr]) -> Result<(), PathError> {
        self.0
            .with(|c, wake| {
                let r = c.conn.set_local_candidates(round, addrs);
                *wake = r.is_ok();
                r
            })
            .unwrap_or(Err(PathError::Closed))
    }

    /// The newest candidate list the peer sent, at most 8 addresses and not filtered yet
    /// (SPEC §12.7); empty once the connection has left the endpoint.
    pub fn peer_candidates(&self) -> Vec<SocketAddr> {
        self.0
            .with(|c, _| c.conn.peer_candidates().to_vec())
            .unwrap_or_default()
    }

    /// The next path event; an error means the connection ended and none are left. Up to 32
    /// `Validated` and `Failed` wait, and the oldest of them is dropped when one more arrives.
    /// One `Candidates` and 8 `PeerReflexive` wait at most; newer ones are dropped.
    pub async fn path_event(&self) -> Result<PathEvent, ConnectionError> {
        poll_fn(|cx| {
            self.0
                .with(|c, _| {
                    if let Some(e) = c.path_events.pop_front() {
                        return Poll::Ready(Ok(e));
                    }
                    if let Some(e) = &c.error {
                        return Poll::Ready(Err(e.clone()));
                    }
                    register(&mut c.wakers.paths, cx);
                    Poll::Pending
                })
                .unwrap_or(Poll::Ready(Err(ConnectionError::LocallyClosed)))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_events_keep_the_newest_32() {
        let (mut q, mut w) = (VecDeque::new(), Wakers::default());
        for port in 0..100 {
            push_path_event(
                &mut q,
                &mut w,
                PathEvent::Failed(([192, 0, 2, 1], port).into()),
            );
        }
        assert_eq!(q.len(), MAX_PATH_EVENTS);
        assert_eq!(
            q.front(),
            Some(&PathEvent::Failed(([192, 0, 2, 1], 68).into()))
        );
    }

    #[test]
    fn peer_events_cannot_push_out_a_probe_outcome() {
        let (mut q, mut w) = (VecDeque::new(), Wakers::default());
        let ours = PathEvent::Validated(([192, 0, 2, 1], 1).into());
        push_path_event(&mut q, &mut w, ours);
        for port in 0..100 {
            push_path_event(&mut q, &mut w, PathEvent::Candidates);
            let a = ([198, 51, 100, 1], port).into();
            push_path_event(&mut q, &mut w, PathEvent::PeerReflexive(a));
        }
        assert_eq!(q.front(), Some(&ours));
        assert_eq!(q.iter().filter(|e| **e == PathEvent::Candidates).count(), 1);
        assert_eq!(q.len(), 1 + 1 + MAX_REFLEXIVE_EVENTS);
        assert_eq!(
            q.get(2),
            Some(&PathEvent::PeerReflexive(([198, 51, 100, 1], 0).into())),
            "the first reflexive ones stay, as in the core"
        );
    }
}
