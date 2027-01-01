//! Client and server endpoints on a simulated network with latency, loss
//! and a virtual clock.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{BTreeMap, VecDeque};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

use super::*;
use crate::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use crate::random::TestRandom;
use crate::tls::provider;

const ALPN: &[u8] = b"rawayan-test";
const LATENCY: Duration = Duration::from_millis(10);

fn client_tls(alpn: &[u8]) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("../testdata/test_ca.der").to_vec(),
        ))
        .unwrap();
    let mut c = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(c)
}

fn server_tls() -> Arc<ServerConfig> {
    let cert = CertificateDer::from(include_bytes!("../testdata/test_leaf.der").to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        include_bytes!("../testdata/test_leaf_key.pk8").to_vec(),
    ));
    let mut s = ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    s.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(s)
}

type Filter = Box<dyn FnMut(&[u8]) -> bool>;
/// Datagrams in flight: arrival time, bytes, and the ECN codepoint of their IP header.
type Wire = VecDeque<(Instant, Vec<u8>, Option<EcnCodepoint>)>;

struct Peer {
    addr: SocketAddr,
    ep: Endpoint,
    conns: BTreeMap<ConnectionHandle, Connection>,
    events: Vec<Event>,
    bytes_sent: usize,
    /// Stateless replies: Retry, Version Negotiation, stateless reset.
    responds: usize,
    /// Datagrams above this size vanish on the way out.
    path_mtu: usize,
    /// Where the other peer is; datagrams sent anywhere else vanish.
    peer_addr: SocketAddr,
    /// What the path does to the ECN codepoint of each datagram on the way out.
    ecn_out: Box<dyn FnMut(Option<EcnCodepoint>) -> Option<EcnCodepoint>>,
    /// A bottleneck on the way out; `None` sends at any rate.
    link: Option<Link>,
}

/// A link of `rate` bytes per second behind a drop-tail queue of `queue` bytes.
struct Link {
    rate: u64,
    queue: u64,
    free_at: Instant,
}

impl Link {
    fn new(rate: u64, queue: u64) -> Self {
        Self {
            rate,
            queue,
            free_at: Instant::now(),
        }
    }

    /// When a datagram of `len` bytes queued at `now` has left, or `None` if the queue is full.
    fn enqueue(&mut self, now: Instant, len: usize) -> Option<Instant> {
        let start = self.free_at.max(now);
        let backlog = (start - now).as_secs_f64() * self.rate as f64;
        if backlog + len as f64 > self.queue as f64 {
            return None;
        }
        self.free_at = start + Duration::from_secs_f64(len as f64 / self.rate as f64);
        Some(self.free_at)
    }
}

impl Peer {
    fn new(
        addr: &str,
        config: EndpointConfig,
        server: Option<Arc<ServerConfig>>,
        seed: u64,
        now: Instant,
    ) -> Self {
        Self {
            addr: addr.parse().unwrap(),
            ep: Endpoint::new(
                Arc::new(config),
                server,
                Box::new(TestRandom::new(seed)),
                now,
            ),
            conns: BTreeMap::new(),
            events: Vec::new(),
            bytes_sent: 0,
            responds: 0,
            path_mtu: usize::MAX,
            peer_addr: SocketAddr::from(([0, 0, 0, 0], 0)),
            ecn_out: Box::new(|e| e),
            link: None,
        }
    }

    fn conn(&mut self) -> &mut Connection {
        self.conns.values_mut().next().expect("a connection")
    }

    fn flush(&mut self, now: Instant, wire: &mut Wire, drop: &mut Filter) {
        for conn in self.conns.values_mut() {
            let mut buf = Vec::new();
            while let Some(t) = conn.poll_transmit_batch(now, &mut buf, 4) {
                assert_eq!(t.size, buf.len());
                let seg = t.segment_size.unwrap_or(t.size);
                assert!(seg < t.size || t.segment_size.is_none());
                assert!(seg <= conn.mtud.max, "{seg} above {}", conn.mtud.max);
                for d in buf.chunks(seg) {
                    self.bytes_sent += d.len();
                    if t.destination != self.peer_addr || d.len() > self.path_mtu {
                        continue;
                    }
                    let left = match &mut self.link {
                        Some(l) => l.enqueue(now, d.len()),
                        None => Some(now),
                    };
                    if let Some(left) = left.filter(|_| !drop(d)) {
                        wire.push_back((left + LATENCY, d.to_vec(), (self.ecn_out)(t.ecn)));
                    }
                }
            }
        }
        self.pump();
    }

    fn pump(&mut self) {
        for (h, c) in &mut self.conns {
            while let Some(e) = c.poll_endpoint_event() {
                self.ep.handle_event(*h, e);
            }
            while let Some(e) = c.poll_event() {
                self.events.push(e);
            }
        }
        self.conns.retain(|_, c| !c.is_drained());
    }

    fn deliver(
        &mut self,
        now: Instant,
        from: SocketAddr,
        mut data: Vec<u8>,
        ecn: Option<EcnCodepoint>,
        replies: &mut Wire,
    ) {
        match self.ep.handle(now, from, &data) {
            Some(DatagramEvent::Known(h)) => {
                if let Some(c) = self.conns.get_mut(&h) {
                    c.handle_datagram_ecn(now, from, ecn, &mut data);
                }
            }
            Some(DatagramEvent::New(h, c)) => {
                let mut c = *c;
                c.handle_datagram_ecn(now, from, ecn, &mut data);
                self.conns.insert(h, c);
            }
            Some(DatagramEvent::Respond(bytes)) => {
                self.bytes_sent += bytes.len();
                self.responds += 1;
                replies.push_back((now + LATENCY, bytes, None));
            }
            None => {}
        }
        self.pump();
    }

    fn lost_reason(&self) -> Option<&ConnectionError> {
        self.events.iter().find_map(|e| match e {
            Event::ConnectionLost(r) => Some(r),
            _ => None,
        })
    }

    fn has(&self, e: &Event) -> bool {
        self.events.contains(e)
    }
}

struct Pair {
    now: Instant,
    client: Peer,
    server: Peer,
    to_server: Wire,
    to_client: Wire,
    drop_to_server: Filter,
    drop_to_client: Filter,
}

impl Pair {
    fn new() -> Self {
        Self::with(|_| {}, client_tls(ALPN))
    }

    fn with(tweak: impl FnOnce(&mut EndpointConfig), client_tls: Arc<ClientConfig>) -> Self {
        Self::build(
            tweak,
            EndpointConfig::new([3; 32]),
            client_tls,
            server_tls(),
        )
    }

    /// Both sides use `t`.
    fn with_transport(t: TransportConfig) -> Self {
        let t = Arc::new(t);
        let mut client_cfg = EndpointConfig::new([3; 32]);
        client_cfg.transport = t.clone();
        Self::build(
            |c| c.transport = t,
            client_cfg,
            client_tls(ALPN),
            server_tls(),
        )
    }

    fn build(
        tweak: impl FnOnce(&mut EndpointConfig),
        client_cfg: EndpointConfig,
        client_tls: Arc<ClientConfig>,
        server_tls: Arc<ServerConfig>,
    ) -> Self {
        let now = Instant::now();
        let mut server_cfg = EndpointConfig::new([7; 32]);
        tweak(&mut server_cfg);
        let mut pair = Self {
            now,
            client: Peer::new("192.0.2.1:5000", client_cfg, None, 11, now),
            server: Peer::new("192.0.2.2:4433", server_cfg, Some(server_tls), 22, now),
            to_server: VecDeque::new(),
            to_client: VecDeque::new(),
            drop_to_server: Box::new(|_| false),
            drop_to_client: Box::new(|_| false),
        };
        pair.client.peer_addr = pair.server.addr;
        pair.server.peer_addr = pair.client.addr;
        let (h, c) = pair
            .client
            .ep
            .connect(now, client_tls, pair.server.addr, "localhost")
            .unwrap();
        pair.client.conns.insert(h, c);
        pair
    }

    fn next_event(&mut self) -> Option<Instant> {
        let wire = self
            .to_server
            .iter()
            .chain(&self.to_client)
            .map(|(t, ..)| *t);
        let timers = self
            .client
            .conns
            .values()
            .chain(self.server.conns.values())
            .filter_map(|c| c.poll_timeout());
        wire.chain(timers).min()
    }

    /// Runs the simulation for `dur` of virtual time.
    fn run(&mut self, dur: Duration) {
        let end = self.now + dur;
        for _ in 0..200_000 {
            self.client
                .flush(self.now, &mut self.to_server, &mut self.drop_to_server);
            self.server
                .flush(self.now, &mut self.to_client, &mut self.drop_to_client);
            let now = self.now;
            let mut moved = false;
            while self.to_server.front().is_some_and(|(t, ..)| *t <= now) {
                let (_, d, ecn) = self.to_server.pop_front().unwrap();
                self.server
                    .deliver(now, self.client.addr, d, ecn, &mut self.to_client);
                moved = true;
            }
            while self.to_client.front().is_some_and(|(t, ..)| *t <= now) {
                let (_, d, ecn) = self.to_client.pop_front().unwrap();
                self.client
                    .deliver(now, self.server.addr, d, ecn, &mut self.to_server);
                moved = true;
            }
            if moved {
                continue;
            }
            match self.next_event() {
                Some(t) if t <= end => {
                    self.now = self.now.max(t);
                    let now = self.now;
                    for c in self
                        .client
                        .conns
                        .values_mut()
                        .chain(self.server.conns.values_mut())
                    {
                        if c.poll_timeout().is_some_and(|t| t <= now) {
                            c.handle_timeout(now);
                        }
                    }
                    self.client.pump();
                    self.server.pump();
                }
                _ => {
                    self.now = end;
                    return;
                }
            }
        }
        panic!("simulation did not settle");
    }

    fn established(&self) -> bool {
        self.client.has(&Event::HandshakeConfirmed) && self.server.has(&Event::HandshakeConfirmed)
    }
}

#[test]
fn handshake_completes_and_cleans_up_keys() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    assert!(
        p.established(),
        "client {:?} server {:?}",
        p.client.events,
        p.server.events
    );
    assert!(p.client.has(&Event::HandshakeComplete) && p.server.has(&Event::HandshakeComplete));
    let c = p.client.conn();
    assert_eq!(c.alpn_protocol(), Some(ALPN));
    assert!(
        c.spaces[SpaceId::Initial].keys.is_none() && c.spaces[SpaceId::Handshake].keys.is_none()
    );
    let limit = TransportConfig::default().active_connection_id_limit;
    assert_eq!(c.remote_cids.by_seq.len() as u64, limit);
    let s = p.server.conn();
    assert!(
        s.spaces[SpaceId::Initial].keys.is_none() && s.spaces[SpaceId::Handshake].keys.is_none()
    );
    assert_eq!(s.remote_cids.by_seq.len() as u64, limit);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn a_limit_of_ten_on_both_sides_gives_ten_cids_each_way() {
    let mut p = Pair::with_transport(TransportConfig {
        active_connection_id_limit: 10,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    assert_eq!(p.client.conn().remote_cids.by_seq.len(), 10);
    assert_eq!(p.server.conn().remote_cids.by_seq.len(), 10);
}

#[test]
fn rtt_is_measured() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.client.conn().ping();
    p.run(Duration::from_secs(1));
    let rtt = p.client.conn().rtt();
    assert!(rtt >= LATENCY * 2 && rtt < LATENCY * 3, "{rtt:?}");
}

#[test]
fn application_close_reaches_peer_and_both_drain() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    p.client.conn().close(now, 42, b"bye");
    p.run(Duration::from_secs(5));
    assert_eq!(
        p.client.lost_reason(),
        Some(&ConnectionError::LocallyClosed)
    );
    assert_eq!(
        p.server.lost_reason(),
        Some(&ConnectionError::PeerApplicationClose {
            code: 42,
            reason: b"bye".to_vec()
        })
    );
    assert!(p.client.conns.is_empty() && p.server.conns.is_empty());
    assert_eq!(p.server.ep.connection_count(), 0);
    assert_eq!(p.client.ep.connection_count(), 0);
}

#[test]
fn close_during_handshake_uses_application_error_in_long_headers() {
    let mut p = Pair::new();
    p.drop_to_client = Box::new(|_| true);
    p.run(Duration::from_millis(15));
    let now = p.now;
    p.client.conn().close(now, 7, b"secret reason");
    p.drop_to_client = Box::new(|_| false);
    p.run(Duration::from_secs(5));
    // Before the handshake is confirmed the reason must not leak (RFC 9000 §10.2.3).
    assert_eq!(
        p.server.lost_reason(),
        Some(&ConnectionError::PeerTransportClose {
            code: TransportErrorCode::APPLICATION_ERROR,
            frame_type: None,
            reason: Vec::new()
        })
    );
}

#[test]
fn idle_timeout_drains_both_sides_silently() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.drop_to_server = Box::new(|_| true);
    p.drop_to_client = Box::new(|_| true);
    p.run(Duration::from_secs(40));
    assert_eq!(p.client.lost_reason(), Some(&ConnectionError::TimedOut));
    assert_eq!(p.server.lost_reason(), Some(&ConnectionError::TimedOut));
    assert!(p.client.conns.is_empty() && p.server.conns.is_empty());
}

#[test]
fn lost_first_flights_recover_by_pto() {
    for (drop_client, drop_server) in [(1, 0), (0, 1), (0, 2), (2, 2)] {
        let mut p = Pair::new();
        let (mut c, mut s) = (0, 0);
        p.drop_to_server = Box::new(move |_| {
            c += 1;
            c <= drop_client
        });
        p.drop_to_client = Box::new(move |_| {
            s += 1;
            s <= drop_server
        });
        p.run(Duration::from_secs(10));
        assert!(
            p.established(),
            "drop {drop_client}/{drop_server}: {:?} {:?}",
            p.client.events,
            p.server.events
        );
        if drop_client > 0 {
            assert!(p.client.conn().stats().ptos > 0);
        }
    }
}

#[test]
fn random_loss_does_not_break_the_handshake() {
    for seed in 1..=20u64 {
        let mut p = Pair::new();
        let mut r1 = TestRandom::new(seed);
        let mut r2 = TestRandom::new(seed * 7919);
        p.drop_to_server = Box::new(move |_| r1.next_u64() % 10 < 3);
        p.drop_to_client = Box::new(move |_| r2.next_u64() % 10 < 3);
        p.run(Duration::from_secs(20));
        assert!(
            p.established(),
            "seed {seed}: {:?} {:?}",
            p.client.events,
            p.server.events
        );
    }
}

#[test]
fn retry_round_trip() {
    let mut p = Pair::with(|c| c.require_retry = true, client_tls(ALPN));
    p.run(Duration::from_secs(1));
    assert!(
        p.established(),
        "{:?} {:?}",
        p.client.events,
        p.server.events
    );
    assert!(p.server.conn().retry_scid.is_some());
    assert_eq!(p.client.conn().retry_scid, p.server.conn().retry_scid);
}

#[test]
fn a_retry_token_from_another_port_gets_invalid_token() {
    let mut p = Pair::with(|c| c.require_retry = true, client_tls(ALPN));
    // The Retry reaches the client, then its NAT picks a new port.
    p.run(2 * LATENCY);
    p.rebind_client("192.0.2.1:5001");
    p.run(Duration::from_secs(1));
    match p.client.lost_reason() {
        Some(ConnectionError::PeerTransportClose { code, .. }) => {
            assert_eq!(*code, TransportErrorCode::INVALID_TOKEN)
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(p.server.responds, 2);
}

#[test]
fn a_foreign_token_starting_with_zero_is_no_token() {
    let mut p = Pair::new();
    // Another server's NEW_TOKEN token whose first byte happens to be 0.
    let mut token = vec![0u8; 41];
    token[1..].fill(0x5a);
    let tls = client_tls(ALPN);
    p.client.conns.clear();
    let (h, c) = p
        .client
        .ep
        .connect_with_token(p.now, tls, p.server.addr, "localhost", token)
        .unwrap();
    p.client.conns.insert(h, c);
    p.run(Duration::from_secs(1));
    assert!(p.established(), "{:?}", p.client.lost_reason());
}

#[test]
fn a_client_discards_a_server_initial_with_a_token() {
    let mut p = Pair::new();
    p.drop_to_server = Box::new(|_| true);
    p.run(LATENCY);
    let c = p.client.conn();
    let (odcid, local) = (c.original_dcid, c.local_cids.issued[&0]);
    // A sealed server Initial that would close the connection, but carries a token.
    let mut pkt = vec![0xc0, 0, 0, 0, 1, local.len() as u8];
    pkt.extend_from_slice(local.as_slice());
    pkt.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0xaa]);
    let mut payload = vec![0];
    Frame::ConnectionClose {
        error_code: 0,
        frame_type: Some(0),
        reason: &[],
    }
    .encode(&mut payload);
    pkt.extend_from_slice(&(0x4000 | (payload.len() + TAG_LEN) as u16).to_be_bytes());
    let pn_offset = pkt.len();
    pkt.extend_from_slice(&payload);
    pkt.resize(pkt.len() + TAG_LEN, 0);
    let keys = crate::crypto::initial_secrets(odcid.as_slice())
        .server
        .keys();
    crate::crypto::protect(&mut pkt, pn_offset, 0, &keys).unwrap();
    let (now, from) = (p.now, p.server.addr);
    p.client
        .conn()
        .handle_datagram_ecn(now, from, None, &mut pkt);
    p.client.pump();
    assert_eq!(p.client.lost_reason(), None);
}

/// A 1200-byte packet of space `id` numbered `pn` carrying `frame`, in key phase 0.
fn sealed(
    id: SpaceId,
    (dcid, scid): (ConnectionId, ConnectionId),
    pn: u64,
    frame: Frame<'_>,
    keys: &DirectionalKeys,
) -> Vec<u8> {
    let mut pkt = match id {
        SpaceId::Initial => vec![0xc3, 0, 0, 0, 1],
        SpaceId::Handshake => vec![0xe3, 0, 0, 0, 1],
        SpaceId::Data => vec![0x43],
    };
    if id == SpaceId::Data {
        pkt.extend_from_slice(dcid.as_slice());
    } else {
        for cid in [dcid, scid] {
            pkt.push(cid.len() as u8);
            pkt.extend_from_slice(cid.as_slice());
        }
        if id == SpaceId::Initial {
            pkt.push(0);
        }
        // The Length field: everything after it, in a two-byte varint.
        let length = 1200 - pkt.len() - 2;
        pkt.extend_from_slice(&(0x4000 | length as u16).to_be_bytes());
    }
    let pn_offset = pkt.len();
    // Only the low 32 bits go on the wire.
    pkt.extend_from_slice(&(pn as u32).to_be_bytes());
    frame.encode(&mut pkt);
    pkt.resize(1200, 0);
    crate::crypto::protect(&mut pkt, pn_offset, pn, keys).unwrap();
    pkt
}

#[test]
fn long_packets_from_another_source_cid_are_dropped() {
    let other = ConnectionId::new(&[9; 8]).unwrap();
    for (to_client, id) in [
        (true, SpaceId::Initial),
        (true, SpaceId::Handshake),
        (false, SpaceId::Initial),
    ] {
        let mut p = Pair::new();
        p.run(LATENCY);
        // The client has the server's flight but has sent nothing since, so it holds both key sets.
        if to_client {
            let (now, from) = (p.now, p.server.addr);
            for (_, mut d, _) in std::mem::take(&mut p.to_client) {
                p.client.conn().handle_datagram(now, from, &mut d);
            }
        }
        let now = p.now;
        let (to, from) = if to_client {
            (&mut p.client, p.server.addr)
        } else {
            (&mut p.server, p.client.addr)
        };
        let c = to.conn();
        let (dcid, real) = (c.local_cids.issued[&0], c.peer_initial_scid.unwrap());
        let seal = |c: &Connection, scid| {
            let close = Frame::ConnectionClose {
                error_code: 0,
                frame_type: Some(0),
                reason: &[],
            };
            let keys = &c.spaces[id].keys.as_ref().unwrap().remote;
            sealed(id, (dcid, scid), 64, close, keys)
        };
        let mut forged = seal(c, other);
        c.handle_datagram(now, from, &mut forged);
        assert!(!c.is_closed(), "client {to_client}, {id:?}");
        let mut genuine = seal(c, real);
        c.handle_datagram(now, from, &mut genuine);
        assert!(c.is_closed(), "client {to_client}, {id:?}");
    }
}

#[test]
fn version_negotiation_is_rate_limited() {
    let mut p = Pair::with(|c| c.max_resets_per_second = 2, client_tls(ALPN));
    let mut pkt = vec![0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8];
    pkt.extend_from_slice(&[1; 8]);
    pkt.push(4);
    pkt.extend_from_slice(&[2; 4]);
    pkt.resize(1200, 0);
    let (now, from) = (p.now, p.client.addr);
    let replies = (0..3)
        .filter(|_| {
            matches!(
                p.server.ep.handle(now, from, &pkt),
                Some(DatagramEvent::Respond(_))
            )
        })
        .count();
    assert_eq!(replies, 2);
    let later = now + Duration::from_secs(1);
    assert!(p.server.ep.handle(later, from, &pkt).is_some());
}

#[test]
fn server_respects_amplification_limit() {
    let mut p = Pair::new();
    let mut first = true;
    p.drop_to_server = Box::new(move |_| !std::mem::replace(&mut first, false));
    p.run(Duration::from_secs(20));
    assert!(p.server.bytes_sent > 0);
    assert!(
        p.server.bytes_sent <= 3 * MIN_INITIAL_SIZE,
        "server sent {}",
        p.server.bytes_sent
    );
}

#[test]
fn amplification_limited_server_probes_without_its_padded_initial() {
    let mut p = Pair::new();
    let mut first = true;
    p.drop_to_server = Box::new(move |_| !std::mem::replace(&mut first, false));
    p.run(Duration::from_secs(5));
    assert!(p.server.conn().at_amplification_limit());
    // A 1-RTT packet the server cannot read yet: too small to make room for a padded Initial.
    let dcid = p.client.conn().remote_cids.active();
    let mut early = vec![0x40];
    early.extend_from_slice(dcid.as_slice());
    early.resize(100, 0);
    let (now, from) = (p.now, p.client.addr);
    let s = p.server.conn();
    s.handle_datagram(now, from, &mut early);
    let at = s.poll_timeout().expect("the PTO is armed again");
    s.handle_timeout(at);
    let mut buf = Vec::new();
    let len = s
        .poll_transmit(at, &mut buf)
        .expect("a Handshake probe fits where the Initial does not")
        .size;
    assert!(len <= 300, "{len} bytes");
    assert_eq!(
        buf[0] & 0xf0,
        0xe0,
        "the datagram starts with a Handshake packet"
    );
}

#[test]
fn early_one_rtt_makes_the_server_ask_for_a_lost_finished() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    // Every client datagram with a Handshake packet in it is lost.
    p.drop_to_server = Box::new(|d| {
        let mut rest = d;
        while let Ok((packet, next)) = crate::packet::decode_partial(rest, 8) {
            if matches!(
                packet.header,
                Header::Long {
                    kind: PacketKind::Handshake,
                    ..
                }
            ) {
                return true;
            }
            rest = next;
        }
        false
    });
    while !p.client.conn().handshake_complete {
        p.run(Duration::from_millis(1));
    }
    let now = p.now;
    let c = p.client.conn();
    let id = c.streams().open(Dir::Bidi).unwrap();
    c.streams().write(id, b"GET /\r\n").unwrap();
    let mut buf = Vec::new();
    let one_rtt = std::iter::from_fn(|| {
        c.poll_transmit(now, &mut buf)?;
        Some(std::mem::take(&mut buf))
    })
    .find(|d| d.first().is_some_and(|b| b & 0x80 == 0))
    .expect("the request goes out in a 1-RTT datagram");
    let from = p.client.addr;
    let s = p.server.conn();
    s.spaces[SpaceId::Handshake].pending.ping = false;
    s.handle_datagram(now, from, &mut one_rtt.clone());
    assert!(
        s.spaces[SpaceId::Handshake].pending.ping,
        "a Handshake PING carries the ACK that shows the client its Finished was lost"
    );
}

#[test]
fn one_rtt_ahead_of_the_clients_finished_waits_for_it() {
    use crate::frame::Dir;
    use std::cell::RefCell;
    use std::rc::Rc;
    let mut p = Pair::new();
    let held: Rc<RefCell<Vec<Vec<u8>>>> = Rc::default();
    let hold = held.clone();
    // Hold back every datagram carrying the client's Handshake packets; 1-RTT ones pass.
    p.drop_to_server = Box::new(move |d| {
        let mut rest = d;
        while let Ok((packet, next)) = crate::packet::decode_partial(rest, 8) {
            if matches!(
                packet.header,
                Header::Long {
                    kind: PacketKind::Handshake,
                    ..
                }
            ) {
                hold.borrow_mut().push(d.to_vec());
                return true;
            }
            rest = next;
        }
        false
    });
    while !p.client.conn().handshake_complete {
        p.run(Duration::from_millis(1));
    }
    let c = p.client.conn();
    let id = c.streams().open(Dir::Bidi).unwrap();
    assert_eq!(c.streams().write(id, b"GET /\r\n"), Ok(7));
    p.run(Duration::from_millis(50));
    assert!(!p.server.conn().handshake_complete);
    assert_eq!(
        p.server.conn().early_one_rtt.len(),
        1,
        "the request waits at the server"
    );
    let finished = held.borrow_mut().remove(0);
    let (now, from) = (p.now, p.client.addr);
    p.server
        .deliver(now, from, finished, None, &mut VecDeque::new());
    let s = p.server.conn();
    assert!(s.handshake_complete);
    let got = s
        .streams()
        .accept(Dir::Bidi)
        .expect("the early request was kept");
    assert_eq!(s.streams().read(got), Ok(Some(b"GET /\r\n".to_vec())));
}

#[test]
fn stateless_reset_ends_a_forgotten_connection() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (h, _) = p.server.conns.pop_first().unwrap();
    p.server.ep.handle_event(h, EndpointEvent::Drained);
    p.client.conn().ping();
    p.run(Duration::from_secs(1));
    assert_eq!(p.client.lost_reason(), Some(&ConnectionError::Reset));
}

#[test]
fn key_updates_in_both_directions() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.client.conn().ping();
    p.run(Duration::from_millis(100));
    let now = p.now;
    assert!(p.client.conn().force_key_update(now));
    assert!(
        !p.client.conn().force_key_update(now),
        "second update before an ACK"
    );
    p.client.conn().ping();
    p.run(Duration::from_millis(100));
    assert!(p.client.conn().key_phase() && p.server.conn().key_phase());

    p.server.conn().ping();
    p.run(Duration::from_millis(100));
    let now = p.now;
    assert!(p.server.conn().force_key_update(now));
    p.server.conn().ping();
    p.run(Duration::from_millis(100));
    assert!(!p.client.conn().key_phase() && !p.server.conn().key_phase());
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn old_read_keys_outlive_a_lost_key_update() {
    use crate::frame::Dir;
    use std::cell::RefCell;
    use std::rc::Rc;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let now = p.now;
    assert!(p.client.conn().force_key_update(now));
    p.client.conn().ping();
    // The server never sees the new phase, so it keeps sending in the old one.
    p.drop_to_server = Box::new(|_| true);
    let held: Rc<RefCell<Option<Vec<u8>>>> = Rc::default();
    let hold = held.clone();
    p.drop_to_client = Box::new(move |d| {
        let mut h = hold.borrow_mut();
        if h.is_some() {
            return false;
        }
        *h = Some(d.to_vec());
        true
    });
    let data: Vec<u8> = (0..50_000u32).map(|i| (i % 251) as u8).collect();
    let s = p.server.conn().streams();
    let id = s.open(Dir::Uni).unwrap();
    assert_eq!(s.write(id, &data), Ok(data.len()));
    s.finish(id).unwrap();
    let three_pto = p.client.conn().pto() * 3;
    p.run(Duration::from_secs(2));
    assert!(Duration::from_secs(2) > three_pto * 4);
    assert!(
        p.client
            .conn()
            .one_rtt
            .as_ref()
            .unwrap()
            .first_rx_in_phase
            .is_none()
    );

    p.drop_to_server = Box::new(|_| false);
    while p
        .client
        .conn()
        .one_rtt
        .as_ref()
        .unwrap()
        .first_rx_in_phase
        .is_none()
    {
        p.run(Duration::from_millis(1));
    }
    // An old-phase packet that arrives after the first new-phase one.
    let late = held.borrow_mut().take().expect("a held datagram");
    let (now, from) = (p.now, p.server.addr);
    p.client
        .deliver(now, from, late, None, &mut VecDeque::new());
    p.run(Duration::from_secs(1));

    let c = p.client.conn();
    assert_eq!(c.integrity_failures, 0);
    let got = c.streams().accept(Dir::Uni).expect("the stream arrived");
    let mut read = Vec::new();
    while let Ok(Some(chunk)) = c.streams().read(got) {
        read.extend(chunk);
    }
    assert!(read == data);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

/// The client's next 1-RTT datagram, a PING numbered `pn`.
fn client_ping(p: &mut Pair, pn: u64) -> Vec<u8> {
    let now = p.now;
    let c = p.client.conn();
    c.spaces[SpaceId::Data].next_pn = pn;
    c.ping();
    let mut d = Vec::new();
    c.poll_transmit(now, &mut d).unwrap();
    d
}

#[test]
fn newer_keys_on_a_lower_packet_number_are_a_key_update_error() {
    // `old` uses older keys; `below` and `above` use newer ones, on either side of its number.
    for (server_updates, order) in [false, true]
        .into_iter()
        .flat_map(|s| (0..3).map(move |o| (s, o)))
    {
        let mut p = Pair::new();
        p.run(Duration::from_secs(1));
        p.client.conn().ping();
        p.run(Duration::from_millis(100));
        let (now, from) = (p.now, p.client.addr);
        // Above the packet number the client skips after its handshake.
        let low = p.client.conn().spaces[SpaceId::Data].next_pn + 200;
        let old = client_ping(&mut p, low + 1);
        if server_updates {
            assert!(p.server.conn().force_key_update(now));
            p.server.conn().ping();
            let mut d = Vec::new();
            p.server.conn().poll_transmit(now, &mut d).unwrap();
            let server = p.server.addr;
            p.client.conn().handle_datagram(now, server, &mut d);
        } else {
            assert!(p.client.conn().force_key_update(now));
        }
        let below = client_ping(&mut p, low);
        let above = client_ping(&mut p, low + 2);
        let first: &[&Vec<u8>] = match order {
            0 => &[&old],
            1 => &[&old, &above],
            _ => &[&above, &old],
        };
        let case = format!("server updates {server_updates}, order {order}");
        let s = p.server.conn();
        for d in first {
            s.handle_datagram(now, from, &mut (*d).clone());
            assert!(!s.is_closed(), "{case}");
        }
        // A copy that fails authentication closes nothing.
        let mut forged = below.clone();
        *forged.last_mut().unwrap() ^= 1;
        s.handle_datagram(now, from, &mut forged);
        assert!(!s.is_closed(), "{case}");
        s.handle_datagram(now, from, &mut below.clone());
        assert_eq!(
            local_error(s),
            Some(TransportErrorCode::KEY_UPDATE_ERROR),
            "{case}"
        );
    }
}

#[test]
fn honest_key_updates_survive_reordering_and_loss() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.drop_to_server = lossy(1, 30);
    p.drop_to_client = lossy(2, 30);
    let mut r = TestRandom::new(3);
    let id = p.client.conn().streams().open(Dir::Bidi).unwrap();
    let chunk = [0x5a; 4 << 10];
    let mut updates = [0, 0];
    for _ in 0..4000 {
        let now = p.now;
        for (peer, n) in [&mut p.client, &mut p.server].into_iter().zip(&mut updates) {
            let c = peer.conn();
            // The server's calls fail until the stream reaches it.
            let _ = c.streams().write(id, &chunk);
            while let Ok(Some(_)) = c.streams().read(id) {}
            if r.next_u64().is_multiple_of(4) && c.force_key_update(now) {
                *n += 1;
            }
        }
        p.run(Duration::from_millis(1));
        reorder(&mut p.to_server, &mut r);
        reorder(&mut p.to_client, &mut r);
        assert_eq!(
            (p.client.lost_reason(), p.server.lost_reason()),
            (None, None)
        );
    }
    assert!(updates.iter().all(|&n| n > 20), "{updates:?}");
}

#[test]
fn version_negotiation_without_v1_aborts() {
    let mut p = Pair::new();
    let scid = p.client.conn().local_cids.issued[&0];
    let mut vn = vec![0x80, 0, 0, 0, 0, scid.len() as u8];
    vn.extend_from_slice(scid.as_slice());
    vn.extend_from_slice(&[4, 1, 2, 3, 4, 0x0a, 0x0a, 0x0a, 0x0a]);
    let (now, from) = (p.now, p.server.addr);
    p.client.conn().handle_datagram(now, from, &mut vn);
    p.client.pump();
    assert_eq!(
        p.client.lost_reason(),
        Some(&ConnectionError::VersionMismatch)
    );
}

#[test]
fn alpn_mismatch_fails_the_handshake() {
    let mut p = Pair::with(|_| {}, client_tls(b"other"));
    p.run(Duration::from_secs(2));
    assert!(p.client.lost_reason().is_some() && p.server.lost_reason().is_some());
    assert!(!p.client.has(&Event::HandshakeComplete));
}

#[test]
fn garbage_datagrams_never_panic() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let mut r = TestRandom::new(99);
    let (now, caddr, saddr) = (p.now, p.client.addr, p.server.addr);
    let server_cid = p.client.conn().remote_cids.active();
    for i in 0..5000 {
        let len = (r.next_u64() % 1300) as usize + 1;
        let mut d = vec![0u8; len];
        r.fill(&mut d);
        // Short headers only: random long headers would open junk server connections.
        d[0] = 0x40 | (d[0] & 0x3f);
        if i % 2 == 0 && len > 9 {
            // Aim at a live connection so the packet reaches decryption.
            d[1..9].copy_from_slice(server_cid.as_slice());
        }
        let mut sink = VecDeque::new();
        p.server.deliver(now, caddr, d.clone(), None, &mut sink);
        p.client.deliver(now, saddr, d, None, &mut sink);
    }
    p.run(Duration::from_millis(100));
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

/// Drops roughly one datagram in `one_in`, from a fixed seed.
fn lossy(mut seed: u64, one_in: u64) -> Filter {
    Box::new(move |_| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33).is_multiple_of(one_in)
    })
}

#[derive(Default)]
struct Echo {
    buf: Vec<u8>,
    sent: usize,
    fin: bool,
    finished: bool,
}

#[test]
fn streams_carry_data_both_ways_under_loss() {
    use crate::frame::Dir;
    use crate::stream::StreamId;

    let mut p = Pair::with_transport(TransportConfig {
        max_data: 64 << 10,
        max_stream_data: 16 << 10,
        max_streams_bidi: 4,
        ..TransportConfig::default()
    });
    p.drop_to_server = lossy(1, 20);
    p.drop_to_client = lossy(2, 20);
    p.run(Duration::from_secs(2));
    assert!(p.established());

    let payloads: Vec<Vec<u8>> = (0..3u8)
        .map(|i| (0..200_000u32).map(|j| (j % 251) as u8 ^ i).collect())
        .collect();
    let ids: Vec<StreamId> = (0..3)
        .map(|_| p.client.conn().streams().open(Dir::Bidi).unwrap())
        .collect();
    let mut written = [0; 3];
    let mut echoes: BTreeMap<StreamId, Echo> = BTreeMap::new();
    let mut back: Vec<(Vec<u8>, bool)> = vec![(Vec::new(), false); 3];

    for _ in 0..5_000 {
        let s = p.client.conn().streams();
        for (i, &id) in ids.iter().enumerate() {
            if written[i] < payloads[i].len() {
                if let Ok(n) = s.write(id, &payloads[i][written[i]..]) {
                    written[i] += n;
                    if written[i] == payloads[i].len() {
                        s.finish(id).unwrap();
                    }
                }
            }
            while let Ok(r) = s.read(id) {
                match r {
                    Some(chunk) => back[i].0.extend(chunk),
                    None => back[i].1 = true,
                }
            }
        }

        let s = p.server.conn().streams();
        while let Some(id) = s.accept(Dir::Bidi) {
            echoes.insert(id, Echo::default());
        }
        for (&id, e) in &mut echoes {
            while let Ok(r) = s.read(id) {
                match r {
                    Some(chunk) => e.buf.extend(chunk),
                    None => e.fin = true,
                }
            }
            if e.sent < e.buf.len() {
                if let Ok(n) = s.write(id, &e.buf[e.sent..]) {
                    e.sent += n;
                }
            }
            if e.fin && e.sent == e.buf.len() && !e.finished {
                s.finish(id).unwrap();
                e.finished = true;
            }
        }

        if back.iter().all(|(_, fin)| *fin) {
            break;
        }
        p.run(Duration::from_millis(5));
    }
    for (i, (data, fin)) in back.iter().enumerate() {
        assert!(*fin, "stream {i} not finished");
        assert!(*data == payloads[i], "stream {i} corrupted");
    }
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn stream_data_above_the_window_closes_with_flow_control_error() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let now = p.now;
    let server = p.server.conn();
    let mut payload = Vec::new();
    Frame::Stream {
        stream_id: 0,
        offset: (1 << 20) - 1,
        data: b"xy",
        fin: false,
    }
    .encode(&mut payload);
    let dcid = server.local_cids.issued.get(&0).copied().unwrap();
    let header = PacketHeader::Short { dcid };
    assert!(
        server
            .process_payload(
                now,
                SpaceId::Data,
                PacketKind::OneRtt,
                header,
                on_path(server),
                &payload
            )
            .is_none()
    );
    p.server.pump();
    p.run(Duration::from_millis(200));
    match p.server.lost_reason() {
        Some(ConnectionError::Local(e)) => {
            assert_eq!(e.code, TransportErrorCode::FLOW_CONTROL_ERROR);
        }
        other => panic!("server: {other:?}"),
    }
    match p.client.lost_reason() {
        Some(ConnectionError::PeerTransportClose {
            code, frame_type, ..
        }) => {
            assert_eq!(*code, TransportErrorCode::FLOW_CONTROL_ERROR);
            // STREAM with OFF and LEN bits set.
            assert_eq!(*frame_type, Some(0x0e));
        }
        other => panic!("client: {other:?}"),
    }
}

#[test]
fn new_token_skips_retry_on_the_next_connection() {
    let tls = client_tls(ALPN);
    let mut p = Pair::with(|c| c.require_retry = true, tls.clone());
    p.run(Duration::from_secs(1));
    assert!(p.established());
    assert_eq!(p.server.responds, 1, "first connection needs a Retry");
    let token = p
        .client
        .events
        .iter()
        .find_map(|e| match e {
            Event::NewToken(t) => Some(t.clone()),
            _ => None,
        })
        .expect("server sent NEW_TOKEN");
    let reused = token.clone();

    let now = p.now;
    p.client.conn().close(now, 0, b"");
    p.run(Duration::from_secs(5));
    assert!(p.client.conns.is_empty() && p.server.conns.is_empty());

    let (h, c) = p
        .client
        .ep
        .connect_with_token(p.now, tls, p.server.addr, "localhost", token.clone())
        .unwrap();
    p.client.conns.insert(h, c);
    p.run(Duration::from_secs(1));
    assert_eq!(p.server.responds, 1, "token must replace the Retry");
    assert!(!p.client.conn().is_handshaking() && !p.server.conn().is_handshaking());

    // A second connection with the same token gets a Retry again.
    let (h, c) = p
        .client
        .ep
        .connect_with_token(p.now, client_tls(ALPN), p.server.addr, "localhost", reused)
        .unwrap();
    p.client.conns.insert(h, c);
    p.run(Duration::from_secs(1));
    assert_eq!(p.server.responds, 2, "a used token must not skip Retry");
}

/// Client and server configs with early data on; the server keeps sessions
/// in its `session_storage`, so later servers built from it can resume.
fn early_data_tls() -> (Arc<ClientConfig>, ServerConfig) {
    let mut c = Arc::unwrap_or_clone(client_tls(ALPN));
    c.enable_early_data = true;
    let mut s = Arc::unwrap_or_clone(server_tls());
    // RFC 9001 §4.6.1: a QUIC server that accepts 0-RTT advertises 0xffffffff.
    s.max_early_data_size = u32::MAX;
    (Arc::new(c), s)
}

fn pair_with(client: &Arc<ClientConfig>, server: &Arc<ServerConfig>) -> Pair {
    Pair::build(
        |_| {},
        EndpointConfig::new([3; 32]),
        client.clone(),
        server.clone(),
    )
}

/// Opens a bidi stream on the client connection and sends `data` with FIN.
fn send_early(p: &mut Pair, data: &[u8]) -> crate::stream::StreamId {
    use crate::frame::Dir;
    let s = p.client.conn().streams();
    let id = s.open(Dir::Bidi).expect("stream limits allow a stream");
    assert_eq!(s.write(id, data), Ok(data.len()));
    s.finish(id).unwrap();
    id
}

fn server_reads(p: &mut Pair) -> Option<Vec<u8>> {
    use crate::frame::Dir;
    let s = p.server.conn().streams();
    let id = s.accept(Dir::Bidi)?;
    let mut out = Vec::new();
    while let Ok(Some(c)) = s.read(id) {
        out.extend(c);
    }
    Some(out)
}

#[test]
fn zero_rtt_data_arrives_before_the_handshake_completes() {
    let (client, server) = early_data_tls();
    let server = Arc::new(server);
    let mut first = pair_with(&client, &server);
    first.run(Duration::from_secs(1));
    assert!(first.established());

    let mut p = pair_with(&client, &server);
    send_early(&mut p, b"early");
    // Only the client's first flight reaches the server.
    p.run(LATENCY + Duration::from_millis(1));
    assert!(p.server.conn().is_handshaking());
    assert_eq!(server_reads(&mut p).as_deref(), Some(&b"early"[..]));
    p.run(Duration::from_secs(1));
    assert!(p.established());
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn rejected_zero_rtt_resets_streams() {
    let (client, server) = early_data_tls();
    let mut strict = server.clone();
    strict.max_early_data_size = 0;
    let (server, strict) = (Arc::new(server), Arc::new(strict));
    let mut first = pair_with(&client, &server);
    first.run(Duration::from_secs(1));
    assert!(first.established());

    let mut p = pair_with(&client, &strict);
    let early = send_early(&mut p, b"early");
    p.run(LATENCY + Duration::from_millis(1));
    assert_eq!(server_reads(&mut p), None, "0-RTT must be dropped");
    p.run(Duration::from_secs(1));
    assert!(p.established());
    assert!(p.client.has(&Event::ZeroRttRejected));
    assert!(!p.client.conn().zero_rtt_accepted());
    assert_eq!(
        p.client.conn().streams().write(early, b"x"),
        Err(crate::stream::WriteError::ClosedStream)
    );
    assert_eq!(server_reads(&mut p), None, "nothing is resent on its own");

    let again = send_early(&mut p, b"again");
    assert_eq!(again, early, "stream IDs start over");
    p.run(Duration::from_secs(1));
    assert_eq!(server_reads(&mut p).as_deref(), Some(&b"again"[..]));
}

#[test]
fn zero_rtt_that_beats_its_initial_is_kept() {
    let (client, server) = early_data_tls();
    let server = Arc::new(server);
    let mut first = pair_with(&client, &server);
    first.run(Duration::from_secs(1));
    assert!(first.established());

    let mut p = pair_with(&client, &server);
    let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    send_early(&mut p, &data);
    let now = p.now;
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    assert!(p.to_server.len() >= 3, "data spans several datagrams");
    // The datagram with the Initial now arrives last.
    let flight: Vec<_> = p.to_server.drain(..).collect();
    p.to_server.extend(flight.into_iter().rev());
    p.run(LATENCY + Duration::from_millis(1));
    assert!(p.server.conn().is_handshaking());
    assert_eq!(server_reads(&mut p), Some(data));
}

/// A datagram from the address `c` sends to.
fn on_path(c: &Connection) -> Rx {
    Rx {
        from: c.remote,
        len: MIN_INITIAL_SIZE,
    }
}

/// Runs `frames` as the payload of one 1-RTT packet on `c`.
fn inject(c: &mut Connection, now: Instant, frames: &[Frame<'_>]) {
    let mut payload = Vec::new();
    for f in frames {
        f.encode(&mut payload);
    }
    let dcid = c.local_cids.issued.values().next().copied().unwrap();
    let header = PacketHeader::Short { dcid };
    let rx = on_path(c);
    if let Some((e, _)) =
        c.process_payload(now, SpaceId::Data, PacketKind::OneRtt, header, rx, &payload)
    {
        let pn = c.spaces[SpaceId::Data]
            .largest_received
            .map_or(0, |(pn, _)| pn + 1);
        c.on_packet_received(now, SpaceId::Data, pn, e, None);
    }
}

fn local_error(c: &mut Connection) -> Option<TransportErrorCode> {
    std::iter::from_fn(|| c.poll_event()).find_map(|e| match e {
        Event::ConnectionLost(ConnectionError::Local(e)) => Some(e.code),
        _ => None,
    })
}

#[test]
fn retire_flood_keeps_cid_state_small() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.server.conn();
    let first = c.local_cids.next_seq;
    let frames: Vec<Frame<'_>> = (1..first + 3000)
        .map(|seq| Frame::RetireConnectionId { seq })
        .collect();
    // Retire in order; each one is valid because a replacement is issued at once.
    for f in frames {
        if let Frame::RetireConnectionId { seq } = f {
            if seq < c.local_cids.next_seq && c.local_cids.issued.contains_key(&seq) {
                inject(c, now, &[f]);
            }
        }
    }
    assert!(c.local_cids.next_seq > 1000, "the flood ran");
    assert!(c.spaces[SpaceId::Data].pending.new_cids.len() <= MAX_ISSUED_CIDS as usize);
    p.server.pump();
    let routed: usize = p.server.ep.connection_count();
    assert_eq!(routed, 1);
}

#[test]
fn new_connection_id_flood_is_bounded() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    let mut frames = Vec::new();
    for n in 10..40u64 {
        frames.push(Frame::NewConnectionId {
            seq: n,
            retire_prior_to: n,
            cid: ConnectionId::new(&n.to_be_bytes()).unwrap(),
            reset_token: [n as u8; 16],
        });
    }
    inject(c, now, &frames);
    assert_eq!(
        local_error(c),
        Some(TransportErrorCode::CONNECTION_ID_LIMIT_ERROR)
    );
    let (mut added, mut forgotten) = (0, 0);
    while let Some(e) = c.poll_endpoint_event() {
        match e {
            EndpointEvent::PeerResetToken(_) => added += 1,
            EndpointEvent::ForgetResetToken(_) => forgotten += 1,
            _ => {}
        }
    }
    assert!(
        added - forgotten <= 4,
        "added {added}, forgotten {forgotten}"
    );
}

#[test]
fn server_ignores_one_rtt_before_the_client_finished() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    // After the ClientHello, only short-header datagrams get through, so the
    // client's Finished never arrives but its 1-RTT packets do.
    let mut first = true;
    p.drop_to_server = Box::new(move |d| {
        let keep = first || d.first().is_some_and(|b| b & 0x80 == 0);
        first = false;
        !keep
    });
    p.run(Duration::from_millis(40));
    assert!(!p.client.conn().is_handshaking());
    let s = p.client.conn().streams();
    let id = s.open(Dir::Bidi).unwrap();
    s.write(id, b"unauthenticated").unwrap();
    p.run(Duration::from_millis(300));
    let server = p.server.conn();
    assert!(server.is_handshaking());
    assert_eq!(server.streams().accept(Dir::Bidi), None);
}

#[test]
fn forgotten_ack_ranges_still_count_as_received() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    let base = c.spaces[SpaceId::Data]
        .largest_received
        .map_or(0, |(pn, _)| pn + 2);
    for i in 0..(MAX_ACK_RANGES as u64 + 10) {
        c.on_packet_received(now, SpaceId::Data, base + 2 * i, true, None);
    }
    let space = &c.spaces[SpaceId::Data];
    assert!(space.received.len() <= MAX_ACK_RANGES);
    assert!(space.received.len() <= MAX_ACK_RANGES);
    assert!(
        c.is_duplicate(SpaceId::Data, base),
        "old packet numbers must stay duplicates"
    );
    assert!(!c.is_duplicate(SpaceId::Data, base + 2 * (MAX_ACK_RANGES as u64 + 10)));
}

/// Puts the server's largest received number in `id` at `largest`, then delivers an authentic client PING
/// numbered `pn`, sealed by hand because the client's send path stops below 2^62-1.
fn ping_numbered(p: &mut Pair, id: SpaceId, largest: u64, pn: u64) {
    let now = p.now;
    let c = p.client.conn();
    let cids = (c.remote_cids.active(), c.local_cids.issued[&0]);
    let keys = &c.spaces[id].keys.as_ref().unwrap().local;
    let mut datagram = sealed(id, cids, pn, Frame::Ping, keys);
    c.spaces[id].next_pn = pn + 1;
    let from = p.client.addr;
    let s = p.server.conn();
    while s.poll_transmit(now, &mut Vec::new()).is_some() {}
    let space = &mut s.spaces[id];
    space.largest_received = Some((largest, now));
    space.received.insert_one(largest);
    s.handle_datagram(now, from, &mut datagram);
}

/// Sends and runs timers 100 ms on, after which none may still be due.
fn assert_timers_clear(c: &mut Connection, now: Instant) {
    let later = now + Duration::from_millis(100);
    if c.poll_timeout().is_some_and(|t| t <= later) {
        c.handle_timeout(later);
    }
    while c.poll_transmit(later, &mut Vec::new()).is_some() {}
    let next = c.poll_timeout();
    assert!(next.is_none_or(|t| t > later), "a timer stays in the past");
}

#[test]
fn a_packet_number_above_varint_max_closes_the_connection() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    ping_numbered(&mut p, SpaceId::Data, VARINT_MAX, VARINT_MAX + 1);
    let now = p.now;
    let s = p.server.conn();
    assert_timers_clear(s, now);
    assert_eq!(local_error(s), Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

#[test]
fn an_initial_numbered_above_varint_max_closes_the_connection() {
    let mut p = Pair::new();
    p.drop_to_client = Box::new(|_| true);
    p.run(LATENCY);
    assert!(p.server.conn().is_handshaking());
    ping_numbered(&mut p, SpaceId::Initial, VARINT_MAX, VARINT_MAX + 1);
    let now = p.now;
    let s = p.server.conn();
    assert_timers_clear(s, now);
    assert_eq!(local_error(s), Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

#[test]
fn packet_number_varint_max_is_accepted_and_acknowledged() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    ping_numbered(&mut p, SpaceId::Data, VARINT_MAX - 1, VARINT_MAX);
    let later = p.now + Duration::from_millis(100);
    let from = p.server.addr;
    let s = p.server.conn();
    assert_eq!(
        s.spaces[SpaceId::Data].largest_received.unwrap().0,
        VARINT_MAX
    );
    s.handle_timeout(later);
    let mut ack = Vec::new();
    s.poll_transmit(later, &mut ack).expect("an ACK is owed");
    assert_eq!(s.spaces[SpaceId::Data].unacked_eliciting, 0);
    let c = p.client.conn();
    c.handle_datagram(later, from, &mut ack);
    assert_eq!(c.spaces[SpaceId::Data].largest_acked, Some(VARINT_MAX));
    assert!(!c.is_closed());
}

#[test]
fn a_space_out_of_packet_numbers_closes_without_sending() {
    for (id, closing) in [
        (SpaceId::Initial, false),
        (SpaceId::Handshake, false),
        (SpaceId::Data, false),
        (SpaceId::Data, true),
    ] {
        let mut p = Pair::new();
        match id {
            SpaceId::Initial => {}
            SpaceId::Handshake => {
                p.run(LATENCY);
                let (now, from) = (p.now, p.server.addr);
                for (_, mut d, _) in std::mem::take(&mut p.to_client) {
                    p.client.conn().handle_datagram(now, from, &mut d);
                }
            }
            SpaceId::Data => p.run(Duration::from_secs(1)),
        }
        let now = p.now;
        let c = p.client.conn();
        while c.poll_event().is_some() {}
        if closing {
            c.close(now, 7, b"bye");
            while c.poll_event().is_some() {}
        }
        c.ping();
        c.spaces[id].next_pn = VARINT_MAX;
        let mut d = Vec::new();
        // Not even an Initial built ahead of the Handshake packet in the same datagram.
        assert!(c.poll_transmit(now, &mut d).is_none(), "{id:?}");
        assert!(d.is_empty(), "{id:?}");
        assert!(c.is_drained(), "{id:?}, closing {closing}");
        assert_eq!(c.poll_timeout(), None);
        let lost = (!closing).then_some(TransportErrorCode::INTERNAL_ERROR);
        assert_eq!(local_error(c), lost, "{id:?}, closing {closing}");
    }
}

#[test]
fn the_last_packet_number_below_the_limit_is_still_sent() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    c.spaces[SpaceId::Data].next_pn = VARINT_MAX - 1;
    c.ping();
    let mut d = Vec::new();
    assert!(c.poll_transmit(now, &mut d).is_some());
    assert!(!c.is_closed());
    c.ping();
    assert!(c.poll_transmit(now, &mut d).is_none());
    assert!(c.is_drained());
}

#[test]
fn crypto_data_after_its_level_ended_is_rejected() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    let mut payload = Vec::new();
    Frame::Crypto {
        offset: 100_000,
        data: b"late",
    }
    .encode(&mut payload);
    let header = PacketHeader::Short {
        dcid: ConnectionId::default(),
    };
    assert!(
        c.process_payload(
            now,
            SpaceId::Handshake,
            PacketKind::Handshake,
            header,
            on_path(c),
            &payload
        )
        .is_none()
    );
    assert_eq!(local_error(c), Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

#[test]
fn closing_answers_junk_at_most_once_per_rtt() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let remote = p.client.addr;
    let c = p.server.conn();
    c.close(now, 1, b"");
    let mut buf = Vec::new();
    assert!(c.poll_transmit(now, &mut buf).is_some());
    let dcid = c.local_cids.issued.values().next().copied().unwrap();
    let mut sent = 0;
    for i in 0..100u32 {
        let t = now + Duration::from_millis(u64::from(i));
        let mut junk = vec![0x40];
        junk.extend_from_slice(dcid.as_slice());
        junk.resize(60, 0xaa);
        c.handle_datagram(t, remote, &mut junk);
        while c.poll_transmit(t, &mut buf).is_some() {
            sent += 1;
        }
    }
    assert!(
        sent <= 5,
        "sent {sent} closes for 100 junk datagrams in 100 ms"
    );
}

/// The server leaves 1100 uni streams unread, more than the 1024-chunk budget
/// of a 64 KiB window, then reads 30 KB from a bidi stream. Returns how long that took.
fn bulk_behind_unread_streams(drop_to_server: Filter, drop_to_client: Filter) -> Duration {
    use crate::frame::Dir;
    let mut p = Pair::with_transport(TransportConfig {
        max_data: 64 << 10,
        max_stream_data: 64 << 10,
        max_streams_uni: 1100,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let s = p.client.conn().streams();
    for _ in 0..1100 {
        let id = s.open(Dir::Uni).unwrap();
        s.write(id, &[1; 10]).unwrap();
    }
    p.run(Duration::from_millis(100));
    p.drop_to_server = drop_to_server;
    p.drop_to_client = drop_to_client;
    let s = p.client.conn().streams();
    let id = s.open(Dir::Bidi).unwrap();
    assert_eq!(s.write(id, &[2; 30_000]), Ok(30_000));
    let start = p.now;
    let mut got = 0;
    while got < 30_000 {
        assert!(p.now - start < Duration::from_secs(60), "stalled at {got}");
        p.run(Duration::from_millis(5));
        let s = p.server.conn().streams();
        while let Ok(Some(chunk)) = s.read(id) {
            got += chunk.len();
        }
    }
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
    p.now - start
}

#[test]
fn one_loss_behind_unread_streams_recovers_quickly() {
    let mut n = 0;
    let took = bulk_behind_unread_streams(
        Box::new(move |_| {
            n += 1;
            n == 3
        }),
        Box::new(|_| false),
    );
    // Packet-threshold loss detection resends within about one RTT; a PTO would take longer.
    assert!(took < Duration::from_millis(100), "took {took:?}");
}

#[test]
fn lossy_bulk_behind_unread_streams_completes() {
    let took = bulk_behind_unread_streams(lossy(3, 15), lossy(4, 15));
    assert!(took < Duration::from_millis(500), "took {took:?}");
}

#[test]
fn scattered_stream_bytes_past_the_budget_close_the_connection() {
    let mut p = Pair::with_transport(TransportConfig {
        max_data: 64 << 10,
        max_stream_data: 64 << 10,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.server.conn();
    // 1024 charged chunks (64 KiB / 64) plus the stream's free one; stream 0 is client bidi.
    let frames: Vec<Frame<'_>> = (0..1026u64)
        .map(|i| Frame::Stream {
            stream_id: 0,
            offset: 1 + 2 * i,
            data: b"x",
            fin: false,
        })
        .collect();
    for packet in frames[..1025].chunks(100) {
        inject(c, now, packet);
    }
    assert!(!c.is_closed());
    inject(c, now, &frames[1025..]);
    assert_eq!(local_error(c), Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

#[test]
fn scattered_crypto_bytes_past_the_cap_close_the_connection() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.server.conn();
    let base = c.spaces[SpaceId::Data].crypto_recv.read_offset() + 1;
    let frames: Vec<Frame<'_>> = (0..=CRYPTO_MAX_CHUNKS as u64)
        .map(|i| Frame::Crypto {
            offset: base + 2 * i,
            data: b"x",
        })
        .collect();
    inject(c, now, &frames[..CRYPTO_MAX_CHUNKS]);
    assert!(!c.is_closed());
    inject(c, now, &frames[CRYPTO_MAX_CHUNKS..]);
    assert_eq!(
        local_error(c),
        Some(TransportErrorCode::CRYPTO_BUFFER_EXCEEDED)
    );
}

impl Pair {
    /// Both directions drop datagrams above `mtu`.
    fn set_path_mtu(&mut self, mtu: usize) {
        self.client.path_mtu = mtu;
        self.server.path_mtu = mtu;
    }
}

#[test]
fn jumbo_crypto_frames_stay_within_the_mtu() {
    let mut p = Pair::with_transport(TransportConfig {
        max_udp_payload_size: 20_000,
        mtu_upper_bound: 20_000,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    // A 20000-byte probe waits for a congestion window that holds it.
    client_to_server(&mut p, 500_000);
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    assert_eq!(c.max_datagram_size(), 20_000, "{:?}", c.mtud);
    // Post-handshake CRYPTO data longer than a packet; the Length varint needs 4 bytes.
    let space = &mut p.client.conn().spaces[SpaceId::Data];
    let at = space.crypto_send.len() as u64;
    space.crypto_send.resize(at as usize + 30_000, 0);
    space.crypto_to_send.insert(at..at + 30_000);
    p.to_server.clear();
    // `flush` asserts every datagram fits the MTU.
    p.client
        .flush(p.now, &mut p.to_server, &mut p.drop_to_server);
    assert!(p.to_server.iter().any(|(_, d, _)| d.len() > 19_000));
}

/// Sends `len` bytes from client to server on a new uni stream; returns how long it took.
fn client_to_server(p: &mut Pair, len: usize) -> Duration {
    use crate::frame::Dir;
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    let data = vec![0x5a; len];
    let (start, mut written, mut got) = (p.now, 0, 0);
    while got < len {
        assert!(p.now - start < Duration::from_secs(30), "stalled at {got}");
        let s = p.client.conn().streams();
        if written < len {
            written += s.write(id, &data[written..]).unwrap_or(0);
            if written == len {
                s.finish(id).unwrap();
            }
        }
        p.run(Duration::from_millis(5));
        let s = p.server.conn().streams();
        while let Ok(Some(chunk)) = s.read(id) {
            assert!(chunk.iter().all(|&b| b == 0x5a));
            got += chunk.len();
        }
    }
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
    p.now - start
}

#[test]
fn pmtu_converges_to_the_path_mtu() {
    for path in [1452, 1400, 1300, 1250] {
        let mut p = Pair::new();
        p.set_path_mtu(path);
        p.run(Duration::from_secs(5));
        assert!(p.established());
        for c in [p.client.conn(), p.server.conn()] {
            let got = c.max_datagram_size();
            assert!(
                got <= path && got + MTU_SEARCH_STEP > path,
                "path {path}: {got}"
            );
            assert_eq!(c.mtud.next, None, "path {path}: search still running");
        }
        client_to_server(&mut p, 200_000);
    }
}

#[test]
fn black_hole_falls_back_to_1200_and_probes_again() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    assert_eq!(p.client.conn().max_datagram_size(), 1452);
    p.set_path_mtu(1300);
    let took = client_to_server(&mut p, 300_000);
    assert!(took < Duration::from_secs(1), "took {took:?}");
    assert_eq!(p.client.conn().max_datagram_size(), BASE_MTU);
    // After the cooldown the search runs again and finds the smaller path.
    for _ in 0..70 {
        p.client.conn().ping();
        p.run(Duration::from_secs(1));
    }
    let got = p.client.conn().max_datagram_size();
    assert!(got <= 1300 && got + MTU_SEARCH_STEP > 1300, "{got}");
    client_to_server(&mut p, 100_000);
}

#[test]
fn random_loss_is_not_a_black_hole() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.drop_to_server = lossy(5, 10);
    p.drop_to_client = lossy(6, 10);
    client_to_server(&mut p, 1_000_000);
    assert_eq!(p.client.conn().max_datagram_size(), 1452);
}

#[test]
fn lost_mtu_probes_do_not_shrink_the_window() {
    let mut p = Pair::new();
    p.set_path_mtu(BASE_MTU);
    p.run(Duration::from_secs(5));
    assert!(p.established());
    for c in [p.client.conn(), p.server.conn()] {
        assert_eq!(c.max_datagram_size(), BASE_MTU);
        assert!(c.mtud.too_big < 1452, "probes were lost");
        assert_eq!(c.mtud.next, None);
        assert!(c.cc.window() >= 12_000, "window {}", c.cc.window());
    }
}

#[test]
fn initial_datagrams_stay_padded_to_1200() {
    use std::cell::RefCell;
    use std::rc::Rc;
    let mut p = Pair::new();
    assert_eq!(p.client.conn().max_datagram_size(), BASE_MTU);
    // First byte and length of every datagram, per direction.
    let log = Rc::new(RefCell::new((Vec::new(), Vec::new())));
    let (c, s) = (log.clone(), log.clone());
    p.drop_to_server = Box::new(move |d| {
        c.borrow_mut().0.push((d[0], d.len()));
        false
    });
    p.drop_to_client = Box::new(move |d| {
        s.borrow_mut().1.push((d[0], d.len()));
        false
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    client_to_server(&mut p, 50_000);
    let (client, server) = &*log.borrow();
    let initial = |d: &&(u8, usize)| d.0 & 0xf0 == 0xc0;
    assert!(client.iter().any(|d| initial(&d)));
    for &(_, len) in client.iter().filter(initial) {
        assert_eq!(len, MIN_INITIAL_SIZE, "client Initial datagram");
    }
    assert_eq!(server.first().map(|d| d.1), Some(MIN_INITIAL_SIZE));
    for &(first, len) in client.iter().chain(server) {
        assert!(
            first & 0x80 == 0 || len <= MIN_INITIAL_SIZE,
            "long header datagram of {len}"
        );
    }
    assert!(
        client.iter().any(|d| d.1 == 1452),
        "1-RTT data uses the larger size"
    );
}

#[test]
fn batches_are_separate_packets_of_equal_size() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    let id = c.streams().open(Dir::Uni).unwrap();
    assert_eq!(c.streams().write(id, &[9; 5000]), Ok(5000));
    let mut buf = Vec::new();
    let t = c.poll_transmit_batch(now, &mut buf, 8).unwrap();
    let seg = t.segment_size.expect("a batch");
    assert_eq!(seg, 1452);
    let segments: Vec<&[u8]> = buf.chunks(seg).collect();
    assert_eq!(segments.len(), 4, "{} bytes", t.size);
    // The short tail ends the batch unpadded.
    assert!(segments[3].len() < seg);
    let (from, server) = (p.client.addr, p.server.conn());
    for d in segments {
        let (pkt, rest) = decode_partial(d, 8).unwrap();
        assert!(matches!(pkt.header, Header::Short { .. }) && rest.is_empty());
        let before = server.spaces[SpaceId::Data].largest_received.map(|r| r.0);
        server.handle_datagram(now, from, &mut d.to_vec());
        let after = server.spaces[SpaceId::Data].largest_received.map(|r| r.0);
        assert!(after > before, "segment accepted as its own packet");
    }
    let mut got = 0;
    while let Ok(Some(chunk)) = server.streams().read(id) {
        got += chunk.len();
    }
    assert_eq!(got, 5000);
    assert!(!server.is_closed());
}

#[test]
fn pacer_spaces_bursts_and_wakes_via_poll_timeout() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    // Slow start grows the window well past one burst.
    client_to_server(&mut p, 2_000_000);
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    let (window, srtt) = (c.cc.window(), c.rtt.smoothed().as_secs_f64());
    let mtu = c.max_datagram_size() as f64;
    let rate = 1.25 * window as f64 / srtt;
    let capacity = (window as f64 * 0.002 / srtt)
        .clamp(10.0 * mtu, 256.0 * mtu)
        .max(rate * 0.001);
    assert!(
        window as f64 > 6.0 * capacity,
        "window {window} must not be the limit"
    );
    for _ in 0..2 {
        let id = c.streams().open(Dir::Uni).unwrap();
        assert_eq!(c.streams().write(id, &[1; 1 << 20]), Ok(1 << 20));
    }
    let (mut now, mut buf, mut bursts) = (p.now, Vec::new(), Vec::new());
    for _ in 0..6 {
        let mut bytes = 0;
        while let Some(t) = c.poll_transmit(now, &mut buf) {
            bytes += t.size;
        }
        bursts.push((now, bytes as f64));
        let wake = c.poll_timeout().unwrap();
        assert_eq!(Some(wake), c.pace_wake, "the pacer sets the next wakeup");
        assert!(wake > now);
        now = wake;
    }
    for &(_, b) in &bursts {
        assert!((b - capacity).abs() <= mtu, "burst {b}, bucket {capacity}");
    }
    let refilled: f64 = bursts[1..].iter().map(|b| b.1).sum();
    let measured = refilled / (bursts[5].0 - bursts[0].0).as_secs_f64();
    assert!(
        (measured / rate - 1.0).abs() < 0.05,
        "{measured} vs {rate} bytes/s"
    );
}

#[test]
fn frame_records_survive_ack_only_packets_and_idle() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let s = p.client.conn().streams();
    let id = s.open(Dir::Uni).unwrap();
    s.write(id, &[1; 50_000]).unwrap();
    s.finish(id).unwrap();
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    assert_eq!(
        c.frame_pool.len(),
        IDLE_FRAME_POOL,
        "an idle connection keeps a couple of records"
    );
    assert!(c.frame_pool.capacity() <= IDLE_FRAME_POOL);

    // The server sends data, so the client owes it ACK-only packets.
    let s = p.server.conn().streams();
    let back = s.open(Dir::Uni).unwrap();
    s.write(back, &[2; 3000]).unwrap();
    let now = p.now;
    p.server.flush(now, &mut p.to_client, &mut p.drop_to_client);
    while let Some((_, mut d, ecn)) = p.to_client.pop_front() {
        let from = p.server.addr;
        p.client
            .deliver(now, from, std::mem::take(&mut d), ecn, &mut p.to_server);
    }
    let c = p.client.conn();
    let before = c.frame_pool.len();
    let mut buf = Vec::new();
    let mut acks = 0;
    while c
        .poll_transmit(now + Duration::from_millis(30), &mut buf)
        .is_some()
    {
        acks += 1;
    }
    assert!(acks > 0, "the client sent ACKs");
    assert_eq!(
        c.frame_pool.len(),
        before,
        "ACK-only packets must not use up pooled records"
    );
}

/// The interop runner's ns-3 `drop-rate` model: `percent`% of datagrams lost, never more than `burst` in a row.
fn runner_loss(seed: u64, percent: u64, burst: u32) -> Filter {
    let mut r = TestRandom::new(seed);
    let mut run = 0;
    Box::new(move |_| {
        let drop = run < burst && r.next_u64() % 100 < percent;
        run = if drop { run + 1 } else { 0 };
        drop
    })
}

/// Runs of 2 to `max_run` lost datagrams, one starting at about one datagram in `one_in`.
fn loss_bursts(seed: u64, one_in: u64, max_run: u64) -> Filter {
    let mut r = TestRandom::new(seed);
    let mut left = 0;
    Box::new(move |_| {
        if left == 0 && r.next_u64().is_multiple_of(one_in) {
            left = 2 + r.next_u64() % (max_run - 1);
        }
        let drop = left > 0;
        left = left.saturating_sub(1);
        drop
    })
}

/// Swaps the payloads, not the arrival times, of some neighbours in flight: `run` delivers from a sorted queue.
fn reorder(q: &mut Wire, r: &mut TestRandom) {
    for i in (1..q.len()).step_by(2) {
        if r.next_u64().is_multiple_of(4) {
            q.swap(i - 1, i);
            let (a, b) = (q[i - 1].0, q[i].0);
            (q[i - 1].0, q[i].0) = (b, a);
        }
    }
}

/// Runner-style download of `len` seeded random bytes from server to client, every byte checked; returns virtual time.
fn download(
    p: &mut Pair,
    len: usize,
    mut shuffle: Option<TestRandom>,
    limit: Duration,
) -> Duration {
    use crate::frame::Dir;
    let start = p.now;
    while !p.established() {
        assert!(p.now - start < Duration::from_secs(30), "no handshake");
        p.run(Duration::from_millis(10));
    }
    let mut data = vec![0; len];
    TestRandom::new(len as u64).fill(&mut data);
    let id = p.server.conn().streams().open(Dir::Uni).unwrap();
    let (start, mut written, mut got, mut fin) = (p.now, 0, 0, false);
    while !fin {
        assert!(p.now - start < limit, "stalled at {got} of {len}");
        let s = p.server.conn().streams();
        if written < len {
            written += s.write(id, &data[written..]).unwrap_or(0);
            if written == len {
                s.finish(id).unwrap();
            }
        }
        p.run(Duration::from_millis(5));
        if let Some(r) = &mut shuffle {
            reorder(&mut p.to_server, r);
            reorder(&mut p.to_client, r);
        }
        let s = p.client.conn().streams();
        while let Ok(r) = s.read(id) {
            let Some(chunk) = r else {
                fin = true;
                break;
            };
            assert!(
                data.get(got..got + chunk.len()) == Some(&chunk[..]),
                "corrupt at {got}"
            );
            got += chunk.len();
        }
    }
    assert_eq!(got, len);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
    p.now - start
}

/// Answers every bidi request on every server connection with its own bytes once the FIN arrives.
fn serve_echo(
    server: &mut Peer,
    pending: &mut BTreeMap<(ConnectionHandle, crate::stream::StreamId), Vec<u8>>,
) {
    use crate::frame::Dir;
    for (&h, c) in &mut server.conns {
        let s = c.streams();
        while let Some(id) = s.accept(Dir::Bidi) {
            pending.insert((h, id), Vec::new());
        }
        pending.retain(|&(ph, id), buf| {
            while ph == h
                && let Ok(r) = s.read(id)
            {
                let Some(chunk) = r else {
                    assert_eq!(s.write(id, buf), Ok(buf.len()));
                    s.finish(id).unwrap();
                    return false;
                };
                buf.extend(chunk);
            }
            true
        });
    }
}

/// Runner `handshakeloss`: `n` sequential 1 KiB echoes at 30% loss; returns virtual time and retransmitted handshakes.
fn handshakeloss(seeds: (u64, u64), n: u8) -> (Duration, usize) {
    use crate::frame::Dir;
    use std::cell::Cell;
    use std::rc::Rc;
    let mut p = Pair::new();
    let lost = Rc::new(Cell::new(0));
    // Only a retransmission replaces a lost long-header datagram.
    let counted = |mut f: Filter, n: Rc<Cell<usize>>| -> Filter {
        Box::new(move |d| {
            let drop = f(d);
            n.set(n.get() + usize::from(drop && d[0] & 0x80 != 0));
            drop
        })
    };
    p.drop_to_server = counted(runner_loss(seeds.0, 30, 3), lost.clone());
    p.drop_to_client = counted(runner_loss(seeds.1, 30, 3), lost.clone());
    let tls = client_tls(ALPN);
    let mut handle = *p.client.conns.keys().next().unwrap();
    let mut pending = BTreeMap::new();
    let (start, mut retried, mut slowest) = (p.now, 0, Duration::ZERO);
    for i in 0..n {
        if i > 0 {
            let (h, c) = p
                .client
                .ep
                .connect(p.now, tls.clone(), p.server.addr, "localhost")
                .unwrap();
            p.client.conns.insert(h, c);
            handle = h;
        }
        let request: Vec<u8> = (0..1024u32).map(|j| (j % 251) as u8 ^ i).collect();
        let (began, lost_before) = (p.now, lost.get());
        let (mut id, mut response, mut fin) = (None, Vec::new(), false);
        while !fin {
            assert!(
                p.now - start < Duration::from_secs(300),
                "connection {i} stalled"
            );
            let Some(c) = p.client.conns.get_mut(&handle) else {
                panic!(
                    "seeds {seeds:?}, connection {i} after {:?}: {:?}",
                    p.now - began,
                    p.client.events.last()
                );
            };
            let s = c.streams();
            if id.is_none() {
                id = s.open(Dir::Bidi);
                if let Some(id) = id {
                    assert_eq!(s.write(id, &request), Ok(request.len()));
                    s.finish(id).unwrap();
                }
            }
            serve_echo(&mut p.server, &mut pending);
            p.run(Duration::from_millis(5));
            let Some(c) = p.client.conns.get_mut(&handle) else {
                continue;
            };
            let s = c.streams();
            while let Some(id) = id
                && let Ok(r) = s.read(id)
            {
                let Some(chunk) = r else {
                    fin = true;
                    break;
                };
                response.extend(chunk);
            }
        }
        assert!(response == request, "connection {i}: wrong response");
        let now = p.now;
        p.client.conns.get_mut(&handle).unwrap().close(now, 0, b"");
        retried += usize::from(lost.get() > lost_before);
        slowest = slowest.max(p.now - began);
    }
    let took = p.now - start;
    println!(
        "handshakeloss {seeds:?}: {n} connections in {took:?} virtual, slowest {slowest:?}; \
         {retried} handshakes retransmitted, {} long-header datagrams lost",
        lost.get()
    );
    assert!(
        !p.client.events.iter().any(|e| matches!(e,
            Event::ConnectionLost(r) if *r != ConnectionError::LocallyClosed)),
        "{:?}",
        p.client.events
    );
    (took, retried)
}

#[test]
fn handshakeloss_fifty_connections_at_30_percent() {
    let (took, retried) = handshakeloss((101, 103), 50);
    assert!(retried > 10, "the loss must hit handshakes; {retried} did");
    // The runner gives the whole case 300 s at a 30 ms RTT; handshake timers start from kInitialRtt either way.
    assert!(took < Duration::from_secs(300), "took {took:?}");
}

/// Seed pairs that lost a connection while PTO probes covered one space and carried no data.
#[test]
fn handshakeloss_more_seeds() {
    for seeds in [(1005, 1007), (1113, 1115)] {
        let (took, _) = handshakeloss(seeds, 50);
        assert!(took < Duration::from_secs(300), "{seeds:?} took {took:?}");
    }
}

/// Kinds and lengths of the packets coalesced in `d`; `None` is a short header.
fn packets(d: &[u8]) -> Vec<(Option<PacketKind>, usize)> {
    let (mut out, mut rest) = (Vec::new(), d);
    while let Ok((pkt, r)) = decode_partial(rest, 8) {
        let kind = match pkt.header {
            Header::Long { kind, .. } => Some(kind),
            _ => None,
        };
        out.push((kind, pkt.bytes.len()));
        rest = r;
    }
    out
}

/// Drops the datagrams at these positions in the stream of datagrams it sees.
fn drop_nth(positions: &'static [usize]) -> Filter {
    let mut seen = 0;
    Box::new(move |_| {
        seen += 1;
        positions.contains(&(seen - 1))
    })
}

#[test]
fn lost_finished_is_resent_when_early_data_fills_the_window() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    // After the ClientHello, lose everything the client sends until two datagrams carried its Finished.
    let (mut seen, mut finished) = (0, 0);
    p.drop_to_server = Box::new(move |d| {
        let carries_finished = packets(d)
            .iter()
            .any(|&(k, n)| k == Some(PacketKind::Handshake) && n >= 60);
        seen += 1;
        let drop = seen > 1 && finished < 2;
        finished += usize::from(drop && carries_finished);
        drop
    });
    let request = vec![7u8; 20_000];
    let mut pending = BTreeMap::new();
    let (start, mut id, mut fin) = (p.now, None, false);
    while !fin {
        assert!(
            p.now - start < Duration::from_secs(10),
            "no response after 10 s on a lossless path; the idle timeout ends it at 31 s"
        );
        let s = p.client.conn().streams();
        if id.is_none() {
            id = s.open(Dir::Bidi);
            if let Some(id) = id {
                assert_eq!(s.write(id, &request), Ok(request.len()));
                s.finish(id).unwrap();
            }
        }
        serve_echo(&mut p.server, &mut pending);
        p.run(Duration::from_millis(5));
        let Some(c) = p.client.conns.values_mut().next() else {
            continue;
        };
        while let Some(id) = id
            && let Ok(r) = c.streams().read(id)
        {
            fin |= r.is_none();
        }
    }
}

#[test]
fn lost_serverhello_probe_recovers_before_the_next_pto() {
    let mut p = Pair::new();
    // The server's first flight and the first of its two PTO probes; the client's ACK of the second.
    p.drop_to_client = drop_nth(&[0, 1]);
    p.drop_to_server = drop_nth(&[3]);
    p.run(Duration::from_secs(3));
    assert!(p.established(), "the next Initial PTO is due at 5 s");
}

/// quinn sends this when its first Finished is lost; rawayan itself always writes ACK first.
#[test]
fn ack_after_the_finished_in_one_handshake_packet_is_accepted() {
    let mut p = Pair::new();
    let mut first = true;
    p.drop_to_server = Box::new(move |_| !std::mem::take(&mut first));
    p.run(Duration::from_millis(50));
    let c = p.client.conn();
    assert!(!c.is_handshaking(), "the client has its Finished ready");
    let finished = c.spaces[SpaceId::Handshake].crypto_send.clone();
    let (now, s) = (p.now, p.server.conn());
    let mut payload = Vec::new();
    Frame::Crypto {
        offset: 0,
        data: &finished,
    }
    .encode(&mut payload);
    // The server's Handshake flight went out as packet 0.
    Frame::Ack(AckFrame::new(vec![0..=0], 0, None).unwrap()).encode(&mut payload);
    let header = PacketHeader::Long {
        kind: PacketKind::Handshake,
        dcid: s.local_cids.issued.values().next().copied().unwrap(),
        scid: s.remote_cids.active(),
    };
    s.process_payload(
        now,
        SpaceId::Handshake,
        PacketKind::Handshake,
        header,
        on_path(s),
        &payload,
    );
    assert!(s.handshake_confirmed, "the Finished was accepted");
    assert_eq!(local_error(s), None);
}

/// quic-interop-runner `transferloss`: 2 MiB at 2% loss both ways, at most 3 drops in a row.
#[test]
fn transferloss_two_mib_at_2_percent() {
    let mut p = Pair::new();
    p.drop_to_server = runner_loss(201, 2, 3);
    p.drop_to_client = runner_loss(203, 2, 3);
    // Even at the 2-datagram minimum window, 2 MiB takes about 15 s at this 20 ms RTT.
    let took = download(&mut p, 2 << 20, None, Duration::from_secs(60));
    println!("transferloss 2 MiB at 2%: {took:?} virtual");
}

#[test]
fn transferloss_four_mib_at_10_percent() {
    let mut p = Pair::new();
    p.drop_to_server = runner_loss(301, 10, 3);
    p.drop_to_client = runner_loss(303, 10, 3);
    let took = download(&mut p, 4 << 20, None, Duration::from_secs(120));
    println!("transferloss 4 MiB at 10%: {took:?} virtual");
}

/// Runs are counted in datagrams, not time. Once a sender is down to PTO probes, a run of 10 on the ACK path spans
/// ten backed-off rounds and outlasts the idle timeout for any RFC 9002 sender (10 to 11 of 40 seeds).
#[test]
fn transfer_survives_loss_bursts_and_reordering() {
    let mut p = Pair::new();
    p.drop_to_server = loss_bursts(401, 60, 6);
    p.drop_to_client = loss_bursts(403, 60, 6);
    let took = download(
        &mut p,
        2 << 20,
        Some(TestRandom::new(405)),
        Duration::from_secs(60),
    );
    println!("2 MiB with loss runs of up to 10 and reordering: {took:?} virtual");
}

/// 100 MiB at 10% loss and reordering. Run with `cargo test --release -- --ignored`.
#[test]
#[ignore = "about a minute in a debug build, under a second with --release"]
fn hundred_mib_at_10_percent_loss_and_reordering() {
    let mut p = Pair::new();
    p.drop_to_server = runner_loss(501, 10, 3);
    p.drop_to_client = runner_loss(503, 10, 3);
    let took = download(
        &mut p,
        100 << 20,
        Some(TestRandom::new(505)),
        Duration::from_secs(3600),
    );
    println!("100 MiB at 10% loss and reordering: {took:?} virtual");
}

fn with_controller(cc: Algorithm) -> Pair {
    let mut p = Pair::with_transport(TransportConfig {
        congestion_controller: cc,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    p
}

#[test]
fn lossy_transfer_stays_intact_with_each_controller() {
    use crate::frame::Dir;
    let data: Vec<u8> = (0..2_000_000u32).map(|i| (i % 251) as u8).collect();
    for cc in [Algorithm::NewReno, Algorithm::Cubic, Algorithm::Bbr] {
        let mut p = with_controller(cc.clone());
        p.drop_to_server = lossy(7, 10);
        p.drop_to_client = lossy(8, 10);
        let id = p.client.conn().streams().open(Dir::Uni).unwrap();
        let (start, mut written, mut got) = (p.now, 0, Vec::new());
        while got.len() < data.len() {
            assert!(p.now - start < Duration::from_secs(60), "{cc:?} stalled");
            let s = p.client.conn().streams();
            if written < data.len() {
                written += s.write(id, &data[written..]).unwrap_or(0);
                if written == data.len() {
                    s.finish(id).unwrap();
                }
            }
            p.run(Duration::from_millis(5));
            while let Ok(Some(chunk)) = p.server.conn().streams().read(id) {
                got.extend_from_slice(&chunk);
            }
        }
        assert!(got == data, "{cc:?}: data corrupted");
        assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
    }
}

#[test]
fn the_rate_sampler_runs_only_for_a_controller_that_reads_it() {
    for (cc, sampled) in [
        (Algorithm::NewReno, false),
        (Algorithm::Cubic, false),
        (Algorithm::Bbr, true),
    ] {
        let mut p = with_controller(cc.clone());
        upload(&mut p, 200_000);
        let delivered = p.client.conn().rate.delivered;
        assert_eq!(delivered > 0, sampled, "{cc:?}: delivered {delivered}");
    }
}

/// 20 Mbit/s each way at 20 ms RTT: a bandwidth-delay product of 50 000 bytes.
const LINK_RATE: u64 = 2_500_000;
const LINK_BDP: u64 = 50_000;

/// Uploads `len` checked bytes through the client's bottleneck; returns the time it took and
/// the mean RTT sample the client saw after the first second.
fn upload(p: &mut Pair, len: usize) -> (Duration, Duration) {
    use crate::frame::Dir;
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    let (start, mut written, mut got) = (p.now, 0, 0);
    let (mut rtt_sum, mut rtt_n) = (Duration::ZERO, 0);
    while got < len {
        assert!(p.now - start < Duration::from_secs(120), "stalled at {got}");
        let s = p.client.conn().streams();
        if written < len {
            written += s.write(id, &data[written..]).unwrap_or(0);
            if written == len {
                s.finish(id).unwrap();
            }
        }
        p.run(Duration::from_millis(5));
        let s = p.server.conn().streams();
        while let Ok(Some(chunk)) = s.read(id) {
            assert!(
                data[got..got + chunk.len()] == chunk[..],
                "corrupt at {got}"
            );
            got += chunk.len();
        }
        if p.now - start > Duration::from_secs(1) {
            rtt_sum += p.client.conn().rtt.latest();
            rtt_n += 1;
        }
    }
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
    (p.now - start, rtt_sum / rtt_n.max(1))
}

/// An upload of `len` bytes over the 20 Mbit/s link with a `queue`-byte buffer and `one_in` random loss.
fn bottleneck(cc: Algorithm, len: usize, queue: u64, one_in: Option<u64>) -> (Duration, Duration) {
    let mut p = with_controller(cc);
    p.client.link = Some(Link::new(LINK_RATE, queue));
    if let Some(n) = one_in {
        p.drop_to_server = lossy(41, n);
        p.drop_to_client = lossy(42, n);
    }
    upload(&mut p, len)
}

/// The link alone needs 1.6 s for 4 MB. Measured: BBR 1.8, 2.0 and 3.8 s, CUBIC 5.4, 8.6 and 14.1 s.
#[test]
fn bbr_is_faster_than_cubic_through_random_loss() {
    for one_in in [100, 33, 20] {
        let (bbr, _) = bottleneck(Algorithm::Bbr, 4_000_000, LINK_BDP, Some(one_in));
        let (cubic, _) = bottleneck(Algorithm::Cubic, 4_000_000, LINK_BDP, Some(one_in));
        println!("1 in {one_in} lost: BBR {bbr:?}, CUBIC {cubic:?}");
        assert!(
            bbr * 2 < cubic,
            "1 in {one_in}: BBR {bbr:?}, CUBIC {cubic:?}"
        );
    }
    let (bbr, _) = bottleneck(Algorithm::Bbr, 4_000_000, LINK_BDP, Some(100));
    assert!(bbr < Duration::from_millis(2000), "1% loss: BBR {bbr:?}");
}

/// A buffer of four BDPs: CUBIC fills it until a drop, BBR paces near the bottleneck rate.
/// Measured: 24 ms mean RTT for BBR, 80 ms for CUBIC, at the same throughput.
#[test]
fn bbr_keeps_the_bottleneck_queue_short() {
    let (bbr_took, bbr) = bottleneck(Algorithm::Bbr, 8_000_000, 4 * LINK_BDP, None);
    let (cubic_took, cubic) = bottleneck(Algorithm::Cubic, 8_000_000, 4 * LINK_BDP, None);
    println!("BBR {bbr_took:?} mean RTT {bbr:?}, CUBIC {cubic_took:?} mean RTT {cubic:?}");
    assert!(bbr * 2 < cubic, "BBR {bbr:?}, CUBIC {cubic:?}");
    assert!(bbr < Duration::from_millis(30), "BBR mean RTT {bbr:?}");
    assert!(
        bbr_took.as_secs_f64() < cubic_took.as_secs_f64() * 1.05,
        "BBR {bbr_took:?}, CUBIC {cubic_took:?}"
    );
}

/// Startup, Drain and ProbeBW over a real bottleneck, and ProbeRTT once min_rtt is 10 s old.
#[test]
fn bbr_moves_through_its_states_on_a_bottleneck() {
    use crate::frame::Dir;
    let mut p = with_controller(Algorithm::Bbr);
    p.client.link = Some(Link::new(LINK_RATE, 4 * LINK_BDP));
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    let chunk = vec![1; 64 << 10];
    let mut seen = Vec::new();
    let end = p.now + Duration::from_secs(14);
    while p.now < end {
        let s = p.client.conn().streams();
        while s.write(id, &chunk) == Ok(chunk.len()) {}
        p.run(Duration::from_millis(5));
        while let Ok(Some(_)) = p.server.conn().streams().read(id) {}
        let state = p.client.conn().cc.state_name().unwrap();
        if seen.last() != Some(&state) {
            seen.push(state);
        }
    }
    let has = |run: &[&str]| seen.windows(run.len()).any(|w| w == run);
    // A first ProbeBW_DOWN that drains at once ends within one 5 ms step.
    assert!(
        seen.starts_with(&["Startup".into(), "Drain".into()]),
        "{seen:?}"
    );
    assert!(
        has(&[
            "ProbeBwCruise",
            "ProbeBwRefill",
            "ProbeBwUp",
            "ProbeBwDown",
            "ProbeBwCruise"
        ]),
        "{seen:?}"
    );
    assert!(has(&["ProbeRtt", "ProbeBwCruise"]), "{seen:?}");
    assert_eq!(
        seen.iter().filter(|s| *s == "ProbeRtt").count(),
        1,
        "{seen:?}"
    );
}

/// The controller hears of every lost packet, with the flight it left in, before the loss event sums them up.
#[test]
fn each_lost_packet_reaches_the_controller() {
    let mut p = with_controller(Algorithm::Bbr);
    let log = spy_on(p.client.conn());
    p.drop_to_server = lossy(9, 20);
    client_to_server(&mut p, 500_000);
    let log = log.lock().unwrap();
    assert!(log.losses > 0 && log.lost_bytes > 0);
    assert_eq!(log.packet_lost_bytes, log.lost_bytes);
    assert_eq!(log.bad_snapshots, 0);
}

/// Lost MTU probes say nothing about congestion, so neither the sampler nor the controller hears of them.
#[test]
fn lost_mtu_probes_stay_out_of_the_delivery_rate() {
    let mut p = Pair::with_transport(TransportConfig {
        congestion_controller: Algorithm::Bbr,
        ..TransportConfig::default()
    });
    p.set_path_mtu(BASE_MTU);
    let log = spy_on(p.client.conn());
    p.run(Duration::from_secs(5));
    assert!(p.established());
    client_to_server(&mut p, 200_000);
    let c = p.client.conn();
    assert!(c.mtud.too_big < 1452, "probes were lost");
    assert_eq!(c.rate.lost, 0);
    let l = log.lock().unwrap();
    assert!(l.nonzero_samples > 0);
    assert_eq!(l.packet_lost_bytes, 0);
}

/// Each path keeps its own sampler: a move saves it with the path, and a return brings it back.
#[test]
fn bbr_sampler_moves_with_its_path() {
    let mut p = with_controller(Algorithm::Bbr);
    let limit = Duration::from_secs(30);
    download(&mut p, 300_000, None, limit);
    // The last ACKs reach the server.
    p.run(LATENCY * 4);
    let home = p.client.addr;
    let on_home = p.server.conn().rate.delivered;
    assert!(on_home >= 300_000, "{on_home}");
    // Away and back within a round trip, before the server validates the new address.
    let move_to = |p: &mut Pair, to: SocketAddr| {
        p.rebind_client(&to.to_string());
        p.client.conn().ping();
        let end = p.now + LATENCY * 3;
        while p.server.conn().remote_address() != to {
            assert!(p.now < end, "the server never moved to {to}");
            p.run(Duration::from_millis(1));
        }
    };
    move_to(&mut p, "198.51.100.7:5000".parse().unwrap());
    let s = p.server.conn();
    assert_eq!(s.rate.delivered, 0, "a new path counts from zero");
    let saved = s.paths.iter().find(|p| p.saved).unwrap();
    let saved = saved.state.as_ref().unwrap();
    assert_eq!(saved.rate.delivered, on_home);
    move_to(&mut p, home);
    let s = p.server.conn();
    assert_eq!(s.rate.delivered, on_home);
    let log = spy_on(s);
    download(&mut p, 300_000, None, limit);
    p.run(LATENCY * 4);
    assert!(p.server.conn().rate.delivered >= on_home + 300_000);
    let l = log.lock().unwrap();
    assert!(
        l.nonzero_samples > l.samples / 2,
        "{} of {} samples non-zero",
        l.nonzero_samples,
        l.samples
    );
}

/// CE marks while BBR probes up bound its long-term inflight and end the probe, as a loss would.
#[test]
fn bbr_ce_marks_while_probing_up_go_down() {
    use crate::frame::Dir;
    let mut p = with_controller(Algorithm::Bbr);
    // A queue this deep never drops, so only CE can set the bound.
    p.client.link = Some(Link::new(LINK_RATE, 100 * LINK_BDP));
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    let state = |p: &mut Pair| p.client.conn().cc.state_name().unwrap();
    let end = p.now + Duration::from_secs(10);
    while state(&mut p) != "ProbeBwUp" {
        assert!(p.now < end, "never probed up");
        pump_bulk(&mut p, id, Duration::from_millis(1));
    }
    assert_eq!(p.client.conn().ecn_state(), EcnState::Capable);
    assert_eq!(p.client.conn().cc.inflight_longterm(), None);
    p.client.ecn_out = Box::new(|e| e.map(|_| EcnCodepoint::Ce));
    let mut now_in = state(&mut p);
    while now_in == "ProbeBwUp" {
        assert!(p.now < end, "never left UP");
        pump_bulk(&mut p, id, Duration::from_millis(1));
        now_in = state(&mut p);
    }
    assert_eq!(now_in, "ProbeBwDown");
    assert!(p.client.conn().cc.inflight_longterm().is_some());
}

#[test]
fn cubic_window_does_not_grow_on_request_response_traffic() {
    use crate::frame::Dir;
    let mut p = with_controller(Algorithm::Cubic);
    let before = p.client.conn().cc.window();
    for _ in 0..50 {
        let s = p.client.conn().streams();
        let id = s.open(Dir::Uni).unwrap();
        s.write(id, &[3; 1000]).unwrap();
        s.finish(id).unwrap();
        p.run(Duration::from_millis(100));
    }
    assert_eq!(p.client.conn().cc.window(), before);
}

/// Sends `n` 1-RTT datagrams from `c` at `now` that never arrive; returns their packet numbers.
fn send_lost(c: &mut Connection, now: Instant, n: usize) -> Range<u64> {
    use crate::frame::Dir;
    let id = c.streams().open(Dir::Uni).unwrap();
    c.streams().write(id, &vec![7; n * 1400]).unwrap();
    let first = c.spaces[SpaceId::Data].next_pn;
    let mut buf = Vec::new();
    for _ in 0..n {
        assert!(c.poll_transmit(now, &mut buf).is_some());
    }
    first..c.spaces[SpaceId::Data].next_pn
}

fn ack_only(c: &mut Connection, now: Instant, pns: &[u64]) {
    let ranges = pns.iter().rev().map(|&pn| pn..=pn).collect();
    inject(
        c,
        now,
        &[Frame::Ack(AckFrame::new(ranges, 0, None).unwrap())],
    );
}

#[test]
fn persistent_congestion_needs_an_unbroken_span_of_losses() {
    let ms = Duration::from_millis;
    for cc in [Algorithm::NewReno, Algorithm::Cubic] {
        for case in [
            "blackout",
            "acked inside",
            "cross ack early",
            "cross ack late",
        ] {
            let mut p = with_controller(cc.clone());
            let t = p.now;
            let c = p.client.conn();
            c.rtt.update(ms(1), Duration::ZERO);
            send_lost(c, t, 2);
            if case == "acked inside" {
                let middle = send_lost(c, t + ms(900), 1);
                let last = send_lost(c, t + ms(1800), 5);
                ack_only(c, t + ms(1820), &[middle.start, last.end - 1]);
            } else {
                if case == "cross ack early" {
                    c.spaces[SpaceId::Data].on_cross_ack(t + ms(900));
                }
                let last = send_lost(c, t + ms(1800), 5);
                if case == "cross ack late" {
                    c.spaces[SpaceId::Data].on_cross_ack(t + ms(900));
                }
                ack_only(c, t + ms(1820), &[last.end - 1]);
            }
            // The losses span 1.8 s; the persistent congestion duration is about 150 ms.
            let min = 2 * c.max_datagram_size() as u64;
            assert_eq!(
                c.cc.window() == min,
                case == "blackout",
                "{cc:?}, {case}: window {}",
                c.cc.window()
            );
            assert_eq!(
                c.rtt.min() == c.rtt.latest(),
                case == "blackout",
                "{cc:?}, {case}: min RTT {:?}",
                c.rtt.min()
            );
        }
    }
}

#[test]
fn acks_mark_packets_in_flight_in_other_spaces() {
    let mut p = with_controller(Algorithm::Cubic);
    let now = p.now;
    let c = p.client.conn();
    let data = send_lost(c, now, 1);
    // A Handshake packet sent after it, as if the handshake were still running.
    let packet = SentPacket {
        time: now + Duration::from_millis(5),
        size: 1200,
        ack_eliciting: true,
        in_flight: true,
        zero_rtt: false,
        mtu_probe: false,
        path_challenge: false,
        path_gen: 0,
        ecn: false,
        rate: None,
        cross_acked: false,
        crypto: Vec::new(),
        handshake_done: false,
        new_token: false,
        new_cids: Vec::new(),
        retire_cids: Vec::new(),
        candidates: 0,
        streams: SentFrames::default(),
    };
    c.spaces[SpaceId::Handshake].sent.push(0, packet);
    ack_only(c, now + Duration::from_millis(20), &[data.start]);
    let hs = &c.spaces[SpaceId::Handshake];
    assert!(hs.sent.iter().next().unwrap().cross_acked);
    assert!(!hs.cross_acked_next);
}

/// Whether `d` holds a Handshake packet large enough to carry the client's Finished.
fn carries_finished(d: &[u8]) -> bool {
    packets(d)
        .iter()
        .any(|&(k, n)| k == Some(PacketKind::Handshake) && n >= 60)
}

#[test]
fn lost_finished_behind_a_full_window_goes_out_as_a_probe() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    let mut first = true;
    p.drop_to_server = Box::new(move |_| !std::mem::take(&mut first));
    p.run(Duration::from_millis(50));
    let c = p.client.conn();
    assert!(!c.is_handshaking());
    let id = c.streams().open(Dir::Uni).unwrap();
    c.streams().write(id, &[5; 100_000]).unwrap();
    p.run(Duration::from_millis(5));
    // An ACK of a later Handshake packet declares the Finished lost; nothing of the space stays in flight.
    let (now, c) = (p.now, p.client.conn());
    let hs = &mut c.spaces[SpaceId::Handshake];
    hs.largest_acked = hs.sent.0.back().map(|(pn, _)| *pn);
    c.detect_lost(now + Duration::from_secs(1), SpaceId::Handshake);
    c.set_loss_timer(now);
    assert_eq!(c.spaces[SpaceId::Handshake].ack_eliciting_in_flight, 0);
    assert!(
        c.cc.available() < 1200,
        "unacknowledgeable 1-RTT data fills the window"
    );
    p.drop_to_server = Box::new(|_| false);
    p.run(Duration::from_secs(3));
    assert!(p.established());
}

#[test]
fn a_server_probe_carries_initial_and_handshake_data_together() {
    let mut p = Pair::new();
    // The first flight is lost, and so is every client datagram without a Handshake packet.
    p.drop_to_client = drop_nth(&[0]);
    let mut first = true;
    p.drop_to_server = Box::new(move |d| {
        let only_initial = packets(d)
            .iter()
            .all(|&(k, _)| k == Some(PacketKind::Initial));
        only_initial && !std::mem::take(&mut first)
    });
    p.run(Duration::from_millis(1500));
    assert!(p.established(), "one PTO round recovers both spaces");
}

#[test]
fn server_probes_resend_handshake_done() {
    let mut p = Pair::new();
    // Lost: the server's first two 1-RTT datagrams (MTU probe, HANDSHAKE_DONE), and the client's after its Finished.
    let (mut one_rtt, mut finished) = (0, false);
    p.drop_to_client = Box::new(move |d| {
        one_rtt += usize::from(packets(d).iter().any(|&(k, _)| k.is_none()));
        (1..=2).contains(&one_rtt)
    });
    p.drop_to_server = Box::new(move |d| {
        let drop = finished;
        finished |= carries_finished(d);
        drop
    });
    p.run(Duration::from_secs(3));
    assert!(
        p.client.conn().handshake_confirmed,
        "a probe carried HANDSHAKE_DONE"
    );
}

#[test]
fn probes_resend_stream_data_when_nothing_new_waits() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    // The response is lost and no ACK gets back, so only probes can deliver it.
    p.drop_to_server = Box::new(|_| true);
    p.drop_to_client = drop_nth(&[0, 1, 2]);
    let s = p.server.conn().streams();
    let id = s.open(Dir::Uni).unwrap();
    assert_eq!(s.write(id, &[6; 3000]), Ok(3000));
    s.finish(id).unwrap();
    p.run(Duration::from_secs(2));
    let (mut got, mut fin) = (0, false);
    while let Ok(r) = p.client.conn().streams().read(id) {
        match r {
            Some(chunk) => got += chunk.len(),
            None => fin = true,
        }
    }
    assert!(got == 3000 && fin, "got {got} bytes, fin {fin}");
}

/// What a [`Spy`] saw its controller do.
#[derive(Default)]
struct CcLog {
    /// Calls to `on_congestion_event`.
    events: usize,
    /// When a congestion event shrank the window.
    cuts: Vec<Instant>,
    losses: usize,
    /// Bytes `on_lost` reported, and the sizes `on_packet_lost` reported.
    lost_bytes: u64,
    packet_lost_bytes: u64,
    /// Lost packets whose snapshot does not cover the packet itself.
    bad_snapshots: usize,
    /// Rate samples, and those with a non-zero delivery rate.
    samples: usize,
    nonzero_samples: usize,
}

/// Wraps a connection's controller and logs congestion signals.
struct Spy {
    inner: Box<dyn Controller>,
    log: Arc<std::sync::Mutex<CcLog>>,
}

impl Controller for Spy {
    fn on_sent(&mut self, bytes: u64) {
        self.inner.on_sent(bytes);
    }

    fn on_acked(
        &mut self,
        bytes: u64,
        sent: Instant,
        now: Instant,
        rtt: &RttEstimator,
        app_limited: bool,
    ) {
        self.inner.on_acked(bytes, sent, now, rtt, app_limited);
    }

    fn on_lost(&mut self, bytes: u64, largest_lost_sent: Instant, now: Instant, persistent: bool) {
        let mut log = self.log.lock().unwrap();
        log.losses += 1;
        log.lost_bytes += bytes;
        drop(log);
        self.inner
            .on_lost(bytes, largest_lost_sent, now, persistent);
    }

    fn on_congestion_event(&mut self, sent: Instant, now: Instant) {
        let before = self.inner.window();
        self.inner.on_congestion_event(sent, now);
        let mut log = self.log.lock().unwrap();
        log.events += 1;
        if self.inner.window() < before {
            log.cuts.push(now);
        }
    }

    fn on_discarded(&mut self, bytes: u64) {
        self.inner.on_discarded(bytes);
    }

    fn set_max_datagram(&mut self, max_datagram: u64) {
        self.inner.set_max_datagram(max_datagram);
    }

    fn window(&self) -> u64 {
        self.inner.window()
    }

    fn bytes_in_flight(&self) -> u64 {
        self.inner.bytes_in_flight()
    }

    fn on_rate_sample(&mut self, sample: &crate::cc::RateSample, now: Instant) {
        let mut log = self.log.lock().unwrap();
        log.samples += 1;
        log.nonzero_samples += usize::from(sample.delivery_rate > 0);
        drop(log);
        self.inner.on_rate_sample(sample, now);
    }

    fn on_packet_lost(&mut self, packet: &crate::cc::LostPacket, now: Instant) {
        let mut log = self.log.lock().unwrap();
        log.packet_lost_bytes += packet.size;
        log.bad_snapshots +=
            usize::from(packet.tx_in_flight < packet.size || packet.lost < packet.size);
        drop(log);
        self.inner.on_packet_lost(packet, now);
    }

    fn pacing_rate(&self) -> Option<u64> {
        self.inner.pacing_rate()
    }
}

fn spy_on(c: &mut Connection) -> Arc<std::sync::Mutex<CcLog>> {
    let log = Arc::default();
    let inner = std::mem::replace(&mut c.cc, Algorithm::NewReno.build(1200));
    c.cc = Box::new(Spy {
        inner,
        log: Arc::clone(&log),
    });
    log
}

/// Keeps stream `id` from client to server full for about `dur` of virtual time.
fn pump_bulk(p: &mut Pair, id: StreamId, dur: Duration) {
    let end = p.now + dur;
    let chunk = [0x5a; 16 << 10];
    while p.now < end {
        let s = p.client.conn().streams();
        while s.write(id, &chunk) == Ok(chunk.len()) {}
        p.run(Duration::from_millis(2));
        let s = p.server.conn().streams();
        while let Ok(Some(_)) = s.read(id) {}
    }
}

fn next_transmit_ecn(c: &mut Connection, now: Instant) -> Option<EcnCodepoint> {
    c.ping();
    c.poll_transmit(now, &mut Vec::new()).expect("a PING").ecn
}

#[test]
fn ecn_validates_on_a_clean_path() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    let now = p.now;
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    assert!(
        p.to_server
            .iter()
            .all(|(.., e)| *e == Some(EcnCodepoint::Ect0)),
        "testing marks the first flight"
    );
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    pump_bulk(&mut p, id, Duration::from_millis(100));
    // Unread data stops the flow, so a PING finds room in the window.
    p.run(Duration::from_secs(1));
    let now = p.now;
    for c in [p.client.conn(), p.server.conn()] {
        assert_eq!(c.ecn_state(), EcnState::Capable);
        assert_eq!(next_transmit_ecn(c, now), Some(EcnCodepoint::Ect0));
    }
    let got = p.server.conn().ecn_received();
    assert!(got.ect0 > 100 && got.ect1 == 0 && got.ce == 0, "{got:?}");
    let acked = p.client.conn().spaces[SpaceId::Data].ecn_acked;
    assert!(acked.ect0 > 100 && acked.ect0 <= got.ect0, "{acked:?}");
}

#[test]
fn bleached_marks_fail_validation_and_stop_marking() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.client.ecn_out = Box::new(|_| None);
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let now = p.now;
    let c = p.client.conn();
    assert_eq!(c.ecn_state(), EcnState::Failed(EcnFailure::MissingCounts));
    assert_eq!(next_transmit_ecn(c, now), None);
    let s = p.server.conn();
    assert_eq!(s.ecn_received(), EcnCounts::default());
    assert_eq!(
        s.ecn_state(),
        EcnState::Capable,
        "the other direction is clean"
    );
    // A broken router marks CE on unmarked datagrams: the server reports it, the client ignores it.
    let log = spy_on(p.client.conn());
    p.client.ecn_out = Box::new(|_| Some(EcnCodepoint::Ce));
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    pump_bulk(&mut p, id, Duration::from_millis(200));
    assert!(p.server.conn().ecn_received().ce > 10);
    assert_eq!(log.lock().unwrap().events, 0);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn remarking_to_ect1_fails_validation() {
    let mut p = Pair::new();
    p.client.ecn_out = Box::new(|e| e.map(|_| EcnCodepoint::Ect1));
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let now = p.now;
    let c = p.client.conn();
    assert_eq!(c.ecn_state(), EcnState::Failed(EcnFailure::Ect1));
    assert_eq!(next_transmit_ecn(c, now), None);
    assert_eq!(p.server.conn().ecn_state(), EcnState::Capable);
}

#[test]
fn a_path_that_drops_marked_datagrams_still_connects() {
    let mut p = Pair::new();
    // The client's first datagram is its only marked one when a PTO ends testing; lose it, as such a path would.
    p.drop_to_server = drop_nth(&[0]);
    let passed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&passed);
    p.client.ecn_out = Box::new(move |e| {
        seen.lock().unwrap().push(e);
        e
    });
    p.run(Duration::from_secs(3));
    assert!(p.established());
    assert_eq!(p.client.conn().ecn_state(), EcnState::Unknown);
    let passed = passed.lock().unwrap();
    assert!(
        !passed.is_empty() && passed.iter().all(Option::is_none),
        "every client datagram that got through was unmarked: {passed:?}"
    );
    assert_eq!(p.server.conn().ecn_state(), EcnState::Capable);
}

#[test]
fn ce_marks_cut_the_window_once_per_round_trip() {
    use crate::frame::Dir;
    let rtt = 2 * LATENCY;
    for cc in [Algorithm::NewReno, Algorithm::Cubic] {
        let mut p = with_controller(cc.clone());
        let log = spy_on(p.client.conn());
        let id = p.client.conn().streams().open(Dir::Uni).unwrap();
        pump_bulk(&mut p, id, Duration::from_millis(100));
        assert_eq!(p.client.conn().ecn_state(), EcnState::Capable);
        assert_eq!(log.lock().unwrap().events, 0, "{cc:?}");

        // A router marks everything for a quarter of a round trip: one flight, one cut.
        p.client.ecn_out = Box::new(|e| e.map(|_| EcnCodepoint::Ce));
        pump_bulk(&mut p, id, rtt / 4);
        p.client.ecn_out = Box::new(|e| e);
        pump_bulk(&mut p, id, rtt * 5);
        {
            let l = log.lock().unwrap();
            assert_eq!(l.cuts.len(), 1, "{cc:?}: cuts at {:?}", l.cuts);
            assert!(
                l.events > 1,
                "{cc:?}: several ACKs reported CE, got {}",
                l.events
            );
        }

        // Everything marked for four round trips: a cut each round trip, never two within one.
        p.client.ecn_out = Box::new(|e| e.map(|_| EcnCodepoint::Ce));
        pump_bulk(&mut p, id, rtt * 4);
        let l = log.lock().unwrap();
        assert!(
            (3..=4).contains(&(l.cuts.len() - 1)),
            "{cc:?}: cuts at {:?}",
            l.cuts
        );
        assert!(
            l.cuts.windows(2).all(|w| w[1] - w[0] >= rtt),
            "{cc:?}: cuts at {:?}",
            l.cuts
        );
        assert_eq!(l.losses, 0, "{cc:?}: CE alone, no loss");
        assert!(p.client.lost_reason().is_none());
    }
}

fn packets_received(space: &PacketSpace) -> u64 {
    space.received.iter().map(|r| r.end - r.start).sum()
}

#[test]
fn ack_frames_carry_ecn_counts_per_space() {
    let mut p = Pair::new();
    let mut first = true;
    p.client.ecn_out = Box::new(move |e| {
        if std::mem::take(&mut first) {
            Some(EcnCodepoint::Ce)
        } else {
            e
        }
    });
    let now = p.now;
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    let caddr = p.client.addr;
    let first_flight: Vec<_> = p.to_server.drain(..).collect();
    for (_, d, ecn) in first_flight.clone() {
        p.server.deliver(now, caddr, d, ecn, &mut p.to_client);
    }
    // Duplicates and packets that fail decryption leave the counts alone.
    for (_, mut d, _) in first_flight {
        p.server.deliver(
            now,
            caddr,
            d.clone(),
            Some(EcnCodepoint::Ce),
            &mut p.to_client,
        );
        *d.last_mut().unwrap() ^= 1;
        p.server
            .deliver(now, caddr, d, Some(EcnCodepoint::Ce), &mut p.to_client);
    }
    let s = p.server.conn();
    let initial = &mut s.spaces[SpaceId::Initial];
    let ce = EcnCounts {
        ect0: packets_received(initial) - 1,
        ect1: 0,
        ce: 1,
    };
    assert_eq!(initial.ecn_received, ce);
    assert_eq!(build_ack(initial, now, 3).unwrap().ecn, Some(ce));

    // The server's Initial ACK carried CE 1, the client validated it and cut its window.
    p.server.flush(now, &mut p.to_client, &mut p.drop_to_client);
    let (later, saddr) = (now + LATENCY, p.server.addr);
    let window = p.client.conn().cc.window();
    while let Some((_, d, ecn)) = p.to_client.pop_front() {
        p.client.deliver(later, saddr, d, ecn, &mut p.to_server);
    }
    p.now = later;
    let c = p.client.conn();
    assert_eq!(c.spaces[SpaceId::Initial].ecn_acked, ce);
    assert_eq!(c.ecn_state(), EcnState::Capable);
    assert!(c.cc.window() < window);
    for id in [SpaceId::Initial, SpaceId::Handshake] {
        let space = &mut c.spaces[id];
        let all = EcnCounts {
            ect0: packets_received(space),
            ..EcnCounts::default()
        };
        assert!(all.ect0 > 0, "{id:?}");
        assert_eq!(space.ecn_received, all, "{id:?}");
        assert_eq!(build_ack(space, later, 3).unwrap().ecn, Some(all), "{id:?}");
    }

    p.run(Duration::from_secs(1));
    assert!(p.established());
    p.client.conn().ping();
    p.run(Duration::from_millis(100));
    let data = &mut p.server.conn().spaces[SpaceId::Data];
    let all = EcnCounts {
        ect0: packets_received(data),
        ..EcnCounts::default()
    };
    assert_eq!(data.ecn_received, all);
    assert_eq!(build_ack(data, p.now, 3).unwrap().ecn, Some(all));
    // Without marks an ACK keeps type 0x02.
    let mut plain = PacketSpace::new();
    plain.received.insert_one(0);
    assert_eq!(build_ack(&mut plain, p.now, 3).unwrap().ecn, None);
}

#[test]
fn bogus_peer_ecn_counts_fail_validation_without_panicking() {
    let ms = Duration::from_millis;
    for case in [
        "decreasing",
        "huge ect0",
        "huge ce",
        "missing",
        "too few",
        "ect1",
    ] {
        let mut p = Pair::new();
        p.run(Duration::from_secs(1));
        let now = p.now;
        let c = p.client.conn();
        assert_eq!(c.ecn_state(), EcnState::Capable, "{case}");
        let base = c.spaces[SpaceId::Data].ecn_acked;
        assert!(base.ect0 > 0, "{case}");
        // The first two get a bogus ACK, the third a sound one.
        let sent = send_lost(c, now, 3);
        let n = 2;
        let (counts, want) = match case {
            "decreasing" => (
                Some(EcnCounts {
                    ect0: base.ect0 - 1,
                    ce: base.ce + n,
                    ..base
                }),
                EcnFailure::Decreased,
            ),
            "huge ect0" => (
                Some(EcnCounts {
                    ect0: VARINT_MAX,
                    ..base
                }),
                EcnFailure::TooManyMarks,
            ),
            "huge ce" => (
                Some(EcnCounts {
                    ce: VARINT_MAX,
                    ..base
                }),
                EcnFailure::TooManyMarks,
            ),
            "missing" => (None, EcnFailure::MissingCounts),
            "too few" => (
                Some(EcnCounts {
                    ect0: base.ect0 + n - 1,
                    ..base
                }),
                EcnFailure::TooFewMarks,
            ),
            _ => (
                Some(EcnCounts {
                    ect0: base.ect0 + n,
                    ect1: 1,
                    ..base
                }),
                EcnFailure::Ect1,
            ),
        };
        let window = c.cc.window();
        let ack = AckFrame::new(vec![sent.start..=sent.start + 1], 0, counts).unwrap();
        inject(c, now + ms(20), &[Frame::Ack(ack)]);
        assert_eq!(c.ecn_state(), EcnState::Failed(want), "{case}");
        assert!(c.cc.window() >= window, "{case}: no congestion response");
        // Counts that add up, a CE mark among them, no longer matter.
        let sound = EcnCounts {
            ect0: base.ect0 + n,
            ect1: 0,
            ce: base.ce + 1,
        };
        let ack = AckFrame::new(vec![sent.end - 1..=sent.end - 1], 0, Some(sound)).unwrap();
        let window = c.cc.window();
        inject(c, now + ms(21), &[Frame::Ack(ack)]);
        assert_eq!(c.ecn_state(), EcnState::Failed(want), "{case}");
        assert!(c.cc.window() >= window, "{case}: no congestion response");
        assert_eq!(next_transmit_ecn(c, now + ms(21)), None, "{case}");
        assert_eq!(local_error(c), None, "{case}");
    }
}

#[test]
fn reordered_acks_never_fail_ecn_validation() {
    let ms = Duration::from_millis;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    let base = c.spaces[SpaceId::Data].ecn_acked;
    let sent = send_lost(c, now, 3);
    let ack = |pn: u64, ecn| Frame::Ack(AckFrame::new(vec![pn..=pn], 0, ecn).unwrap());
    let newest = EcnCounts {
        ect0: base.ect0 + 3,
        ..base
    };
    inject(c, now + ms(20), &[ack(sent.end - 1, Some(newest))]);
    assert_eq!(c.ecn_state(), EcnState::Capable);
    // Older ACKs arrive late: one with the counts of its time, one from before the peer had any.
    inject(c, now + ms(21), &[ack(sent.start, Some(base))]);
    inject(c, now + ms(21), &[ack(sent.start + 1, None)]);
    assert_eq!(c.ecn_state(), EcnState::Capable);
    assert_eq!(c.spaces[SpaceId::Data].ecn_acked, newest);
}

/// RFC 9002 A.7: an ACK's CE cut comes before its own growth, so it starts from the window before that ACK.
#[test]
fn ce_cut_uses_window_before_this_acks_growth() {
    use crate::frame::Dir;
    for cc in [Algorithm::NewReno, Algorithm::Cubic] {
        let mut p = with_controller(cc.clone());
        let now = p.now;
        let c = p.client.conn();
        let base = c.spaces[SpaceId::Data].ecn_acked;
        let id = c.streams().open(Dir::Uni).unwrap();
        c.streams().write(id, &vec![7; 200_000]).unwrap();
        let first = c.spaces[SpaceId::Data].next_pn;
        while c.poll_transmit(now, &mut Vec::new()).is_some() {}
        let last = c.spaces[SpaceId::Data].next_pn - 1;
        assert!(!c.app_limited);
        let w = c.cc.window();
        let counts = EcnCounts {
            ect0: base.ect0 + (last - first),
            ect1: 0,
            ce: base.ce + 1,
        };
        let ack = AckFrame::new(vec![first..=last], 0, Some(counts)).unwrap();
        inject(c, now + Duration::from_millis(20), &[Frame::Ack(ack)]);
        let beta = if cc == Algorithm::NewReno { 0.5 } else { 0.7 };
        assert!(
            c.cc.window() <= (w as f64 * beta) as u64,
            "{cc:?}: window {w} -> {} after a CE mark",
            c.cc.window()
        );
    }
}

/// RFC 9002 B.7: a CE increase counts even in an ACK that does not raise the largest acknowledged.
#[test]
fn ce_in_gap_filling_ack_cuts() {
    let ms = Duration::from_millis;
    let mut p = with_controller(Algorithm::NewReno);
    let now = p.now;
    let c = p.client.conn();
    let base = c.spaces[SpaceId::Data].ecn_acked;
    // Two packets above the gap stay below the packet threshold, so the gap is still in flight when it is filled.
    let pn = send_lost(c, now, 3).start;
    let ect = EcnCounts {
        ect0: base.ect0 + 2,
        ..base
    };
    inject(
        c,
        now + ms(20),
        &[Frame::Ack(
            AckFrame::new(vec![pn + 1..=pn + 2], 0, Some(ect)).unwrap(),
        )],
    );
    let w = c.cc.window();
    let ce = EcnCounts {
        ce: base.ce + 1,
        ..ect
    };
    inject(
        c,
        now + ms(21),
        &[Frame::Ack(
            AckFrame::new(vec![pn..=pn + 2], 0, Some(ce)).unwrap(),
        )],
    );
    assert!(c.cc.window() < w, "CE reported, window stays {w}");
}

/// RFC 9002 §7.8: NewReno does not grow while application-limited.
#[test]
fn newreno_does_not_grow_while_app_limited() {
    let now = Instant::now();
    let mut cc = crate::cc::NewReno::new(1200);
    cc.on_sent(1200);
    cc.on_acked(1200, now, now, &RttEstimator::default(), true);
    assert_eq!(cc.window(), 12000);
}

impl Pair {
    /// The client's NAT or network now sends its datagrams from `addr`; the client itself never notices.
    fn rebind_client(&mut self, addr: &str) {
        let addr = addr.parse().unwrap();
        self.client.addr = addr;
        self.server.peer_addr = addr;
    }
}

/// Server bytes to an unvalidated address stay within three times what came from it (RFC 9000 §8).
fn assert_amplification_limit(c: &Connection) {
    if !c.address_validated {
        assert!(
            c.bytes_sent <= 3 * c.bytes_received,
            "sent {} for {} received",
            c.bytes_sent,
            c.bytes_received
        );
    }
}

#[test]
fn nat_rebinding_keeps_the_path_state() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    client_to_server(&mut p, 200_000);
    let rtt = p.server.conn().rtt();
    p.rebind_client("192.0.2.1:6000");
    client_to_server(&mut p, 500_000);
    let s = p.server.conn();
    assert_eq!(s.remote_address(), p.client.addr);
    assert!(s.address_validated && s.challenge.is_none() && s.paths.is_empty());
    assert_eq!(
        s.path_gen, 0,
        "a port-only change keeps congestion and RTT state"
    );
    assert!(s.rtt() <= rtt * 2, "{:?} after {rtt:?}", s.rtt());
    assert_eq!(
        s.remote_cids.active_seq, 0,
        "the peer kept its CID, so we may keep ours (RFC 9000 §9.5)"
    );
}

#[test]
fn client_migration_moves_both_ends_to_new_connection_ids() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    client_to_server(&mut p, 200_000);
    let old_dcid = p.client.conn().remote_cids.active();
    let server_old_dcid = p.server.conn().remote_cids.active();
    p.rebind_client("198.51.100.7:5000");
    let c = p.client.conn();
    assert_eq!(c.migrate(p.now), Ok(()));
    assert!(
        c.challenge.is_some(),
        "the client validates its new path (RFC 9000 §9.2)"
    );
    assert_ne!(c.remote_cids.active(), old_dcid);
    assert_eq!(
        c.max_datagram_size(),
        BASE_MTU,
        "a new path starts at 1200 bytes"
    );
    assert_ne!(c.path_gen, 0);
    p.run(Duration::from_millis(100));
    let s = p.server.conn();
    assert_eq!(s.remote_address(), p.client.addr);
    assert!(s.address_validated && s.challenge.is_none());
    assert_ne!(
        s.remote_cids.active(),
        server_old_dcid,
        "the server answers the new address with a new CID too"
    );
    assert!(
        !s.remote_cids
            .by_seq
            .values()
            .any(|e| e.0 == server_old_dcid)
    );
    let c = p.client.conn();
    assert!(
        c.challenge.is_none(),
        "the server answered the client's challenge"
    );
    assert!(!c.remote_cids.by_seq.values().any(|e| e.0 == old_dcid));
    client_to_server(&mut p, 500_000);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn migrate_refuses_when_the_rules_forbid_it() {
    let mut p = Pair::new();
    assert_eq!(
        p.client.conn().migrate(p.now),
        Err(MigrateError::NotConfirmed)
    );
    p.run(Duration::from_secs(1));
    assert_eq!(p.server.conn().migrate(p.now), Err(MigrateError::NotClient));
    let c = p.client.conn();
    if let Some(params) = c.peer_params.as_mut() {
        params.disable_active_migration = true;
    }
    assert_eq!(c.migrate(p.now), Err(MigrateError::Disabled));
    if let Some(params) = c.peer_params.as_mut() {
        params.disable_active_migration = false;
    }
    let spare = c.remote_cids.by_seq.len() - 1;
    assert!(spare > 0);
    for _ in 0..spare {
        assert_eq!(c.migrate(p.now), Ok(()));
    }
    assert_eq!(c.migrate(p.now), Err(MigrateError::NoConnectionId));
    c.close(p.now, 0, b"");
    assert_eq!(c.migrate(p.now), Err(MigrateError::Closed));
}

#[test]
fn migrate_refuses_when_the_server_has_no_unused_cid_of_ours() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    let in_use = c.rx_dcid;
    c.local_cids.issued.retain(|_, cid| *cid == in_use);
    let active = c.remote_cids.active_seq;
    assert_eq!(c.migrate(p.now), Err(MigrateError::NoConnectionId));
    assert_eq!(
        c.remote_cids.active_seq, active,
        "a refusal changes nothing"
    );
}

const PREFERRED: &str = "192.0.2.2:7443";

fn pair_with_preferred_address() -> Pair {
    let mut p = Pair::with(
        |c| c.preferred_ipv4 = PREFERRED.parse().ok(),
        client_tls(ALPN),
    );
    p.run(Duration::from_secs(1));
    p
}

impl Pair {
    /// The server now answers at `PREFERRED`, and the client sends from a new port.
    fn reach_preferred_address(&mut self) {
        self.rebind_client("192.0.2.1:5001");
        let to = PREFERRED.parse().unwrap();
        self.client.peer_addr = to;
        self.server.addr = to;
    }
}

fn validating(c: &Connection) -> bool {
    c.challenge.is_some() || c.paths.iter().any(|p| p.saved)
}

#[test]
fn client_moves_to_the_preferred_address_on_its_connection_id() {
    let mut p = pair_with_preferred_address();
    let offered = p.server.conn().local_cids.issued[&1];
    let token = p.server.conn().config.reset_token(&offered);
    let c = p.client.conn();
    assert_eq!(c.remote_cids.by_seq[&1], (offered, Some(token)));
    assert_eq!(c.preferred_address(), PREFERRED.parse().ok());
    p.reach_preferred_address();
    let c = p.client.conn();
    assert_eq!(c.migrate_preferred(p.now), Ok(()));
    assert_eq!(c.remote_address(), PREFERRED.parse().unwrap());
    assert_eq!(c.remote_cids.active(), offered);
    assert!(c.validating_preferred());
    assert_eq!(c.preferred_address(), None);
    assert_eq!(
        c.migrate_preferred(p.now),
        Err(MigrateError::NoPreferredAddress)
    );
    p.run(Duration::from_millis(100));
    let c = p.client.conn();
    assert!(!validating(c) && c.paths.is_empty());
    let s = p.server.conn();
    assert_eq!(s.remote_address(), p.client.addr);
    assert!(s.address_validated);
    client_to_server(&mut p, 500_000);
}

#[test]
fn preferred_address_needs_a_confirmed_handshake_and_a_way_back() {
    let mut p = Pair::with(
        |c| c.preferred_ipv4 = PREFERRED.parse().ok(),
        client_tls(ALPN),
    );
    assert_eq!(p.client.conn().preferred_address(), None);
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    assert!(c.preferred_address().is_some());
    c.remote_cids.by_seq.retain(|&seq, _| seq <= 1);
    assert_eq!(c.preferred_address(), None, "one CID there, none to return");
    assert_eq!(
        c.migrate_preferred(p.now),
        Err(MigrateError::NoPreferredAddress)
    );
    assert_eq!(c.remote_cids.active_seq, 0);
}

#[test]
fn disabled_active_migration_still_allows_the_preferred_address() {
    let mut p = pair_with_preferred_address();
    let c = p.client.conn();
    if let Some(params) = c.peer_params.as_mut() {
        params.disable_active_migration = true;
    }
    assert_eq!(c.migrate(p.now), Err(MigrateError::Disabled));
    p.reach_preferred_address();
    assert_eq!(p.client.conn().migrate_preferred(p.now), Ok(()));
}

#[test]
fn unvalidated_preferred_address_gets_probes_only() {
    use crate::frame::Dir;
    let mut p = pair_with_preferred_address();
    p.reach_preferred_address();
    assert_eq!(p.client.conn().migrate_preferred(p.now), Ok(()));
    let c = p.client.conn();
    let id = c.streams().open(Dir::Uni).unwrap();
    assert_eq!(c.streams().write(id, &[1; 1000]), Ok(1000));
    assert!(c.send_datagram(vec![2; 10]).is_ok() || c.max_datagram_payload().is_none());
    // The client's first flight has landed; the answer is still on its way back.
    p.run(LATENCY + Duration::from_millis(1));
    assert!(
        !matches!(p.server.conn().streams().read(id), Ok(Some(_))),
        "stream data reached an address that has not answered"
    );
    p.run(Duration::from_millis(100));
    assert!(matches!(p.server.conn().streams().read(id), Ok(Some(_))));
}

#[test]
fn failed_validation_of_the_preferred_address_returns_to_the_original() {
    let mut p = pair_with_preferred_address();
    let original = p.client.conn().remote_address();
    p.rebind_client("192.0.2.1:5001");
    // `peer_addr` stays on the original address, so datagrams to the preferred one vanish.
    assert_eq!(p.client.conn().migrate_preferred(p.now), Ok(()));
    p.run(Duration::from_secs(10));
    let c = p.client.conn();
    assert_eq!(c.remote_address(), original);
    assert!(!validating(c));
    assert!(
        c.path(PREFERRED.parse().unwrap()).is_none(),
        "the failed address leaves the table"
    );
    assert!(
        c.remote_cids.active_seq >= 2,
        "neither the CID sent to the preferred address nor the old local address's (RFC 9000 §9.5)"
    );
    client_to_server(&mut p, 100_000);
}

#[test]
fn server_with_zero_length_cids_offers_no_preferred_address() {
    let mut p = Pair::with(
        |c| {
            c.local_cid_len = 0;
            c.preferred_ipv4 = PREFERRED.parse().ok();
        },
        client_tls(ALPN),
    );
    p.run(Duration::from_secs(1));
    assert!(p.client.lost_reason().is_none());
    assert_eq!(p.client.conn().preferred_address(), None);
    assert!(!p.server.conn().local_cids.issued.contains_key(&1));
}

#[test]
fn client_rejects_a_preferred_address_from_a_zero_length_cid() {
    let mut p = Pair::with(|c| c.local_cid_len = 0, client_tls(ALPN));
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    let mut params = c.peer_params.clone().unwrap();
    params.preferred_address = Some(crate::transport_params::PreferredAddress {
        ipv4: PREFERRED.parse().ok(),
        ipv6: None,
        cid: ConnectionId::new(&[9; 8]).unwrap(),
        reset_token: [9; 16],
    });
    let e = c.check_peer_params(params).unwrap_err();
    assert_eq!(e.code, TransportErrorCode::TRANSPORT_PARAMETER_ERROR);
}

#[test]
fn transport_parameters_with_a_wrong_connection_id_are_refused() {
    type Tamper = fn(&mut TransportParameters, Option<ConnectionId>);
    let isc: Tamper = |t, v| t.initial_source_connection_id = v;
    let odcid: Tamper = |t, v| t.original_destination_connection_id = v;
    let rscid: Tamper = |t, v| t.retry_source_connection_id = v;
    let wrong = ConnectionId::new(&[9; 8]);
    let mismatch = TransportErrorCode::PROTOCOL_VIOLATION;
    let missing = TransportErrorCode::TRANSPORT_PARAMETER_ERROR;
    // (client checks, after a Retry, field, value, error)
    for (case, (client, retry, tamper, value, code)) in [
        (true, false, isc, wrong, mismatch),
        (false, false, isc, wrong, mismatch),
        (true, false, odcid, wrong, mismatch),
        (true, false, rscid, wrong, mismatch),
        (true, true, rscid, wrong, mismatch),
        (true, true, rscid, None, mismatch),
        (true, false, isc, None, missing),
        (false, false, isc, None, missing),
        (true, false, odcid, None, missing),
    ]
    .into_iter()
    .enumerate()
    {
        let mut p = Pair::with(|c| c.require_retry = retry, client_tls(ALPN));
        p.run(Duration::from_secs(1));
        let side = if client { &mut p.client } else { &mut p.server };
        let c = side.conn();
        let mut params = c.peer_params.clone().unwrap();
        assert!(c.check_peer_params(params.clone()).is_ok(), "case {case}");
        tamper(&mut params, value);
        let e = c.check_peer_params(params).unwrap_err();
        assert_eq!(e.code, code, "case {case}");
    }
}

#[test]
fn path_challenge_does_not_wait_for_the_congestion_window() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.drop_to_server = Box::new(|_| true);
    let c = p.client.conn();
    let id = c.streams().open(Dir::Uni).unwrap();
    assert!(c.streams().write(id, &[1; 200_000]).is_ok());
    let mut buf = Vec::new();
    while c.poll_transmit(p.now, &mut buf).is_some() {
        buf.clear();
    }
    c.start_challenge(p.now, Duration::from_millis(10));
    let t = c.poll_transmit(p.now, &mut buf).expect("the challenge");
    assert_eq!(t.size, 1200);
    assert!(c.challenge.as_ref().is_some_and(|ch| !ch.pending));
}

#[test]
fn server_without_an_unused_cid_does_not_follow_a_new_one() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let first = p.client.addr;
    let s = p.server.conn();
    let active = s.remote_cids.active_seq;
    s.remote_cids.by_seq.retain(|&seq, _| seq == active);
    p.rebind_client("198.51.100.7:5000");
    assert_eq!(p.client.conn().migrate(p.now), Ok(()));
    p.run(Duration::from_millis(100));
    let s = p.server.conn();
    assert_eq!(
        s.remote_address(),
        first,
        "answering would send our only CID to a second address (RFC 9000 §9.5)"
    );
    assert_eq!(s.remote_cids.active_seq, active);
}

/// The DCID of a short-header datagram toward `c`'s peer.
fn sent_dcid(c: &Connection, d: &[u8]) -> ConnectionId {
    let len = c.remote_cids.active().len();
    ConnectionId::new(&d[1..1 + len]).unwrap()
}

#[test]
fn off_path_probe_on_a_new_cid_is_answered_on_a_fresh_cid() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let s = p.server.conn();
    let fresh = s
        .local_cids
        .issued
        .values()
        .copied()
        .find(|c| *c != s.rx_dcid)
        .unwrap();
    let rx = Rx {
        from: "203.0.113.5:666".parse().unwrap(),
        len: 1200,
    };
    let mut payload = Vec::new();
    Frame::PathChallenge([7; 8]).encode(&mut payload);
    let header = PacketHeader::Short { dcid: fresh };
    s.process_payload(now, SpaceId::Data, PacketKind::OneRtt, header, rx, &payload);
    let active = s.remote_cids.active();
    let mut buf = Vec::new();
    let mut answered = false;
    let mut answers = Vec::new();
    while let Some(t) = s.poll_transmit(now, &mut buf) {
        if t.destination == rx.from {
            let dcid = sent_dcid(s, &buf);
            assert_ne!(dcid, active, "RFC 9000 §9.5: no CID goes to two addresses");
            assert_eq!(Some(dcid), s.path_cid(rx.from));
            answered = true;
            answers.push(buf.clone());
        }
        buf.clear();
    }
    assert!(answered, "SPEC §12.7: answered on the address's own CID");
    assert_eq!(s.remote_address(), p.client.addr);
    let (c, from) = (p.client.conn(), p.server.addr);
    for mut d in answers {
        c.handle_datagram(now, from, &mut d);
    }
    assert!(
        c.spaces[SpaceId::Data].pending.path_responses.len() == 1,
        "the answer carries a PATH_CHALLENGE toward that address too (RFC 9000 §9.6.2)"
    );
}

#[test]
fn challenge_in_the_packet_that_migrates_on_a_new_cid_is_answered_on_the_new_path() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let s = p.server.conn();
    let fresh = s
        .local_cids
        .issued
        .values()
        .copied()
        .find(|c| *c != s.rx_dcid)
        .unwrap();
    let rx = Rx {
        from: "203.0.113.5:666".parse().unwrap(),
        len: 1200,
    };
    let mut payload = Vec::new();
    Frame::PathChallenge([7; 8]).encode(&mut payload);
    Frame::Ping.encode(&mut payload);
    let header = PacketHeader::Short { dcid: fresh };
    let (e, probing) = s
        .process_payload(now, SpaceId::Data, PacketKind::OneRtt, header, rx, &payload)
        .unwrap();
    let pn = s.spaces[SpaceId::Data]
        .largest_received
        .map_or(0, |(pn, _)| pn + 1);
    s.on_packet_received(now, SpaceId::Data, pn, e, None);
    s.on_newest_dcid(now, rx, fresh, probing);
    assert_eq!(s.remote_address(), rx.from);
    assert_eq!(s.spaces[SpaceId::Data].pending.path_responses.len(), 1);
    let mut buf = Vec::new();
    // The old path's probe may go first; the answer follows on the new path.
    let mut answered = false;
    while let Some(t) = s.poll_transmit(now, &mut buf) {
        answered |= t.destination == rx.from;
        buf.clear();
    }
    assert!(answered, "now on path, with a fresh peer CID");
    assert!(s.spaces[SpaceId::Data].pending.path_responses.is_empty());
}

#[test]
fn a_retired_peer_cid_never_comes_back() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    let (&seq, &(cid, token)) = c.remote_cids.by_seq.iter().nth(1).unwrap();
    assert_eq!(c.migrate(p.now), Ok(()));
    assert_eq!(c.migrate(p.now), Ok(()), "retires `seq`");
    // A retransmitted NEW_CONNECTION_ID for it must not make it usable again.
    c.on_new_connection_id(seq, 0, cid, token.unwrap()).unwrap();
    assert!(!c.remote_cids.by_seq.contains_key(&seq));
    assert!(c.spaces[SpaceId::Data].pending.retire_cids.contains(&seq));
}

#[test]
fn address_change_resets_the_path_and_validates_it() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    client_to_server(&mut p, 200_000);
    p.rebind_client("198.51.100.7:5000");
    let now = p.now;
    p.client.conn().ping();
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    p.run(LATENCY);
    let s = p.server.conn();
    assert_eq!(s.remote_address(), p.client.addr);
    assert!(!s.address_validated && s.challenge.is_some());
    assert_amplification_limit(s);
    assert_eq!(
        s.max_datagram_size(),
        BASE_MTU,
        "a new path starts at 1200 bytes"
    );
    p.run(Duration::from_millis(100));
    let s = p.server.conn();
    assert!(s.address_validated && s.challenge.is_none() && s.paths.is_empty());
    assert_ne!(s.path_gen, 0);
    client_to_server(&mut p, 500_000);
    let s = p.server.conn();
    assert!(
        s.rtt() >= LATENCY * 2 && s.rtt() < LATENCY * 3,
        "{:?}",
        s.rtt()
    );
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn unvalidated_new_path_respects_the_amplification_limit() {
    use crate::frame::Dir;
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    p.rebind_client("198.51.100.7:5000");
    // The new address never answers, so its validation can only time out.
    p.drop_to_client = Box::new(|_| true);
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    p.client.conn().streams().write(id, &[1; 100_000]).unwrap();
    let mut saw_unvalidated = false;
    for _ in 0..400 {
        p.run(Duration::from_millis(5));
        let s = p.server.conn();
        saw_unvalidated |= !s.address_validated;
        assert_amplification_limit(s);
    }
    assert!(saw_unvalidated);
}

#[test]
fn forwarded_copy_cannot_take_the_connection() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    // An attacker on the path races a copy of the client's packet to the server from its own address.
    p.client.conn().ping();
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    let attacker: SocketAddr = "203.0.113.5:666".parse().unwrap();
    let mut sink = VecDeque::new();
    for (_, d, ecn) in p.to_server.drain(..).collect::<Vec<_>>() {
        p.server.deliver(now, attacker, d, ecn, &mut sink);
    }
    let s = p.server.conn();
    assert_eq!(s.remote_address(), attacker);
    assert!(!s.address_validated);
    assert_amplification_limit(s);
    // The next packet from the real client puts the connection back without a new validation.
    p.client.conn().ping();
    p.run(Duration::from_millis(50));
    let s = p.server.conn();
    assert_eq!(s.remote_address(), real);
    assert!(s.address_validated && s.challenge.is_none());
    assert_eq!(s.path_gen, 0, "the old path state came back");
    client_to_server(&mut p, 100_000);
}

#[test]
fn failed_validation_returns_to_the_old_path() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    p.client.conn().ping();
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    let attacker: SocketAddr = "203.0.113.5:666".parse().unwrap();
    let mut sink = VecDeque::new();
    for (_, d, ecn) in p.to_server.drain(..).collect::<Vec<_>>() {
        p.server.deliver(now, attacker, d, ecn, &mut sink);
    }
    assert_eq!(p.server.conn().remote_address(), attacker);
    // The client stays quiet, so only the validation timer can end the detour.
    p.drop_to_server = Box::new(|_| true);
    p.run(Duration::from_secs(5));
    let s = p.server.conn();
    assert_eq!(s.remote_address(), real);
    assert!(s.address_validated && s.challenge.is_none() && s.paths.is_empty());
    assert_eq!(s.path_gen, 0);
}

#[test]
fn off_path_challenges_are_answered_there_within_three_times() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let s = p.server.conn();
    let other: SocketAddr = "203.0.113.5:666".parse().unwrap();
    let mut payload = Vec::new();
    for i in 0..100u8 {
        Frame::PathChallenge([i; 8]).encode(&mut payload);
    }
    let rx = Rx {
        from: other,
        len: 100,
    };
    let header = PacketHeader::Short {
        dcid: s.local_cids.issued.values().next().copied().unwrap(),
    };
    let got = s.process_payload(now, SpaceId::Data, PacketKind::OneRtt, header, rx, &payload);
    assert_eq!(got, Some((true, true)), "eliciting and probing only");
    let tracked = s.spaces[SpaceId::Data].sent.iter().count();
    // All the challenges came in one datagram, so all the answers together stay within 3x (RFC 9000 §8).
    let mut buf = Vec::new();
    let mut to_other = 0;
    while let Some(t) = s.poll_transmit(now, &mut buf) {
        if t.destination == other {
            assert_eq!(t.ecn, None);
            to_other += t.size;
        }
        buf.clear();
    }
    assert!(
        to_other > 0 && to_other <= 300,
        "{to_other} bytes for 100 received"
    );
    assert!(s.spaces[SpaceId::Data].pending.path_responses.is_empty());
    assert_eq!(
        s.spaces[SpaceId::Data].sent.iter().count(),
        tracked,
        "off-path responses are never tracked for loss"
    );
    assert_ne!(s.remote_address(), other);
}

#[test]
fn probing_packets_from_a_new_address_do_not_migrate() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(2));
    let now = p.now;
    let c = p.client.conn();
    assert_eq!(c.spaces[SpaceId::Data].unacked_eliciting, 0, "no ACK owed");
    let server = c.remote;
    c.spaces[SpaceId::Data].pending.path_responses.push_back((
        [7; 8],
        server,
        MIN_INITIAL_SIZE,
        true,
    ));
    let mut buf = Vec::new();
    c.poll_transmit(now, &mut buf).unwrap();
    let other: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let before = p.server.conn().spaces[SpaceId::Data].largest_received;
    let mut sink = VecDeque::new();
    p.server.deliver(now, other, buf, None, &mut sink);
    let s = p.server.conn();
    assert!(
        s.spaces[SpaceId::Data].largest_received > before,
        "the packet was processed"
    );
    assert_ne!(s.remote_address(), other);
    assert!(s.challenge.is_none());
}

#[test]
fn ack_timer_waits_while_the_amplification_limit_blocks_sending() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let s = p.server.conn();
    (s.address_validated, s.bytes_received, s.bytes_sent) = (false, 100, 300);
    let space = &mut s.spaces[SpaceId::Data];
    (space.unacked_eliciting, space.ack_deadline) = (1, Some(now));
    assert!(s.poll_transmit(now, &mut Vec::new()).is_none());
    assert!(
        s.poll_timeout().is_none_or(|t| t > now),
        "a due timer that sending cannot clear makes a driver spin"
    );
}

fn datagram_pair(limit: u64) -> Pair {
    Pair::with_transport(TransportConfig {
        max_datagram_frame_size: limit,
        ..TransportConfig::default()
    })
}

fn datagram_events(c: &mut Connection) -> usize {
    std::iter::from_fn(|| c.poll_event())
        .filter(|e| *e == Event::DatagramReceived)
        .count()
}

#[test]
fn datagrams_flow_both_ways_in_order() {
    let mut p = datagram_pair(1200);
    p.run(Duration::from_secs(1));
    for i in 0..10u8 {
        p.client.conn().send_datagram(vec![i; 100]).unwrap();
        p.server.conn().send_datagram(vec![i; 50]).unwrap();
    }
    p.run(Duration::from_millis(100));
    for (peer, len) in [(&mut p.server, 100), (&mut p.client, 50)] {
        let events = peer
            .events
            .iter()
            .filter(|e| **e == Event::DatagramReceived);
        assert_eq!(events.count(), 1, "one event for an empty queue filling");
        let c = peer.conn();
        for i in 0..10u8 {
            assert_eq!(c.recv_datagram(), Some(vec![i; len]));
        }
        assert_eq!(c.recv_datagram(), None);
    }
}

#[test]
fn datagram_without_negotiation_is_a_protocol_violation() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    assert_eq!(
        c.send_datagram(vec![1]),
        Err(SendDatagramError::Unsupported)
    );
    inject(c, now, &[Frame::Datagram { data: b"x" }]);
    assert_eq!(local_error(c), Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

#[test]
fn datagram_frame_above_our_limit_is_a_protocol_violation() {
    let mut p = datagram_pair(100);
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    // Type, 2-byte length, 97 bytes: exactly 100.
    inject(c, now, &[Frame::Datagram { data: &[0; 97] }]);
    assert_eq!(c.recv_datagram().map(|d| d.len()), Some(97));
    assert!(!c.is_closed());
    inject(c, now, &[Frame::Datagram { data: &[0; 98] }]);
    assert_eq!(local_error(c), Some(TransportErrorCode::PROTOCOL_VIOLATION));
}

#[test]
fn datagram_queues_stay_bounded_and_drop_the_oldest() {
    let mut p = datagram_pair(1200);
    p.run(Duration::from_secs(1));
    let now = p.now;
    let c = p.client.conn();
    for i in 0..200u8 {
        inject(c, now, &[Frame::Datagram { data: &[i; 1000] }]);
        c.send_datagram(vec![i; 1000]).unwrap();
    }
    assert_eq!(datagram_events(c), 1);
    for q in [&c.datagrams_in, &c.datagrams_out] {
        assert_eq!(q.q.len(), MAX_DATAGRAMS);
        assert!(q.bytes <= DATAGRAM_QUEUE_BYTES);
        assert_eq!(q.q.front().map(|d| d[0]), Some(200 - MAX_DATAGRAMS as u8));
    }
}

#[test]
fn largest_datagram_fits_one_packet_and_one_more_byte_is_refused() {
    let mut p = datagram_pair(65535);
    p.run(Duration::from_secs(1));
    let c = p.client.conn();
    let max = c.max_datagram_payload().unwrap();
    assert!(max > 1100 && max < c.max_datagram_size(), "{max}");
    assert_eq!(
        c.send_datagram(vec![0; max + 1]),
        Err(SendDatagramError::TooLarge)
    );
    c.send_datagram(vec![7; max]).unwrap();
    p.run(Duration::from_millis(100));
    assert_eq!(p.server.conn().recv_datagram(), Some(vec![7; max]));
}

#[test]
fn lost_datagrams_are_not_resent() {
    let mut p = datagram_pair(1200);
    p.run(Duration::from_secs(1));
    p.drop_to_server = Box::new(|_| true);
    p.client.conn().send_datagram(vec![1; 10]).unwrap();
    p.run(Duration::from_millis(30));
    p.drop_to_server = Box::new(|_| false);
    p.run(Duration::from_secs(2));
    assert_eq!(p.server.conn().recv_datagram(), None);
    assert!(p.client.lost_reason().is_none());
}

#[test]
fn early_server_datagrams_wait_for_one_rtt() {
    let mut p = datagram_pair(1200);
    p.drop_to_client = Box::new(|_| true);
    p.run(Duration::from_millis(15));
    // The server has the client's parameters from its Initial, but only Initial and Handshake keys to the client.
    p.server.conn().send_datagram(vec![5; 20]).unwrap();
    p.drop_to_client = Box::new(|_| false);
    // Long enough for the PTOs that resend the dropped flight.
    p.run(Duration::from_secs(5));
    assert!(p.server.conn().state == State::Established);
    assert!(
        p.client.lost_reason().is_none(),
        "{:?}",
        p.client.lost_reason()
    );
    assert_eq!(p.client.conn().recv_datagram(), Some(vec![5; 20]));
}

#[test]
fn client_datagram_sent_at_handshake_completion_stays_out_of_handshake_packets() {
    let mut p = datagram_pair(1200);
    for _ in 0..10 {
        let now = p.now;
        p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
        p.now += LATENCY;
        let now = p.now;
        while let Some((_, d, ecn)) = p.to_server.pop_front() {
            p.server
                .deliver(now, p.client.addr, d, ecn, &mut p.to_client);
        }
        p.server.flush(now, &mut p.to_client, &mut p.drop_to_client);
        p.now += LATENCY;
        let now = p.now;
        while let Some((_, d, ecn)) = p.to_client.pop_front() {
            p.client
                .deliver(now, p.server.addr, d, ecn, &mut p.to_server);
        }
        if p.client.has(&Event::HandshakeComplete) {
            break;
        }
    }
    // The next flush carries the client's Finished in a Handshake packet.
    p.client.conn().send_datagram(vec![9; 20]).unwrap();
    p.run(Duration::from_secs(1));
    assert!(
        p.server.lost_reason().is_none(),
        "{:?}",
        p.server.lost_reason()
    );
    assert_eq!(p.server.conn().recv_datagram(), Some(vec![9; 20]));
}

/// Each controller counts exactly the in-flight packets sent on its path.
fn assert_flight_matches(c: &Connection) {
    let tracked = |generation: u64| -> u64 {
        SPACES
            .iter()
            .flat_map(|&id| c.spaces[id].sent.iter())
            .filter(|p| p.in_flight && p.path_gen == generation)
            .map(|p| p.size)
            .sum()
    };
    assert_eq!(c.cc.bytes_in_flight(), tracked(c.path_gen), "active path");
    for s in c.paths.iter().filter_map(|p| p.state.as_ref()) {
        assert_eq!(s.cc.bytes_in_flight(), tracked(s.generation), "saved path");
    }
}

/// The client's ACKs for a window of server data reach the server first as copies from `attacker`.
fn race_forged_acks(p: &mut Pair, attacker: SocketAddr) {
    use crate::frame::Dir;
    let id = p.server.conn().streams().open(Dir::Uni).unwrap();
    p.server.conn().streams().write(id, &[1; 60_000]).unwrap();
    let now = p.now;
    p.server.flush(now, &mut p.to_client, &mut p.drop_to_client);
    p.now += LATENCY;
    let now = p.now;
    // Half the window reaches the client now, the rest after the server has moved.
    let rest = p.to_client.split_off(p.to_client.len() / 2);
    while let Some((_, d, ecn)) = p.to_client.pop_front() {
        p.client
            .deliver(now, p.server.addr, d, ecn, &mut p.to_server);
    }
    p.client.flush(now, &mut p.to_server, &mut p.drop_to_server);
    let mut sink = VecDeque::new();
    for (_, d, ecn) in p.to_server.iter().cloned().collect::<Vec<_>>() {
        p.server.deliver(now, attacker, d, ecn, &mut sink);
    }
    p.to_client.extend(rest);
}

#[test]
fn acks_taken_on_another_path_still_free_the_saved_window() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let real = p.client.addr;
    for i in 0..6u8 {
        race_forged_acks(&mut p, SocketAddr::from(([203, 0, 113, i + 1], 666)));
        assert_flight_matches(p.server.conn());
        p.run(Duration::from_millis(200));
        assert_eq!(p.server.conn().remote_address(), real);
        assert_flight_matches(p.server.conn());
    }
    client_to_server(&mut p, 100_000);
    assert_flight_matches(p.server.conn());
}

#[test]
fn apparent_migration_probes_the_old_path_so_the_real_peer_brings_it_back() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let real = p.client.addr;
    let attacker: SocketAddr = "203.0.113.5:666".parse().unwrap();
    race_forged_acks(&mut p, attacker);
    p.to_client.clear();
    assert_eq!(p.server.conn().remote_address(), attacker);
    // The client sends nothing of its own; only the server's challenge to it can bring it back.
    p.run(LATENCY * 3);
    assert_eq!(
        p.server.conn().remote_address(),
        real,
        "RFC 9000 §9.3.3: the old path is validated"
    );
}

#[test]
fn falling_back_to_the_old_path_uses_its_own_cid() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let first = p.client.addr;
    p.rebind_client("198.51.100.7:5000");
    assert_eq!(p.client.conn().migrate(p.now), Ok(()));
    p.run(LATENCY);
    let s = p.server.conn();
    let on_new_path = s.remote_cids.active();
    assert_ne!(s.remote_address(), first);
    // The new path goes dead both ways, so validation fails and the server returns to `first`.
    p.drop_to_client = Box::new(|_| true);
    p.drop_to_server = Box::new(|_| true);
    // 3x a fresh path's PTO, from the default 333 ms RTT.
    p.run(Duration::from_secs(5));
    let s = p.server.conn();
    assert_eq!(s.remote_address(), first);
    assert_ne!(
        s.remote_cids.active(),
        on_new_path,
        "a CID never goes to two addresses (RFC 9000 §9.5)"
    );
    assert_eq!(s.remote_cids.active_seq, 0, "the old path's own CID");
}

/// Runs `frames` as the newest 1-RTT packet from `rx.from` on our CID `dcid`, as `handle_packet` would.
fn inject_from(c: &mut Connection, now: Instant, rx: Rx, dcid: ConnectionId, frames: &[Frame<'_>]) {
    let mut payload = Vec::new();
    for f in frames {
        f.encode(&mut payload);
    }
    let header = PacketHeader::Short { dcid };
    if let Some((e, probing)) =
        c.process_payload(now, SpaceId::Data, PacketKind::OneRtt, header, rx, &payload)
    {
        let pn = c.spaces[SpaceId::Data]
            .largest_received
            .map_or(0, |(pn, _)| pn + 1);
        c.on_packet_received(now, SpaceId::Data, pn, e, None);
        c.on_newest_dcid(now, rx, dcid, probing);
    }
}

fn sent_to(c: &mut Connection, now: Instant, to: SocketAddr) -> usize {
    let (mut buf, mut total) = (Vec::new(), 0);
    while let Some(t) = c.poll_transmit(now, &mut buf) {
        if t.destination == to {
            total += t.size;
        }
        buf.clear();
    }
    total
}

#[test]
fn answers_queued_on_a_path_stay_within_three_times_after_leaving_it() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    let victim: SocketAddr = "203.0.113.5:666".parse().unwrap();
    let s = p.server.conn();
    let dcid = s.rx_dcid;
    let at = |from, len| Rx { from, len };
    // A spoofed packet moves the server to the victim; four challenges follow from there.
    inject_from(s, now, at(victim, 30), dcid, &[Frame::Ping]);
    let challenges: Vec<_> = (0..4u8).map(|i| Frame::PathChallenge([i; 8])).collect();
    inject_from(s, now, at(victim, 36), dcid, &challenges);
    inject_from(s, now, at(real, 30), dcid, &[Frame::Ping]);
    assert_eq!(s.remote_address(), real);
    let to_victim = sent_to(s, now, victim);
    assert!(
        to_victim <= 3 * (30 + 36),
        "{to_victim} bytes for 66 received"
    );
}

#[test]
fn rotating_the_cid_drops_answers_queued_for_other_addresses() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let other: SocketAddr = "203.0.113.5:666".parse().unwrap();
    let new_path: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let s = p.server.conn();
    let (dcid, fresh) = (
        s.rx_dcid,
        s.local_cids
            .issued
            .values()
            .copied()
            .find(|c| *c != s.rx_dcid)
            .unwrap(),
    );
    // A probe on the active CID may be answered off-path with it...
    inject_from(
        s,
        now,
        Rx {
            from: other,
            len: 1200,
        },
        dcid,
        &[Frame::PathChallenge([1; 8])],
    );
    // ...until the peer moves on a new CID, which the answer would then carry to `other`.
    inject_from(
        s,
        now,
        Rx {
            from: new_path,
            len: 1200,
        },
        fresh,
        &[Frame::Ping],
    );
    assert_eq!(s.remote_address(), new_path);
    assert_eq!(sent_to(s, now, other), 0);
}

#[test]
fn a_retired_cid_takes_the_old_path_probe_off_it() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    let attacker: SocketAddr = "203.0.113.5:666".parse().unwrap();
    let s = p.server.conn();
    let dcid = s.rx_dcid;
    inject_from(
        s,
        now,
        Rx {
            from: attacker,
            len: 1200,
        },
        dcid,
        &[Frame::Ping],
    );
    let saved = |s: &Connection| s.paths.iter().find(|p| p.saved).unwrap().cid;
    assert_eq!(saved(s), Some(0));
    let next = s.remote_cids.by_seq.keys().last().copied().unwrap() + 1;
    let frame = Frame::NewConnectionId {
        seq: next,
        retire_prior_to: next,
        cid: ConnectionId::new(&[9; 8]).unwrap(),
        reset_token: [9; 16],
    };
    inject_from(
        s,
        now,
        Rx {
            from: attacker,
            len: 1200,
        },
        dcid,
        &[frame],
    );
    assert_eq!(saved(s), None, "the peer retired the saved path's CID");
    assert_eq!(
        sent_to(s, now, real),
        0,
        "the probe would carry the new CID to a second address"
    );
}

#[test]
fn failed_validation_with_no_spare_cid_does_not_reuse_one_on_the_old_path() {
    let mut p = Pair::with_transport(TransportConfig {
        active_connection_id_limit: 2,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    let first = p.client.addr;
    p.rebind_client("198.51.100.7:5000");
    assert_eq!(p.client.conn().migrate(p.now), Ok(()));
    p.run(LATENCY);
    let on_new_path = p.server.conn().remote_cids.active();
    p.drop_to_client = Box::new(|_| true);
    p.drop_to_server = Box::new(|_| true);
    p.run(Duration::from_secs(5));
    let s = p.server.conn();
    assert!(
        !(s.remote_address() == first && s.remote_cids.active() == on_new_path),
        "a CID never goes to two addresses (RFC 9000 §9.5)"
    );
}

#[test]
fn validation_deadline_counts_the_old_paths_pto() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let now = p.now;
    let s = p.server.conn();
    for _ in 0..10 {
        s.rtt.update(Duration::from_secs(3), Duration::ZERO);
    }
    let old_pto = s.pto();
    let dcid = s.rx_dcid;
    let elsewhere: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    inject_from(
        s,
        now,
        Rx {
            from: elsewhere,
            len: 1200,
        },
        dcid,
        &[Frame::Ping],
    );
    let deadline = s.challenge.as_ref().map(|c| c.deadline).unwrap();
    assert!(deadline >= now + old_pto * 3, "RFC 9000 §8.2.4");
}

fn two_cid_pair() -> Pair {
    Pair::with_transport(TransportConfig {
        active_connection_id_limit: 2,
        ..TransportConfig::default()
    })
}

#[test]
fn the_peer_back_on_the_saved_path_with_the_current_dcid_is_followed() {
    let mut p = two_cid_pair();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    let elsewhere: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let s = p.server.conn();
    let fresh = s
        .local_cids
        .issued
        .values()
        .copied()
        .find(|c| *c != s.rx_dcid)
        .unwrap();
    // A move on a new DCID takes the only spare peer CID.
    inject_from(
        s,
        now,
        Rx {
            from: elsewhere,
            len: 1200,
        },
        fresh,
        &[Frame::Ping],
    );
    assert_eq!(s.remote_address(), elsewhere);
    assert!(!s.remote_cids.has_spare());
    // §9.5 lets the current CID follow a packet on the current DCID, so the server goes back.
    inject_from(
        s,
        now,
        Rx {
            from: real,
            len: 1200,
        },
        fresh,
        &[Frame::Ping],
    );
    assert_eq!(s.remote_address(), real);
    assert!(s.address_validated);
}

#[test]
fn a_refused_fallback_validates_the_current_path_again() {
    let mut p = two_cid_pair();
    p.run(Duration::from_secs(1));
    p.rebind_client("198.51.100.7:5000");
    assert_eq!(p.client.conn().migrate(p.now), Ok(()));
    p.run(LATENCY);
    // The saved path lost its own CID, and there is no spare to go back with.
    let s = p.server.conn();
    s.paths.iter_mut().for_each(|p| p.cid = None);
    assert!(!s.remote_cids.has_spare());
    p.drop_to_client = Box::new(|_| true);
    p.drop_to_server = Box::new(|_| true);
    p.run(Duration::from_secs(5));
    assert!(
        p.server.conn().challenge.is_some(),
        "the failed path is tried again"
    );
    p.drop_to_client = Box::new(|_| false);
    p.drop_to_server = Box::new(|_| false);
    for _ in 0..20 {
        p.client.conn().ping();
        p.run(Duration::from_millis(500));
    }
    let s = p.server.conn();
    assert_eq!(s.remote_address(), p.client.addr);
    assert!(s.address_validated, "a path that works again is validated");
}

#[test]
fn the_peer_back_on_the_saved_path_gets_its_own_cid_back() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    let elsewhere: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let s = p.server.conn();
    let fresh = s
        .local_cids
        .issued
        .values()
        .copied()
        .find(|c| *c != s.rx_dcid)
        .unwrap();
    inject_from(
        s,
        now,
        Rx {
            from: elsewhere,
            len: 1200,
        },
        fresh,
        &[Frame::Ping],
    );
    let on_elsewhere = s.remote_cids.active();
    inject_from(
        s,
        now,
        Rx {
            from: real,
            len: 1200,
        },
        fresh,
        &[Frame::Ping],
    );
    assert_eq!(s.remote_address(), real);
    assert_ne!(s.remote_cids.active(), on_elsewhere, "RFC 9000 §9.5");
    assert_eq!(s.remote_cids.active_seq, 0);
}

#[test]
fn a_finished_handshake_stops_counting_toward_retry() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    assert!(p.established());
    assert_eq!(p.server.ep.handshake_count(), 0);
}

#[test]
fn retry_starts_once_the_handshake_limit_is_reached() {
    let now = Instant::now();
    let mut cfg = EndpointConfig::new([3; 32]);
    cfg.retry_after_handshakes = 1;
    let mut server = Endpoint::new(
        Arc::new(cfg),
        Some(server_tls()),
        Box::new(TestRandom::new(1)),
        now,
    );
    let mut client = Endpoint::new(
        Arc::new(EndpointConfig::new([4; 32])),
        None,
        Box::new(TestRandom::new(2)),
        now,
    );
    let to: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let mut initial = || {
        let (_, mut c) = client
            .connect(now, client_tls(ALPN), to, "localhost")
            .unwrap();
        let mut buf = Vec::new();
        c.poll_transmit(now, &mut buf).unwrap();
        buf
    };
    let from = |port| SocketAddr::from(([192, 0, 2, 2], port));
    let Some(DatagramEvent::New(first, _)) = server.handle(now, from(1), &initial()) else {
        panic!("first client refused");
    };
    // Long header, type 3: a Retry.
    match server.handle(now, from(2), &initial()) {
        Some(DatagramEvent::Respond(r)) => assert_eq!(r[0] & 0xf0, 0xf0),
        _ => panic!("second client got no Retry"),
    }
    server.handle_event(first, EndpointEvent::HandshakeComplete);
    let Some(DatagramEvent::New(third, _)) = server.handle(now, from(3), &initial()) else {
        panic!("third client refused");
    };
    // A handshake that never finishes leaves the count when it drains.
    assert!(matches!(
        server.handle(now, from(4), &initial()),
        Some(DatagramEvent::Respond(_))
    ));
    server.handle_event(third, EndpointEvent::Drained);
    assert_eq!(server.handshake_count(), 0);
    assert!(matches!(
        server.handle(now, from(5), &initial()),
        Some(DatagramEvent::New(..))
    ));
}

#[test]
fn acks_for_packets_never_sent_close_the_connection() {
    use crate::frame::Dir;
    // Optimistic ACK (SPEC §14.3): the skipped number, then one not sent yet.
    for skipped in [true, false] {
        let mut p = Pair::new();
        p.run(Duration::from_secs(1));
        let id = p.client.conn().streams().open(Dir::Uni).unwrap();
        p.client.conn().streams().write(id, &[7; 300_000]).unwrap();
        p.run(Duration::from_secs(1));
        let now = p.now;
        let c = p.client.conn();
        let skip = c.skipped_pn.unwrap();
        let next = c.spaces[SpaceId::Data].next_pn;
        assert!(skip < next, "the transfer went past the skipped number");
        ack_only(c, now, &[if skipped { skip } else { next }]);
        assert_eq!(
            local_error(c),
            Some(TransportErrorCode::PROTOCOL_VIOLATION),
            "skipped: {skipped}"
        );
    }
}

/// A server endpoint, a client endpoint, and a closure giving a fresh client Initial with its DCID.
fn initials(cfg: EndpointConfig) -> (Endpoint, impl FnMut() -> (Vec<u8>, ConnectionId)) {
    let now = Instant::now();
    let server = Endpoint::new(
        Arc::new(cfg),
        Some(server_tls()),
        Box::new(TestRandom::new(1)),
        now,
    );
    let mut client = Endpoint::new(
        Arc::new(EndpointConfig::new([4; 32])),
        None,
        Box::new(TestRandom::new(2)),
        now,
    );
    let to: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let initial = move || {
        let (_, mut c) = client
            .connect(now, client_tls(ALPN), to, "localhost")
            .unwrap();
        let mut buf = Vec::new();
        c.poll_transmit(now, &mut buf).unwrap();
        let dcid = match crate::packet::decode_partial(&buf, 8).unwrap().0.header {
            crate::packet::Header::Long { dcid, .. } => dcid,
            _ => unreachable!(),
        };
        (buf, dcid)
    };
    (server, initial)
}

#[test]
fn initials_past_the_connection_limit_are_dropped() {
    let now = Instant::now();
    let mut cfg = EndpointConfig::new([3; 32]);
    cfg.max_connections = 1;
    let (mut server, mut initial) = initials(cfg);
    let from = |port| SocketAddr::from(([192, 0, 2, 2], port));
    let Some(DatagramEvent::New(first, _)) = server.handle(now, from(1), &initial().0) else {
        panic!("first client refused");
    };
    assert!(server.handle(now, from(2), &initial().0).is_none());
    server.handle_event(first, EndpointEvent::Drained);
    assert!(matches!(
        server.handle(now, from(3), &initial().0),
        Some(DatagramEvent::New(..))
    ));
}

#[test]
fn zero_rtt_ahead_of_its_initial_is_capped() {
    use crate::endpoint::EARLY_DATAGRAMS;
    let now = Instant::now();
    let (mut server, mut initial) = initials(EndpointConfig::new([3; 32]));
    let from = SocketAddr::from(([192, 0, 2, 2], 1));
    let zero_rtt = |dcid: &ConnectionId, n: u8| {
        let mut d = vec![0xd0, 0, 0, 0, 1, dcid.len() as u8];
        d.extend_from_slice(dcid.as_slice());
        d.extend_from_slice(&[0, 0x40, 32]);
        d.extend_from_slice(&[n; 32]);
        d
    };
    let (first, dcid) = initial();
    for n in 0..12 {
        assert!(server.handle(now, from, &zero_rtt(&dcid, n)).is_none());
    }
    // A connection takes at most MAX_EARLY_PACKETS of the ones sent ahead of it.
    let Some(DatagramEvent::New(_, mut conn)) = server.handle(now, from, &first) else {
        panic!("client refused");
    };
    assert_eq!(server.early.len(), 12 - MAX_EARLY_PACKETS);
    // The held datagrams count as received; the caller feeds the Initial next.
    let stats = conn.stats();
    assert_eq!(stats.datagrams_received, MAX_EARLY_PACKETS as u64);
    assert_eq!(
        stats.bytes_received,
        (MAX_EARLY_PACKETS * zero_rtt(&dcid, 0).len()) as u64
    );
    // Replaying them after the Initial does not count them again.
    let mut d = first.clone();
    conn.handle_datagram(now, from, &mut d);
    let stats = conn.stats();
    assert_eq!(stats.datagrams_received, MAX_EARLY_PACKETS as u64 + 1);
    assert_eq!(
        stats.bytes_received,
        (first.len() + MAX_EARLY_PACKETS * zero_rtt(&dcid, 0).len()) as u64
    );
    // The whole endpoint keeps at most EARLY_DATAGRAMS, however many CIDs a flood uses.
    for n in 0..100u8 {
        let other = ConnectionId::new(&[n; 8]).unwrap();
        server.handle(now, from, &zero_rtt(&other, n));
    }
    assert_eq!(server.early.len(), EARLY_DATAGRAMS);
}

#[cfg(feature = "qlog")]
#[test]
fn server_qlog_traces_the_connection() {
    use std::sync::Mutex;
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let trace = Arc::new(Mutex::new(Vec::new()));
    let out = trace.clone();
    let mut p = Pair::with(
        move |c| {
            c.qlog = Some(Arc::new(move |server, _| {
                assert!(server);
                Some(Box::new(Shared(out.clone())))
            }))
        },
        client_tls(ALPN),
    );
    p.run(Duration::from_secs(1));
    p.client.conn().close(p.now, 7, b"bye");
    p.run(Duration::from_secs(1));
    let text = String::from_utf8(trace.lock().unwrap().clone()).unwrap();
    for want in [
        r#""vantage_point":{"type":"server"}"#,
        r#""name":"transport:packet_received","data":{"header":{"packet_type":"initial""#,
        r#""name":"transport:packet_sent","data":{"header":{"packet_type":"handshake""#,
        r#""packet_type":"1RTT""#,
        r#""name":"recovery:metrics_updated""#,
        r#""owner":"remote","application_code":7,"reason":"bye""#,
    ] {
        assert!(text.contains(want), "missing {want}");
    }
}

#[test]
fn stats_count_datagrams_and_losses() {
    use std::cell::Cell;
    use std::rc::Rc;

    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let dropped = Rc::new(Cell::new(0u64));
    let mut lose = lossy(7, 25);
    let d = dropped.clone();
    p.drop_to_server = Box::new(move |b| {
        let drop = lose(b);
        d.set(d.get() + u64::from(drop));
        drop
    });
    client_to_server(&mut p, 300_000);
    p.drop_to_server = Box::new(|_| false);
    p.run(Duration::from_secs(1));

    let c = p.client.conn().stats();
    let s = p.server.conn().stats();
    assert!(dropped.get() > 0);
    assert_eq!(c.datagrams_sent, s.datagrams_received + dropped.get());
    assert!(c.bytes_sent > 300_000 && c.bytes_sent > s.bytes_received);
    assert_eq!(s.datagrams_sent, c.datagrams_received);
    assert_eq!(s.bytes_sent, c.bytes_received);
    assert!(c.packets_sent >= c.datagrams_sent);
    assert!(c.packets_lost > 0 && c.packets_lost <= dropped.get() * 3);
    assert!(c.bytes_lost >= c.packets_lost);
    assert_eq!(s.packets_lost, 0);
    assert!(c.rtt > Duration::ZERO && c.min_rtt <= c.rtt);
    assert!(c.congestion_window > 0 && c.max_datagram_size >= 1200);
    assert_eq!(c.bytes_in_flight, 0);
    assert_eq!(s.ptos, 0);
}

/// A controller with a window that never moves, to show a custom one governs sending.
struct Fixed {
    window: u64,
    in_flight: u64,
}

impl Controller for Fixed {
    fn on_sent(&mut self, bytes: u64) {
        self.in_flight += bytes;
    }
    fn on_acked(&mut self, bytes: u64, _: Instant, _: Instant, _: &RttEstimator, _: bool) {
        self.in_flight -= bytes;
    }
    fn on_lost(&mut self, bytes: u64, _: Instant, _: Instant, _: bool) {
        self.in_flight -= bytes;
    }
    fn on_congestion_event(&mut self, _: Instant, _: Instant) {}
    fn on_discarded(&mut self, bytes: u64) {
        self.in_flight -= bytes;
    }
    fn set_max_datagram(&mut self, _: u64) {}
    fn window(&self) -> u64 {
        self.window
    }
    fn bytes_in_flight(&self) -> u64 {
        self.in_flight
    }
}

struct FixedFactory(std::sync::atomic::AtomicU32);

impl crate::cc::ControllerFactory for FixedFactory {
    fn build(&self, max_datagram: u64) -> Box<dyn Controller> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Box::new(Fixed {
            window: 4 * max_datagram,
            in_flight: 0,
        })
    }
}

#[test]
fn a_custom_controller_sets_the_window() {
    let factory = Arc::new(FixedFactory(Default::default()));
    let mut p = with_controller(Algorithm::Custom(factory.clone()));
    let builds = factory.0.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(builds, 2, "one per side");
    let fixed = client_to_server(&mut p, 300_000);
    p.run(Duration::from_secs(1));
    let st = p.client.conn().stats();
    assert_eq!(st.congestion_window, 4 * 1200);
    assert_eq!(st.bytes_in_flight, 0);

    let mut p = with_controller(Algorithm::NewReno);
    let reno = client_to_server(&mut p, 300_000);
    assert!(fixed > reno * 2, "fixed {fixed:?}, NewReno {reno:?}");
    assert_eq!(
        Algorithm::Custom(factory.clone()),
        Algorithm::Custom(factory)
    );
    assert_ne!(Algorithm::Cubic, Algorithm::NewReno);
}

/// One path between the two peers: the client sends to `server` and the server sees it from
/// `client`; the server's datagrams to `client` reach the client from `reply_from`.
#[derive(Clone, Copy)]
struct Route {
    server: SocketAddr,
    client: SocketAddr,
    reply_from: SocketAddr,
    up: bool,
}

fn route(server: SocketAddr, client: SocketAddr) -> Route {
    Route {
        server,
        client,
        reply_from: server,
        up: true,
    }
}

/// An established P2P pair, and its two paths: the one it was dialed on, and a direct one.
fn p2p_pair() -> (Pair, [Route; 2]) {
    let mut p = Pair::with_transport(TransportConfig {
        p2p: true,
        active_connection_id_limit: 10,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let direct = route(
        "198.51.100.2:4433".parse().unwrap(),
        "203.0.113.9:7000".parse().unwrap(),
    );
    let routes = [route(p.server.addr, p.client.addr), direct];
    (p, routes)
}

impl Pair {
    /// Like `run`, over `routes`. Returns the destination and size of every client datagram.
    fn run_paths(&mut self, routes: &[Route], dur: Duration) -> Vec<(SocketAddr, usize)> {
        type Queue = VecDeque<(Instant, SocketAddr, Vec<u8>)>;
        let (mut to_s, mut to_c): (Queue, Queue) = Default::default();
        let mut sent = Vec::new();
        let mut sink = VecDeque::new();
        let end = self.now + dur;
        for _ in 0..200_000 {
            let now = self.now;
            let mut buf = Vec::new();
            for c in self.client.conns.values_mut() {
                while let Some(t) = c.poll_transmit(now, &mut buf) {
                    sent.push((t.destination, t.size));
                    if let Some(r) = routes.iter().find(|r| r.up && r.server == t.destination) {
                        to_s.push_back((now + LATENCY, r.client, buf.clone()));
                    }
                }
            }
            for c in self.server.conns.values_mut() {
                while let Some(t) = c.poll_transmit(now, &mut buf) {
                    if let Some(r) = routes.iter().find(|r| r.up && r.client == t.destination) {
                        to_c.push_back((now + LATENCY, r.reply_from, buf.clone()));
                    }
                }
            }
            self.client.pump();
            self.server.pump();
            let mut moved = false;
            while to_s.front().is_some_and(|(t, ..)| *t <= now) {
                let (_, from, d) = to_s.pop_front().unwrap();
                self.server.deliver(now, from, d, None, &mut sink);
                moved = true;
            }
            while to_c.front().is_some_and(|(t, ..)| *t <= now) {
                let (_, from, d) = to_c.pop_front().unwrap();
                self.client.deliver(now, from, d, None, &mut sink);
                moved = true;
            }
            if moved {
                continue;
            }
            let wire = to_s.iter().chain(&to_c).map(|(t, ..)| *t);
            let timers = (self.client.conns.values())
                .chain(self.server.conns.values())
                .filter_map(|c| c.poll_timeout());
            match wire.chain(timers).min() {
                Some(t) if t <= end => {
                    self.now = self.now.max(t);
                    let now = self.now;
                    for c in (self.client.conns.values_mut()).chain(self.server.conns.values_mut())
                    {
                        if c.poll_timeout().is_some_and(|t| t <= now) {
                            c.handle_timeout(now);
                        }
                    }
                    self.client.pump();
                    self.server.pump();
                }
                _ => {
                    self.now = end;
                    return sent;
                }
            }
        }
        panic!("simulation did not settle");
    }

    /// Sends `len` bytes from the client over `routes` and checks they all arrive.
    fn stream_over(&mut self, routes: &[Route], len: usize) {
        use crate::frame::Dir;
        let id = self.client.conn().streams().open(Dir::Uni).unwrap();
        let data = vec![5u8; len];
        let mut written = self.client.conn().streams().write(id, &data).unwrap();
        let (mut read, mut ids) = (0, Vec::new());
        for _ in 0..200 {
            if written < len {
                written += self
                    .client
                    .conn()
                    .streams()
                    .write(id, &data[written..])
                    .unwrap_or(0);
            }
            self.run_paths(routes, Duration::from_millis(50));
            let s = self.server.conn().streams();
            while let Some(id) = s.accept(Dir::Uni) {
                ids.push(id);
            }
            for &id in &ids {
                while let Ok(Some(chunk)) = s.read(id) {
                    read += chunk.len();
                }
            }
            if read == len {
                return;
            }
        }
        panic!("{read} of {len} bytes arrived");
    }
}

#[test]
fn probe_path_validates_a_direct_path_and_both_ends_switch_to_it() {
    let (mut p, routes) = p2p_pair();
    let [relay, direct] = routes;
    p.client.conn().probe_path(p.now, direct.server).unwrap();
    p.run_paths(&routes, Duration::from_secs(1));
    assert!(p.client.has(&Event::PathValidated(direct.server)));
    assert!(
        p.server.has(&Event::PeerReflexive(direct.client)),
        "the server learns the client's address on the direct path"
    );
    let c = p.client.conn();
    assert_ne!(c.path_cid(direct.server), Some(c.remote_cids.active()));
    let s = p.server.conn();
    assert_ne!(s.path_cid(direct.client), Some(s.remote_cids.active()));
    let c = p.client.conn();
    assert_eq!(c.switch_path(direct.server), Ok(()));
    p.run_paths(&routes, Duration::from_secs(1));
    assert_eq!(p.client.conn().remote_address(), direct.server);
    let s = p.server.conn();
    assert_eq!(
        s.remote_address(),
        direct.client,
        "the server follows (§9.3)"
    );
    assert!(s.address_validated);
    p.stream_over(&routes, 200_000);
    // The client keeps the relay path, validated.
    let c = p.client.conn();
    assert!(c.path(relay.server).is_some_and(|p| p.validated));
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn the_server_starts_afresh_on_a_path_it_probed_itself() {
    let (mut p, routes) = p2p_pair();
    let [_, direct] = routes;
    p.server.conn().probe_path(p.now, direct.client).unwrap();
    p.client.conn().probe_path(p.now, direct.server).unwrap();
    p.run_paths(&routes, Duration::from_secs(1));
    assert!(p.server.has(&Event::PathValidated(direct.client)));
    assert!(p.client.has(&Event::PathValidated(direct.server)));
    let gen_before = p.server.conn().path_gen;
    assert_eq!(p.client.conn().switch_path(direct.server), Ok(()));
    p.run_paths(&routes, Duration::from_millis(200));
    let s = p.server.conn();
    assert_eq!(s.remote_address(), direct.client);
    // RFC 9000 §9.4: the relay path's RTT and congestion state do not carry to a new IP.
    assert_ne!(s.path_gen, gen_before);
}

#[test]
fn a_response_from_another_address_does_not_validate_the_path() {
    let (mut p, mut routes) = p2p_pair();
    let direct = routes[1].server;
    // Whoever answers on this path is not at the address the challenge went to.
    routes[1].reply_from = "198.51.100.3:4433".parse().unwrap();
    p.client.conn().probe_path(p.now, direct).unwrap();
    p.run_paths(&routes, Duration::from_secs(4));
    assert!(!p.client.has(&Event::PathValidated(direct)));
    assert!(p.client.has(&Event::PathFailed(direct)));
    let c = p.client.conn();
    assert_eq!(c.switch_path(direct), Err(PathError::NotValidated));
    assert!(c.path(direct).is_none(), "a failed path leaves the table");
}

#[test]
fn probes_to_a_silent_address_stay_unpadded_and_stop_after_five() {
    let (mut p, routes) = p2p_pair();
    let victim: SocketAddr = "192.0.2.99:53".parse().unwrap();
    p.client.conn().probe_path(p.now, victim).unwrap();
    let sent = p.run_paths(&routes, Duration::from_secs(10));
    let probes: Vec<usize> = (sent.iter())
        .filter(|(to, _)| *to == victim)
        .map(|(_, len)| *len)
        .collect();
    assert_eq!(probes.len(), 5, "{probes:?}");
    assert!(
        probes.iter().all(|&len| len < 100),
        "RFC 9000 §8.2.1: no padding for an address that sent nothing: {probes:?}"
    );
    assert!(p.client.has(&Event::PathFailed(victim)));
}

#[test]
fn the_padded_round_trip_needs_a_full_size_answer() {
    let (mut p, _) = p2p_pair();
    let now = p.now;
    let c = p.client.conn();
    let addr: SocketAddr = "198.51.100.2:4433".parse().unwrap();
    c.probe_path(now, addr).unwrap();
    let dcid = c.rx_dcid;
    fn probe(c: &mut Connection, addr: SocketAddr) -> &mut Path {
        c.paths.iter_mut().find(|p| p.remote == addr).unwrap()
    }
    let data = {
        let q = probe(c, addr).probe.as_mut().unwrap();
        q.answered = true;
        q.data
    };
    let response = [Frame::PathResponse(data)];
    inject_from(
        c,
        now,
        Rx {
            from: addr,
            len: 100,
        },
        dcid,
        &response,
    );
    assert!(
        !probe(c, addr).validated,
        "a small answer does not show the path carries 1200 bytes"
    );
    let len = MIN_INITIAL_SIZE;
    inject_from(c, now, Rx { from: addr, len }, dcid, &response);
    assert!(probe(c, addr).validated);
    assert!(std::iter::from_fn(|| c.poll_event()).any(|e| e == Event::PathValidated(addr)));
}

#[test]
fn a_client_takes_only_probing_datagrams_from_other_addresses_after_confirmation() {
    let (mut p, _) = p2p_pair();
    let now = p.now;
    let other: SocketAddr = "203.0.113.50:9000".parse().unwrap();
    // A server probe toward `other`, and an ordinary packet, both reach the client from `other`.
    p.server.conn().probe_path(now, other).unwrap();
    let mut buf = Vec::new();
    let t = p.server.conn().poll_transmit(now, &mut buf).unwrap();
    assert_eq!(t.destination, other);
    let probe = buf.clone();
    p.server.conn().ping();
    p.server.conn().poll_transmit(now, &mut buf).unwrap();
    let ping = buf.clone();
    let mut sink = VecDeque::new();
    let responses = |p: &mut Pair| {
        let c = p.client.conn();
        c.spaces[SpaceId::Data].pending.path_responses.len()
    };
    p.client.conn().handshake_confirmed = false;
    p.client.deliver(now, other, probe.clone(), None, &mut sink);
    assert_eq!(
        responses(&mut p),
        0,
        "dropped before confirmation (RFC 9000 §9)"
    );
    assert!(!p.client.has(&Event::PeerReflexive(other)));
    p.client.conn().handshake_confirmed = true;
    let before = p.client.conn().spaces[SpaceId::Data].largest_received;
    p.client.deliver(now, other, ping, None, &mut sink);
    assert_eq!(
        p.client.conn().spaces[SpaceId::Data].largest_received,
        before,
        "a non-probing frame from another address is still dropped"
    );
    p.client.deliver(now, other, probe, None, &mut sink);
    assert_eq!(responses(&mut p), 1, "the probe is answered");
    assert!(p.client.has(&Event::PeerReflexive(other)));
    assert_eq!(p.client.conn().remote_address(), p.server.addr);
}

#[test]
fn probes_from_many_addresses_keep_the_table_and_the_event_queue_bounded() {
    let (mut p, _) = p2p_pair();
    let now = p.now;
    let s = p.server.conn();
    let fallback: SocketAddr = "[fd72:6177:6179::1]:1".parse().unwrap();
    s.set_fallback_path(fallback);
    let fresh = s
        .local_cids
        .issued
        .values()
        .copied()
        .find(|c| *c != s.rx_dcid)
        .unwrap();
    for i in 0..100u8 {
        let from = SocketAddr::from(([203, 0, 113, i], 9000));
        let rx = Rx { from, len: 1200 };
        inject_from(s, now, rx, fresh, &[Frame::PathChallenge([i; 8])]);
        s.probe_path(now, SocketAddr::from(([198, 51, 100, i], 9000)))
            .unwrap();
    }
    assert!(s.paths.len() <= MAX_PATHS, "{} paths", s.paths.len());
    assert!(s.path(fallback).is_some(), "the fallback is never evicted");
    let reflexive = (s.events.iter())
        .filter(|e| matches!(e, Event::PeerReflexive(_)))
        .count();
    assert_eq!(reflexive, MAX_REFLEXIVE_EVENTS as usize);
    let held = s.remote_cids.by_seq.len() as u64;
    assert!(held <= s.config.transport.active_connection_id_limit);
}

#[test]
fn two_ptos_on_the_direct_path_send_the_client_back_to_the_fallback() {
    let (mut p, mut routes) = p2p_pair();
    let [relay, direct] = routes;
    p.client.conn().set_fallback_path(relay.server);
    p.client.conn().probe_path(p.now, direct.server).unwrap();
    p.run_paths(&routes, Duration::from_secs(1));
    p.client.conn().switch_path(direct.server).unwrap();
    p.run_paths(&routes, Duration::from_secs(1));
    assert_eq!(p.server.conn().remote_address(), direct.client);
    routes[1].up = false;
    p.stream_over(&routes, 50_000);
    let c = p.client.conn();
    assert_eq!(c.remote_address(), relay.server);
    assert!(
        c.path(direct.server).is_some_and(|p| !p.validated),
        "the dead path needs a new probe"
    );
    assert_eq!(p.server.conn().remote_address(), relay.client);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn keep_alive_pings_hold_an_idle_connection_open() {
    let mut p = Pair::with_transport(TransportConfig {
        keep_alive_interval: Some(Duration::from_secs(10)),
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(120));
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
    let now = p.now;
    let c = p.client.conn();
    let last = c.spaces[SpaceId::Data].last_ack_eliciting_sent.unwrap();
    assert!(
        now - last <= Duration::from_secs(10),
        "{:?} ago",
        now - last
    );
}

#[test]
fn a_connection_that_stops_sending_drops_its_pooled_send_segments() {
    use crate::frame::Dir;

    let mut p = Pair::with_transport(TransportConfig {
        max_data: 8 << 20,
        max_stream_data: 8 << 20,
        keep_alive_interval: Some(Duration::from_secs(1)),
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    let id = p.client.conn().streams().open(Dir::Bidi).unwrap();
    let data = vec![9u8; 1 << 20];
    let mut written = 0;
    for _ in 0..2_000 {
        if written < data.len() {
            written += p
                .client
                .conn()
                .streams()
                .write(id, &data[written..])
                .unwrap_or(0);
        }
        let s = p.server.conn().streams();
        while let Some(sid) = s.accept(Dir::Bidi) {
            while let Ok(Some(_)) = s.read(sid) {}
        }
        p.run(Duration::from_millis(2));
        if written == data.len() && p.client.conn().streams().pooled_segments() > 0 {
            break;
        }
    }
    assert_eq!(written, data.len());
    assert!(p.client.conn().streams().pooled_segments() > 0);
    // Keep-alive pings keep the acks coming while the stream sends nothing.
    p.run(Duration::from_secs(3));
    assert_eq!(p.client.conn().streams().pooled_segments(), 0);
    assert!(p.client.lost_reason().is_none() && p.server.lost_reason().is_none());
}

#[test]
fn a_batch_of_datagrams_leaves_the_loss_timer_current() {
    use crate::frame::Dir;

    let mut p = Pair::with_transport(TransportConfig {
        max_data: 1 << 20,
        max_stream_data: 1 << 20,
        ..TransportConfig::default()
    });
    p.run(Duration::from_secs(1));
    assert!(p.established());
    let id = p.client.conn().streams().open(Dir::Uni).unwrap();
    p.client.conn().streams().write(id, &[1; 32 << 10]).unwrap();
    let now = p.now;
    let c = p.client.conn();
    assert!(c.loss_timer.is_none(), "nothing in flight yet");
    let mut buf = Vec::new();
    assert!(c.poll_transmit_batch(now, &mut buf, 8).is_some());
    let timer = c.loss_timer;
    assert!(timer.is_some(), "the batch is in flight");
    c.set_loss_timer(now);
    assert_eq!(c.loss_timer, timer);
}

#[test]
fn after_a_move_on_a_new_cid_the_old_path_is_probed_on_its_own_cid() {
    let mut p = Pair::new();
    p.run(Duration::from_secs(1));
    let (real, now) = (p.client.addr, p.now);
    let s = p.server.conn();
    let fresh = s
        .local_cids
        .issued
        .values()
        .copied()
        .find(|c| *c != s.rx_dcid)
        .unwrap();
    let old_cid = s.remote_cids.active();
    let elsewhere: SocketAddr = "198.51.100.7:5000".parse().unwrap();
    let rx = Rx {
        from: elsewhere,
        len: 1200,
    };
    inject_from(s, now, rx, fresh, &[Frame::Ping]);
    assert_eq!(s.remote_address(), elsewhere);
    assert_ne!(s.remote_cids.active(), old_cid);
    let mut buf = Vec::new();
    let mut probed = false;
    while let Some(t) = s.poll_transmit(now, &mut buf) {
        if t.destination == real {
            assert_eq!(sent_dcid(s, &buf), old_cid);
            assert_eq!(t.size, MIN_INITIAL_SIZE);
            probed = true;
        }
        buf.clear();
    }
    assert!(probed, "RFC 9000 §9.3.3");
}

/// An established pair where only the sides marked true send `rawayan_p2p`.
fn p2p_sides(client: bool, server: bool) -> Pair {
    let t = |p2p| {
        Arc::new(TransportConfig {
            p2p,
            ..TransportConfig::default()
        })
    };
    let mut client_cfg = EndpointConfig::new([3; 32]);
    client_cfg.transport = t(client);
    let mut p = Pair::build(
        |c| c.transport = t(server),
        client_cfg,
        client_tls(ALPN),
        server_tls(),
    );
    p.run(Duration::from_secs(1));
    assert!(p.established());
    p
}

fn candidates(round: u64, addrs: &[&str]) -> Frame<'static> {
    Frame::Candidates(Candidates {
        round,
        addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
    })
}

#[test]
fn p2p_is_on_only_when_both_sides_send_rawayan_p2p() {
    let addr: SocketAddr = "203.0.113.9:7000".parse().unwrap();
    for (client, server) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut p = p2p_sides(client, server);
        let both = client && server;
        for (peer, peer_sent) in [(&mut p.client, server), (&mut p.server, client)] {
            let c = peer.conn();
            assert_eq!(c.peer_params.as_ref().unwrap().rawayan_p2p, peer_sent);
            assert_eq!(c.p2p(), both, "client {client}, server {server}");
            let res = c.set_local_candidates(1, &[addr]);
            assert_eq!(
                res,
                if both {
                    Ok(())
                } else {
                    Err(PathError::NotNegotiated)
                }
            );
        }
    }
}

#[test]
fn candidates_reach_the_peer_and_raise_one_event() {
    let (mut p, _) = p2p_pair();
    let addrs: Vec<SocketAddr> = (0..10u16)
        .map(|i| SocketAddr::from(([203, 0, 113, 9], 7000 + i)))
        .collect();
    p.client.conn().set_local_candidates(1, &addrs).unwrap();
    p.run(Duration::from_secs(1));
    assert_eq!(p.server.conn().peer_candidates(), &addrs[..MAX_CANDIDATES]);
    let events = p.server.events.iter().filter(|e| **e == Event::Candidates);
    assert_eq!(events.count(), 1);
    assert!(p.client.conn().peer_candidates().is_empty());
}

#[test]
fn a_stale_candidates_round_is_ignored() {
    let (mut p, _) = p2p_pair();
    let now = p.now;
    let c = p.server.conn();
    inject(c, now, &[candidates(2, &["203.0.113.9:7000"])]);
    inject(c, now, &[candidates(1, &["198.51.100.1:9000"])]);
    inject(c, now, &[candidates(2, &["198.51.100.1:9000"])]);
    let newest: SocketAddr = "203.0.113.9:7000".parse().unwrap();
    assert_eq!(c.peer_candidates(), &[newest]);
    // Newer rounds while one event waits add no second one.
    inject(c, now, &[candidates(3, &["198.51.100.1:9000"])]);
    inject(c, now, &[candidates(4, &[])]);
    assert!(c.peer_candidates().is_empty());
    let queued = c.events.iter().filter(|e| **e == Event::Candidates).count();
    assert_eq!(queued, 1);
    assert!(!c.is_closed());
}

#[test]
fn the_newest_candidates_round_is_sent_again_after_a_loss() {
    let (mut p, _) = p2p_pair();
    let old: SocketAddr = "198.51.100.1:9000".parse().unwrap();
    let new: SocketAddr = "203.0.113.9:7000".parse().unwrap();
    p.drop_to_server = Box::new(|_| true);
    p.client.conn().set_local_candidates(1, &[old]).unwrap();
    p.run(Duration::from_millis(1));
    p.client.conn().set_local_candidates(2, &[new]).unwrap();
    p.run(Duration::from_millis(1));
    let carrying = |c: &mut Connection, round| {
        let sent = c.spaces[SpaceId::Data].sent.iter();
        sent.filter(|s| s.candidates == round).count()
    };
    assert_eq!(carrying(p.client.conn(), 1), 1);
    assert_eq!(carrying(p.client.conn(), 2), 1);
    p.drop_to_server = Box::new(|_| false);
    p.run(Duration::from_secs(2));
    assert_eq!(p.server.conn().peer_candidates(), &[new]);
    assert!(p.server.has(&Event::Candidates));
}

#[test]
fn a_lost_stale_candidates_round_sends_nothing_again() {
    let (mut p, _) = p2p_pair();
    let old: SocketAddr = "198.51.100.1:9000".parse().unwrap();
    let new: SocketAddr = "203.0.113.9:7000".parse().unwrap();
    p.drop_to_server = Box::new(|_| true);
    p.client.conn().set_local_candidates(1, &[old]).unwrap();
    p.run(Duration::from_millis(1));
    p.drop_to_server = Box::new(|_| false);
    p.client.conn().set_local_candidates(2, &[new]).unwrap();
    let mut acked = false;
    for _ in 0..400 {
        p.run(Duration::from_millis(5));
        let sent = p.client.conn().spaces[SpaceId::Data].sent.iter();
        let round2 = sent.filter(|s| s.candidates == 2).count();
        assert!(
            !(acked && round2 > 0),
            "round 1 was lost after round 2 arrived, so nothing is resent"
        );
        acked |= round2 == 0;
    }
    assert!(acked);
    assert_eq!(p.server.conn().peer_candidates(), &[new]);
}

#[test]
fn a_candidates_round_not_above_the_last_is_refused() {
    let (mut p, _) = p2p_pair();
    let first: SocketAddr = "203.0.113.9:7000".parse().unwrap();
    let other: SocketAddr = "198.51.100.1:9000".parse().unwrap();
    let c = p.client.conn();
    assert_eq!(
        c.set_local_candidates(0, &[other]),
        Err(PathError::InvalidRound)
    );
    c.set_local_candidates(3, &[first]).unwrap();
    for round in [0, 2, 3] {
        let res = c.set_local_candidates(round, &[other]);
        assert_eq!(res, Err(PathError::InvalidRound), "round {round}");
    }
    p.run(Duration::from_secs(1));
    assert_eq!(p.server.conn().peer_candidates(), &[first]);
    p.client.conn().set_local_candidates(4, &[other]).unwrap();
}

#[test]
fn candidates_without_rawayan_p2p_from_both_sides_are_frame_encoding_errors() {
    for (client, server) in [(false, false), (true, false), (false, true)] {
        let mut p = p2p_sides(client, server);
        let now = p.now;
        for peer in [&mut p.client, &mut p.server] {
            let c = peer.conn();
            inject(c, now, &[candidates(1, &["203.0.113.9:7000"])]);
            assert_eq!(
                local_error(c),
                Some(TransportErrorCode::FRAME_ENCODING_ERROR),
                "client {client}, server {server}"
            );
        }
    }
}

#[test]
fn candidates_in_zero_rtt_or_handshake_packets_are_refused() {
    for (id, kind) in [
        (SpaceId::Data, PacketKind::ZeroRtt),
        (SpaceId::Handshake, PacketKind::Handshake),
    ] {
        let (mut p, _) = p2p_pair();
        let now = p.now;
        let c = p.server.conn();
        let mut payload = Vec::new();
        candidates(1, &["203.0.113.9:7000"]).encode(&mut payload);
        let header = PacketHeader::Short {
            dcid: ConnectionId::default(),
        };
        let rx = on_path(c);
        assert!(
            c.process_payload(now, id, kind, header, rx, &payload)
                .is_none()
        );
        assert_eq!(local_error(c), Some(TransportErrorCode::PROTOCOL_VIOLATION));
        assert!(c.peer_candidates().is_empty());
    }
}
