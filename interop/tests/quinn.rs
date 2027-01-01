//! rawayan against quinn over real UDP sockets on localhost.

use std::collections::HashMap;
use std::io::IoSliceMut;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use quinn_udp::{RecvMeta, UdpSocketState};
use rawayan_proto::conn::{Connection, ConnectionError, Event, TransportConfig};
use rawayan_proto::ecn::{EcnCodepoint, EcnState};
use rawayan_proto::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::frame::Dir;
use rawayan_proto::random::OsRandom;
use rawayan_proto::stream::StreamId;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const ALPN: &[u8] = b"rawayan-test";
const CA: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf_key.pk8");

fn roots() -> rustls::RootCertStore {
    let mut r = rustls::RootCertStore::empty();
    r.add(CertificateDer::from(CA.to_vec())).unwrap();
    r
}

fn key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()))
}

/// The interop runner's ns-3 `drop-rate` model: `percent`% lost, at most 3 in a row, seeded; the default loses nothing.
#[derive(Default)]
struct Dropper {
    seed: u64,
    percent: u64,
    run: u32,
}

impl Dropper {
    fn new(seed: u64, percent: u64) -> Self {
        Self {
            seed,
            percent,
            run: 0,
        }
    }

    fn lose(&mut self) -> bool {
        self.seed = self
            .seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let lose = self.run < 3 && (self.seed >> 33) % 100 < self.percent;
        self.run = if lose { self.run + 1 } else { 0 };
        lose
    }
}

/// One rawayan endpoint on a blocking UDP socket.
struct Rawayan {
    socket: UdpSocket,
    /// Set when ECN marks pass through: they travel in `sendmsg` and `recvmsg` control messages.
    udp: Option<UdpSocketState>,
    ep: Endpoint,
    conns: HashMap<ConnectionHandle, Connection>,
    events: Vec<Event>,
    /// Losses applied to what this endpoint sends and receives, so either role emulates the runner's link.
    loss_out: Dropper,
    loss_in: Dropper,
    /// Start a key update as soon as the last one allows it.
    update_keys: bool,
    key_phase: bool,
    key_updates: u32,
}

impl Rawayan {
    fn new(server: Option<Arc<rustls::ServerConfig>>) -> Self {
        Self::build(server, false, TransportConfig::default())
    }

    /// DATAGRAM on, with quinn's default limit.
    fn with_datagrams(server: Option<Arc<rustls::ServerConfig>>) -> Self {
        let t = TransportConfig {
            max_datagram_frame_size: 65535,
            ..TransportConfig::default()
        };
        Self::build(server, false, t)
    }

    fn with_ecn(server: Option<Arc<rustls::ServerConfig>>) -> Self {
        Self::build(server, true, TransportConfig::default())
    }

    fn build(server: Option<Arc<rustls::ServerConfig>>, ecn: bool, t: TransportConfig) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp = ecn.then(|| UdpSocketState::new((&socket).into()).unwrap());
        // quinn-udp leaves the socket non-blocking; `step` waits on a read timeout instead.
        socket.set_nonblocking(false).unwrap();
        let mut reset_key = [0u8; 32];
        rawayan_proto::random::Random::fill(&mut OsRandom, &mut reset_key);
        let mut config = EndpointConfig::new(reset_key);
        config.transport = Arc::new(t);
        let ep = Endpoint::new(Arc::new(config), server, Box::new(OsRandom), Instant::now());
        Self {
            socket,
            udp,
            ep,
            conns: HashMap::new(),
            events: Vec::new(),
            loss_out: Dropper::default(),
            loss_in: Dropper::default(),
            update_keys: false,
            key_phase: false,
            key_updates: 0,
        }
    }

    fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    fn conn(&mut self) -> &mut Connection {
        self.conns.values_mut().next().unwrap()
    }

    /// Sends, waits for one datagram or timer, and processes it.
    fn step(&mut self) {
        let now = Instant::now();
        let mut buf = Vec::new();
        for c in self.conns.values_mut() {
            while let Some(t) = c.poll_transmit(now, &mut buf) {
                if !self.loss_out.lose() {
                    send(&self.socket, self.udp.as_ref(), &buf, t.destination, t.ecn);
                }
            }
        }
        for (h, c) in &mut self.conns {
            while let Some(e) = c.poll_endpoint_event() {
                self.ep.handle_event(*h, e);
            }
            while let Some(e) = c.poll_event() {
                self.events.push(e);
            }
        }
        let wait = self
            .conns
            .values()
            .filter_map(|c| c.poll_timeout())
            .min()
            .map_or(Duration::from_millis(20), |t| {
                t.saturating_duration_since(now)
            })
            .clamp(Duration::from_millis(1), Duration::from_millis(20));
        self.socket.set_read_timeout(Some(wait)).unwrap();
        // 64 KiB: on Linux quinn-udp turns on GRO, which joins datagrams of `stride` bytes.
        let mut rx = vec![0u8; 1 << 16];
        let got = match &self.udp {
            Some(state) => {
                let mut meta = [RecvMeta::default()];
                let bufs = &mut [IoSliceMut::new(&mut rx)];
                state
                    .recv((&self.socket).into(), bufs, &mut meta)
                    .ok()
                    .map(|_| (meta[0].addr, meta[0].len, meta[0].stride, meta[0].ecn))
            }
            None => self
                .socket
                .recv_from(&mut rx)
                .ok()
                .map(|(n, from)| (from, n, n, None)),
        };
        if let Some((from, len, stride, ecn)) = got {
            let now = Instant::now();
            let ecn = ecn.map(|e| match e {
                quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
                quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
                quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
            });
            for d in rx[..len].chunks(stride.max(1)) {
                if self.loss_in.lose() {
                    continue;
                }
                let mut data = d.to_vec();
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
                    Some(DatagramEvent::Respond(bytes)) if !self.loss_out.lose() => {
                        send(&self.socket, self.udp.as_ref(), &bytes, from, None);
                    }
                    _ => {}
                }
            }
        }
        let now = Instant::now();
        for c in self.conns.values_mut() {
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
            if self.update_keys {
                c.force_key_update(now);
            }
            if c.key_phase() != self.key_phase {
                self.key_phase = c.key_phase();
                self.key_updates += 1;
            }
        }
    }

    fn run_until(&mut self, mut done: impl FnMut(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            assert!(
                Instant::now() < deadline,
                "timed out; events: {:?}",
                self.events
            );
            self.step();
        }
    }
}

/// Sends one datagram; only the quinn-udp path puts `ecn` in the IP header.
fn send(
    socket: &UdpSocket,
    udp: Option<&UdpSocketState>,
    data: &[u8],
    to: SocketAddr,
    ecn: Option<EcnCodepoint>,
) {
    let Some(state) = udp else {
        socket.send_to(data, to).unwrap();
        return;
    };
    let ecn = ecn.map(|e| match e {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    });
    let t = quinn_udp::Transmit {
        destination: to,
        ecn,
        contents: data,
        segment_size: None,
        src_ip: None,
    };
    state.send(socket.into(), &t).unwrap();
}

/// Reads `id` to the end and writes everything back, then finishes.
fn echo(q: &mut Rawayan, id: StreamId) {
    let (mut buf, mut sent, mut fin) = (Vec::new(), 0, false);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            Instant::now() < deadline,
            "echo timed out; events: {:?}",
            q.events
        );
        let s = q.conn().streams();
        while let Ok(r) = s.read(id) {
            match r {
                Some(chunk) => buf.extend(chunk),
                None => fin = true,
            }
        }
        if sent < buf.len()
            && let Ok(n) = s.write(id, &buf[sent..])
        {
            sent += n;
        }
        if fin && sent == buf.len() {
            s.finish(id).unwrap();
            return;
        }
        q.step();
    }
}

fn payload() -> Vec<u8> {
    (0..300_000u32).map(|i| (i % 251) as u8).collect()
}

fn rawayan_client_tls() -> Arc<rustls::ClientConfig> {
    let mut c =
        rustls::ClientConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

fn rawayan_server_tls() -> Arc<rustls::ServerConfig> {
    rawayan_server_tls_with(0)
}

fn rawayan_server_tls_with(max_early_data_size: u32) -> Arc<rustls::ServerConfig> {
    let mut s =
        rustls::ServerConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
            .unwrap();
    s.alpn_protocols = vec![ALPN.to_vec()];
    s.max_early_data_size = max_early_data_size;
    Arc::new(s)
}

#[test]
fn rawayan_client_to_quinn_server() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
    .unwrap();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let server = rt
        .block_on(async { quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    let closed = rt.spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let data = recv.read_to_end(1 << 20).await.unwrap();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        conn.closed().await
    });

    let mut q = Rawayan::new(None);
    let (h, c) =
        q.ep.connect(
            Instant::now(),
            rawayan_client_tls(),
            server_addr,
            "localhost",
        )
        .unwrap();
    q.conns.insert(h, c);
    q.run_until(|q| q.events.contains(&Event::HandshakeConfirmed));
    assert_eq!(q.conn().alpn_protocol(), Some(ALPN));

    let data = payload();
    let id = q.conn().streams().open(Dir::Bidi).unwrap();
    let (mut written, mut back, mut fin) = (0, Vec::new(), false);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !fin {
        assert!(
            Instant::now() < deadline,
            "echo timed out; events: {:?}",
            q.events
        );
        let s = q.conn().streams();
        if written < data.len()
            && let Ok(n) = s.write(id, &data[written..])
        {
            written += n;
            if written == data.len() {
                s.finish(id).unwrap();
            }
        }
        while let Ok(r) = s.read(id) {
            match r {
                Some(chunk) => back.extend(chunk),
                None => fin = true,
            }
        }
        q.step();
    }
    assert!(back == data, "echo differs");
    assert!(
        !q.events
            .iter()
            .any(|e| matches!(e, Event::ConnectionLost(_))),
        "{:?}",
        q.events
    );

    let now = Instant::now();
    q.conn().close(now, 42, b"bye");
    q.step();
    let reason = rt
        .block_on(async { tokio::time::timeout(Duration::from_secs(5), closed).await })
        .unwrap()
        .unwrap();
    match reason {
        quinn::ConnectionError::ApplicationClosed(c) => {
            assert_eq!(c.error_code, quinn::VarInt::from_u32(42));
            assert_eq!(&c.reason[..], b"bye");
        }
        other => panic!("quinn saw {other:?}"),
    }
}

#[test]
fn quinn_client_to_rawayan_server() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::new(Some(rawayan_server_tls()));
    let server_addr = q.addr();

    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots())
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let task = rt.spawn(async move {
        let conn = client
            .connect_with(client_cfg, server_addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let data = payload();
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
        let back = recv.read_to_end(1 << 20).await.unwrap();
        assert!(back == data, "echo differs");
        conn.close(quinn::VarInt::from_u32(7), b"done");
        client.wait_idle().await;
    });

    q.run_until(|q| q.conns.values().any(|c| !c.is_handshaking()));
    let id = loop {
        if let Some(id) = q.conn().streams().accept(Dir::Bidi) {
            break id;
        }
        q.step();
    };
    echo(&mut q, id);
    q.run_until(|q| {
        q.events
            .iter()
            .any(|e| matches!(e, Event::ConnectionLost(_)))
    });
    assert!(
        q.events.contains(&Event::HandshakeConfirmed),
        "{:?}",
        q.events
    );
    assert!(q.events.contains(&Event::ConnectionLost(
        ConnectionError::PeerApplicationClose {
            code: 7,
            reason: b"done".to_vec()
        }
    )));
    rt.block_on(task).unwrap();
}

/// Opens a stream, sends `data` with FIN, and reads the echo back.
fn echo_through(q: &mut Rawayan, data: &[u8]) -> Vec<u8> {
    let id = q.conn().streams().open(Dir::Bidi).unwrap();
    assert_eq!(q.conn().streams().write(id, data), Ok(data.len()));
    q.conn().streams().finish(id).unwrap();
    let mut back = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            Instant::now() < deadline,
            "echo timed out; events: {:?}",
            q.events
        );
        match q.conn().streams().read(id) {
            Ok(Some(chunk)) => back.extend(chunk),
            Ok(None) => return back,
            Err(_) => q.step(),
        }
    }
}

#[test]
fn rawayan_client_sends_zero_rtt_to_quinn() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
    .unwrap();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = rt
        .block_on(async {
            quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                "127.0.0.1:0".parse().unwrap(),
            )
        })
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    rt.spawn(async move {
        while let Some(incoming) = server.accept().await {
            let conn = incoming.await.unwrap();
            tokio::spawn(async move {
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let data = recv.read_to_end(1 << 16).await.unwrap();
                    send.write_all(&data).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });

    let mut client_tls = Arc::unwrap_or_clone(rawayan_client_tls());
    client_tls.enable_early_data = true;
    let client_tls = Arc::new(client_tls);
    let mut q = Rawayan::new(None);
    for round in 0..2 {
        let (h, c) =
            q.ep.connect(Instant::now(), client_tls.clone(), server_addr, "localhost")
                .unwrap();
        q.conns.clear();
        q.events.clear();
        q.conns.insert(h, c);
        if round == 0 {
            q.run_until(|q| q.events.contains(&Event::HandshakeConfirmed));
            // Wait for the session ticket that arrives after the handshake.
            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(200) {
                q.step();
            }
        }
        assert_eq!(echo_through(&mut q, b"hello quinn"), b"hello quinn");
        q.run_until(|q| q.events.contains(&Event::HandshakeConfirmed));
        assert_eq!(q.conn().zero_rtt_accepted(), round == 1, "round {round}");
        let now = Instant::now();
        q.conn().close(now, 0, b"");
        q.step();
    }
}

#[test]
fn quinn_client_sends_zero_rtt_to_rawayan() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::new(Some(rawayan_server_tls_with(u32::MAX)));
    let server_addr = q.addr();

    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots())
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_early_data = true;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let client_cfg = quinn::ClientConfig::new(Arc::new(crypto));
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let task = rt.spawn(async move {
        let mut accepted = Vec::new();
        for round in 0..2 {
            let connecting = client
                .connect_with(client_cfg.clone(), server_addr, "localhost")
                .unwrap();
            let (conn, zero) = match connecting.into_0rtt() {
                Ok((conn, zero)) => (conn, Some(zero)),
                Err(connecting) => (connecting.await.unwrap(), None),
            };
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"hello rawayan").await.unwrap();
            send.finish().unwrap();
            assert_eq!(recv.read_to_end(1 << 16).await.unwrap(), b"hello rawayan");
            if let Some(zero) = zero {
                accepted.push((round, zero.await));
            }
            if round == 0 {
                // Give the session ticket time to arrive.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            conn.close(quinn::VarInt::from_u32(0), b"");
        }
        client.wait_idle().await;
        accepted
    });

    let mut echo: HashMap<(ConnectionHandle, StreamId), (Vec<u8>, bool)> = HashMap::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !task.is_finished() {
        assert!(
            Instant::now() < deadline,
            "timed out; events: {:?}",
            q.events
        );
        q.step();
        for (&h, c) in q.conns.iter_mut() {
            while let Some(id) = c.streams().accept(Dir::Bidi) {
                echo.insert((h, id), (Vec::new(), false));
            }
            for (&(eh, id), (buf, done)) in echo.iter_mut() {
                if eh != h || *done {
                    continue;
                }
                let mut fin = false;
                while let Ok(r) = c.streams().read(id) {
                    match r {
                        Some(chunk) => buf.extend(chunk),
                        None => {
                            fin = true;
                            break;
                        }
                    }
                }
                if fin {
                    c.streams().write(id, buf).unwrap();
                    c.streams().finish(id).unwrap();
                    *done = true;
                }
            }
        }
        q.conns.retain(|_, c| !c.is_drained());
    }
    let accepted = rt.block_on(task).unwrap();
    assert_eq!(
        accepted,
        vec![(1, true)],
        "quinn sent 0-RTT on the second connection and rawayan took it"
    );
}

/// What a server answers a request for `len` bytes with; position-dependent, so misplaced data shows.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn quinn_client_cfg() -> quinn::ClientConfig {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots())
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    quinn::ClientConfig::new(Arc::new(crypto))
}

/// A quinn server that answers each bidi request, a big-endian u64 length, with `pattern(length)`.
fn quinn_file_server(rt: &tokio::runtime::Runtime) -> SocketAddr {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
    .unwrap();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = rt
        .block_on(async {
            quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                "127.0.0.1:0".parse().unwrap(),
            )
        })
        .unwrap();
    let addr = server.local_addr().unwrap();
    rt.spawn(async move {
        while let Some(incoming) = server.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                // The loop keeps `conn` alive until the client closes; dropping it would close early.
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let Ok(req) = recv.read_to_end(8).await else {
                        continue;
                    };
                    let len = u64::from_be_bytes(req.try_into().unwrap()) as usize;
                    let _ = send.write_all(&pattern(len)).await;
                    let _ = send.finish();
                }
            });
        }
    });
    addr
}

/// Asks for `len` bytes on a new bidi stream once the handshake allows one, and returns the answer.
fn fetch(q: &mut Rawayan, len: usize, deadline: Instant) -> Vec<u8> {
    let (mut id, mut back) = (None, Vec::new());
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out with {} bytes; events: {:?}",
            back.len(),
            q.events
        );
        let s = q.conn().streams();
        if id.is_none() {
            id = s.open(Dir::Bidi);
            if let Some(id) = id {
                assert_eq!(s.write(id, &(len as u64).to_be_bytes()), Ok(8));
                s.finish(id).unwrap();
            }
        }
        while let Some(id) = id
            && let Ok(r) = s.read(id)
        {
            let Some(chunk) = r else { return back };
            back.extend(chunk);
        }
        q.step();
    }
}

type Pending = HashMap<(ConnectionHandle, StreamId), (Vec<u8>, Option<usize>)>;

/// Server side of `fetch` on every rawayan connection: reads the request, then writes as flow control allows.
fn serve(q: &mut Rawayan, pending: &mut Pending) {
    for (&h, c) in q.conns.iter_mut() {
        while let Some(id) = c.streams().accept(Dir::Bidi) {
            pending.insert((h, id), (Vec::new(), None));
        }
    }
    pending.retain(|&(h, id), (buf, sent)| {
        let Some(c) = q.conns.get_mut(&h) else {
            return false;
        };
        let s = c.streams();
        while sent.is_none()
            && let Ok(r) = s.read(id)
        {
            match r {
                Some(chunk) => buf.extend(chunk),
                None => {
                    let len = u64::from_be_bytes(buf.as_slice().try_into().unwrap());
                    *buf = pattern(len as usize);
                    *sent = Some(0);
                }
            }
        }
        let Some(n) = sent else { return true };
        *n += s.write(id, &buf[*n..]).unwrap_or(0);
        if *n < buf.len() {
            return true;
        }
        s.finish(id).unwrap();
        false
    });
}

/// quic-interop-runner `handshakeloss` with a rawayan client: `n` connections one after another, each fetching 1 KiB.
fn rawayan_handshakeloss_to_quinn(n: usize, limit: Duration) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = quinn_file_server(&rt);
    let mut q = Rawayan::new(None);
    (q.loss_out, q.loss_in) = (Dropper::new(1, 30), Dropper::new(2, 30));
    let start = Instant::now();
    for i in 0..n {
        let (h, c) =
            q.ep.connect(Instant::now(), rawayan_client_tls(), server, "localhost")
                .unwrap();
        q.conns.clear();
        q.events.clear();
        q.conns.insert(h, c);
        let back = fetch(&mut q, 1024, start + limit);
        assert!(back == pattern(1024), "connection {i}: wrong response");
        let now = Instant::now();
        q.conn().close(now, 0, b"");
        q.step();
    }
    println!(
        "rawayan client, quinn server: {n} connections at 30% loss: {:?}",
        start.elapsed()
    );
}

/// quic-interop-runner `handshakeloss` with a rawayan server and a quinn client.
fn quinn_handshakeloss_to_rawayan(n: usize, limit: Duration) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::new(Some(rawayan_server_tls()));
    (q.loss_out, q.loss_in) = (Dropper::new(3, 30), Dropper::new(4, 30));
    let server = q.addr();
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let task = rt.spawn(async move {
        for i in 0..n {
            let connecting = client.connect_with(quinn_client_cfg(), server, "localhost");
            let conn = connecting.unwrap().await.unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&1024u64.to_be_bytes()).await.unwrap();
            send.finish().unwrap();
            let back = recv.read_to_end(1 << 20).await;
            let back = back.unwrap_or_else(|e| panic!("connection {i}: {e}"));
            assert!(back == pattern(1024), "connection {i}: wrong response");
            conn.close(quinn::VarInt::from_u32(0), b"");
        }
    });
    let (start, mut pending) = (Instant::now(), Pending::new());
    while !task.is_finished() {
        assert!(start.elapsed() < limit, "timed out; events: {:?}", q.events);
        q.step();
        serve(&mut q, &mut pending);
    }
    rt.block_on(task).unwrap();
    println!(
        "quinn client, rawayan server: {n} connections at 30% loss: {:?}",
        start.elapsed()
    );
}

/// quic-interop-runner `transferloss` with a rawayan client downloading `len` bytes at `percent` loss.
fn rawayan_transferloss_from_quinn(len: usize, percent: u64) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = quinn_file_server(&rt);
    let mut q = Rawayan::new(None);
    (q.loss_out, q.loss_in) = (Dropper::new(5, percent), Dropper::new(6, percent));
    let start = Instant::now();
    let (h, c) =
        q.ep.connect(start, rawayan_client_tls(), server, "localhost")
            .unwrap();
    q.conns.insert(h, c);
    let back = fetch(&mut q, len, start + Duration::from_secs(30));
    assert!(back == pattern(len), "download differs");
    println!(
        "quinn sends rawayan {} MiB at {percent}% loss: {:?}",
        len >> 20,
        start.elapsed()
    );
}

/// quic-interop-runner `transferloss` with a quinn client downloading `len` bytes from rawayan at `percent` loss.
fn quinn_transferloss_from_rawayan(len: usize, percent: u64) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::new(Some(rawayan_server_tls()));
    (q.loss_out, q.loss_in) = (Dropper::new(7, percent), Dropper::new(8, percent));
    let server = q.addr();
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let task = rt.spawn(async move {
        let connecting = client.connect_with(quinn_client_cfg(), server, "localhost");
        let conn = connecting.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&(len as u64).to_be_bytes()).await.unwrap();
        send.finish().unwrap();
        let back = recv.read_to_end(len + 1).await.unwrap();
        assert!(back == pattern(len), "download differs");
        conn.close(quinn::VarInt::from_u32(0), b"");
    });
    let (start, mut pending) = (Instant::now(), Pending::new());
    while !task.is_finished() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out; events: {:?}",
            q.events
        );
        q.step();
        serve(&mut q, &mut pending);
    }
    rt.block_on(task).unwrap();
    println!(
        "rawayan sends quinn {} MiB at {percent}% loss: {:?}",
        len >> 20,
        start.elapsed()
    );
}

#[test]
fn rawayan_client_handshakeloss_against_quinn() {
    rawayan_handshakeloss_to_quinn(20, Duration::from_secs(60));
}

/// The runner's count; real-time PTOs make it take one to two minutes.
#[test]
#[ignore = "longer than the suite's one-minute budget"]
fn rawayan_client_handshakeloss_against_quinn_fifty() {
    rawayan_handshakeloss_to_quinn(50, Duration::from_secs(300));
}

#[test]
#[ignore = "runs in real time, 15 to 45 s; the budget matches the runner's 6 s per connection"]
fn quinn_client_handshakeloss_against_rawayan() {
    quinn_handshakeloss_to_rawayan(20, Duration::from_secs(120));
}

#[test]
fn rawayan_client_transferloss_from_quinn() {
    rawayan_transferloss_from_quinn(4 << 20, 10);
}

#[test]
fn quinn_client_transferloss_from_rawayan() {
    quinn_transferloss_from_rawayan(4 << 20, 10);
}

/// Pings until a datagram from quinn arrives marked; quinn stops marking for good once its ECN validation fails.
fn peer_still_marks(q: &mut Rawayan) {
    let before = q.conn().ecn_received().ect0;
    q.conn().ping();
    q.run_until(|q| q.conns.values().any(|c| c.ecn_received().ect0 > before));
}

/// Both directions validate: quinn reports our marks, and keeps marking after reading our counts.
fn assert_ecn_validated(q: &mut Rawayan) {
    assert_eq!(
        q.conn().ecn_state(),
        EcnState::Capable,
        "quinn reports our marks"
    );
    let got = q.conn().ecn_received();
    assert!(
        got.ect0 > 10 && got.ect1 == 0 && got.ce == 0,
        "quinn marks: {got:?}"
    );
    peer_still_marks(q);
}

#[test]
fn ecn_validates_between_rawayan_client_and_quinn_server() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = quinn_file_server(&rt);
    let mut q = Rawayan::with_ecn(None);
    let (h, c) =
        q.ep.connect(Instant::now(), rawayan_client_tls(), server, "localhost")
            .unwrap();
    q.conns.insert(h, c);
    let back = fetch(&mut q, 200_000, Instant::now() + Duration::from_secs(10));
    assert!(back == pattern(200_000), "download differs");
    assert_ecn_validated(&mut q);
    let now = Instant::now();
    q.conn().close(now, 0, b"");
    q.step();
}

#[test]
fn ecn_validates_between_quinn_client_and_rawayan_server() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::with_ecn(Some(rawayan_server_tls()));
    let server = q.addr();
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let downloaded = done.clone();
    let task = rt.spawn(async move {
        let connecting = client.connect_with(quinn_client_cfg(), server, "localhost");
        let conn = connecting.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&200_000u64.to_be_bytes()).await.unwrap();
        send.finish().unwrap();
        let back = recv.read_to_end(1 << 20).await.unwrap();
        assert!(back == pattern(200_000), "download differs");
        downloaded.store(true, std::sync::atomic::Ordering::Release);
        conn.closed().await
    });
    let (start, mut pending) = (Instant::now(), Pending::new());
    while !done.load(std::sync::atomic::Ordering::Acquire) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out; events: {:?}",
            q.events
        );
        q.step();
        serve(&mut q, &mut pending);
    }
    assert_ecn_validated(&mut q);
    let now = Instant::now();
    q.conn().close(now, 0, b"");
    q.step();
    rt.block_on(async { tokio::time::timeout(Duration::from_secs(5), task).await })
        .expect("quinn saw the close")
        .unwrap();
}

/// quic-interop-runner `rebind-port`: quinn moves to a new socket mid-download and rawayan follows.
#[test]
fn quinn_client_rebinds_during_download_from_rawayan() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::new(Some(rawayan_server_tls()));
    let server = q.addr();
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let first = client.local_addr().unwrap();
    let (len, mut followed) = (4 << 20, false);
    let task = rt.spawn(async move {
        let connecting = client.connect_with(quinn_client_cfg(), server, "localhost");
        let conn = connecting.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&(len as u64).to_be_bytes()).await.unwrap();
        send.finish().unwrap();
        let mut back = Vec::with_capacity(len);
        while let Some(chunk) = recv.read_chunk(usize::MAX, true).await.unwrap() {
            back.extend_from_slice(&chunk.bytes);
            if back.len() >= len / 4 && client.local_addr().unwrap() == first {
                client
                    .rebind(UdpSocket::bind("127.0.0.1:0").unwrap())
                    .unwrap();
            }
        }
        assert!(back == pattern(len), "download differs");
        conn.close(quinn::VarInt::from_u32(0), b"");
        client.wait_idle().await;
        client.local_addr().unwrap()
    });
    let (start, mut pending) = (Instant::now(), Pending::new());
    while !task.is_finished() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out; events: {:?}",
            q.events
        );
        q.step();
        serve(&mut q, &mut pending);
        followed |= q.conns.values().any(|c| c.remote_address() != first);
    }
    let moved = rt.block_on(task).unwrap();
    assert_ne!(moved, first, "quinn rebound");
    assert!(followed, "rawayan sends to the new address");
    assert!(
        !q.events
            .iter()
            .any(|e| matches!(e, Event::ConnectionLost(r) if !matches!(r, ConnectionError::PeerApplicationClose { .. }))),
        "{:?}",
        q.events
    );
}

/// quic-interop-runner `connectionmigration`: rawayan moves to a new socket mid-download and quinn follows.
#[test]
fn rawayan_client_migrates_during_download_from_quinn() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = quinn_file_server(&rt);
    let mut q = Rawayan::new(None);
    let start = Instant::now();
    let (h, c) =
        q.ep.connect(start, rawayan_client_tls(), server, "localhost")
            .unwrap();
    q.conns.insert(h, c);
    let (len, first) = (4 << 20, q.addr());
    let (mut id, mut back) = (None, Vec::new());
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out with {} bytes; events: {:?}",
            back.len(),
            q.events
        );
        if back.len() >= len / 4 && q.addr() == first {
            // The old socket closes here, so the rest of the download must reach the new one.
            q.socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            assert_eq!(q.conn().migrate(Instant::now()), Ok(()));
        }
        let s = q.conn().streams();
        if id.is_none() {
            id = s.open(Dir::Bidi);
            if let Some(id) = id {
                assert_eq!(s.write(id, &(len as u64).to_be_bytes()), Ok(8));
                s.finish(id).unwrap();
            }
        }
        let mut done = false;
        while let Some(id) = id
            && let Ok(r) = s.read(id)
        {
            let Some(chunk) = r else {
                done = true;
                break;
            };
            back.extend(chunk);
        }
        if done {
            break;
        }
        q.step();
    }
    assert_ne!(q.addr(), first, "rawayan moved");
    assert!(back == pattern(len), "download differs");
}

/// quic-interop-runner `keyupdate` under loss: rawayan updates its keys all through its downloads.
#[test]
fn rawayan_client_updates_keys_during_downloads_from_quinn() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = quinn_file_server(&rt);
    let mut q = Rawayan::new(None);
    (q.loss_out, q.loss_in) = (Dropper::new(9, 2), Dropper::new(10, 2));
    q.update_keys = true;
    let (start, len) = (Instant::now(), 1 << 20);
    let (h, c) =
        q.ep.connect(start, rawayan_client_tls(), server, "localhost")
            .unwrap();
    q.conns.insert(h, c);
    while q.key_updates < 5 {
        let back = fetch(&mut q, len, start + Duration::from_secs(30));
        assert!(back == pattern(len), "download differs");
    }
}

/// The same with quinn updating the keys, as the client of a rawayan server.
#[test]
fn quinn_client_updates_keys_during_downloads_from_rawayan() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut q = Rawayan::new(Some(rawayan_server_tls()));
    (q.loss_out, q.loss_in) = (Dropper::new(11, 2), Dropper::new(12, 2));
    let server = q.addr();
    let client = rt
        .block_on(async { quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()) })
        .unwrap();
    let enough = Arc::new(AtomicBool::new(false));
    let (stop, len) = (enough.clone(), 1 << 20);
    let task = rt.spawn(async move {
        let connecting = client.connect_with(quinn_client_cfg(), server, "localhost");
        let conn = connecting.unwrap().await.unwrap();
        while !stop.load(Ordering::Relaxed) {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(&(len as u64).to_be_bytes()).await.unwrap();
            send.finish().unwrap();
            let mut back = Vec::with_capacity(len);
            while let Some(chunk) = recv.read_chunk(usize::MAX, true).await.unwrap() {
                back.extend_from_slice(&chunk.bytes);
                conn.force_key_update();
            }
            assert!(back == pattern(len), "download differs");
        }
        conn.close(quinn::VarInt::from_u32(0), b"");
    });
    let (start, mut pending) = (Instant::now(), Pending::new());
    while !task.is_finished() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "timed out after {} key updates; events: {:?}",
            q.key_updates,
            q.events
        );
        q.step();
        serve(&mut q, &mut pending);
        enough.store(q.key_updates >= 5, Ordering::Relaxed);
    }
    rt.block_on(task).unwrap();
}

/// RFC 9221 both ways: rawayan sends datagrams to a quinn server that echoes them.
#[test]
fn datagrams_echo_between_rawayan_client_and_quinn_server() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
    .unwrap();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = rt
        .block_on(async {
            quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(Arc::new(crypto)),
                "127.0.0.1:0".parse().unwrap(),
            )
        })
        .unwrap();
    let addr = server.local_addr().unwrap();
    rt.spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        while let Ok(d) = conn.read_datagram().await {
            let _ = conn.send_datagram(d);
        }
    });
    let mut q = Rawayan::with_datagrams(None);
    let start = Instant::now();
    let (h, c) =
        q.ep.connect(start, rawayan_client_tls(), addr, "localhost")
            .unwrap();
    q.conns.insert(h, c);
    q.run_until(|q| q.events.contains(&Event::HandshakeConfirmed));
    let max = q.conn().max_datagram_payload().unwrap();
    let sent: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i; 1 + i as usize * 50]).collect();
    for d in &sent {
        q.conn().send_datagram(d.clone()).unwrap();
    }
    q.conn().send_datagram(vec![0xff; max]).unwrap();
    let mut back = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while back.len() < sent.len() + 1 && Instant::now() < deadline {
        q.step();
        while let Some(d) = q.conn().recv_datagram() {
            back.push(d);
        }
    }
    assert!(q.events.contains(&Event::DatagramReceived));
    // Loopback loses nothing, but RFC 9221 promises no order; compare as sets.
    let mut want = sent;
    want.push(vec![0xff; max]);
    want.sort();
    back.sort();
    assert_eq!(back, want);
}
