//! Bulk throughput over 127.0.0.1 UDP: one connection, one unidirectional
//! stream from client to server, for every pairing of rawayan and quinn.
//! Run with `cd interop && cargo bench`. An extra word filters scenarios
//! (`cargo bench -- rawayan->rawayan`), and `BENCH_MIB` sets the size (default 256).
//!
//! Every endpoint gets its own thread with a current-thread tokio runtime,
//! so each side has one core whichever stack it runs. quinn always uses GSO
//! and GRO where the OS has them; rawayan does in the `gso` scenarios.

use std::future::Future;
use std::io::{ErrorKind, IoSliceMut};
use std::net::{SocketAddr, UdpSocket as StdSocket};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use quinn_udp::{BATCH_SIZE, RecvMeta, UdpSocketState};
use rawayan_proto::conn::{Connection, ConnectionError, Event};
use rawayan_proto::ecn::EcnCodepoint;
use rawayan_proto::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::frame::Dir;
use rawayan_proto::random::{OsRandom, Random};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::Interest;
use tokio::net::UdpSocket;

const ALPN: &[u8] = b"rawayan-bench";
const CA: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf_key.pk8");
const CHUNK: usize = 1 << 20;
/// One receive buffer holds a whole GRO batch.
const RX_BUF: usize = 1 << 16;
/// A GSO send stays below the 65507-byte IPv4 UDP payload limit.
const MAX_GSO_BYTES: usize = 65_000;
/// Datagrams read before the loop goes back to sending, so ACKs leave while
/// a GSO peer keeps the socket full.
const RX_BUDGET: u64 = 256;

#[derive(Clone, Copy, PartialEq)]
enum Stack {
    Quinn,
    /// quinn with path MTU discovery off, so it stays at 1200-byte datagrams.
    Quinn1200,
    /// `gso`: batched sends and GRO receives through quinn-udp; without OS
    /// support that is one datagram per system call. `connected`: the client
    /// socket is connected, and `send` costs about half of `sendto` on macOS loopback.
    Rawayan {
        gso: bool,
        connected: bool,
    },
}

/// What one side counted. `bytes` and `elapsed` (stream accept to FIN) are set by the server.
#[derive(Default)]
struct Stats {
    tx: u64,
    rx: u64,
    bytes: usize,
    elapsed: Duration,
    note: String,
}

fn key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()))
}

fn roots() -> rustls::RootCertStore {
    let mut r = rustls::RootCertStore::empty();
    r.add(CertificateDer::from(CA.to_vec())).unwrap();
    r
}

fn pattern() -> Vec<u8> {
    (0..CHUNK).map(|i| (i % 251) as u8).collect()
}

fn side<F: Future<Output = Stats> + 'static>(
    name: &str,
    f: impl FnOnce() -> F + Send + 'static,
) -> JoinHandle<Stats> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(f())
        })
        .unwrap()
}

fn quinn_transport(stack: Stack) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    if stack == Stack::Quinn1200 {
        t.mtu_discovery_config(None);
    }
    Arc::new(t)
}

fn quinn_stats(conn: &quinn::Connection) -> Stats {
    let s = conn.stats();
    let note = format!(
        "lost {}, mtu {}, {} dgram/sendmsg",
        s.path.lost_packets,
        s.path.current_mtu,
        s.udp_tx.datagrams / s.udp_tx.ios.max(1)
    );
    Stats {
        tx: s.udp_tx.datagrams,
        rx: s.udp_rx.datagrams,
        note,
        ..Stats::default()
    }
}

async fn quinn_server(socket: StdSocket, stack: Stack) -> Stats {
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
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(quinn_transport(stack));
    let ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(cfg),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    let conn = ep.accept().await.unwrap().await.unwrap();
    let mut recv = conn.accept_uni().await.unwrap();
    let start = Instant::now();
    let mut bytes = 0;
    while let Some(chunk) = recv.read_chunk(usize::MAX, true).await.unwrap() {
        bytes += chunk.bytes.len();
    }
    let elapsed = start.elapsed();
    conn.close(0u32.into(), b"done");
    ep.wait_idle().await;
    Stats {
        bytes,
        elapsed,
        ..quinn_stats(&conn)
    }
}

async fn quinn_client(socket: StdSocket, server: SocketAddr, stack: Stack, total: usize) -> Stats {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots())
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(quinn_transport(stack));
    let ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    let conn = ep
        .connect_with(cfg, server, "localhost")
        .unwrap()
        .await
        .unwrap();
    let mut send = conn.open_uni().await.unwrap();
    let data = pattern();
    let mut left = total;
    while left > 0 {
        let n = left.min(CHUNK);
        send.write_all(&data[..n]).await.unwrap();
        left -= n;
    }
    send.finish().unwrap();
    conn.closed().await;
    quinn_stats(&conn)
}

/// One rawayan endpoint with one connection on a non-blocking socket.
struct Rawayan {
    socket: UdpSocket,
    /// quinn-udp state on the GSO path.
    udp: Option<UdpSocketState>,
    ep: Endpoint,
    conn: Option<(ConnectionHandle, Connection)>,
    lost: Option<ConnectionError>,
    stats: Stats,
    send_errors: u64,
    connected: bool,
    sends: u64,
    recvs: u64,
    mtu: usize,
}

impl Rawayan {
    fn new(
        socket: StdSocket,
        server: Option<Arc<rustls::ServerConfig>>,
        gso: bool,
        connected: bool,
    ) -> Self {
        socket.set_nonblocking(true).unwrap();
        let udp = gso.then(|| UdpSocketState::new((&socket).into()).unwrap());
        let mut reset_key = [0u8; 32];
        OsRandom.fill(&mut reset_key);
        let ep = Endpoint::new(
            Arc::new(EndpointConfig::new(reset_key)),
            server,
            Box::new(OsRandom),
            Instant::now(),
        );
        let socket = UdpSocket::from_std(socket).unwrap();
        let stats = Stats::default();
        Self {
            socket,
            udp,
            ep,
            conn: None,
            lost: None,
            stats,
            send_errors: 0,
            connected,
            sends: 0,
            recvs: 0,
            mtu: 0,
        }
    }

    /// Until the connection drains: timers, `app`, send all, then read up to `RX_BUDGET` datagrams.
    async fn run(&mut self, mut app: impl FnMut(&mut Connection)) {
        let mut buf = Vec::with_capacity(MAX_GSO_BYTES + 2048);
        let mut rx = vec![0u8; RX_BUF * BATCH_SIZE];
        let mut meta = [RecvMeta::default(); BATCH_SIZE];
        loop {
            let mut busy = false;
            let mut deadline = None;
            if let Some((h, c)) = &mut self.conn {
                if c.is_drained() {
                    return;
                }
                let now = Instant::now();
                if c.poll_timeout().is_some_and(|t| t <= now) {
                    c.handle_timeout(now);
                }
                app(c);
                let segments = self.udp.as_ref().map_or(1, |u| {
                    u.max_gso_segments()
                        .min(MAX_GSO_BYTES / c.max_datagram_size())
                });
                while let Some(t) = c.poll_transmit_batch(now, &mut buf, segments) {
                    self.stats.tx += t.size.div_ceil(t.segment_size.unwrap_or(t.size)) as u64;
                    self.sends += 1;
                    let ok = send(
                        &self.socket,
                        self.udp.as_ref(),
                        self.connected,
                        &buf,
                        t.destination,
                        t.segment_size,
                        t.ecn,
                    )
                    .await;
                    self.send_errors += u64::from(!ok);
                    busy = true;
                }
                self.mtu = c.max_datagram_size();
                while let Some(e) = c.poll_endpoint_event() {
                    self.ep.handle_event(*h, e);
                }
                while let Some(e) = c.poll_event() {
                    if let Event::ConnectionLost(e) = e {
                        self.lost = Some(e);
                    }
                }
                deadline = c.poll_timeout();
            }
            let rx_start = self.stats.rx;
            while self.stats.rx - rx_start < RX_BUDGET {
                let n = recv(&self.socket, self.udp.as_ref(), &mut rx, &mut meta);
                if n == 0 {
                    break;
                }
                busy = true;
                self.recvs += 1;
                let now = Instant::now();
                for (m, chunk) in meta.iter().zip(rx.chunks_mut(RX_BUF)).take(n) {
                    let from = m.addr;
                    let ecn = m.ecn.map(|e| match e {
                        quinn_udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
                        quinn_udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
                        quinn_udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
                    });
                    for data in chunk[..m.len].chunks_mut(m.stride.max(1)) {
                        self.stats.rx += 1;
                        match self.ep.handle(now, from, data) {
                            Some(DatagramEvent::Known(h)) => {
                                if let Some((_, c)) = self.conn.as_mut().filter(|(ch, _)| *ch == h)
                                {
                                    c.handle_datagram_ecn(now, from, ecn, data);
                                }
                            }
                            Some(DatagramEvent::New(h, c)) => {
                                let mut c = *c;
                                c.handle_datagram_ecn(now, from, ecn, data);
                                self.conn = Some((h, c));
                            }
                            Some(DatagramEvent::Respond(bytes)) => {
                                send(
                                    &self.socket,
                                    self.udp.as_ref(),
                                    self.connected,
                                    &bytes,
                                    from,
                                    None,
                                    None,
                                )
                                .await;
                            }
                            None => {}
                        }
                    }
                }
            }
            if !busy {
                let deadline = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
                tokio::select! {
                    r = self.socket.readable() => r.unwrap(),
                    () = tokio::time::sleep_until(deadline.into()) => {}
                }
            }
        }
    }

    fn finish(self) -> Stats {
        let note = format!(
            "mtu {}, {:.1} dgram/send, {:.1} dgram/recv, {} send errors, ECN {:?}",
            self.mtu,
            self.stats.tx as f64 / self.sends.max(1) as f64,
            self.stats.rx as f64 / self.recvs.max(1) as f64,
            self.send_errors,
            self.conn.as_ref().map(|(_, c)| c.ecn_state())
        );
        Stats { note, ..self.stats }
    }
}

/// Returns false if the datagrams were dropped; like quinn-udp, only WouldBlock is retried.
/// Only quinn-udp sends carry `ecn`; rawayan sees the missing marks in ACKs and stops marking.
async fn send(
    socket: &UdpSocket,
    udp: Option<&UdpSocketState>,
    connected: bool,
    data: &[u8],
    to: SocketAddr,
    segment_size: Option<usize>,
    ecn: Option<EcnCodepoint>,
) -> bool {
    let ecn = ecn.map(|e| match e {
        EcnCodepoint::Ect0 => quinn_udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => quinn_udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => quinn_udp::EcnCodepoint::Ce,
    });
    loop {
        let sent = match udp {
            // BSD refuses an address on a connected socket, so single datagrams there use `send`.
            Some(state) if segment_size.is_some() || !connected => {
                let t = quinn_udp::Transmit {
                    destination: to,
                    ecn,
                    contents: data,
                    segment_size,
                    src_ip: None,
                };
                socket.try_io(Interest::WRITABLE, || state.try_send(socket.into(), &t))
            }
            _ if connected => socket.try_send(data).map(drop),
            _ => socket.try_send_to(data, to).map(drop),
        };
        match sent {
            Ok(()) => return true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => socket.writable().await.unwrap(),
            Err(_) => return false,
        }
    }
}

/// Reads what is waiting and returns how many `meta` entries, one per
/// `RX_BUF` chunk of `rx`, it filled. An entry may hold a GRO batch of `stride`-byte datagrams.
fn recv(
    socket: &UdpSocket,
    udp: Option<&UdpSocketState>,
    rx: &mut [u8],
    meta: &mut [RecvMeta],
) -> usize {
    let got = match udp {
        Some(state) => {
            let mut chunks = rx.chunks_mut(RX_BUF);
            let mut bufs: [IoSliceMut<'_>; BATCH_SIZE] =
                std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap()));
            socket.try_io(Interest::READABLE, || {
                state.recv(socket.into(), &mut bufs, meta)
            })
        }
        None => socket.try_recv_from(&mut rx[..RX_BUF]).map(|(n, addr)| {
            meta[0].addr = addr;
            meta[0].len = n;
            meta[0].stride = n;
            1
        }),
    };
    match got {
        Ok(n) => n,
        Err(e) if e.kind() == ErrorKind::WouldBlock => 0,
        Err(e) => panic!("recv: {e}"),
    }
}

async fn rawayan_server(socket: StdSocket, gso: bool) -> Stats {
    let mut tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
            .unwrap();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut q = Rawayan::new(socket, Some(Arc::new(tls)), gso, false);
    let (mut stream, mut start, mut end, mut bytes) = (None, Instant::now(), None, 0);
    q.run(|c| {
        if end.is_some() {
            return;
        }
        if stream.is_none() {
            stream = c.streams().accept(Dir::Uni);
            start = Instant::now();
        }
        let Some(id) = stream else { return };
        loop {
            match c.streams().read(id) {
                Ok(Some(chunk)) => bytes += chunk.len(),
                Ok(None) => {
                    let now = Instant::now();
                    end = Some(now);
                    c.close(now, 0, b"done");
                    return;
                }
                Err(_) => return,
            }
        }
    })
    .await;
    let elapsed = end.expect("stream finished").duration_since(start);
    Stats {
        bytes,
        elapsed,
        ..q.finish()
    }
}

async fn rawayan_client(
    socket: StdSocket,
    server: SocketAddr,
    total: usize,
    gso: bool,
    connected: bool,
) -> Stats {
    let mut tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots())
            .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    if connected {
        socket.connect(server).unwrap();
    }
    let mut q = Rawayan::new(socket, None, gso, connected);
    q.conn = Some(
        q.ep.connect(Instant::now(), Arc::new(tls), server, "localhost")
            .unwrap(),
    );
    let data = pattern();
    let (mut stream, mut written) = (None, 0);
    q.run(|c| {
        if c.is_handshaking() || c.is_closed() || written == total {
            return;
        }
        let id = *stream.get_or_insert_with(|| c.streams().open(Dir::Uni).unwrap());
        while written < total {
            let off = written % CHUNK;
            let Ok(n) = c
                .streams()
                .write(id, &data[off..CHUNK.min(off + total - written)])
            else {
                return;
            };
            written += n;
        }
        c.streams().finish(id).unwrap();
    })
    .await;
    assert_eq!(written, total, "client stopped early: {:?}", q.lost);
    q.finish()
}

fn transfer(client: Stack, server: Stack, total: usize) -> (Stats, Stats) {
    let server_socket = StdSocket::bind("127.0.0.1:0").unwrap();
    let addr = server_socket.local_addr().unwrap();
    let client_socket = StdSocket::bind("127.0.0.1:0").unwrap();
    let s = match server {
        Stack::Rawayan { gso, .. } => {
            side("rawayan-server", move || rawayan_server(server_socket, gso))
        }
        q => side("quinn-server", move || quinn_server(server_socket, q)),
    };
    let c = match client {
        Stack::Rawayan { gso, connected } => side("rawayan-client", move || {
            rawayan_client(client_socket, addr, total, gso, connected)
        }),
        q => side("quinn-client", move || {
            quinn_client(client_socket, addr, q, total)
        }),
    };
    (c.join().unwrap(), s.join().unwrap())
}

fn mbit(s: &Stats) -> f64 {
    s.bytes as f64 * 8.0 / s.elapsed.as_secs_f64() / 1e6
}

fn main() {
    // `cargo bench` passes `--bench`; an extra word filters scenarios.
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let mib: usize =
        std::env::var("BENCH_MIB").map_or(256, |v| v.parse().expect("BENCH_MIB is a number"));
    let total = mib << 20;
    println!("{mib} MiB, one uni stream, best of 3; tx/rx are datagrams");
    println!(
        "{:<22} {:>8} {:>9} {:>9} {:>9} {:>9}  notes (client | server)",
        "scenario", "Mbit/s", "client tx", "server rx", "server tx", "client rx"
    );
    let plain = Stack::Rawayan {
        gso: false,
        connected: false,
    };
    let conn = Stack::Rawayan {
        gso: false,
        connected: true,
    };
    let gso = Stack::Rawayan {
        gso: true,
        connected: false,
    };
    let gso_conn = Stack::Rawayan {
        gso: true,
        connected: true,
    };
    let scenarios = [
        ("quinn->quinn", Stack::Quinn, Stack::Quinn),
        ("quinn->quinn 1200", Stack::Quinn1200, Stack::Quinn1200),
        ("rawayan->quinn", plain, Stack::Quinn),
        ("rawayan->quinn conn", conn, Stack::Quinn),
        ("rawayan->quinn gso", gso, Stack::Quinn),
        ("rawayan->quinn gso conn", gso_conn, Stack::Quinn),
        ("quinn->rawayan", Stack::Quinn, plain),
        ("quinn->rawayan gso", Stack::Quinn, gso),
        ("rawayan->rawayan", plain, plain),
        ("rawayan->rawayan conn", conn, plain),
        ("rawayan->rawayan gso", gso, gso),
        ("rawayan->rawayan gso conn", gso_conn, gso),
    ];
    for (name, client, server) in scenarios {
        if filter.as_deref().is_some_and(|f| !name.contains(f)) {
            continue;
        }
        let (c, s) = (0..3)
            .map(|_| transfer(client, server, total))
            .inspect(|(_, s)| assert_eq!(s.bytes, total, "{name}: short transfer"))
            .max_by(|a, b| mbit(&a.1).total_cmp(&mbit(&b.1)))
            .unwrap();
        println!(
            "{name:<22} {:>8.0} {:>9} {:>9} {:>9} {:>9}  {} | {}",
            mbit(&s),
            c.tx,
            s.rx,
            s.tx,
            c.rx,
            c.note,
            s.note
        );
    }
}
