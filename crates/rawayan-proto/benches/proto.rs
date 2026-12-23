//! Protocol-core benchmarks: client and server in one process, on one
//! thread, with no sockets. The numbers cover protocol and crypto work only;
//! socket cost is measured in `interop/`. Run with `cargo bench -p rawayan-proto`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rawayan_proto::conn::{Connection, Event, TransportConfig};
use rawayan_proto::crypto::{Secret, Suite};
use rawayan_proto::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::frame::Dir;
use rawayan_proto::random::TestRandom;
use rawayan_proto::stream::StreamId;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const CA: &[u8] = include_bytes!("../testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../testdata/test_leaf_key.pk8");
const ALPN: &[u8] = b"bench";

/// The calls whose heap allocations the `allocs` scenario counts.
#[derive(Clone, Copy)]
enum Api {
    Demux,
    Receive,
    Transmit,
    Timeout,
    Write,
    Read,
}

#[cfg(feature = "alloc-stats")]
const APIS: [(&str, Api); 6] = [
    ("Endpoint::handle", Api::Demux),
    ("Connection::handle_datagram", Api::Receive),
    ("Connection::poll_transmit", Api::Transmit),
    ("Connection::handle_timeout", Api::Timeout),
    ("Streams::write", Api::Write),
    ("Streams::read", Api::Read),
];

/// Heap allocations per call, counted by `stats_alloc` with `--features alloc-stats`.
/// Without the feature `counted` only runs its closure, so the other scenarios keep their numbers.
#[cfg(feature = "alloc-stats")]
mod count {
    use std::alloc::System;
    use std::sync::Mutex;

    use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};

    use super::Api;

    #[global_allocator]
    static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

    #[derive(Clone, Copy, Default)]
    pub struct Tally {
        pub calls: u64,
        pub allocs: u64,
        pub reallocs: u64,
        pub bytes: u64,
    }

    static TALLY: Mutex<[Tally; 6]> = Mutex::new(
        [Tally {
            calls: 0,
            allocs: 0,
            reallocs: 0,
            bytes: 0,
        }; 6],
    );

    pub fn counted<T>(api: Api, f: impl FnOnce() -> T) -> T {
        let region = Region::new(GLOBAL);
        let out = f();
        let change = region.change();
        let mut t = TALLY.lock().unwrap();
        let e = &mut t[api as usize];
        e.calls += 1;
        e.allocs += change.allocations as u64;
        e.reallocs += change.reallocations as u64;
        e.bytes += change.bytes_allocated as u64;
        out
    }

    pub fn reset() {
        *TALLY.lock().unwrap() = [Tally::default(); 6];
    }

    pub fn tally() -> [Tally; 6] {
        *TALLY.lock().unwrap()
    }

    /// Bytes on the heap right now.
    pub fn live_bytes() -> u64 {
        let s = GLOBAL.stats();
        // A realloc already adds its growth to `bytes_allocated` and its shrink to `bytes_deallocated`.
        (s.bytes_allocated as i64 - s.bytes_deallocated as i64).max(0) as u64
    }
}

#[cfg(not(feature = "alloc-stats"))]
mod count {
    use super::Api;

    pub fn counted<T>(_: Api, f: impl FnOnce() -> T) -> T {
        f()
    }

    pub fn reset() {}
}
use count::counted;

fn client_tls() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec())).unwrap();
    let mut c =
        rustls::ClientConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

fn server_tls() -> Arc<rustls::ServerConfig> {
    let mut s =
        rustls::ServerConfig::builder_with_provider(Arc::new(rawayan_proto::tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(LEAF.to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
            )
            .unwrap();
    s.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(s)
}

struct Side {
    addr: SocketAddr,
    ep: Endpoint,
    conns: Vec<(ConnectionHandle, Connection)>,
    lost: bool,
}

impl Side {
    fn new(addr: &str, transport: &Arc<TransportConfig>, server: bool, now: Instant) -> Self {
        let mut cfg = EndpointConfig::new([if server { 7 } else { 3 }; 32]);
        cfg.transport = transport.clone();
        let tls = server.then(server_tls);
        Self {
            addr: addr.parse().unwrap(),
            ep: Endpoint::new(
                Arc::new(cfg),
                tls,
                Box::new(TestRandom::new(if server { 2 } else { 1 })),
                now,
            ),
            conns: Vec::new(),
            lost: false,
        }
    }

    fn conn(&mut self) -> &mut Connection {
        &mut self.conns.last_mut().expect("a connection").1
    }

    fn pump(&mut self) {
        for (h, c) in &mut self.conns {
            while let Some(e) = c.poll_endpoint_event() {
                self.ep.handle_event(*h, e);
            }
            while let Some(e) = c.poll_event() {
                self.lost |= matches!(e, Event::ConnectionLost(_));
            }
        }
        self.conns.retain(|(_, c)| !c.is_drained());
    }

    fn deliver(
        &mut self,
        now: Instant,
        from: SocketAddr,
        data: &mut [u8],
        replies: &mut VecDeque<Vec<u8>>,
    ) {
        match counted(Api::Demux, || self.ep.handle(now, from, data)) {
            Some(DatagramEvent::Known(h)) => {
                if let Some((_, c)) = self.conns.iter_mut().find(|(ch, _)| *ch == h) {
                    counted(Api::Receive, || c.handle_datagram(now, from, data));
                }
            }
            Some(DatagramEvent::New(h, c)) => {
                let mut c = *c;
                counted(Api::Receive, || c.handle_datagram(now, from, data));
                self.conns.push((h, c));
            }
            Some(DatagramEvent::Respond(bytes)) => replies.push_back(bytes),
            None => {}
        }
    }
}

/// Two endpoints joined by zero-latency queues and a virtual clock.
struct Net {
    now: Instant,
    client: Side,
    server: Side,
    to_server: VecDeque<Vec<u8>>,
    to_client: VecDeque<Vec<u8>>,
    pool: Vec<Vec<u8>>,
    /// Drop one datagram in this many, from a fixed seed.
    loss: Option<(u64, u64)>,
}

impl Net {
    fn new(transport: TransportConfig, loss: Option<u64>) -> Self {
        let now = Instant::now();
        let t = Arc::new(transport);
        Self {
            now,
            client: Side::new("192.0.2.1:5000", &t, false, now),
            server: Side::new("192.0.2.2:4433", &t, true, now),
            to_server: VecDeque::new(),
            to_client: VecDeque::new(),
            pool: Vec::new(),
            loss: loss.map(|n| (0x9e37_79b9_7f4a_7c15, n)),
        }
    }

    fn connect(&mut self) {
        let server = self.server.addr;
        let (h, c) = self
            .client
            .ep
            .connect(self.now, client_tls(), server, "localhost")
            .unwrap();
        self.client.conns.push((h, c));
    }

    fn dropped(&mut self) -> bool {
        let Some((seed, one_in)) = &mut self.loss else {
            return false;
        };
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (*seed >> 33) % *one_in == 0
    }

    fn flush(&mut self, client: bool) {
        let now = self.now;
        let mut buf = self.pool.pop().unwrap_or_else(|| Vec::with_capacity(2048));
        let mut out = Vec::new();
        let side = if client {
            &mut self.client
        } else {
            &mut self.server
        };
        for (_, c) in &mut side.conns {
            while counted(Api::Transmit, || c.poll_transmit(now, &mut buf)).is_some() {
                let next = self.pool.pop().unwrap_or_else(|| Vec::with_capacity(2048));
                out.push(std::mem::replace(&mut buf, next));
            }
        }
        side.pump();
        for d in out {
            if self.dropped() {
                self.pool.push(d);
            } else if client {
                self.to_server.push_back(d);
            } else {
                self.to_client.push_back(d);
            }
        }
        self.pool.push(buf);
    }

    /// One round: send everything, deliver everything, then run due timers
    /// or move the clock to the next one.
    fn step(&mut self) {
        self.flush(true);
        self.flush(false);
        let mut moved = false;
        while let Some(mut d) = self.to_server.pop_front() {
            let from = self.client.addr;
            self.server
                .deliver(self.now, from, &mut d, &mut self.to_client);
            self.pool.push(d);
            moved = true;
        }
        while let Some(mut d) = self.to_client.pop_front() {
            let from = self.server.addr;
            self.client
                .deliver(self.now, from, &mut d, &mut self.to_server);
            self.pool.push(d);
            moved = true;
        }
        self.client.pump();
        self.server.pump();
        if moved {
            return;
        }
        let next = self
            .client
            .conns
            .iter()
            .chain(&self.server.conns)
            .filter_map(|(_, c)| c.poll_timeout())
            .min();
        self.now = next.map_or(self.now + Duration::from_millis(1), |t| t.max(self.now));
        let now = self.now;
        for (_, c) in self.client.conns.iter_mut().chain(&mut self.server.conns) {
            if c.poll_timeout().is_some_and(|t| t <= now) {
                counted(Api::Timeout, || c.handle_timeout(now));
            }
        }
    }

    fn established(&self) -> bool {
        self.client
            .conns
            .last()
            .is_some_and(|(_, c)| !c.is_handshaking())
            && self
                .server
                .conns
                .last()
                .is_some_and(|(_, c)| !c.is_handshaking())
    }

    fn handshake(&mut self) {
        self.connect();
        for _ in 0..10_000 {
            if self.established() {
                return;
            }
            self.step();
        }
        panic!("handshake did not finish");
    }
}

fn windows() -> TransportConfig {
    TransportConfig {
        max_data: 32 << 20,
        max_stream_data: 16 << 20,
        max_streams_bidi: 10_000,
        max_streams_uni: 10_000,
        ..TransportConfig::default()
    }
}

/// Best of three runs, to keep scheduler noise out of the result.
/// `BENCH_RUNS` raises the count so a profiler gets enough samples.
fn best(f: impl Fn() -> f64) -> f64 {
    let runs = std::env::var("BENCH_RUNS").map_or(3, |v| v.parse().unwrap_or(3));
    (0..runs).map(|_| f()).fold(0.0, f64::max)
}

/// `streams` uni streams of `per` bytes each, written as fast as flow
/// control allows and read as soon as data arrives.
fn transfer(streams: usize, per: usize, loss: Option<u64>) -> f64 {
    let mut net = Net::new(windows(), loss);
    net.handshake();
    count::reset();
    let ids: Vec<StreamId> = (0..streams)
        .map(|_| net.client.conn().streams().open(Dir::Uni).unwrap())
        .collect();
    let data = vec![0x5a; per];
    let mut written = vec![0; streams];
    let mut accepted = Vec::new();
    let mut read = 0;
    let start = Instant::now();
    while read < streams * per {
        assert!(
            !net.client.lost && !net.server.lost,
            "connection lost during transfer"
        );
        let s = net.client.conn().streams();
        for (i, &id) in ids.iter().enumerate() {
            if written[i] < per {
                if let Ok(n) = counted(Api::Write, || s.write(id, &data[written[i]..])) {
                    written[i] += n;
                    if written[i] == per {
                        s.finish(id).unwrap();
                    }
                }
            }
        }
        let s = net.server.conn().streams();
        while let Some(id) = s.accept(Dir::Uni) {
            accepted.push(id);
        }
        for &id in &accepted {
            while let Ok(Some(chunk)) = counted(Api::Read, || s.read(id)) {
                read += chunk.len();
            }
        }
        net.step();
    }
    (read as f64 * 8.0) / start.elapsed().as_secs_f64() / 1e6
}

/// One uni stream of `total` bytes handed over as owned `vec`-byte buffers,
/// made before the clock starts as an application would read them from a file.
fn transfer_owned(total: usize, vec: usize) -> f64 {
    let mut net = Net::new(windows(), None);
    net.handshake();
    let id = net.client.conn().streams().open(Dir::Uni).unwrap();
    let mut bufs: VecDeque<Vec<u8>> = (0..total.div_ceil(vec))
        .map(|i| vec![0x5a; vec.min(total - i * vec)])
        .collect();
    let mut accepted = None;
    let mut read = 0;
    let start = Instant::now();
    while read < total {
        assert!(
            !net.client.lost && !net.server.lost,
            "connection lost during transfer"
        );
        let s = net.client.conn().streams();
        while let Some(buf) = bufs.pop_front() {
            if let Err((_, buf)) = s.write_owned(id, buf) {
                bufs.push_front(buf);
                break;
            }
            if bufs.is_empty() {
                s.finish(id).unwrap();
            }
        }
        let s = net.server.conn().streams();
        accepted = accepted.or_else(|| s.accept(Dir::Uni));
        if let Some(id) = accepted {
            while let Ok(Some(chunk)) = s.read(id) {
                read += chunk.len();
            }
        }
        net.step();
    }
    (read as f64 * 8.0) / start.elapsed().as_secs_f64() / 1e6
}

fn rss_kib() -> u64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

/// Handshakes per second, and resident memory per idle connection pair.
fn handshakes(n: usize, transport: TransportConfig) -> (f64, f64) {
    let mut net = Net::new(transport, None);
    let before = rss_kib();
    let start = Instant::now();
    for _ in 0..n {
        net.handshake();
    }
    let rate = n as f64 / start.elapsed().as_secs_f64();
    // Let delayed ACKs and HANDSHAKE_DONE settle before measuring.
    for _ in 0..50 {
        net.step();
    }
    let per_pair = (rss_kib().saturating_sub(before)) as f64 / n as f64;
    (rate, per_pair)
}

/// Heap allocations in the protocol core after the handshake: one 64 MiB stream, then the
/// heap an idle connection pair holds. Needs `--features alloc-stats`.
#[cfg(feature = "alloc-stats")]
fn alloc_report() {
    const MIB: u64 = 64;
    transfer(1, (MIB as usize) << 20, None);
    let t = count::tally();
    println!(
        "{:<30} {:>8} {:>9} {:>9} {:>11} {:>10}",
        "call (64 MiB, steady state)", "calls", "allocs", "reallocs", "bytes", "allocs/MiB"
    );
    for (name, api) in APIS {
        let e = t[api as usize];
        println!(
            "{:<30} {:>8} {:>9} {:>9} {:>11} {:>10.1}",
            name,
            e.calls,
            e.allocs,
            e.reallocs,
            e.bytes,
            (e.allocs + e.reallocs) as f64 / MIB as f64
        );
    }
    let mut net = Net::new(TransportConfig::default(), None);
    let before = count::live_bytes();
    count::reset();
    for _ in 0..500 {
        net.handshake();
    }
    // Everything the two endpoints and TLS allocate to set one connection up, per handshake.
    let setup = count::tally();
    let (allocs, bytes) = setup
        .iter()
        .fold((0, 0), |(a, b), e| (a + e.allocs + e.reallocs, b + e.bytes));
    println!(
        "{:<30} {:>9.0} allocs, {:.0} KiB",
        "allocated per handshake",
        allocs as f64 / 500.0,
        bytes as f64 / 500.0 / 1024.0
    );
    for _ in 0..50 {
        net.step();
    }
    let per_pair = count::live_bytes().saturating_sub(before) as f64 / 500.0 / 1024.0;
    println!(
        "{:<30} {:>9.1} KiB",
        "heap per idle connection pair", per_pair
    );
}

#[cfg(not(feature = "alloc-stats"))]
fn alloc_report() {
    println!("allocs: rebuild with --features alloc-stats");
}

/// The length of a traffic secret for `suite`: the length of its hash.
fn suite_secret_len(suite: Suite) -> usize {
    match suite {
        Suite::Aes256Gcm => 48,
        Suite::Aes128Gcm | Suite::ChaCha20Poly1305 => 32,
    }
}

/// Nanoseconds to protect one 1200-byte packet under `suite`.
fn protect_ns(suite: Suite) -> f64 {
    let keys = Secret::new(suite, &[7; 48][..suite_secret_len(suite)])
        .expect("a secret of the suite's length")
        .keys();
    let mut pkt = vec![0x40u8; 1200];
    let n = 200_000u64;
    let start = Instant::now();
    for pn in 0..n {
        pkt.truncate(1200 - 16);
        pkt.resize(1200, 0);
        rawayan_proto::crypto::protect(&mut pkt, 9, pn, &keys).unwrap();
    }
    start.elapsed().as_secs_f64() * 1e9 / n as f64
}

/// `total` checked bytes at one in `one_in` lost both ways, neighbours swapped; Mbit/s and virtual time.
fn lossy_transfer(total: usize, one_in: u64) -> (f64, Duration) {
    use rawayan_proto::random::Random;
    let mut net = Net::new(windows(), Some(one_in));
    net.handshake();
    let mut data = vec![0; total];
    TestRandom::new(5).fill(&mut data);
    let mut shuffle = TestRandom::new(7);
    let id = net.client.conn().streams().open(Dir::Uni).unwrap();
    let (mut written, mut read, mut accepted) = (0, 0, None);
    let (start, began) = (Instant::now(), net.now);
    while read < total {
        assert!(
            !net.client.lost && !net.server.lost,
            "connection lost during transfer"
        );
        let s = net.client.conn().streams();
        if written < total {
            if let Ok(n) = s.write(id, &data[written..]) {
                written += n;
                if written == total {
                    s.finish(id).unwrap();
                }
            }
        }
        let s = net.server.conn().streams();
        accepted = accepted.or_else(|| s.accept(Dir::Uni));
        if let Some(id) = accepted {
            while let Ok(Some(chunk)) = s.read(id) {
                assert!(
                    data.get(read..read + chunk.len()) == Some(&chunk[..]),
                    "corrupt at {read}"
                );
                read += chunk.len();
            }
        }
        // Queue this round's datagrams now so some can swap places before `step` delivers them.
        net.flush(true);
        net.flush(false);
        for q in [&mut net.to_server, &mut net.to_client] {
            for i in (1..q.len()).step_by(2) {
                if shuffle.next_u64().is_multiple_of(4) {
                    q.swap(i - 1, i);
                }
            }
        }
        net.step();
    }
    let mbit = (read as f64 * 8.0) / start.elapsed().as_secs_f64() / 1e6;
    (mbit, net.now - began)
}

fn main() {
    // `cargo bench` passes `--bench`; an extra word filters scenarios.
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let run = |name: &str| filter.as_deref().is_none_or(|f| name.contains(f));
    println!("{:<32} {:>12}", "scenario", "result");
    // Only by name, in a process of its own, so its heap starts fresh too.
    if filter.as_deref() == Some("cid10") {
        let t = TransportConfig {
            active_connection_id_limit: 10,
            ..TransportConfig::default()
        };
        let (_, per_pair) = handshakes(500, t);
        println!("{:<32} {:>9.1} KiB", "RSS per idle pair, 10 CIDs", per_pair);
        return;
    }
    // First, while the heap is fresh, so resident memory growth is real.
    if run("handshake") {
        let (rate, per_pair) = handshakes(500, TransportConfig::default());
        println!("{:<32} {:>9.0} /s", "handshakes", rate);
        println!(
            "{:<32} {:>9.1} KiB",
            "RSS per idle connection pair", per_pair
        );
    }
    if run("bulk") {
        let mbit = best(|| transfer(1, 64 << 20, None));
        println!("{:<32} {:>9.0} Mbit/s", "bulk 1 stream 64 MiB", mbit);
        let mbit = best(|| transfer(1, 64 << 20, Some(100)));
        println!(
            "{:<32} {:>9.0} Mbit/s",
            "bulk 1 stream 64 MiB, 1% loss", mbit
        );
    }
    if run("streams") {
        let mbit = best(|| transfer(1000, 64 << 10, None));
        println!("{:<32} {:>9.0} Mbit/s", "1000 streams x 64 KiB", mbit);
        let mbit = best(|| transfer(10_000, 1 << 10, None));
        println!("{:<32} {:>9.0} Mbit/s", "10000 streams x 1 KiB", mbit);
    }
    // Only by name: the counting allocator exists only with `--features alloc-stats`.
    if filter.as_deref() == Some("allocs") {
        alloc_report();
        return;
    }
    if run("protect") {
        for (name, suite) in [
            ("AES-128-GCM protect 1200 B", Suite::Aes128Gcm),
            ("AES-256-GCM protect 1200 B", Suite::Aes256Gcm),
            ("ChaCha20-Poly1305 protect 1200 B", Suite::ChaCha20Poly1305),
        ] {
            println!("{:<32} {:>9.0} ns", name, protect_ns(suite));
        }
    }
    // One run: virtual time is deterministic, and this scenario exists to show 100 MiB arrives intact.
    if run("loss") {
        let (mbit, took) = lossy_transfer(100 << 20, 10);
        println!(
            "{:<32} {:>9.0} Mbit/s, {:.2} s virtual",
            "100 MiB, 10% loss, reordered",
            mbit,
            took.as_secs_f64()
        );
    }
    // Last, because its 64 MiB of buffers change the heap later scenarios run on.
    if run("bulk") {
        let mbit = best(|| transfer_owned(64 << 20, 1 << 20));
        println!(
            "{:<32} {:>9.0} Mbit/s",
            "bulk 64 MiB, owned 1 MiB Vecs", mbit
        );
    }
}
