//! The QUIC perf protocol (draft-banks-quic-performance), for the suite in `bench/`.
//!
//! ```text
//! perf server [ADDR]                 # default 0.0.0.0:4433
//! perf client ADDR [--OPTION N]...   # prints one line of JSON
//! ```
//!
//! A client stream starts with the response size as an 8-byte big-endian integer and
//! carries upload bytes until FIN; the server reads the upload to its end, then sends that
//! many bytes back. The server also accepts ALPN `hq-interop`, where `GET /N` gets N bytes.
//! With `--hq 1` the client sends that request instead, so it can load servers that only
//! speak HTTP/0.9, such as the quiche and ngtcp2 interop images.
//!
//! Client options, all integers: `--conns` connections at a time, `--parallel` streams in
//! flight on each, `--requests` per connection, `--upload` and `--download` bytes per
//! request, `--duration` seconds to keep opening new connections (0: one each), `--interval`
//! ms between requests on a stream, `--hold` seconds to stay open after the last request,
//! `--ramp` seconds to spread the first connects over, `--rate` Mbit/s per stream (0: no
//! limit), `--endpoints` client sockets (default: one per core, at most one per connection).
//!
//! The server runs on a current-thread runtime, like quinn's perf tool; the client uses a
//! multi-thread one.
//!
//! The client accepts any certificate and never resumes a session, so every handshake is a
//! full one. It exists for benchmarks only.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use rawayan::rustls::{self, pki_types::CertificateDer, pki_types::PrivateKeyDer};
use rawayan::{Connection, Endpoint, EndpointConfig, RecvStream, SendStream, tls};
use tokio::io::AsyncReadExt;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, sleep_until};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const PERF: &[u8] = b"perf";
const HQ: &[u8] = b"hq-interop";
const LEAF: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf_key.pk8");
const CHUNK: usize = 64 * 1024;
static ZEROS: [u8; CHUNK] = [0; CHUNK];
/// `GET /18446744073709551615\r\n` fits.
const MAX_HQ_REQUEST: u64 = 64;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // The server runs on one thread, as quinn's perf tool does, so a run on one CPU compares the
    // libraries and not their schedulers. The client spreads its connections over every core.
    let mut runtime = if args.first().is_some_and(|a| a == "server") {
        tokio::runtime::Builder::new_current_thread()
    } else {
        tokio::runtime::Builder::new_multi_thread()
    };
    runtime.enable_all().build()?.block_on(run(args))
}

async fn run(args: Vec<String>) -> Result<()> {
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["server"] => serve(server_endpoint("0.0.0.0:4433".parse()?)?).await,
        ["server", addr] => serve(server_endpoint(addr.parse()?)?).await,
        ["client", addr, ref rest @ ..] => {
            let stats = client(Opts::parse(addr.parse()?, rest)?).await?;
            println!("{}", stats.json());
        }
        _ => return Err("usage: perf server [ADDR] | perf client ADDR [--OPTION N]...".into()),
    }
    Ok(())
}

// ---- server ----

fn server_endpoint(addr: SocketAddr) -> Result<Endpoint> {
    let mut key = [0u8; 32];
    rawayan::proto::random::Random::fill(&mut rawayan::proto::random::OsRandom, &mut key);
    let mut config = EndpointConfig::new(key);
    // Room for the 10 000-connection run plus connections still draining from a previous one.
    config.max_connections = 1 << 16;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(LEAF.to_vec())],
            PrivateKeyDer::Pkcs8(KEY.to_vec().into()),
        )?;
    tls.alpn_protocols = vec![PERF.to_vec(), HQ.to_vec()];
    let socket = std::net::UdpSocket::bind(addr)?;
    Ok(Endpoint::new(socket, config, Some(Arc::new(tls)))?)
}

async fn serve(endpoint: Endpoint) {
    if let Ok(addr) = endpoint.local_addr() {
        eprintln!("perf: listening on {addr}");
    }
    while let Some(connecting) = endpoint.accept().await {
        tokio::spawn(async move {
            let Ok(conn) = connecting.await else { return };
            let hq = conn.alpn_protocol().as_deref() == Some(HQ);
            let uni = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut recv) = uni.accept_uni().await {
                    tokio::spawn(async move { while let Ok(Some(_)) = recv.read_chunk().await {} });
                }
            });
            while let Ok((send, recv)) = conn.accept_bi().await {
                tokio::spawn(respond(send, recv, hq));
            }
        });
    }
}

async fn respond(mut send: SendStream, mut recv: RecvStream, hq: bool) -> Result<()> {
    let size = if hq {
        let mut request = Vec::new();
        (&mut recv)
            .take(MAX_HQ_REQUEST)
            .read_to_end(&mut request)
            .await?;
        hq_size(&request).ok_or("bad hq-interop request")?
    } else {
        let mut size = [0u8; 8];
        recv.read_exact(&mut size).await?;
        u64::from_be_bytes(size)
    };
    while recv.read_chunk().await?.is_some() {}
    // No allocation follows `size`: the reply comes from one static buffer, paced by flow control.
    send_zeros(&mut send, size, &mut Pace::new(0)).await?;
    send.finish()?;
    Ok(())
}

fn hq_size(request: &[u8]) -> Option<u64> {
    let line = std::str::from_utf8(request).ok()?;
    line.trim_end().strip_prefix("GET /")?.parse().ok()
}

async fn send_zeros(send: &mut SendStream, mut left: u64, pace: &mut Pace) -> Result<()> {
    while left > 0 {
        let n = usize::try_from(left).map_or(CHUNK, |l| l.min(CHUNK));
        send.write_all(ZEROS.get(..n).unwrap_or_default()).await?;
        left -= n as u64;
        pace.add(n).await;
    }
    Ok(())
}

/// Holds one direction of a stream to `rate` bytes per second; 0 means no limit.
struct Pace {
    start: Instant,
    bytes: u64,
    rate: u64,
}

impl Pace {
    fn new(rate: u64) -> Self {
        Self {
            start: Instant::now(),
            bytes: 0,
            rate,
        }
    }

    async fn add(&mut self, n: usize) {
        self.bytes += n as u64;
        if self.rate > 0 {
            sleep_until(self.start + Duration::from_secs_f64(self.bytes as f64 / self.rate as f64))
                .await;
        }
    }
}

// ---- client ----

#[derive(Clone)]
struct Opts {
    addr: SocketAddr,
    conns: u64,
    parallel: u64,
    requests: u64,
    upload: u64,
    download: u64,
    duration: u64,
    interval: u64,
    hold: u64,
    ramp: u64,
    rate: u64,
    hq: bool,
    endpoints: u64,
}

impl Opts {
    fn parse(addr: SocketAddr, args: &[&str]) -> Result<Self> {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
        let mut o = Self {
            addr,
            conns: 1,
            parallel: 1,
            requests: 1,
            upload: 0,
            download: 0,
            duration: 0,
            interval: 0,
            hold: 0,
            ramp: 0,
            rate: 0,
            hq: false,
            endpoints: 0,
        };
        let mut it = args.iter();
        while let (Some(name), Some(value)) = (it.next(), it.next()) {
            let v: u64 = value.parse().map_err(|_| format!("{name}: not a number"))?;
            match *name {
                "--conns" => o.conns = v.max(1),
                "--parallel" => o.parallel = v.max(1),
                "--requests" => o.requests = v,
                "--upload" => o.upload = v,
                "--download" => o.download = v,
                "--duration" => o.duration = v,
                "--interval" => o.interval = v,
                "--hold" => o.hold = v,
                "--ramp" => o.ramp = v,
                "--rate" => o.rate = v * 1_000_000 / 8,
                "--hq" => o.hq = v != 0,
                "--endpoints" => o.endpoints = v,
                _ => return Err(format!("unknown option {name}").into()),
            }
        }
        if !args.len().is_multiple_of(2) {
            return Err("every option takes a value".into());
        }
        if o.hq && o.upload > 0 {
            return Err("hq-interop has no upload".into());
        }
        if o.endpoints == 0 {
            o.endpoints = cores.min(o.conns);
        }
        Ok(o)
    }
}

#[derive(Default)]
struct Stats {
    secs: f64,
    handshakes: u64,
    handshake_errors: u64,
    requests: u64,
    request_errors: u64,
    bytes_up: u64,
    bytes_down: u64,
    handshake_us: Vec<u64>,
    ttfb_us: Vec<u64>,
    request_us: Vec<u64>,
    first_error: Option<String>,
}

impl Stats {
    fn merge(&mut self, o: Stats) {
        self.handshakes += o.handshakes;
        self.handshake_errors += o.handshake_errors;
        self.requests += o.requests;
        self.request_errors += o.request_errors;
        self.bytes_up += o.bytes_up;
        self.bytes_down += o.bytes_down;
        self.handshake_us.extend(o.handshake_us);
        self.ttfb_us.extend(o.ttfb_us);
        self.request_us.extend(o.request_us);
        if self.first_error.is_none() {
            self.first_error = o.first_error;
        }
    }

    fn error(&mut self, e: impl std::fmt::Display) {
        self.first_error.get_or_insert_with(|| e.to_string());
    }

    fn json(mut self) -> String {
        let per_s = |n: u64| n as f64 / self.secs.max(1e-9);
        let mut out = format!(
            "{{\"secs\":{:.3},\"handshakes\":{},\"handshake_errors\":{},\"requests\":{},\
             \"request_errors\":{},\"bytes_up\":{},\"bytes_down\":{},\"mbit_per_s\":{:.1},\
             \"handshakes_per_s\":{:.1},\"requests_per_s\":{:.1}",
            self.secs,
            self.handshakes,
            self.handshake_errors,
            self.requests,
            self.request_errors,
            self.bytes_up,
            self.bytes_down,
            per_s(self.bytes_up + self.bytes_down) * 8.0 / 1e6,
            per_s(self.handshakes),
            per_s(self.requests),
        );
        for (name, v) in [
            ("handshake_us", &mut self.handshake_us),
            ("ttfb_us", &mut self.ttfb_us),
            ("request_us", &mut self.request_us),
        ] {
            v.sort_unstable();
            // Nearest rank: the smallest value with at least q% of samples at or below it.
            let at = |q: usize| {
                v.get((v.len() * q).div_ceil(100).saturating_sub(1))
                    .copied()
                    .unwrap_or(0)
            };
            out += &format!(",\"{name}_p50\":{},\"{name}_p99\":{}", at(50), at(99));
        }
        if let Some(e) = &self.first_error {
            let e: String = e
                .chars()
                .map(|c| {
                    if c == '"' || c == '\\' || c.is_control() {
                        ' '
                    } else {
                        c
                    }
                })
                .collect();
            out += &format!(",\"first_error\":\"{e}\"");
        }
        out + "}"
    }
}

async fn client(o: Opts) -> Result<Stats> {
    let o = Arc::new(o);
    let tls = client_tls(o.hq)?;
    let any: SocketAddr = if o.addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let endpoints = (0..o.endpoints)
        .map(|_| Endpoint::client(any))
        .collect::<std::io::Result<Vec<_>>>()?;
    let start = Instant::now();
    let deadline = (o.duration > 0).then(|| start + Duration::from_secs(o.duration));
    let mut workers = JoinSet::new();
    for (i, ep) in (0..o.conns).zip(endpoints.iter().cycle()) {
        let delay = Duration::from_secs(o.ramp).mul_f64(i as f64 / o.conns as f64);
        workers.spawn(worker(
            o.clone(),
            ep.clone(),
            tls.clone(),
            start + delay,
            deadline,
        ));
    }
    let mut stats = Stats::default();
    while let Some(s) = workers.join_next().await {
        stats.merge(s?);
    }
    stats.secs = start.elapsed().as_secs_f64();
    for ep in &endpoints {
        let _ = tokio::time::timeout(Duration::from_secs(1), ep.wait_idle()).await;
    }
    Ok(stats)
}

async fn worker(
    o: Arc<Opts>,
    ep: Endpoint,
    tls: Arc<rustls::ClientConfig>,
    start: Instant,
    deadline: Option<Instant>,
) -> Stats {
    sleep_until(start).await;
    let mut s = Stats::default();
    loop {
        let t0 = Instant::now();
        let connecting = ep.connect(tls.clone(), o.addr, "localhost");
        match async { Ok::<_, Box<dyn Error + Send + Sync>>(connecting?.await?) }.await {
            Ok(conn) => {
                s.handshakes += 1;
                s.handshake_us.push(t0.elapsed().as_micros() as u64);
                s.merge(run_connection(&o, &conn, t0, deadline).await);
                sleep(Duration::from_secs(o.hold)).await;
                conn.close(0, b"");
            }
            Err(e) => {
                s.handshake_errors += 1;
                s.error(e);
                // A connect that fails at once (endpoint full, bad address) would otherwise spin.
                sleep(Duration::from_millis(10)).await;
            }
        }
        if deadline.is_none_or(|d| Instant::now() >= d) {
            return s;
        }
    }
}

async fn run_connection(
    o: &Arc<Opts>,
    conn: &Connection,
    t0: Instant,
    deadline: Option<Instant>,
) -> Stats {
    let left = Arc::new(AtomicU64::new(o.requests));
    let first = Arc::new(AtomicBool::new(true));
    let mut streams = JoinSet::new();
    for _ in 0..o.parallel.min(o.requests) {
        let (o, conn, left, first) = (o.clone(), conn.clone(), left.clone(), first.clone());
        streams.spawn(async move {
            let mut s = Stats::default();
            // Its replacement, `try_update`, is newer than our rust-version.
            #[allow(deprecated)]
            while left
                .fetch_update(Relaxed, Relaxed, |n| n.checked_sub(1))
                .is_ok()
            {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    break;
                }
                let r0 = Instant::now();
                match request(&conn, &o).await {
                    Ok(first_byte) => {
                        s.requests += 1;
                        s.bytes_up += o.upload;
                        s.bytes_down += o.download;
                        s.request_us.push(r0.elapsed().as_micros() as u64);
                        if let Some(at) = first_byte.filter(|_| first.swap(false, Relaxed)) {
                            s.ttfb_us.push((at - t0).as_micros() as u64);
                        }
                    }
                    Err(e) => {
                        s.request_errors += 1;
                        s.error(e);
                        break;
                    }
                }
                // A zero-length sleep still waits for the next 1 ms timer tick, which caps a stream at about 1000 requests a second.
                if o.interval > 0 {
                    sleep(Duration::from_millis(o.interval)).await;
                }
            }
            s
        });
    }
    let mut s = Stats::default();
    while let Some(r) = streams.join_next().await {
        match r {
            Ok(r) => s.merge(r),
            Err(e) => s.error(e),
        }
    }
    s
}

/// One request; returns when the first response byte arrived.
async fn request(conn: &Connection, o: &Opts) -> Result<Option<Instant>> {
    let (mut send, mut recv) = conn.open_bi().await?;
    if o.hq {
        send.write_all(format!("GET /{}\r\n", o.download).as_bytes())
            .await?;
    } else {
        send.write_all(&o.download.to_be_bytes()).await?;
        send_zeros(&mut send, o.upload, &mut Pace::new(o.rate)).await?;
    }
    send.finish()?;
    let (mut got, mut first, mut pace) = (0u64, None, Pace::new(o.rate));
    while let Some(chunk) = recv.read_chunk().await? {
        first.get_or_insert_with(Instant::now);
        got += chunk.len() as u64;
        pace.add(chunk.len()).await;
    }
    if got != o.download {
        return Err(format!("response of {got} bytes, asked for {}", o.download).into());
    }
    Ok(first)
}

/// Accepts any certificate; the handshake signature is still checked against it.
#[derive(Debug)]
struct AnyServer(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_tls(hq: bool) -> Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(tls::provider());
    let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    c.alpn_protocols = vec![if hq { HQ } else { PERF }.to_vec()];
    c.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(c))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    async fn run(args: &[&str]) -> Stats {
        let server = server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(serve(server));
        client(Opts::parse(addr, args).unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn perf_requests_get_the_asked_size() {
        let s = run(&[
            "--conns",
            "3",
            "--parallel",
            "2",
            "--requests",
            "5",
            "--upload",
            "70000",
            "--download",
            "100001",
        ])
        .await;
        assert_eq!(
            (s.handshakes, s.requests, s.request_errors),
            (3, 15, 0),
            "{:?}",
            s.first_error
        );
        assert_eq!((s.bytes_up, s.bytes_down), (15 * 70000, 15 * 100001));
        assert_eq!(s.ttfb_us.len(), 3);
    }

    #[tokio::test]
    async fn hq_requests_get_the_asked_size() {
        let s = run(&["--hq", "1", "--requests", "4", "--download", "1"]).await;
        assert_eq!(
            (s.requests, s.request_errors, s.bytes_down),
            (4, 0, 4),
            "{:?}",
            s.first_error
        );
    }

    #[tokio::test]
    async fn no_requests_still_handshakes() {
        let s = run(&["--conns", "4", "--requests", "0"]).await;
        assert_eq!((s.handshakes, s.handshake_errors, s.requests), (4, 0, 0));
        assert!(s.json().contains("\"handshakes\":4,"));
    }

    #[test]
    fn percentiles_use_nearest_rank_and_errors_stay_valid_json() {
        let mut s = Stats {
            handshake_us: vec![4, 1, 3, 2],
            ..Stats::default()
        };
        s.error("bad\r\tline \"x\"\u{1}");
        let j = s.json();
        assert!(
            j.contains("\"handshake_us_p50\":2,\"handshake_us_p99\":4"),
            "{j}"
        );
        assert!(j.contains("\"first_error\":\"bad  line  x  \"}"), "{j}");
    }

    #[test]
    fn hq_request_line() {
        assert_eq!(hq_size(b"GET /1024\r\n"), Some(1024));
        assert_eq!(hq_size(b"GET /x\r\n"), None);
        assert_eq!(hq_size(b"POST /1\r\n"), None);
    }
}
