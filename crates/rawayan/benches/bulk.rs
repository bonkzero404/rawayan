#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

//! Loopback throughput (SPEC §15): one connection, one unidirectional stream, client to
//! server over 127.0.0.1 with AES-128-GCM. Each endpoint runs on its own
//! thread with a current-thread runtime, so each side has one core.
//! `cargo bench -p rawayan --bench bulk`; `BENCH_MIB` sets the size (default 512).
//! With `--features alloc-stats` it counts heap allocations instead of timing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rawayan::rustls::{self, pki_types::CertificateDer, pki_types::PrivateKeyDer};
use rawayan::{Endpoint, tls};

const ALPN: &[u8] = b"rawayan-bench";
const CA: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf_key.pk8");
const CHUNK: usize = 1 << 20;

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static GLOBAL: &stats_alloc::StatsAlloc<std::alloc::System> = &stats_alloc::INSTRUMENTED_SYSTEM;

fn provider() -> rustls::crypto::CryptoProvider {
    let mut p = tls::provider();
    p.cipher_suites
        .retain(|s| s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    p
}

fn server_tls() -> Arc<rustls::ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(KEY.to_vec().into());
    let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key)
        .unwrap();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

fn client_tls() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec())).unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

fn on_thread<T: Send + 'static, F: Future<Output = T>>(
    f: impl FnOnce() -> F + Send + 'static,
) -> std::thread::JoinHandle<T> {
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f())
    })
}

/// Bytes received and the time from stream accept to FIN.
fn transfer(total: usize) -> (usize, Duration) {
    let (addr_tx, addr_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let server = on_thread(move || async move {
        let ep = Endpoint::server("127.0.0.1:0".parse().unwrap(), server_tls()).unwrap();
        addr_tx.send(ep.local_addr().unwrap()).unwrap();
        let conn = ep.accept().await.unwrap().await.unwrap();
        let mut r = conn.accept_uni().await.unwrap();
        let start = Instant::now();
        let mut bytes = 0;
        while let Some(chunk) = r.read_chunk().await.unwrap() {
            bytes += chunk.len();
        }
        let elapsed = start.elapsed();
        conn.close(0, b"done");
        ep.wait_idle().await;
        (bytes, elapsed)
    });
    let addr = addr_rx.recv().unwrap();
    let client = on_thread(move || async move {
        let ep = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let conn = ep
            .connect(client_tls(), addr, "localhost")
            .unwrap()
            .await
            .unwrap();
        let mut w = conn.open_uni().await.unwrap();
        let data: Vec<u8> = (0..CHUNK).map(|i| (i % 251) as u8).collect();
        let mut left = total;
        while left > 0 {
            let n = left.min(CHUNK);
            w.write_all(&data[..n]).await.unwrap();
            left -= n;
        }
        w.finish().unwrap();
        conn.closed().await;
    });
    client.join().unwrap();
    server.join().unwrap()
}

/// Heap allocations, both endpoints and every thread, per extra MiB moved: a
/// large and a 1 MiB transfer, so the handshake, the threads and the sockets cancel out.
#[cfg(feature = "alloc-stats")]
fn allocs_per_mib(mib: usize) {
    let count = |mib: usize| {
        let region = stats_alloc::Region::new(GLOBAL);
        let (bytes, _) = transfer(mib << 20);
        assert_eq!(bytes, mib << 20, "short transfer");
        let change = region.change();
        change.allocations + change.reallocations
    };
    let small = count(1);
    let big = count(mib);
    println!(
        "async bulk, {mib} MiB against 1 MiB: {:.1} heap allocations per MiB, both endpoints",
        big.saturating_sub(small) as f64 / (mib - 1) as f64
    );
}

#[cfg(not(feature = "alloc-stats"))]
fn speed(mib: usize) {
    let total = mib << 20;
    let best = (0..3)
        .map(|_| transfer(total))
        .inspect(|&(bytes, _)| assert_eq!(bytes, total, "short transfer"))
        .map(|(bytes, t)| bytes as f64 * 8.0 / t.as_secs_f64() / 1e6)
        .fold(0.0, f64::max);
    println!("async bulk, {mib} MiB, AES-128-GCM, best of 3: {best:.0} Mbit/s");
}

fn main() {
    let mib: usize =
        std::env::var("BENCH_MIB").map_or(512, |v| v.parse().expect("BENCH_MIB is a number"));
    #[cfg(feature = "alloc-stats")]
    allocs_per_mib(mib.clamp(2, 128));
    #[cfg(not(feature = "alloc-stats"))]
    speed(mib);
}
