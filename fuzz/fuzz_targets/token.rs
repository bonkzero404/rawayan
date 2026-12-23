#![no_main]
//! Address validation tokens from the network: an Initial whose token field
//! is the fuzz input, sent to servers with and without Retry.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use rawayan_proto::coding::put_varint_prefixed;
use rawayan_proto::endpoint::{Endpoint, EndpointConfig};
use rawayan_proto::random::TestRandom;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const LEAF: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf_key.pk8");

fn server_tls() -> Arc<rustls::ServerConfig> {
    static TLS: std::sync::OnceLock<Arc<rustls::ServerConfig>> = std::sync::OnceLock::new();
    TLS.get_or_init(build_tls).clone()
}

fn build_tls() -> Arc<rustls::ServerConfig> {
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
    s.alpn_protocols = vec![b"f".to_vec()];
    Arc::new(s)
}

fuzz_target!(|token: &[u8]| {
    let now = Instant::now();
    let remote: SocketAddr = "192.0.2.1:4000".parse().unwrap();
    let mut initial = vec![0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
    put_varint_prefixed(&mut initial, token);
    // Length covers the packet number and payload, padding the datagram to 1200.
    let rest = 1200usize.saturating_sub(initial.len() + 2).max(64) as u16;
    initial.extend_from_slice(&(0x4000 | rest).to_be_bytes());
    initial.resize(initial.len() + rest as usize, 0);
    for require_retry in [false, true] {
        let mut cfg = EndpointConfig::new([9; 32]);
        cfg.require_retry = require_retry;
        let mut ep = Endpoint::new(
            Arc::new(cfg),
            Some(server_tls()),
            Box::new(TestRandom::new(1)),
            now,
        );
        let _ = ep.handle(now, remote, &initial);
    }
});
