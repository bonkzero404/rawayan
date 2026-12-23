#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use rawayan::rustls::{self, pki_types::CertificateDer, pki_types::PrivateKeyDer};
use rawayan::{Endpoint, tls};

pub const ALPN: &[u8] = b"rawayan-test";
const CA: &[u8] = include_bytes!("../../../rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../../rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../../rawayan-proto/testdata/test_leaf_key.pk8");

pub fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

pub fn server_tls() -> Arc<rustls::ServerConfig> {
    let key = PrivateKeyDer::Pkcs8(KEY.to_vec().into());
    let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key)
        .unwrap();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

pub fn client_tls() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec())).unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

pub fn server() -> Endpoint {
    Endpoint::server(local(), server_tls()).unwrap()
}

pub fn client() -> Endpoint {
    Endpoint::client(local()).unwrap()
}

/// A connected pair: (client side, server side).
pub async fn pair(
    client: &Endpoint,
    server: &Endpoint,
) -> (rawayan::Connection, rawayan::Connection) {
    let addr = server.local_addr().unwrap();
    let connecting = client.connect(client_tls(), addr, "localhost").unwrap();
    let (c, s) = tokio::join!(connecting, async { server.accept().await.unwrap().await });
    (c.unwrap(), s.unwrap())
}

fn config(t: rawayan::TransportConfig) -> rawayan::EndpointConfig {
    let mut c = rawayan::EndpointConfig::new([7; 32]);
    c.transport = Arc::new(t);
    c
}

pub fn server_with(t: rawayan::TransportConfig) -> Endpoint {
    let socket = std::net::UdpSocket::bind(local()).unwrap();
    Endpoint::new(socket, config(t), Some(server_tls())).unwrap()
}

pub fn client_with(t: rawayan::TransportConfig) -> Endpoint {
    let socket = std::net::UdpSocket::bind(local()).unwrap();
    Endpoint::new(socket, config(t), None).unwrap()
}

/// Bytes that differ at every offset a misordered copy could land on.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}
