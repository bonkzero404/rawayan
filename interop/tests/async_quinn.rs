//! The async `rawayan` crate against quinn: streams in both directions, datagrams, a rebind.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

const ALPN: &[u8] = b"rawayan-test";
const CA: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf_key.pk8");
const LIMIT: Duration = Duration::from_secs(20);

fn key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec()))
}

fn roots() -> rustls::RootCertStore {
    let mut r = rustls::RootCertStore::empty();
    r.add(CertificateDer::from(CA.to_vec())).unwrap();
    r
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn rawayan_client_tls() -> Arc<rustls::ClientConfig> {
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rawayan::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots())
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

fn rawayan_server_tls() -> Arc<rustls::ServerConfig> {
    let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(rawayan::tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key())
        .unwrap();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Arc::new(c)
}

fn datagram_transport() -> rawayan::EndpointConfig {
    let mut c = rawayan::EndpointConfig::new([3; 32]);
    c.transport = Arc::new(rawayan::TransportConfig {
        max_datagram_frame_size: 65535,
        ..rawayan::TransportConfig::default()
    });
    c
}

/// A quinn server that echoes every bidi stream and every datagram.
fn quinn_echo_server() -> SocketAddr {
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
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = server.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let dgrams = conn.clone();
                tokio::spawn(async move {
                    while let Ok(d) = dgrams.read_datagram().await {
                        let _ = dgrams.send_datagram(d);
                    }
                });
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let Ok(data) = recv.read_to_end(64 << 20).await else {
                            return;
                        };
                        let _ = send.write_all(&data).await;
                        let _ = send.finish();
                    });
                }
            });
        }
    });
    addr
}

async fn echo(c: &rawayan::Connection, data: &[u8]) -> Vec<u8> {
    let (mut w, mut r) = c.open_bi().await.unwrap();
    let write = async {
        w.write_all(data).await.unwrap();
        w.finish().unwrap();
    };
    let read = async {
        let mut back = Vec::new();
        r.read_to_end(&mut back).await.unwrap();
        back
    };
    tokio::join!(write, read).1
}

#[tokio::test]
async fn rawayan_async_client_against_quinn_server() {
    let addr = quinn_echo_server();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep = rawayan::Endpoint::new(socket, datagram_transport(), None).unwrap();
    let c = timeout(
        LIMIT,
        ep.connect(rawayan_client_tls(), addr, "localhost").unwrap(),
    )
    .await
    .unwrap()
    .unwrap();

    let data = pattern(8 << 20);
    let back = timeout(LIMIT, echo(&c, &data)).await.unwrap();
    assert!(back == data, "echo differs");

    let results = timeout(LIMIT, async {
        let mut tasks = Vec::new();
        for i in 0..20 {
            let c = c.clone();
            tasks.push(tokio::spawn(async move {
                let d = pattern(50_000 + i * 1000);
                echo(&c, &d).await == d
            }));
        }
        let mut all = true;
        for t in tasks {
            all &= t.await.unwrap();
        }
        all
    })
    .await
    .unwrap();
    assert!(results, "a parallel echo differs");

    c.send_datagram(b"hello".to_vec()).unwrap();
    assert_eq!(
        timeout(LIMIT, c.read_datagram()).await.unwrap().unwrap(),
        b"hello"
    );

    tokio::time::sleep(Duration::from_millis(50)).await;
    ep.rebind(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let data = pattern(1 << 20);
    let back = timeout(LIMIT, echo(&c, &data)).await.unwrap();
    assert!(back == data, "echo after rebind differs");

    c.close(0, b"done");
    timeout(LIMIT, ep.wait_idle()).await.unwrap();
}

#[tokio::test]
async fn quinn_client_against_rawayan_async_server() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let ep =
        rawayan::Endpoint::new(socket, datagram_transport(), Some(rawayan_server_tls())).unwrap();
    let addr = ep.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let conn = ep.accept().await.unwrap().await.unwrap();
        let d = conn.read_datagram().await.unwrap();
        conn.send_datagram(d).unwrap();
        while let Ok((mut w, mut r)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let mut data = Vec::new();
                r.read_to_end(&mut data).await.unwrap();
                w.write_all(&data).await.unwrap();
                w.finish().unwrap();
            });
        }
        conn.closed().await
    });

    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_root_certificates(roots())
    .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let conn = timeout(LIMIT, client.connect(addr, "localhost").unwrap())
        .await
        .unwrap()
        .unwrap();

    conn.send_datagram(b"dgram".to_vec().into()).unwrap();
    assert_eq!(
        &timeout(LIMIT, conn.read_datagram()).await.unwrap().unwrap()[..],
        b"dgram"
    );
    let data = pattern(8 << 20);
    let (mut w, mut r) = conn.open_bi().await.unwrap();
    let write = async {
        w.write_all(&data).await.unwrap();
        w.finish().unwrap();
    };
    let (_, back) = timeout(LIMIT, async {
        tokio::join!(write, r.read_to_end(64 << 20))
    })
    .await
    .unwrap();
    assert!(back.unwrap() == data, "echo differs");
    conn.close(7u32.into(), b"bye");
    let e = timeout(LIMIT, server).await.unwrap().unwrap();
    assert_eq!(
        e,
        rawayan::ConnectionError::PeerApplicationClose {
            code: 7,
            reason: b"bye".to_vec()
        }
    );
}
