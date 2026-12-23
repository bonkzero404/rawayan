//! Raw-public-key TLS over real `rawayan` endpoints on localhost, and over TCP
//! through tokio-rustls (SPEC §12.2, §14.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rawayan::rustls::client::{ResolvesClientCert, Resumption};
use rawayan::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rawayan::rustls::server::{AlwaysResolvesServerRawPublicKeys, StoresServerSessions};
use rawayan::rustls::sign::CertifiedKey;
use rawayan::rustls::{ClientConfig, ServerConfig, SignatureScheme};
use rawayan::{Connecting, Connection, ConnectionError, Endpoint, EndpointConfig};
use rawayan_p2p::id::{NodeId, SecretKey};
use rawayan_p2p::tls::{
    Allow, Allowlist, SERVER_NAME, client_config, node_id_from_spki, server_config, spki,
    transport_config,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const ALPN: &[u8] = b"p2p-test";
const LIMIT: Duration = Duration::from_secs(10);
const X509_LEAF: &[u8] = include_bytes!("../../rawayan-proto/testdata/ed25519_leaf.der");
const X509_KEY: &[u8] = include_bytes!("../../rawayan-proto/testdata/ed25519_leaf_key.pk8");
const P256_KEY: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf_key.pk8");

const BAD_CERTIFICATE: u64 = 0x100 | 42;
const ACCESS_DENIED: u64 = 0x100 | 49;
const DECRYPT_ERROR: u64 = 0x100 | 51;
const HANDSHAKE_FAILURE: u64 = 0x100 | 40;
const CERTIFICATE_REQUIRED: u64 = 0x100 | 116;

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes(&[seed; 32])
}

fn endpoint(tls: Option<Arc<ServerConfig>>) -> Endpoint {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut config = EndpointConfig::new([7; 32]);
    config.transport = Arc::new(transport_config());
    Endpoint::new(socket, config, tls).unwrap()
}

fn allow(rule: Allow) -> Arc<Allowlist> {
    let list = Arc::new(Allowlist::default());
    list.set(rule);
    list
}

fn server_tls(sk: &SecretKey, allow: Arc<Allowlist>) -> Arc<ServerConfig> {
    server_config(sk, allow, vec![ALPN.to_vec()]).unwrap()
}

fn client_tls(sk: &SecretKey, peer: NodeId) -> Arc<ClientConfig> {
    client_config(sk, peer, vec![ALPN.to_vec()]).unwrap()
}

/// Accepts every connection and echoes each bidirectional stream.
fn serve(ep: &Endpoint) {
    let ep = ep.clone();
    tokio::spawn(async move {
        while let Some(connecting) = ep.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = connecting.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        if tokio::io::copy(&mut recv, &mut send).await.is_ok() {
                            let _ = send.finish();
                            let _ = send.finished().await;
                        }
                    });
                }
            });
        }
    });
}

fn dial(ep: &Endpoint, tls: Arc<ClientConfig>, server: &Endpoint) -> Connecting {
    ep.connect(tls, server.local_addr().unwrap(), SERVER_NAME)
        .unwrap()
}

async fn echo(conn: &Connection, msg: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(msg).await.unwrap();
    send.finish().unwrap();
    let mut out = Vec::new();
    recv.read_to_end(&mut out).await.unwrap();
    out
}

/// The TLS error code the dial failed with, from either side.
async fn refused(connecting: Connecting) -> u64 {
    let e = timeout(LIMIT, async {
        match connecting.await {
            Err(e) => e,
            // Client auth fails after the client has finished its side.
            Ok(conn) => conn.closed().await,
        }
    })
    .await
    .expect("handshake neither failed nor closed");
    match e {
        ConnectionError::Local(e) => e.code.0,
        ConnectionError::PeerTransportClose { code, .. } => code.0,
        e => panic!("not a TLS failure: {e:?}"),
    }
}

fn peer_id(conn: &Connection) -> Option<NodeId> {
    node_id_from_spki(conn.peer_certificates()?.first()?)
}

fn signer(pk8: &[u8]) -> Arc<dyn rawayan::rustls::sign::SigningKey> {
    rawayan::tls::provider()
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(pk8.to_vec().into()))
        .unwrap()
}

/// The SubjectPublicKeyInfo of the P-256 test key.
fn p256_spki() -> Vec<u8> {
    signer(P256_KEY).public_key().unwrap().to_vec()
}

/// Presents `cert` and signs with the Ed25519 key of the X.509 test leaf.
fn forged(cert: Vec<u8>) -> Arc<CertifiedKey> {
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert)],
        signer(X509_KEY),
    ))
}

/// A rustls signer for `sk` itself.
fn own_signer(sk: &SecretKey) -> Arc<dyn rawayan::rustls::sign::SigningKey> {
    // RFC 8410 §7 PKCS#8 header for an Ed25519 seed.
    let header = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    signer(&[&header[..], &sk.to_bytes()[..]].concat())
}

/// `sk`'s own key under the Ed448 algorithm id, signed by `sk`: right length
/// and key, wrong prefix.
fn ed448_labelled(sk: &SecretKey) -> Arc<CertifiedKey> {
    let mut cert = spki(&sk.node_id());
    cert[8] = 0x71;
    Arc::new(CertifiedKey::new(
        vec![CertificateDer::from(cert)],
        own_signer(sk),
    ))
}

/// `sk`'s valid key sent twice, signed by `sk`: rustls hands the second entry
/// to the verifier as an intermediate, and SPEC §12.2 refuses chains.
fn chained(sk: &SecretKey) -> Arc<CertifiedKey> {
    let cert = CertificateDer::from(spki(&sk.node_id()));
    Arc::new(CertifiedKey::new(vec![cert.clone(), cert], own_signer(sk)))
}

#[tokio::test]
async fn mutual_echo_proves_both_node_ids() {
    let (a, b) = (key(1), key(2));
    let server = endpoint(Some(server_tls(
        &b,
        allow(Allow::Only([a.node_id()].into())),
    )));
    let client = endpoint(None);
    let connecting = dial(&client, client_tls(&a, b.node_id()), &server);
    let (c, s) = timeout(LIMIT, async {
        tokio::join!(connecting, async { server.accept().await.unwrap().await })
    })
    .await
    .unwrap();
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(peer_id(&c), Some(b.node_id()));
    assert_eq!(peer_id(&s), Some(a.node_id()));
    assert_eq!(c.peer_certificates().unwrap().len(), 1);
    assert_eq!(c.alpn_protocol().as_deref(), Some(ALPN));

    let echoed = async {
        let (mut send, mut recv) = s.accept_bi().await.unwrap();
        tokio::io::copy(&mut recv, &mut send).await.unwrap();
        send.finish().unwrap();
        send.finished().await.unwrap();
    };
    let (out, ()) = timeout(LIMIT, async { tokio::join!(echo(&c, b"ping"), echoed) })
        .await
        .unwrap();
    assert_eq!(out, b"ping");
}

#[tokio::test]
async fn dial_refuses_another_node_id() {
    let server = endpoint(Some(server_tls(&key(2), allow(Allow::Any))));
    serve(&server);
    let client = endpoint(None);
    let wanted = key(3).node_id();
    let code = refused(dial(&client, client_tls(&key(1), wanted), &server)).await;
    assert_eq!(code, ACCESS_DENIED);
}

#[tokio::test]
async fn dial_refuses_certificates_that_are_not_an_ed25519_key() {
    let (a, b) = (key(1), key(2));
    let client = endpoint(None);
    let cases = [
        (
            "x509 leaf as raw key",
            forged(X509_LEAF.to_vec()),
            BAD_CERTIFICATE,
        ),
        ("p256 key", forged(p256_spki()), BAD_CERTIFICATE),
        ("ed448 algorithm id", ed448_labelled(&b), BAD_CERTIFICATE),
        ("two-entry chain", chained(&b), BAD_CERTIFICATE),
        // The dialed key, but CertificateVerify signed with another one.
        ("impostor", forged(spki(&b.node_id())), DECRYPT_ERROR),
    ];
    for (name, cert, want) in cases {
        let mut cfg = (*server_tls(&b, allow(Allow::Any))).clone();
        cfg.cert_resolver = Arc::new(AlwaysResolvesServerRawPublicKeys::new(cert));
        let server = endpoint(Some(Arc::new(cfg)));
        serve(&server);
        let code = refused(dial(&client, client_tls(&a, b.node_id()), &server)).await;
        assert_eq!(code, want, "{name}");
    }

    // An ordinary X.509 server cannot offer a raw public key at all.
    let mut x509 = ServerConfig::builder_with_provider(Arc::new(rawayan::tls::provider()))
        .with_protocol_versions(&[&rawayan::rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(X509_LEAF.to_vec())],
            PrivateKeyDer::Pkcs8(X509_KEY.to_vec().into()),
        )
        .unwrap();
    x509.alpn_protocols = vec![ALPN.to_vec()];
    let server = endpoint(Some(Arc::new(x509)));
    serve(&server);
    let code = refused(dial(&client, client_tls(&a, b.node_id()), &server)).await;
    assert_eq!(code, HANDSHAKE_FAILURE);
}

#[tokio::test]
async fn accept_refuses_client_certificates_that_are_not_an_allowed_key() {
    let (a, b) = (key(1), key(2));
    let server = endpoint(Some(server_tls(
        &b,
        allow(Allow::Only([a.node_id()].into())),
    )));
    serve(&server);
    let client = endpoint(None);
    let cases = [
        (
            "x509 leaf as raw key",
            forged(X509_LEAF.to_vec()),
            BAD_CERTIFICATE,
        ),
        ("p256 key", forged(p256_spki()), BAD_CERTIFICATE),
        ("ed448 algorithm id", ed448_labelled(&a), BAD_CERTIFICATE),
        ("two-entry chain", chained(&a), BAD_CERTIFICATE),
        // The allowed key, but CertificateVerify signed with another one.
        ("impostor", forged(spki(&a.node_id())), DECRYPT_ERROR),
    ];
    for (name, cert, want) in cases {
        let mut cfg = (*client_tls(&a, b.node_id())).clone();
        cfg.client_auth_cert_resolver =
            Arc::new(rawayan::rustls::client::AlwaysResolvesClientRawPublicKeys::new(cert));
        let code = refused(dial(&client, Arc::new(cfg), &server)).await;
        assert_eq!(code, want, "{name}");
    }
}

/// Offers raw public keys but has none to present.
#[derive(Debug)]
struct NoKey;

impl ResolvesClientCert for NoKey {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn accept_requires_a_client_key() {
    let (a, b) = (key(1), key(2));
    let server = endpoint(Some(server_tls(&b, allow(Allow::Any))));
    serve(&server);
    let client = endpoint(None);
    let mut cfg = (*client_tls(&a, b.node_id())).clone();
    cfg.client_auth_cert_resolver = Arc::new(NoKey);
    let code = refused(dial(&client, Arc::new(cfg), &server)).await;
    assert_eq!(code, CERTIFICATE_REQUIRED);
}

#[tokio::test]
async fn allowlist_is_checked_in_the_handshake() {
    let (a, b, other) = (key(1), key(2), key(3));
    let list = Arc::new(Allowlist::default());
    let server = endpoint(Some(server_tls(&b, list.clone())));
    serve(&server);
    let client = endpoint(None);

    // Unset refuses everyone.
    let code = refused(dial(&client, client_tls(&a, b.node_id()), &server)).await;
    assert_eq!(code, ACCESS_DENIED);

    list.set(Allow::Only([other.node_id()].into()));
    let code = refused(dial(&client, client_tls(&a, b.node_id()), &server)).await;
    assert_eq!(code, ACCESS_DENIED);

    list.set(Allow::Only([a.node_id()].into()));
    let conn = timeout(LIMIT, dial(&client, client_tls(&a, b.node_id()), &server))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(timeout(LIMIT, echo(&conn, b"in")).await.unwrap(), b"in");

    // Taking the key off the list leaves an accepted connection up.
    list.set(Allow::Only([other.node_id()].into()));
    assert_eq!(
        timeout(LIMIT, echo(&conn, b"still")).await.unwrap(),
        b"still"
    );
}

/// Counts the session store traffic of a server: `put` for each ticket issued,
/// `lookups` for each resumption a client attempts.
#[derive(Debug, Default)]
struct Sessions {
    puts: AtomicUsize,
    lookups: AtomicUsize,
    map: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
}

impl StoresServerSessions for Sessions {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.puts.fetch_add(1, Ordering::Relaxed);
        self.map.lock().unwrap().insert(key, value);
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.map.lock().unwrap().get(key).cloned()
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.map.lock().unwrap().remove(key)
    }

    fn can_cache(&self) -> bool {
        true
    }
}

/// Two dials with one client config, each finishing an echo so the client has
/// read any ticket before the next dial.
async fn dial_twice(tls: Arc<ClientConfig>, server: &Endpoint) {
    let client = endpoint(None);
    for _ in 0..2 {
        let conn = timeout(LIMIT, dial(&client, tls.clone(), server))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(timeout(LIMIT, echo(&conn, b"x")).await.unwrap(), b"x");
        conn.close(0, b"");
    }
}

#[tokio::test]
async fn no_resumption_across_dials() {
    let (a, b) = (key(1), key(2));

    // Our server issues no tickets, even to a client that would keep them.
    let store = Arc::new(Sessions::default());
    let mut cfg = (*server_tls(&b, allow(Allow::Any))).clone();
    cfg.session_storage = store.clone();
    let server = endpoint(Some(Arc::new(cfg)));
    serve(&server);
    let mut keen = (*client_tls(&a, b.node_id())).clone();
    keen.resumption = Resumption::in_memory_sessions(8);
    dial_twice(Arc::new(keen), &server).await;
    assert_eq!(store.puts.load(Ordering::Relaxed), 0);
    assert_eq!(store.lookups.load(Ordering::Relaxed), 0);

    // Our client never offers a ticket, even one a server handed out.
    let store = Arc::new(Sessions::default());
    let mut cfg = (*server_tls(&b, allow(Allow::Any))).clone();
    cfg.session_storage = store.clone();
    cfg.send_tls13_tickets = 2;
    let server = endpoint(Some(Arc::new(cfg)));
    serve(&server);
    dial_twice(client_tls(&a, b.node_id()), &server).await;
    assert!(store.puts.load(Ordering::Relaxed) > 0);
    assert_eq!(store.lookups.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn pinned_raw_keys_over_tcp() {
    let (a, b) = (key(1), key(2));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor =
        tokio_rustls::TlsAcceptor::from(server_config(&b, allow(Allow::Any), vec![]).unwrap());
    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.unwrap();
        let peer = tls.get_ref().1.peer_certificates().unwrap().to_vec();
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.unwrap();
        tls.write_all(b"pong").await.unwrap();
        tls.shutdown().await.unwrap();
        (peer, buf)
    };
    let client = async {
        let connector =
            tokio_rustls::TlsConnector::from(client_config(&a, b.node_id(), vec![]).unwrap());
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(SERVER_NAME).unwrap().to_owned();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        let peer = tls.get_ref().1.peer_certificates().unwrap().to_vec();
        tls.write_all(b"ping").await.unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        (peer, out)
    };
    let ((s_peer, got), (c_peer, out)) = timeout(LIMIT, async { tokio::join!(server, client) })
        .await
        .unwrap();
    assert_eq!(&got, b"ping");
    assert_eq!(out, b"pong");
    assert_eq!(node_id_from_spki(&s_peer[0]), Some(a.node_id()));
    assert_eq!(node_id_from_spki(&c_peer[0]), Some(b.node_id()));
}
