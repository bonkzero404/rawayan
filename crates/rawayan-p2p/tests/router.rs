//! The P2P endpoint and ALPN router over loopback (SPEC §12.3, §14.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rawayan::ConnectionError;
use rawayan_p2p::id::SecretKey;
use rawayan_p2p::tls::Allow;
use rawayan_p2p::{
    ConnectError, Connection, Endpoint, HANDLER_ERROR, MAX_ALPNS, NodeAddr, Router, RouterError,
};
use tokio::io::AsyncReadExt;
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(10);
const ACCESS_DENIED: u64 = 0x100 | 49;
const NO_APPLICATION_PROTOCOL: u64 = 0x100 | 120;

fn key(seed: u8) -> SecretKey {
    SecretKey::from_bytes(&[seed; 32])
}

async fn bind(seed: u8, allow: Option<Allow>) -> Endpoint {
    let mut b = Endpoint::builder()
        .secret_key(key(seed))
        .bind_addr("127.0.0.1:0".parse().unwrap());
    if let Some(allow) = allow {
        b = b.allow(allow);
    }
    b.bind().await.unwrap()
}

fn direct(ep: &Endpoint) -> NodeAddr {
    NodeAddr {
        node_id: ep.node_id(),
        relay: None,
        direct: vec![ep.local_addr().unwrap()],
    }
}

/// A handler that counts its connections and answers the first stream with
/// `name` and the NodeId the connection proved.
fn named(
    name: &'static [u8],
    count: &Arc<AtomicUsize>,
) -> impl Fn(Connection) -> std::pin::Pin<Box<dyn Future<Output = Result<(), ()>> + Send>>
+ Send
+ Sync
+ 'static {
    let count = Arc::clone(count);
    move |conn: Connection| {
        count.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            let (mut send, mut recv) = conn.accept_bi().await.map_err(drop)?;
            recv.read_to_end(&mut Vec::new()).await.map_err(drop)?;
            send.write_all(name).await.map_err(drop)?;
            let id = conn.remote_node_id().to_string();
            send.write_all(id.as_bytes()).await.map_err(drop)?;
            send.finish().map_err(drop)?;
            let _ = send.finished().await;
            Ok(())
        })
    }
}

/// Opens a stream and returns the handler's answer.
async fn ask(conn: &Connection) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"hi").await.unwrap();
    send.finish().unwrap();
    let mut out = Vec::new();
    recv.read_to_end(&mut out).await.unwrap();
    out
}

/// The TLS error code a dial failed with, from either side.
async fn refused(dial: Result<Connection, ConnectError>) -> u64 {
    let e = match dial {
        Err(ConnectError::Handshake(e)) => e,
        // Client auth fails after the client has finished its side.
        Ok(conn) => timeout(LIMIT, conn.closed()).await.unwrap(),
        Err(e) => panic!("not a handshake failure: {e}"),
    };
    match e {
        ConnectionError::Local(e) => e.code.0,
        ConnectionError::PeerTransportClose { code, .. } => code.0,
        e => panic!("not a TLS failure: {e:?}"),
    }
}

#[tokio::test]
async fn two_alpns_reach_their_own_handlers() {
    let server = bind(2, Some(Allow::Any)).await;
    let (a, b) = (Arc::default(), Arc::default());
    let router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &a))
        .accept(b"b/1", named(b"b:", &b))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let id = key(1).node_id().to_string();
    for (alpn, want) in [(&b"a/1"[..], "a:"), (b"b/1", "b:"), (b"a/1", "a:")] {
        let conn = timeout(LIMIT, client.connect(direct(&server), alpn))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conn.remote_node_id(), server.node_id());
        assert_eq!(conn.alpn_protocol().as_deref(), Some(alpn));
        // The handler names the NodeId TLS proved for the client.
        let answer = timeout(LIMIT, ask(&conn)).await.unwrap();
        assert_eq!(answer, format!("{want}{id}").into_bytes());
    }
    assert_eq!((a.load(Ordering::SeqCst), b.load(Ordering::SeqCst)), (2, 1));
    timeout(LIMIT, router.shutdown()).await.unwrap();
}

#[tokio::test]
async fn handler_error_closes_its_connection_with_code_1() {
    let server = bind(2, Some(Allow::Any)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"fail/1", |_conn| async { Err::<(), _>("refused") })
        .accept(b"ok/1", named(b"ok:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let failed = timeout(LIMIT, client.connect(direct(&server), b"fail/1"))
        .await
        .unwrap()
        .unwrap();
    let ok = timeout(LIMIT, client.connect(direct(&server), b"ok/1"))
        .await
        .unwrap()
        .unwrap();
    let closed = timeout(LIMIT, failed.closed()).await.unwrap();
    assert!(
        matches!(closed, ConnectionError::PeerApplicationClose { code, .. } if code == HANDLER_ERROR),
        "{closed:?}"
    );
    // The other connection and handler are untouched.
    let answer = timeout(LIMIT, ask(&ok)).await.unwrap();
    assert!(answer.starts_with(b"ok:"));
}

#[tokio::test]
async fn a_node_off_the_allowlist_never_reaches_a_handler() {
    let server = bind(2, Some(Allow::Only([key(3).node_id()].into()))).await;
    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let code = refused(
        timeout(LIMIT, client.connect(direct(&server), b"a/1"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(code, ACCESS_DENIED);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // The listed node gets through on the same router.
    let listed = bind(3, None).await;
    let conn = timeout(LIMIT, listed.connect(direct(&server), b"a/1"))
        .await
        .unwrap()
        .unwrap();
    timeout(LIMIT, ask(&conn)).await.unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn no_allowlist_accepts_nobody() {
    let server = bind(2, None).await;
    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let code = refused(
        timeout(LIMIT, client.connect(direct(&server), b"a/1"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(code, ACCESS_DENIED);
    sleep(Duration::from_millis(200)).await;
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nothing_is_accepted_before_spawn() {
    let server = bind(2, Some(Allow::Any)).await;
    let client = bind(1, None).await;
    // No server config yet: the Initial gets no answer at all.
    let early = timeout(
        Duration::from_secs(1),
        client.connect(direct(&server), b"a/1"),
    )
    .await;
    assert!(early.is_err(), "the dial ended: {early:?}");

    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let conn = timeout(LIMIT, client.connect(direct(&server), b"a/1"))
        .await
        .unwrap()
        .unwrap();
    timeout(LIMIT, ask(&conn)).await.unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_unregistered_alpn_gets_alert_120() {
    let server = bind(2, Some(Allow::Any)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let code = refused(
        timeout(LIMIT, client.connect(direct(&server), b"c/1"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(code, NO_APPLICATION_PROTOCOL);
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn dialing_another_node_id_fails() {
    let server = bind(2, Some(Allow::Any)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let mut wrong = direct(&server);
    wrong.node_id = key(3).node_id();
    let code = refused(timeout(LIMIT, client.connect(wrong, b"a/1")).await.unwrap()).await;
    assert_eq!(code, ACCESS_DENIED);
    assert_eq!(count.load(Ordering::SeqCst), 0);

    let nowhere = NodeAddr {
        node_id: server.node_id(),
        relay: None,
        direct: vec![],
    };
    assert!(matches!(
        client.connect(nowhere, b"a/1").await,
        Err(ConnectError::NoAddress)
    ));
}

#[tokio::test]
async fn router_alpn_rules() {
    let ep = bind(1, Some(Allow::Any)).await;
    let ok = |_conn: Connection| async { Ok::<(), ()>(()) };
    let spawn = |alpns: &[&str]| {
        alpns
            .iter()
            .fold(Router::builder(ep.clone()), |b, alpn| {
                b.accept(alpn.as_bytes(), ok)
            })
            .spawn()
    };
    assert!(matches!(spawn(&[]), Err(RouterError::Alpn)));
    assert!(matches!(spawn(&[""]), Err(RouterError::Alpn)));
    assert!(matches!(
        spawn(&["x".repeat(256).as_str()]),
        Err(RouterError::Alpn)
    ));
    assert!(matches!(spawn(&["a", "b", "a"]), Err(RouterError::Alpn)));
    let names: Vec<String> = (0..=MAX_ALPNS).map(|i| format!("p{i}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert!(matches!(spawn(&refs), Err(RouterError::Alpn)));
    let _router = spawn(&refs[..MAX_ALPNS]).unwrap();
    assert!(matches!(spawn(&["z"]), Err(RouterError::Spawned)));
}

#[tokio::test]
async fn set_allow_applies_to_the_next_handshake_only() {
    let server = bind(2, Some(Allow::Only([key(3).node_id()].into()))).await;
    let count = Arc::new(AtomicUsize::new(0));
    let _router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let dial = || timeout(LIMIT, client.connect(direct(&server), b"a/1"));
    assert_eq!(refused(dial().await.unwrap()).await, ACCESS_DENIED);

    server.set_allow(Allow::Only([key(1).node_id()].into()));
    let conn = dial().await.unwrap().unwrap();
    // The server checks the client's key after the client's dial returns.
    timeout(LIMIT, async {
        while count.load(Ordering::SeqCst) == 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Taking node 1 off the list refuses its next dial and leaves this connection up.
    server.set_allow(Allow::Only([key(3).node_id()].into()));
    assert_eq!(refused(dial().await.unwrap()).await, ACCESS_DENIED);
    let answer = timeout(LIMIT, ask(&conn)).await.unwrap();
    assert!(answer.starts_with(b"a:"));
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropping_the_router_closes_its_endpoint() {
    let server = bind(2, Some(Allow::Any)).await;
    let count = Arc::new(AtomicUsize::new(0));
    let router = Router::builder(server.clone())
        .accept(b"a/1", named(b"a:", &count))
        .spawn()
        .unwrap();
    let client = bind(1, None).await;
    let conn = timeout(LIMIT, client.connect(direct(&server), b"a/1"))
        .await
        .unwrap()
        .unwrap();
    drop(router);
    let closed = timeout(LIMIT, conn.closed()).await.unwrap();
    // Before the server confirms the handshake, code 0 travels as APPLICATION_ERROR (RFC 9000 §10.2.3).
    let code0 = match closed {
        ConnectionError::PeerApplicationClose { code, .. } => code == 0,
        ConnectionError::PeerTransportClose { code, .. } => code.0 == 0xc,
        _ => false,
    };
    assert!(code0, "{closed:?}");
    assert!(matches!(
        server.connect(direct(&client), b"a/1").await,
        Err(ConnectError::Connect(rawayan::ConnectError::EndpointClosed))
    ));
}
