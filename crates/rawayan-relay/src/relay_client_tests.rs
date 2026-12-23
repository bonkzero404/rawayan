//! The `rawayan_p2p` relay client against this relay in-process: QUIC only
//! through the relay, Publish, and the reflector across an epoch change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rawayan::{Endpoint, EndpointConfig, Overlay};
use rawayan_p2p::Discovery;
use rawayan_p2p::id::{NodeId, SecretKey};
use rawayan_p2p::relay_client::{RelayAddr, RelayClient, Relays};
use rawayan_p2p::tls::{
    Allow, Allowlist, SERVER_NAME, client_config, server_config, transport_config,
};
use rawayan_p2p::wire::{dns, record::Record};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

use super::{Relay, serve};
use crate::{Config, Shared, dns_server, reflector};

const LIMIT: Duration = Duration::from_secs(10);
const ALPN: &[u8] = b"relay-test";

/// A relay with its reflector on two free ports, both in this runtime.
async fn start(args: &str) -> (Arc<Relay>, RelayAddr) {
    start_relay(args, true).await
}

/// Without `reflect`, the reflector ports are bound but never answer.
async fn start_relay(args: &str, reflect: bool) -> (Arc<Relay>, RelayAddr) {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ports = [&a, &b].map(|s| s.local_addr().unwrap().port());
    let args = format!(
        "--key k --listen 127.0.0.1:0 --reflector-ports {},{} {args}",
        ports[0], ports[1]
    );
    let config = Config::parse(args.split_whitespace().map(String::from)).unwrap();
    let shared = Arc::new(Shared::new(config));
    let key = SecretKey::from_bytes(&[0x52; 32]);
    let relay = Arc::new(Relay::new(Arc::clone(&shared), &key).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, Arc::clone(&relay)));
    if reflect {
        tokio::spawn(async move { reflector::serve([&a, &b], &shared).await });
    } else {
        tokio::spawn(async move {
            let _keep = (a, b);
            std::future::pending::<()>().await;
        });
    }
    let addr = format!("{}@127.0.0.1:{port}", key.node_id())
        .parse()
        .unwrap();
    (relay, addr)
}

fn endpoint(server: Option<Arc<rawayan::rustls::ServerConfig>>) -> Endpoint {
    let mut config = EndpointConfig::new([7; 32]);
    config.transport = Arc::new(transport_config());
    Endpoint::new(StdUdpSocket::bind("127.0.0.1:0").unwrap(), config, server).unwrap()
}

async fn ready(relays: &Relays, relay: &RelayAddr) -> RelayClient {
    let c = relays.connect(relay);
    assert!(timeout(LIMIT, c.wait_ready()).await.unwrap());
    c
}

async fn eventually(what: &str, check: impl Fn() -> bool) {
    timeout(LIMIT, async {
        while !check() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}"));
}

#[tokio::test]
async fn quic_handshake_and_stream_only_through_the_relay() {
    let (relay, relay_addr) = start("--dns 127.0.0.1:0 --domain example.org").await;
    let (ka, kb) = (
        SecretKey::from_bytes(&[1; 32]),
        SecretKey::from_bytes(&[2; 32]),
    );
    let allow = Arc::new(Allowlist::default());
    allow.set(Allow::Any);
    let ep_b = endpoint(Some(
        server_config(&kb, allow, vec![ALPN.to_vec()]).unwrap(),
    ));
    let ep_a = endpoint(None);
    let relays_a = Relays::new(ka.clone(), ep_a.overlay());
    let relays_b = Relays::new(kb.clone(), ep_b.overlay());
    let ca = ready(&relays_a, &relay_addr).await;
    ready(&relays_b, &relay_addr).await;

    let server = tokio::spawn(async move {
        let conn = ep_b.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        tokio::io::copy(&mut recv, &mut send).await.unwrap();
        send.finish().unwrap();
        let _ = send.finished().await;
        conn.remote_address()
    });
    let to = relays_a.addr(&relay_addr.node_id, &kb.node_id()).unwrap();
    assert!(Overlay::is_virtual(to));
    assert!(relays_a.pin(to));
    let tls = client_config(&ka, kb.node_id(), vec![ALPN.to_vec()]).unwrap();
    let conn = timeout(LIMIT, ep_a.connect(tls, to, SERVER_NAME).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.remote_address(), to);
    let data: Vec<u8> = (0..64 << 10).map(|i| (i % 251) as u8).collect();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let echoed = timeout(LIMIT, async {
        let write = async {
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
        };
        let read = async {
            let mut out = Vec::new();
            recv.read_to_end(&mut out).await.unwrap();
            out
        };
        tokio::join!(write, read).1
    })
    .await
    .unwrap();
    assert!(echoed == data, "echo differs");
    let seen_from = timeout(LIMIT, server).await.unwrap().unwrap();
    assert!(Overlay::is_virtual(seen_from), "{seen_from}");
    assert!(relay.shared.metrics.frames_forwarded.load(Relaxed) > 0);

    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = Record {
        seq: 1,
        expires: u32::try_from(unix + 3600).unwrap(),
        relay_id: *relay_addr.node_id.as_bytes(),
        relay_host: "relay.example.org".into(),
        relay_port: 443,
        direct: vec![],
    };
    ca.publish(&record.sign(&ka, "example.org").unwrap())
        .unwrap();
    let store = relay.shared.records.as_ref().unwrap();
    eventually("the record was not stored", || store.stored() == 1).await;
}

#[tokio::test]
async fn reflector_replies_follow_the_newest_key() {
    let (relay, relay_addr) = start("").await;
    let now = reflector::epoch(SystemTime::now());
    // The reflector accepts this epoch and the one before, so a key two back is stale.
    relay.epoch.send_replace(now - 2);
    let ep = endpoint(None);
    let relays = Relays::new(SecretKey::from_bytes(&[3; 32]), ep.overlay());
    let c = ready(&relays, &relay_addr).await;
    assert_eq!(c.epoch(), Some(now - 2));
    let stale = timeout(LIMIT, c.reflect()).await.unwrap();
    assert_eq!(stale.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(relay.shared.metrics.reflector_dropped_invalid.load(Relaxed) > 0);

    relay.raise_epoch(now);
    eventually("no KeyUpdate", || c.epoch() == Some(now)).await;
    let local = ep.local_addr().unwrap();
    let mapped = timeout(LIMIT, c.reflect()).await.unwrap().unwrap();
    assert_eq!(mapped, [local; 2]);
    assert_eq!(relay.shared.metrics.reflector_replies.load(Relaxed), 2);
}

// Not on Windows, where a socket bound to [::] takes IPv6 only.
#[cfg(not(windows))]
#[tokio::test]
async fn reflector_replies_reach_a_dual_stack_socket() {
    let (_relay, relay_addr) = start("").await;
    let mut config = EndpointConfig::new([7; 32]);
    config.transport = Arc::new(transport_config());
    let ep = Endpoint::new(StdUdpSocket::bind("[::]:0").unwrap(), config, None).unwrap();
    let relays = Relays::new(SecretKey::from_bytes(&[4; 32]), ep.overlay());
    let c = ready(&relays, &relay_addr).await;
    let port = ep.local_addr().unwrap().port();
    let mapped = timeout(LIMIT, c.reflect()).await.unwrap().unwrap();
    assert_eq!(mapped, [format!("127.0.0.1:{port}").parse().unwrap(); 2]);
}

async fn p2p(seed: u8, relay: &RelayAddr, allow: Option<Allow>) -> rawayan_p2p::Endpoint {
    // Hole punching between two endpoints on one host needs loopback candidates.
    let mut b = rawayan_p2p::Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[seed; 32]))
        .relay(relay.clone())
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .test_loopback();
    if let Some(allow) = allow {
        b = b.allow(allow);
    }
    b.bind().await.unwrap()
}

#[tokio::test]
async fn dial_race_takes_whichever_path_answers() {
    let (_relay, relay_addr) = start("").await;
    let server = p2p(2, &relay_addr, Some(Allow::Any)).await;
    let _router = rawayan_p2p::Router::builder(server.clone())
        .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
            let (mut send, mut recv) = conn.accept_bi().await.map_err(drop)?;
            tokio::io::copy(&mut recv, &mut send).await.map_err(drop)?;
            send.finish().map_err(drop)?;
            let _ = send.finished().await;
            Ok::<(), ()>(())
        })
        .spawn()
        .unwrap();
    // No allowlist: the server's Initials pass the relay pre-filter only
    // because the dial pinned their virtual address.
    let client = p2p(1, &relay_addr, None).await;
    let echo = |conn: rawayan_p2p::Connection| async move {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"race").await.unwrap();
        send.finish().unwrap();
        let mut out = Vec::new();
        recv.read_to_end(&mut out).await.unwrap();
        out
    };

    // A direct address that never answers: the relay path, started 150 ms later, wins.
    let silent = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = rawayan_p2p::NodeAddr {
        node_id: server.node_id(),
        relay: Some(relay_addr.clone()),
        direct: vec![silent.local_addr().unwrap()],
    };
    let conn = timeout(LIMIT, client.connect(addr, ALPN))
        .await
        .unwrap()
        .unwrap();
    assert!(Overlay::is_virtual(conn.remote_address()));
    assert_eq!(conn.remote_node_id(), server.node_id());
    assert_eq!(timeout(LIMIT, echo(conn)).await.unwrap(), b"race");

    // A direct address that answers wins before the relay path starts.
    let addr = rawayan_p2p::NodeAddr {
        node_id: server.node_id(),
        relay: Some(relay_addr),
        direct: vec![server.local_addr().unwrap()],
    };
    let conn = timeout(LIMIT, client.connect(addr, ALPN))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.remote_address(), server.local_addr().unwrap());
    assert_eq!(timeout(LIMIT, echo(conn)).await.unwrap(), b"race");
}

#[tokio::test]
async fn a_dialed_relay_session_ends_with_its_connection() {
    let (relay, relay_addr) = start("").await;
    let server = p2p(2, &relay_addr, Some(Allow::Any)).await;
    let _router = rawayan_p2p::Router::builder(server.clone())
        .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
            conn.closed().await;
            Ok::<(), ()>(())
        })
        .spawn()
        .unwrap();
    let sessions = || relay.shared.metrics.sessions.load(Relaxed);
    eventually("server session", || sessions() == 1).await;
    // No home relay: the dial starts the client's only relay session.
    let client = rawayan_p2p::Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[1; 32]))
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .bind()
        .await
        .unwrap();
    let addr = rawayan_p2p::NodeAddr {
        node_id: server.node_id(),
        relay: Some(relay_addr),
        direct: vec![],
    };
    let conn = timeout(LIMIT, client.connect(addr, ALPN))
        .await
        .unwrap()
        .unwrap();
    assert!(Overlay::is_virtual(conn.remote_address()));
    assert_eq!(sessions(), 2);
    drop(conn);
    eventually("the dialed session outlived its connection", || {
        sessions() == 1
    })
    .await;
}

const DOMAIN: &str = "example.org";

/// A relay with its DNS server on a free port, which is returned.
async fn dns_relay(reflect: bool) -> (Arc<Relay>, RelayAddr, SocketAddr) {
    let (relay, relay_addr) = start_relay("--dns 127.0.0.1:0 --domain example.org", reflect).await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let resolver = socket.local_addr().unwrap();
    let dns_relay = Arc::clone(&relay);
    tokio::spawn(async move {
        let shared = &dns_relay.shared;
        dns_server::serve(&socket, shared.records.as_ref().unwrap(), shared).await
    });
    (relay, relay_addr, resolver)
}

/// The verified record `resolver` serves for `node`.
async fn lookup(resolver: SocketAddr, node: &NodeId) -> Record {
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe
        .send_to(&dns::query(1, node, DOMAIN).unwrap(), resolver)
        .await
        .unwrap();
    let mut buf = [0u8; 600];
    let (len, _) = timeout(LIMIT, probe.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let answer = dns::parse_answer(&buf[..len], 1, node, DOMAIN).unwrap();
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Record::verify(&answer.record, DOMAIN, node, unix, 0).unwrap()
}

async fn publisher(seed: u8, relay: &RelayAddr, discovery: Discovery) -> rawayan_p2p::Endpoint {
    rawayan_p2p::Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[seed; 32]))
        .relay(relay.clone())
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .discovery(discovery)
        .bind()
        .await
        .unwrap()
}

#[tokio::test]
async fn direct_addresses_are_published_only_on_opt_in() {
    let (relay, relay_addr, resolver) = dns_relay(true).await;
    let discovery = Discovery::new(DOMAIN).unwrap().resolver(resolver);
    let opted_in = publisher(3, &relay_addr, discovery.clone().publish_direct(true)).await;
    let default = publisher(4, &relay_addr, discovery).await;
    let store = relay.shared.records.as_ref().unwrap();
    eventually("the records were not published", || store.stored() == 2).await;
    let record = lookup(resolver, &opted_in.node_id()).await;
    assert_eq!(record.direct, vec![opted_in.local_addr().unwrap()]);
    let record = lookup(resolver, &default.node_id()).await;
    assert_eq!(record.relay_port, relay_addr.port);
    assert!(record.direct.is_empty(), "leaked {:?}", record.direct);
}

#[tokio::test]
async fn a_silent_reflector_still_publishes_the_relay() {
    let (relay, relay_addr, resolver) = dns_relay(false).await;
    let discovery = Discovery::new(DOMAIN).unwrap().resolver(resolver);
    let node = publisher(3, &relay_addr, discovery.publish_direct(true)).await;
    let store = relay.shared.records.as_ref().unwrap();
    eventually("the record was not published", || store.stored() == 1).await;
    let record = lookup(resolver, &node.node_id()).await;
    assert_eq!(record.relay_id, *relay_addr.node_id.as_bytes());
    assert!(record.direct.is_empty());
}

#[tokio::test]
async fn publish_resolve_and_dial_by_node_id_only() {
    let (relay, relay_addr, resolver) = dns_relay(true).await;
    let discovery = || Discovery::new(DOMAIN).unwrap().resolver(resolver);
    let server = rawayan_p2p::Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[2; 32]))
        .relay(relay_addr.clone())
        .allow(Allow::Any)
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .discovery(discovery().publish_direct(true))
        .bind()
        .await
        .unwrap();
    let _router = rawayan_p2p::Router::builder(server.clone())
        .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
            let (mut send, mut recv) = conn.accept_bi().await.map_err(drop)?;
            tokio::io::copy(&mut recv, &mut send).await.map_err(drop)?;
            send.finish().map_err(drop)?;
            let _ = send.finished().await;
            Ok::<(), ()>(())
        })
        .spawn()
        .unwrap();
    let store = relay.shared.records.as_ref().unwrap();
    eventually("the record was not published", || store.stored() == 1).await;

    let record = lookup(resolver, &server.node_id()).await;
    assert_eq!(record.relay_id, *relay_addr.node_id.as_bytes());
    assert_eq!(record.relay_host, "127.0.0.1");
    assert_eq!(record.relay_port, relay_addr.port);
    assert_eq!(record.direct, vec![server.local_addr().unwrap()]);

    // No home relay: the relay comes from the resolved record.
    let dialer = |seed: u8| {
        rawayan_p2p::Endpoint::builder()
            .secret_key(SecretKey::from_bytes(&[seed; 32]))
            .bind_addr("127.0.0.1:0".parse().unwrap())
            .discovery(discovery())
    };
    let by_id = |node_id| rawayan_p2p::NodeAddr {
        node_id,
        relay: None,
        direct: vec![],
    };

    // Without loopback allowed, the record's relay host and direct address are both refused.
    let strict = dialer(1).bind().await.unwrap();
    let dial = strict.connect(by_id(server.node_id()), ALPN);
    tokio::pin!(dial);
    assert!(timeout(Duration::from_secs(1), &mut dial).await.is_err());
    assert_eq!(relay.shared.metrics.sessions.load(Relaxed), 1);

    let hidden = publisher(5, &relay_addr, discovery()).await;
    hidden.set_allow(Allow::Any);
    let _hidden_router = rawayan_p2p::Router::builder(hidden.clone())
        .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
            conn.closed().await;
            Ok::<(), ()>(())
        })
        .spawn()
        .unwrap();
    eventually("the second record was not published", || {
        store.stored() == 2
    })
    .await;

    let client = dialer(4).test_loopback().bind().await.unwrap();
    // A record with no direct address: only its relay reaches the node.
    let conn = timeout(LIMIT, client.connect(by_id(hidden.node_id()), ALPN))
        .await
        .unwrap()
        .unwrap();
    assert!(Overlay::is_virtual(conn.remote_address()));
    assert_eq!(conn.remote_node_id(), hidden.node_id());

    let conn = timeout(LIMIT, client.connect(by_id(server.node_id()), ALPN))
        .await
        .unwrap()
        .unwrap();
    // The record's direct address passes the filter and wins.
    assert_eq!(conn.remote_address(), server.local_addr().unwrap());
    assert_eq!(conn.remote_node_id(), server.node_id());
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"found").await.unwrap();
    send.finish().unwrap();
    let mut out = Vec::new();
    timeout(LIMIT, recv.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, b"found");
}

/// Forwards until `from` ends, discarding while `cut` is set, and closes neither side.
async fn forward(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    cut: Option<Arc<AtomicBool>>,
) {
    let mut buf = [0u8; 4096];
    while let Ok(n @ 1..) = from.read(&mut buf).await {
        let discard = cut.as_ref().is_some_and(|c| c.load(Relaxed));
        if !discard && to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    std::future::pending::<()>().await;
}

/// A TCP proxy before `relay`. Once the flag is set it stops forwarding every
/// connection but the first.
async fn proxy(relay: &RelayAddr) -> (RelayAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (to, cut) = (relay.port, Arc::new(AtomicBool::new(false)));
    let flag = Arc::clone(&cut);
    tokio::spawn(async move {
        let mut first = true;
        while let Ok((client, _)) = listener.accept().await {
            let server = TcpStream::connect(("127.0.0.1", to)).await.unwrap();
            let (client_rd, client_wr) = client.into_split();
            let (server_rd, server_wr) = server.into_split();
            let cut = (!first).then(|| Arc::clone(&flag));
            first = false;
            tokio::spawn(forward(client_rd, server_wr, cut.clone()));
            tokio::spawn(forward(server_rd, client_wr, cut));
        }
    });
    let addr = RelayAddr {
        port,
        ..relay.clone()
    };
    (addr, cut)
}

#[tokio::test]
async fn a_records_address_cannot_keep_the_application_from_its_relay() {
    let (relay, relay_addr, resolver) = dns_relay(true).await;
    let discovery = || Discovery::new(DOMAIN).unwrap().resolver(resolver);
    let serve = |node: &rawayan_p2p::Endpoint| {
        node.set_allow(Allow::Any);
        rawayan_p2p::Router::builder(node.clone())
            .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
                conn.closed().await;
                Ok::<(), ()>(())
            })
            .spawn()
            .unwrap()
    };
    // This node's home relay is the proxy, so its record names the proxy.
    let (proxied, cut) = proxy(&relay_addr).await;
    let published = publisher(3, &proxied, discovery()).await;
    let _first_router = serve(&published);
    let store = relay.shared.records.as_ref().unwrap();
    eventually("the record was not published", || store.stored() == 1).await;
    let direct = p2p(4, &relay_addr, None).await;
    let _second_router = serve(&direct);

    let dialer = rawayan_p2p::Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[1; 32]))
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .discovery(discovery())
        .test_loopback()
        .bind()
        .await
        .unwrap();
    let by_record = rawayan_p2p::NodeAddr {
        node_id: published.node_id(),
        relay: None,
        direct: vec![],
    };
    let _held = timeout(LIMIT, dialer.connect(by_record, ALPN))
        .await
        .unwrap()
        .unwrap();

    cut.store(true, Relaxed);
    let by_name = rawayan_p2p::NodeAddr {
        node_id: direct.node_id(),
        relay: Some(relay_addr.clone()),
        direct: vec![],
    };
    // The session moves once its connection is 10 s old; QUIC retries until then.
    let conn = timeout(LIMIT * 4, dialer.connect(by_name, ALPN))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.remote_node_id(), direct.node_id());
}

/// A proxy before `relay` for a record to name. The first connection passes.
/// Each later one waits until 10 s after the last registration through here,
/// and loses its client side right after Ready while the relay's stays open.
/// The flag is set at the first such registration.
async fn closing_proxy(relay: &Arc<Relay>, to: &RelayAddr) -> (RelayAddr, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (to_port, relay) = (to.port, Arc::clone(relay));
    let registered = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&registered);
    let last = Arc::new(Mutex::new(None::<tokio::time::Instant>));
    tokio::spawn(async move {
        let mut first = true;
        while let Ok((client, _)) = listener.accept().await {
            let (relay, last, flag) = (Arc::clone(&relay), Arc::clone(&last), Arc::clone(&flag));
            let pass = std::mem::take(&mut first);
            tokio::spawn(async move {
                let held = last.lock().unwrap().map(|at| at + Duration::from_secs(10));
                if let Some(until) = held {
                    tokio::time::sleep_until(until).await;
                }
                let server = TcpStream::connect(("127.0.0.1", to_port)).await.unwrap();
                let (client_rd, mut client_wr) = client.into_split();
                let (mut server_rd, server_wr) = server.into_split();
                let ids = relay.next_id.load(Relaxed);
                tokio::spawn(forward(client_rd, server_wr, None));
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = server_rd.read(&mut buf).await {
                    if client_wr.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    // The first bytes after the registration are Ready.
                    if !pass && relay.next_id.load(Relaxed) > ids {
                        *last.lock().unwrap() = Some(tokio::time::Instant::now());
                        flag.store(true, Relaxed);
                        client_wr.shutdown().await.unwrap();
                        break;
                    }
                }
                while matches!(server_rd.read(&mut buf).await, Ok(1..)) {}
                std::future::pending::<()>().await;
            });
        }
    });
    let addr = RelayAddr { port, ..to.clone() };
    (addr, registered)
}

#[tokio::test]
async fn a_records_proxy_cannot_keep_taking_the_session_over() {
    let (relay, relay_addr, resolver) = dns_relay(true).await;
    let discovery = || Discovery::new(DOMAIN).unwrap().resolver(resolver);
    let (proxied, registered) = closing_proxy(&relay, &relay_addr).await;
    // This node's home relay is the proxy, so its record names the proxy.
    let published = publisher(3, &proxied, discovery()).await;
    let store = relay.shared.records.as_ref().unwrap();
    eventually("the record was not published", || store.stored() == 1).await;
    let direct = p2p(4, &relay_addr, Some(Allow::Any)).await;
    let _router = rawayan_p2p::Router::builder(direct.clone())
        .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
            conn.closed().await;
            Ok::<(), ()>(())
        })
        .spawn()
        .unwrap();
    eventually("second node", || {
        relay.shared.metrics.sessions.load(Relaxed) == 2
    })
    .await;

    let dialer = rawayan_p2p::Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[1; 32]))
        .bind_addr("127.0.0.1:0".parse().unwrap())
        .discovery(discovery())
        .test_loopback()
        .bind()
        .await
        .unwrap();
    let by_record = rawayan_p2p::NodeAddr {
        node_id: published.node_id(),
        relay: None,
        direct: vec![],
    };
    // It cannot finish through such a proxy; while it runs it holds the session.
    let holder = dialer.clone();
    let _held = tokio::spawn(async move { holder.connect(by_record, ALPN).await.map(drop) });
    eventually("the proxy saw no registration", || registered.load(Relaxed)).await;

    let by_name = rawayan_p2p::NodeAddr {
        node_id: direct.node_id(),
        relay: Some(relay_addr.clone()),
        direct: vec![],
    };
    let conn = timeout(LIMIT * 4, dialer.connect(by_name, ALPN))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(conn.remote_node_id(), direct.node_id());
}

#[tokio::test]
async fn punching_moves_a_relayed_connection_to_direct_and_back() {
    let (_relay, relay_addr) = start("").await;
    let server = p2p(2, &relay_addr, Some(Allow::Any)).await;
    let _router = rawayan_p2p::Router::builder(server.clone())
        .accept(ALPN, |conn: rawayan_p2p::Connection| async move {
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                tokio::io::copy(&mut recv, &mut send).await.map_err(drop)?;
                send.finish().map_err(drop)?;
            }
            Ok::<(), ()>(())
        })
        .spawn()
        .unwrap();
    let client = p2p(1, &relay_addr, None).await;
    let addr = rawayan_p2p::NodeAddr {
        node_id: server.node_id(),
        relay: Some(relay_addr),
        direct: vec![],
    };
    let conn = timeout(LIMIT, client.connect(addr, ALPN))
        .await
        .unwrap()
        .unwrap();
    let echo = |conn: rawayan_p2p::Connection| async move {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"punch").await.unwrap();
        send.finish().unwrap();
        let mut out = Vec::new();
        recv.read_to_end(&mut out).await.unwrap();
        out
    };
    assert!(Overlay::is_virtual(conn.remote_address()));
    let direct = server.local_addr().unwrap();
    eventually("no upgrade to the direct path", || {
        conn.remote_address() == direct
    })
    .await;
    assert_eq!(timeout(LIMIT, echo(conn.clone())).await.unwrap(), b"punch");

    // The server leaves its socket, so the direct path goes silent; the
    // client returns to the relay after two PTOs and the server follows.
    server
        .rebind(StdUdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let watch = conn.clone();
    let fell_back = tokio::spawn(async move {
        timeout(LIMIT, async {
            while !Overlay::is_virtual(watch.remote_address()) {
                sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .is_ok()
    });
    assert_eq!(timeout(LIMIT, echo(conn.clone())).await.unwrap(), b"punch");
    assert!(
        fell_back.await.unwrap(),
        "the client stayed on the dead direct path"
    );
}
