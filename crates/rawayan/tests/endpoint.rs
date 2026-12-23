//! Endpoint behaviour over real UDP sockets on localhost.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::{ALPN, client, client_tls, pair, server};
use rawayan::{ConnectError, ConnectionError};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn handshake_then_close_with_a_reason() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    assert_eq!(c.alpn_protocol().as_deref(), Some(ALPN));
    assert_eq!(s.remote_address(), ce.local_addr().unwrap());
    assert!(c.rtt() > Duration::ZERO);
    let st = c.stats();
    assert!(st.datagrams_sent > 0 && st.datagrams_received > 0 && st.bytes_sent >= 1200);
    assert_eq!(st.rtt, c.rtt());

    c.close(7, b"bye");
    let e = timeout(LIMIT, s.closed()).await.unwrap();
    assert_eq!(
        e,
        ConnectionError::PeerApplicationClose {
            code: 7,
            reason: b"bye".to_vec()
        }
    );
    assert_eq!(c.closed().await, ConnectionError::LocallyClosed);
    drop((c, s));
    timeout(LIMIT, async {
        tokio::join!(ce.wait_idle(), se.wait_idle())
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn dropping_the_last_handle_closes_with_code_zero() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    drop(c);
    let e = timeout(LIMIT, s.closed()).await.unwrap();
    assert_eq!(
        e,
        ConnectionError::PeerApplicationClose {
            code: 0,
            reason: Vec::new()
        }
    );
}

#[tokio::test]
async fn one_socket_is_client_and_server_at_once() {
    let (a, b) = (server(), server());
    let (ab, ba) = timeout(LIMIT, pair(&a, &b)).await.unwrap();
    let (ba2, ab2) = timeout(LIMIT, pair(&b, &a)).await.unwrap();
    assert_eq!(ab.remote_address(), b.local_addr().unwrap());
    assert_eq!(ab2.remote_address(), b.local_addr().unwrap());
    assert_eq!(ba.remote_address(), a.local_addr().unwrap());
    assert_eq!(ba2.remote_address(), a.local_addr().unwrap());
}

#[tokio::test]
async fn close_ends_accept_and_refuses_connect() {
    let (ce, se) = (client(), server());
    let (c, _s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    se.close(3, b"shutdown");
    assert!(timeout(LIMIT, se.accept()).await.unwrap().is_none());
    assert_eq!(
        timeout(LIMIT, c.closed()).await.unwrap(),
        ConnectionError::PeerApplicationClose {
            code: 3,
            reason: b"shutdown".to_vec()
        }
    );
    let addr = ce.local_addr().unwrap();
    assert_eq!(
        se.connect(client_tls(), addr, "localhost").err(),
        Some(ConnectError::EndpointClosed)
    );
}

#[tokio::test]
async fn a_client_without_a_server_times_out() {
    let ce = client();
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let connecting = ce
        .connect(client_tls(), silent.local_addr().unwrap(), "localhost")
        .unwrap();
    // The handshake idle timeout is the 30 s default; dropping the attempt closes it at once.
    assert!(
        timeout(Duration::from_millis(300), connecting)
            .await
            .is_err()
    );
    timeout(LIMIT, ce.wait_idle()).await.unwrap();
}

#[tokio::test]
async fn unreachable_peers_do_not_stop_the_driver() {
    let (ce, se) = (client(), server());
    // Nothing listens there: sends may fail and ICMP errors may come back.
    let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let dead = closed.local_addr().unwrap();
    drop(closed);
    let attempts: Vec<_> = (0..20)
        .map(|_| ce.connect(client_tls(), dead, "localhost").unwrap())
        .collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (c, _s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    assert!(c.rtt() > Duration::ZERO);
    drop(attempts);
}

#[tokio::test]
async fn dropping_the_endpoint_refuses_connections_not_yet_accepted() {
    let (ce, se) = (client(), server());
    let addr = se.local_addr().unwrap();
    let connecting = ce.connect(client_tls(), addr, "localhost").unwrap();
    // Nobody calls accept; the client may still finish its side of the handshake.
    let conn = timeout(LIMIT, connecting).await.unwrap();
    drop(se);
    let e = match conn {
        Ok(c) => timeout(LIMIT, c.closed()).await.unwrap(),
        Err(e) => e,
    };
    // Before the handshake is confirmed an application close travels as APPLICATION_ERROR (RFC 9000 §10.2.3).
    let refused = match &e {
        ConnectionError::PeerApplicationClose { code, .. } => *code == 0,
        ConnectionError::PeerTransportClose { code, .. } => code.0 == 0x0c,
        _ => false,
    };
    assert!(refused, "{e:?}");
}

#[tokio::test]
async fn the_socket_is_released_once_everything_is_dropped() {
    let (ce, se) = (client(), server());
    let addr = se.local_addr().unwrap();
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    c.close(0, b"");
    drop((c, s, se));
    let rebound = timeout(LIMIT, async {
        loop {
            match std::net::UdpSocket::bind(addr) {
                Ok(s) => return s,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await;
    assert!(rebound.is_ok(), "driver kept {addr}");
}

#[tokio::test]
async fn accept_after_close_returns_none_even_with_connections_waiting() {
    let (ce, se) = (client(), server());
    let addr = se.local_addr().unwrap();
    let connecting = ce.connect(client_tls(), addr, "localhost").unwrap();
    let _ = timeout(LIMIT, connecting).await.unwrap();
    se.close(0, b"");
    assert!(timeout(LIMIT, se.accept()).await.unwrap().is_none());
}
