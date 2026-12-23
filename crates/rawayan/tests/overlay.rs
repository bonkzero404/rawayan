//! The relay path hook and late server configs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::Duration;

use common::{client, client_tls, pattern, server, server_tls};
use rawayan::{Endpoint, Overlay};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(20);

/// Moves everything `from` sends to `to`, as if it came from `src`.
fn relay(from: &Endpoint, to: &Endpoint, src: std::net::SocketAddr, dst: std::net::SocketAddr) {
    let (out, inj) = (from.overlay(), to.overlay());
    tokio::spawn(async move {
        while let Some((d, bytes)) = out.recv().await {
            assert_eq!(d, dst);
            inj.inject(src, bytes);
        }
    });
}

#[tokio::test]
async fn a_handshake_and_echo_through_overlay_queues_only() {
    let (ce, se) = (client(), server());
    let (va, vb) = (Overlay::virtual_addr(1), Overlay::virtual_addr(2));
    relay(&ce, &se, va, vb);
    relay(&se, &ce, vb, va);
    let connecting = ce.connect(client_tls(), vb, "localhost").unwrap();
    let (c, s) = timeout(LIMIT, async {
        tokio::join!(connecting, async { se.accept().await.unwrap().await })
    })
    .await
    .unwrap();
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(s.remote_address(), va);
    let data = pattern(1 << 20);
    let server = tokio::spawn(async move {
        let (mut send, mut recv) = s.accept_bi().await.unwrap();
        let mut got = Vec::new();
        recv.read_to_end(&mut got).await.unwrap();
        send.write_all(&got).await.unwrap();
        send.shutdown().await.unwrap();
        s.closed().await
    });
    let (mut send, mut recv) = c.open_bi().await.unwrap();
    let write = async {
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
    };
    let echo = async {
        let mut back = Vec::new();
        recv.read_to_end(&mut back).await.unwrap();
        back
    };
    let ((), back) = timeout(LIMIT, async { tokio::join!(write, echo) })
        .await
        .unwrap();
    assert!(back == data, "echo differs");
    c.close(0, b"done");
    timeout(LIMIT, server).await.unwrap().unwrap();
}

#[tokio::test]
async fn diverted_sources_and_raw_sends_bypass_quic() {
    let ep = client();
    let ov = ep.overlay();
    let addr = ep.local_addr().unwrap();
    let peer = tokio::net::UdpSocket::bind(common::local()).await.unwrap();
    let pa = peer.local_addr().unwrap();
    for i in 1..8 {
        assert!(ov.divert(format!("192.0.2.1:{i}").parse().unwrap()));
    }
    assert!(ov.divert(pa));
    assert!(ov.divert(pa), "already diverted");
    assert!(
        !ov.divert("192.0.2.1:9".parse().unwrap()),
        "a ninth address"
    );
    peer.send_to(b"reflect me", addr).await.unwrap();
    let (from, got) = timeout(LIMIT, ov.recv_raw()).await.unwrap().unwrap();
    assert_eq!((from, &got[..]), (pa, &b"reflect me"[..]));
    ov.send_raw(pa, b"raw").await.unwrap();
    let mut buf = [0; 16];
    let (n, from) = timeout(LIMIT, peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!((&buf[..n], from), (&b"raw"[..], addr));
}

#[tokio::test]
async fn set_server_config_turns_a_client_into_a_server() {
    let (ce, se) = (client(), client());
    let connecting = ce
        .connect(client_tls(), se.local_addr().unwrap(), "localhost")
        .unwrap();
    tokio::pin!(connecting);
    // No server config: the Initial gets no answer.
    assert!(
        timeout(Duration::from_millis(300), &mut connecting)
            .await
            .is_err()
    );
    se.set_server_config(server_tls());
    // The client's next Initial, sent on its probe timeout, is accepted.
    let (c, s) = timeout(LIMIT, async {
        tokio::join!(connecting, async { se.accept().await.unwrap().await })
    })
    .await
    .unwrap();
    let (c, s) = (c.unwrap(), s.unwrap());
    assert_eq!(c.alpn_protocol(), s.alpn_protocol());
}
