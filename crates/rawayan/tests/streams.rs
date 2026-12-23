//! Stream behaviour over real UDP sockets on localhost.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::{client, client_with, pair, pattern, server, server_with};
use rawayan::{Chunk, ConnectionError, ReadError, TransportConfig, WriteError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(20);

#[tokio::test]
async fn bidi_echo_larger_than_the_windows() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    // 4 MiB against a 1 MiB stream window: both writers block on credit.
    let data = pattern(4 << 20);
    let server = tokio::spawn(async move {
        let (mut send, mut recv) = s.accept_bi().await.unwrap();
        let mut got = Vec::new();
        recv.read_to_end(&mut got).await.unwrap();
        send.write_all(&got).await.unwrap();
        send.shutdown().await.unwrap();
        s.closed().await
    });
    let (mut send, mut recv) = c.open_bi().await.unwrap();
    let echo = async {
        let mut back = Vec::new();
        recv.read_to_end(&mut back).await.unwrap();
        back
    };
    let write = async {
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
    };
    let ((), back) = timeout(LIMIT, async { tokio::join!(write, echo) })
        .await
        .unwrap();
    assert!(back == data, "echo differs");
    c.close(0, b"done");
    let e = timeout(LIMIT, server).await.unwrap().unwrap();
    assert!(matches!(
        e,
        ConnectionError::PeerApplicationClose { code: 0, .. }
    ));
}

#[tokio::test]
async fn opens_wait_for_the_peers_stream_limit() {
    let t = TransportConfig {
        max_streams_uni: 2,
        ..TransportConfig::default()
    };
    let (ce, se) = (client(), server_with(t));
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let server = tokio::spawn(async move {
        let mut total = 0;
        for _ in 0..10 {
            let mut r = s.accept_uni().await.unwrap();
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            total += got.len();
        }
        total
    });
    for i in 0..10u8 {
        let mut w = timeout(LIMIT, c.open_uni()).await.unwrap().unwrap();
        w.write_all(&[i; 1000]).await.unwrap();
        w.finish().unwrap();
    }
    assert_eq!(timeout(LIMIT, server).await.unwrap().unwrap(), 10_000);
}

#[tokio::test]
async fn many_streams_at_once() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let server = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..50 {
            let (mut w, mut r) = s.accept_bi().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                w.write_all(&got).await.unwrap();
                w.finish().unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        s
    });
    let mut tasks = Vec::new();
    for i in 0..50usize {
        let c = c.clone();
        tasks.push(tokio::spawn(async move {
            let (mut w, mut r) = c.open_bi().await.unwrap();
            let data = pattern(10_000 + i * 997);
            w.write_all(&data).await.unwrap();
            w.finish().unwrap();
            let mut back = Vec::new();
            r.read_to_end(&mut back).await.unwrap();
            assert!(back == data, "stream {i} differs");
        }));
    }
    timeout(LIMIT, async {
        for t in tasks {
            t.await.unwrap();
        }
    })
    .await
    .unwrap();
    let _s = server.await.unwrap();
}

#[tokio::test]
async fn finished_lets_the_last_handle_go_without_losing_data() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let data = pattern(1 << 20);
    let mut w = c.open_uni().await.unwrap();
    w.write_all(&data).await.unwrap();
    timeout(LIMIT, w.finished()).await.unwrap().unwrap();
    // Dropping the last handles closes the connection at once.
    drop((w, c));
    let mut r = timeout(LIMIT, s.accept_uni()).await.unwrap().unwrap();
    let mut got = Vec::new();
    timeout(LIMIT, r.read_to_end(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert!(got == data, "{} of {} bytes", got.len(), data.len());

    // Stopped after the finish, while most of the data is still on its way.
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let mut w = c.open_uni().await.unwrap();
    w.write_all(&pattern(256 << 10)).await.unwrap();
    w.finish().unwrap();
    let mut r = timeout(LIMIT, s.accept_uni()).await.unwrap().unwrap();
    r.stop(9).unwrap();
    let end = timeout(LIMIT, w.finished()).await.unwrap();
    assert_eq!(end, Err(WriteError::Stopped(9)));
    let mut reset = c.open_uni().await.unwrap();
    reset.reset(1).unwrap();
    assert_eq!(reset.finished().await, Err(WriteError::ClosedStream));

    // The send half of an accepted stream, and a close while data is on its way.
    let (mut ask, _keep) = c.open_bi().await.unwrap();
    ask.write_all(b"?").await.unwrap();
    let (mut back, _rb) = timeout(LIMIT, s.accept_bi()).await.unwrap().unwrap();
    back.write_all(&pattern(64 << 10)).await.unwrap();
    timeout(LIMIT, back.finished()).await.unwrap().unwrap();
    let mut w = c.open_uni().await.unwrap();
    w.write_all(&pattern(256 << 10)).await.unwrap();
    w.finish().unwrap();
    let _r = timeout(LIMIT, s.accept_uni()).await.unwrap().unwrap();
    s.close(3, b"bye");
    let end = timeout(LIMIT, w.finished()).await.unwrap();
    assert!(
        matches!(
            &end,
            Err(WriteError::ConnectionLost(
                ConnectionError::PeerApplicationClose { code: 3, .. }
            ))
        ),
        "{end:?}"
    );
}

#[tokio::test]
async fn reset_and_stop_reach_the_peer() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let mut w = c.open_uni().await.unwrap();
    w.set_priority(3).unwrap();
    w.write_all(b"partial").await.unwrap();
    w.reset(5).unwrap();
    let mut r = timeout(LIMIT, s.accept_uni()).await.unwrap().unwrap();
    let mut got = Ok(Some(Chunk::default()));
    while let Ok(Some(_)) = got {
        got = timeout(LIMIT, r.read_chunk()).await.unwrap();
    }
    assert_eq!(got, Err(ReadError::Reset(5)));

    let (mut w, _r) = c.open_bi().await.unwrap();
    w.write_all(b"x").await.unwrap();
    let (_w2, mut r2) = timeout(LIMIT, s.accept_bi()).await.unwrap().unwrap();
    r2.stop(9).unwrap();
    let stopped = timeout(LIMIT, async {
        loop {
            match w.write(&[0; 1024]).await {
                Ok(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                Err(e) => return e,
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(stopped, WriteError::Stopped(9));
}

#[tokio::test]
async fn a_close_wakes_blocked_readers_and_writers() {
    let t = TransportConfig {
        max_stream_data: 1000,
        ..TransportConfig::default()
    };
    let (ce, se) = (client(), server_with(t));
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let (mut w, mut r) = c.open_bi().await.unwrap();
    // More than the server's 1000-byte window: the write blocks.
    let writer = tokio::spawn(async move { w.write_all(&[1; 5000]).await });
    let reader = tokio::spawn(async move { r.read_chunk().await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.close(4, b"bye");
    let lost = ConnectionError::PeerApplicationClose {
        code: 4,
        reason: b"bye".to_vec(),
    };
    let werr = timeout(LIMIT, writer).await.unwrap().unwrap();
    assert_eq!(werr, Err(WriteError::ConnectionLost(lost.clone())));
    let rerr = timeout(LIMIT, reader).await.unwrap().unwrap();
    assert_eq!(rerr, Err(ReadError::ConnectionLost(lost)));
}

#[tokio::test]
async fn datagrams_both_ways() {
    let t = TransportConfig {
        max_datagram_frame_size: 1200,
        ..TransportConfig::default()
    };
    let (ce, se) = (client_with(t.clone()), server_with(t));
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    assert!(c.max_datagram_size().unwrap() > 1000);
    c.send_datagram(b"ping".to_vec()).unwrap();
    assert_eq!(
        timeout(LIMIT, s.read_datagram()).await.unwrap().unwrap(),
        b"ping"
    );
    s.send_datagram(b"pong".to_vec()).unwrap();
    assert_eq!(
        timeout(LIMIT, c.read_datagram()).await.unwrap().unwrap(),
        b"pong"
    );

    let (plain_c, plain_s) = (client(), server());
    let (pc, _ps) = timeout(LIMIT, pair(&plain_c, &plain_s)).await.unwrap();
    assert_eq!(pc.max_datagram_size(), None);
    assert_eq!(
        pc.send_datagram(b"x".to_vec()),
        Err(rawayan::SendDatagramError::Unsupported)
    );
}

#[tokio::test]
async fn rebinding_the_client_socket_keeps_the_connection() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut w, mut r)) = s.accept_bi().await else {
                return s;
            };
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            w.write_all(&got).await.unwrap();
            w.finish().unwrap();
        }
    });
    let echo = |c: rawayan::Connection, data: Vec<u8>| async move {
        let (mut w, mut r) = c.open_bi().await.unwrap();
        w.write_all(&data).await.unwrap();
        w.finish().unwrap();
        let mut back = Vec::new();
        r.read_to_end(&mut back).await.unwrap();
        assert!(back == data);
    };
    timeout(LIMIT, echo(c.clone(), pattern(100_000)))
        .await
        .unwrap();
    // Let HANDSHAKE_DONE arrive: only a confirmed client migrates.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let old = ce.local_addr().unwrap();
    ce.rebind(std::net::UdpSocket::bind(common::local()).unwrap())
        .unwrap();
    let new = ce.local_addr().unwrap();
    assert_ne!(old, new);
    timeout(LIMIT, echo(c.clone(), pattern(300_000)))
        .await
        .unwrap();
    c.close(0, b"");
    let s = timeout(LIMIT, server).await.unwrap().unwrap();
    assert_eq!(s.remote_address(), new);
}

#[tokio::test]
async fn reading_a_reset_frees_the_stream_for_the_peer() {
    let t = TransportConfig {
        max_streams_uni: 1,
        ..TransportConfig::default()
    };
    let (ce, se) = (client(), server_with(t));
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let mut w = c.open_uni().await.unwrap();
    w.write_all(b"x").await.unwrap();
    w.reset(7).unwrap();
    let opener = c.clone();
    let second = tokio::spawn(async move { opener.open_uni().await.map(|_| ()) });
    // Let the client's STREAMS_BLOCKED go out before the server reads the reset.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut r = s.accept_uni().await.unwrap();
    let mut got = Ok(Some(Chunk::default()));
    while let Ok(Some(_)) = got {
        got = r.read_chunk().await;
    }
    assert_eq!(got, Err(ReadError::Reset(7)));
    // MAX_STREAMS must leave at once, not with the next unrelated packet.
    timeout(Duration::from_secs(2), second)
        .await
        .expect("open waited for MAX_STREAMS")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn a_local_close_shows_on_handles_at_once() {
    let (ce, se) = (client(), server());
    let (c, _s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let mut w = c.open_uni().await.unwrap();
    c.close(1, b"");
    assert_eq!(
        w.write(b"late").await,
        Err(WriteError::ConnectionLost(ConnectionError::LocallyClosed))
    );
    assert_eq!(
        c.open_bi().await.err(),
        Some(ConnectionError::LocallyClosed)
    );
}

#[tokio::test]
async fn streams_that_arrived_before_a_close_can_still_be_accepted() {
    let (ce, se) = (client(), server());
    let (c, s) = timeout(LIMIT, pair(&ce, &se)).await.unwrap();
    let mut send = s.open_uni().await.unwrap();
    send.write_all(b"last words").await.unwrap();
    send.finish().unwrap();
    // Long enough on loopback for the stream to arrive before the close does.
    tokio::time::sleep(Duration::from_millis(200)).await;
    s.close(0, b"bye");
    timeout(LIMIT, c.closed()).await.unwrap();
    let mut recv = c
        .accept_uni()
        .await
        .expect("the stream came before the close");
    let mut got = Vec::new();
    recv.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"last words");
}

async fn echo_once(conn: &rawayan::Connection, data: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(data).await.unwrap();
    send.finish().unwrap();
    let mut back = Vec::new();
    recv.read_to_end(&mut back).await.unwrap();
    back
}

#[tokio::test]
async fn resumed_sessions_send_zero_rtt_and_keys_update() {
    use std::sync::Arc;
    let mut ctls = Arc::unwrap_or_clone(common::client_tls());
    ctls.enable_early_data = true;
    let ctls = Arc::new(ctls);
    let mut stls = Arc::unwrap_or_clone(common::server_tls());
    // RFC 9001 §4.6.1: a QUIC server that takes 0-RTT advertises 0xffffffff.
    stls.max_early_data_size = u32::MAX;
    let server = rawayan::Endpoint::server(common::local(), Arc::new(stls)).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        while let Some(connecting) = server.accept().await {
            tokio::spawn(async move {
                let conn = connecting.await.unwrap();
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut data = Vec::new();
                    recv.read_to_end(&mut data).await.unwrap();
                    send.write_all(&data).await.unwrap();
                    send.finish().unwrap();
                }
            });
        }
    });
    let ce = client();
    let run = async {
        let first = ce.connect(ctls.clone(), addr, "localhost").unwrap();
        let first = match first.into_0rtt() {
            Ok(_) => panic!("0-RTT without a session"),
            Err(connecting) => connecting.await.unwrap(),
        };
        assert_eq!(echo_once(&first, b"one").await, b"one");
        assert!(first.force_key_update(), "the handshake is confirmed");
        assert_eq!(echo_once(&first, &pattern(100_000)).await, pattern(100_000));
        first.close(0, b"");

        let second = ce.connect(ctls.clone(), addr, "localhost").unwrap();
        let second = second.into_0rtt().ok().expect("0-RTT on a resumed session");
        assert_eq!(echo_once(&second, b"early").await, b"early");
        assert!(second.zero_rtt_accepted());
    };
    timeout(LIMIT, run).await.unwrap();
}

#[tokio::test]
async fn refused_zero_rtt_fails_its_streams_instead_of_hanging() {
    use std::sync::Arc;
    let mut ctls = Arc::unwrap_or_clone(common::client_tls());
    ctls.enable_early_data = true;
    let ctls = Arc::new(ctls);
    let mut stls = Arc::unwrap_or_clone(common::server_tls());
    stls.max_early_data_size = u32::MAX;
    let mut other = stls.clone();
    // A second server with its own session cache cannot resume the first one's session.
    other.session_storage = rawayan::rustls::server::ServerSessionMemoryCache::new(16);
    let (a, b) = (
        rawayan::Endpoint::server(common::local(), Arc::new(stls)).unwrap(),
        rawayan::Endpoint::server(common::local(), Arc::new(other)).unwrap(),
    );
    let (addr_a, addr_b) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    for server in [a, b] {
        tokio::spawn(async move {
            while let Some(connecting) = server.accept().await {
                tokio::spawn(async move {
                    let conn = connecting.await.unwrap();
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut data = Vec::new();
                        if recv.read_to_end(&mut data).await.is_ok() {
                            let _ = send.write_all(&data).await;
                        }
                    }
                });
            }
        });
    }
    let ce = client();
    let run = async {
        let first = ce.connect(ctls.clone(), addr_a, "localhost").unwrap();
        let first = first.into_0rtt().err().unwrap().await.unwrap();
        assert_eq!(echo_once(&first, b"one").await, b"one");
        first.close(0, b"");

        let second = ce.connect(ctls.clone(), addr_b, "localhost").unwrap();
        let second = second
            .into_0rtt()
            .ok()
            .expect("the client still tries 0-RTT");
        let (mut send, mut recv) = second.open_bi().await.unwrap();
        send.write_all(b"early").await.unwrap();
        // Waiting on a 0-RTT stream ends when the refusal arrives.
        assert_eq!(send.finished().await, Err(WriteError::ClosedStream));
        let mut back = Vec::new();
        assert!(recv.read_to_end(&mut back).await.is_err());
        assert!(!second.zero_rtt_accepted());
        // The connection goes on with 1-RTT streams. IDs start over, so the next stream reuses the
        // old handles' ID, and they must not write to it, finish it or stop it.
        let (mut again, mut back_again) = second.open_bi().await.unwrap();
        assert_eq!(again.id(), send.id());
        assert!(send.write_all(b"STALE").await.is_err());
        drop((send, recv));
        again.write_all(b"again").await.unwrap();
        again.finished().await.unwrap();
        let mut got = Vec::new();
        back_again.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"again");
    };
    timeout(LIMIT, run).await.unwrap();
}
