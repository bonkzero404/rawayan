//! Path probing, switching and fallback through the async API (SPEC §12.7). Each endpoint
//! has two local addresses: its UDP socket and a virtual relay address on its overlay.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{client_tls, client_with, pattern, server_with};
use rawayan::{Connection, Endpoint, Overlay, PathError, PathEvent, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(20);

fn p2p() -> TransportConfig {
    TransportConfig {
        p2p: true,
        active_connection_id_limit: 10,
        ..TransportConfig::default()
    }
}

/// Moves everything `from` sends to `to`, as if it came from `src`.
fn relay(from: &Endpoint, to: &Endpoint, src: SocketAddr, dst: SocketAddr) {
    let (out, inj) = (from.overlay(), to.overlay());
    tokio::spawn(async move {
        while let Some((d, bytes)) = out.recv().await {
            assert_eq!(d, dst);
            inj.inject(src, bytes);
        }
    });
}

struct Setup {
    ce: Endpoint,
    se: Endpoint,
    c: Connection,
    s: Connection,
    /// The client's and the server's relay addresses.
    va: SocketAddr,
    vb: SocketAddr,
}

/// A P2P connection made over the relay path, with the handshake confirmed on both sides.
async fn over_relay() -> Setup {
    let (ce, se) = (client_with(p2p()), server_with(p2p()));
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
    assert_eq!((c.remote_address(), s.remote_address()), (vb, va));
    timeout(LIMIT, async {
        tokio::try_join!(c.confirmed(), s.confirmed())
    })
    .await
    .unwrap()
    .unwrap();
    c.set_local_candidates(1, &[]).unwrap();
    Setup {
        ce,
        se,
        c,
        s,
        va,
        vb,
    }
}

/// The next event that is not `Candidates` or `PeerReflexive`.
async fn next_outcome(c: &Connection) -> PathEvent {
    timeout(LIMIT, async {
        loop {
            match c.path_event().await.unwrap() {
                PathEvent::Candidates | PathEvent::PeerReflexive(_) => {}
                e => return e,
            }
        }
    })
    .await
    .unwrap()
}

/// Echoes every bidirectional stream the peer opens.
fn echo_server(s: Connection) {
    tokio::spawn(async move {
        while let Ok((mut send, mut recv)) = s.accept_bi().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                recv.read_to_end(&mut got).await.unwrap();
                send.write_all(&got).await.unwrap();
                send.shutdown().await.unwrap();
            });
        }
    });
}

async fn echo(c: &Connection, len: usize) {
    let data = pattern(len);
    let (mut send, mut recv) = c.open_bi().await.unwrap();
    let write = async {
        send.write_all(&data).await.unwrap();
        send.finish().unwrap();
    };
    let read = async {
        let mut back = Vec::new();
        recv.read_to_end(&mut back).await.unwrap();
        back
    };
    let ((), back) = timeout(LIMIT, async { tokio::join!(write, read) })
        .await
        .unwrap();
    assert!(back == data, "echo differs");
}

#[tokio::test]
async fn probe_validate_switch_and_fall_back_to_the_relay() {
    let Setup {
        ce,
        se,
        c,
        s,
        va,
        vb,
    } = over_relay().await;
    let (direct_c, direct_s) = (ce.local_addr().unwrap(), se.local_addr().unwrap());
    echo_server(s.clone());

    // The server names its socket address; the client reads it from the event.
    s.set_local_candidates(1, &[direct_s]).unwrap();
    let e = timeout(LIMIT, c.path_event()).await.unwrap().unwrap();
    assert_eq!(e, PathEvent::Candidates);
    assert_eq!(c.peer_candidates(), vec![direct_s]);

    c.set_fallback_path(vb);
    c.probe_path(direct_s).unwrap();
    assert_eq!(next_outcome(&c).await, PathEvent::Validated(direct_s));
    // The challenge came from an address the server did not know.
    let e = timeout(LIMIT, async {
        loop {
            match s.path_event().await.unwrap() {
                PathEvent::Candidates => {}
                e => return e,
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(e, PathEvent::PeerReflexive(direct_c));

    c.switch_path(direct_s).unwrap();
    assert_eq!(c.remote_address(), direct_s);
    echo(&c, 256 << 10).await;
    assert_eq!(s.remote_address(), direct_c, "the server follows");

    // Black-hole the direct path toward the server: two PTOs send the client back.
    assert!(se.overlay().divert(direct_c));
    echo(&c, 256 << 10).await;
    assert_eq!(c.remote_address(), vb);
    assert_eq!(s.remote_address(), va);
    assert_eq!(
        c.switch_path(direct_s),
        Err(PathError::NotValidated),
        "the dead path needs a new probe"
    );
    c.close(0, b"done");
}

#[tokio::test]
async fn a_silent_address_fails_and_cannot_be_switched_to() {
    let Setup { c, s, .. } = over_relay().await;
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    c.probe_path(addr).unwrap();
    assert_eq!(c.switch_path(addr), Err(PathError::NotValidated));
    assert_eq!(next_outcome(&c).await, PathEvent::Failed(addr));
    assert_eq!(s.switch_path(addr), Err(PathError::NotClient));
    assert_eq!(
        c.set_local_candidates(1, &[addr]),
        Err(PathError::InvalidRound),
        "round 1 went out in the setup"
    );
    c.close(0, b"done");
    // Queued events still come out, then the close.
    timeout(LIMIT, async { while c.path_event().await.is_ok() {} })
        .await
        .unwrap();
}

#[tokio::test]
async fn without_p2p_candidates_are_refused() {
    let (ce, se) = (common::client(), common::server());
    let (c, _s) = common::pair(&ce, &se).await;
    timeout(LIMIT, c.confirmed()).await.unwrap().unwrap();
    assert_eq!(
        c.set_local_candidates(1, &[]),
        Err(PathError::NotNegotiated)
    );
}

/// Regression: the wrapper drains the core's event queue on every pass, so it has to keep the
/// core's caps itself, or the peer's CANDIDATES rounds push our probe's outcome out.
#[tokio::test]
async fn peer_candidates_cannot_push_out_a_probe_outcome() {
    let Setup { se, c, s, .. } = over_relay().await;
    let direct_s = se.local_addr().unwrap();
    c.probe_path(direct_s).unwrap();
    sleep(Duration::from_millis(500)).await;
    let last = SocketAddr::from(([203, 0, 113, 1], 40));
    for round in 1..=40u16 {
        let addr = SocketAddr::from(([203, 0, 113, 1], round));
        s.set_local_candidates(u64::from(round), &[addr]).unwrap();
        sleep(Duration::from_millis(15)).await;
    }
    timeout(LIMIT, async {
        while c.peer_candidates() != vec![last] {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let mut events = Vec::new();
    while let Ok(e) = timeout(Duration::from_millis(200), c.path_event()).await {
        events.push(e.unwrap());
    }
    assert!(
        events.contains(&PathEvent::Validated(direct_s)),
        "outcome lost: {events:?}"
    );
    let candidates = events.iter().filter(|e| **e == PathEvent::Candidates);
    assert_eq!(candidates.count(), 1, "{events:?}");
    c.close(0, b"done");
}
