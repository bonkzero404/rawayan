#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use rawayan::ConnectionError;
use rawayan_p2p::HANDLER_ERROR;
use tokio::net::{TcpListener, TcpSocket};

use super::*;

const LIMIT: Duration = Duration::from_secs(20);

fn parse(args: &str) -> Result<Command, String> {
    Command::parse(args.split_whitespace().map(String::from))
}

fn id(seed: u8) -> NodeId {
    SecretKey::from_bytes(&[seed; 32]).node_id()
}

fn temp_dir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rawayan-pipe-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn listen_needs_an_allow_rule() {
    let relay = format!("{}@127.0.0.1:443", id(9));
    let base = format!("listen-tcp --key k --host 127.0.0.1:22 --relay {relay}");
    let e = parse(&base).unwrap_err();
    assert!(e.contains("--allow"), "{e}");
    assert!(parse(&format!("{base} --allow {} --allow-any", id(1))).is_err());
    assert!(matches!(
        parse(&format!("{base} --allow-any")),
        Ok(Command::Listen {
            allow: Allow::Any,
            ..
        })
    ));
    let Ok(Command::Listen {
        allow: Allow::Only(set),
        ..
    }) = parse(&format!("{base} --allow {} --allow {}", id(1), id(2)))
    else {
        panic!("two --allow flags");
    };
    assert_eq!(set, HashSet::from([id(1), id(2)]));
    // A NodeId with a wrong character is refused, not skipped.
    let bad = format!("l{}", &id(1).to_string()[1..]);
    assert!(parse(&format!("{base} --allow {bad}")).is_err());
    assert!(parse(&format!("{base} --allow-any --addr 127.0.0.1:1")).is_err());
}

#[test]
fn connect_needs_a_way_to_the_peer() {
    let base = format!("connect {} --key k", id(1));
    assert!(parse(&base).is_err());
    assert!(parse(&format!("{base} --allow-any --addr 127.0.0.1:1")).is_err());
    assert!(parse(&format!("{base} --domain Example.org")).is_err());
    assert!(matches!(
        parse(&format!("{base} --addr 127.0.0.1:1 --addr [::1]:2")),
        Ok(Command::Connect { addrs, .. }) if addrs.len() == 2
    ));
    assert!(parse(&format!("{base} --domain example.org")).is_ok());
}

#[test]
fn stun_servers_are_checked_and_capped() {
    let relay = format!("{}@127.0.0.1:443", id(9));
    let base = format!("listen-tcp --key k --host 127.0.0.1:22 --relay {relay} --allow-any");
    assert!(matches!(
        parse(&format!("{base} --stun stun.example.org:3478 --stun 192.0.2.1:19302")),
        Ok(Command::Listen { stun, .. }) if stun.len() == 2
    ));
    assert!(parse(&format!("{base} --stun a:1 --stun b:2 --stun c:3")).is_err());
    assert!(parse(&format!("{base} --stun nohost")).is_err());
    assert!(parse(&format!("{base} --stun host:notaport")).is_err());
    assert!(parse(&format!("{base} --stun :3478")).is_err());
    assert!(parse(&format!("{base} --stun host:0")).is_err());
    let dial = format!("connect {} --key k --relay {relay}", id(1));
    assert!(matches!(
        parse(&format!("{dial} --stun 192.0.2.1:19302")),
        Ok(Command::Connect { stun, .. }) if stun == ["192.0.2.1:19302"]
    ));
}

#[test]
fn connect_stun_needs_a_relay() {
    let base = format!("connect {} --key k --addr 127.0.0.1:1", id(1));
    let e = parse(&format!("{base} --stun 192.0.2.1:19302")).unwrap_err();
    assert!(e.contains("--stun needs --relay"), "{e}");
    assert!(parse(&base).is_ok());
}

#[tokio::test]
async fn stun_names_resolve_to_their_first_ipv4_address() {
    let got = resolve_stun(&["127.0.0.1:3478".to_owned()]).await;
    assert_eq!(got, ["127.0.0.1:3478".parse::<SocketAddr>().unwrap()]);
    // A name with no IPv4 address, or none at all, is skipped and the rest stay.
    let names = ["[::1]:3478".to_owned(), "127.0.0.1:19302".to_owned()];
    let got = resolve_stun(&names).await;
    assert_eq!(got, ["127.0.0.1:19302".parse::<SocketAddr>().unwrap()]);
    assert!(
        resolve_stun(&["nonexistent.invalid:3478".to_owned()])
            .await
            .is_empty()
    );
}

#[cfg(unix)]
#[test]
fn key_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir();
    let path = dir.join("key");
    let made = load_key(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(load_key(&path).unwrap().node_id(), made.node_id());
    for open in [0o640, 0o604, 0o620] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(open)).unwrap();
        let e = load_key(&path).unwrap_err();
        assert!(e.to_string().contains("group or others"), "{open:o}: {e}");
    }
    let short = dir.join("short");
    std::fs::write(&short, [1u8; 31]).unwrap();
    std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(load_key(&short).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A TCP echo service on loopback.
async fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// A listener with the given limits and a client connected to it directly.
async fn pair(host: SocketAddr, conns: usize, streams: usize) -> (Router, Endpoint, NodeAddr) {
    let loopback = "127.0.0.1:0".parse().unwrap();
    let server = Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[2; 32]))
        .bind_addr(loopback)
        .allow(Allow::Any)
        .bind()
        .await
        .unwrap();
    let addr = NodeAddr {
        node_id: server.node_id(),
        relay: None,
        direct: vec![server.local_addr().unwrap()],
    };
    let router = router(server, host, conns, streams).unwrap();
    let client = Endpoint::builder()
        .secret_key(SecretKey::from_bytes(&[1; 32]))
        .bind_addr(loopback)
        .bind()
        .await
        .unwrap();
    (router, client, addr)
}

async fn dial(client: &Endpoint, addr: &NodeAddr) -> Connection {
    timeout(LIMIT, client.connect(addr.clone(), ALPN))
        .await
        .unwrap()
        .unwrap()
}

/// The code the listener reset `recv` with.
async fn reset_code(recv: &mut RecvStream) -> u64 {
    match timeout(LIMIT, recv.read_chunk()).await.unwrap() {
        Err(ReadError::Reset(code)) => code,
        other => panic!("not reset: {other:?}"),
    }
}

#[tokio::test]
async fn bytes_cross_both_ways() {
    let (_router, client, addr) = pair(echo().await, MAX_CONNS, MAX_STREAMS).await;
    let conn = dial(&client, &addr).await;
    let data: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut out = Vec::new();
    timeout(LIMIT, connect(&conn, &data[..], &mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out == data, "echo differs: {} bytes back", out.len());
}

#[tokio::test]
async fn wrong_header_is_reset_with_code_1() {
    let (_router, client, addr) = pair(echo().await, MAX_CONNS, MAX_STREAMS).await;
    let conn = dial(&client, &addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"RWPIPE2\0hello").await.unwrap();
    assert_eq!(reset_code(&mut recv).await, BAD_HEADER);
    // A short header followed by the end of the stream is wrong too.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"RWPIPE1").await.unwrap();
    send.finish().unwrap();
    assert_eq!(reset_code(&mut recv).await, BAD_HEADER);
}

#[tokio::test]
async fn late_header_is_reset_with_code_1() {
    let (_router, client, addr) = pair(echo().await, MAX_CONNS, MAX_STREAMS).await;
    let conn = dial(&client, &addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    // One byte makes the stream known to the listener; the other seven never come.
    send.write_all(b"R").await.unwrap();
    let start = tokio::time::Instant::now();
    assert_eq!(reset_code(&mut recv).await, BAD_HEADER);
    assert!(start.elapsed() >= HEADER_TIMEOUT - Duration::from_millis(500));
}

#[tokio::test]
async fn failed_tcp_connect_is_reset_with_code_2() {
    // Bound but never listening, so connects are refused and no other test's listener takes the port.
    let hold = TcpSocket::new_v4().unwrap();
    hold.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed = hold.local_addr().unwrap();
    let (_router, client, addr) = pair(closed, MAX_CONNS, MAX_STREAMS).await;
    let conn = dial(&client, &addr).await;
    let e = timeout(LIMIT, connect(&conn, &b"ping"[..], Vec::new()))
        .await
        .unwrap()
        .unwrap_err();
    assert!(e.contains("could not reach its TCP service"), "{e}");
}

/// Writes the header and `msg`, and reads the echo of `msg` back.
async fn round_trip(send: &mut SendStream, recv: &mut RecvStream, msg: &[u8]) {
    send.write_all(&HEADER).await.unwrap();
    send.write_all(msg).await.unwrap();
    let mut back = vec![0; msg.len()];
    timeout(LIMIT, recv.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, msg);
}

#[tokio::test]
async fn streams_past_the_limit_wait_for_a_free_slot() {
    let (_router, client, addr) = pair(echo().await, MAX_CONNS, 2).await;
    let conn = dial(&client, &addr).await;
    let (mut s1, mut r1) = conn.open_bi().await.unwrap();
    round_trip(&mut s1, &mut r1, b"one").await;
    let (mut s2, mut r2) = conn.open_bi().await.unwrap();
    round_trip(&mut s2, &mut r2, b"two").await;
    let (mut s3, mut r3) = conn.open_bi().await.unwrap();
    s3.write_all(&HEADER).await.unwrap();
    s3.write_all(b"three").await.unwrap();
    let mut back = [0u8; 5];
    assert!(
        timeout(Duration::from_millis(500), r3.read_exact(&mut back))
            .await
            .is_err(),
        "a third stream was served beside two open ones"
    );
    s1.finish().unwrap();
    r1.read_to_end(&mut Vec::new()).await.unwrap();
    timeout(LIMIT, r3.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&back, b"three");
}

#[tokio::test]
async fn connections_past_the_limit_close_with_code_1() {
    let (_router, client, addr) = pair(echo().await, 1, MAX_STREAMS).await;
    let first = dial(&client, &addr).await;
    let second = dial(&client, &addr).await;
    let closed = timeout(LIMIT, second.closed()).await.unwrap();
    assert!(
        matches!(closed, ConnectionError::PeerApplicationClose { code, .. } if code == HANDLER_ERROR),
        "{closed:?}"
    );
    let (mut send, mut recv) = first.open_bi().await.unwrap();
    round_trip(&mut send, &mut recv, b"still up").await;
    // The slot frees when the first connection ends.
    first.close(0, b"");
    timeout(LIMIT, async {
        loop {
            let third = dial(&client, &addr).await;
            let served = async {
                let (mut send, mut recv) = third.open_bi().await.ok()?;
                send.write_all(&HEADER).await.ok()?;
                send.write_all(b"x").await.ok()?;
                recv.read_exact(&mut [0u8; 1]).await.ok()
            };
            if served.await.is_some() {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
}

/// A TCP service that keeps every socket open and never reads, with the count accepted so far.
async fn sink() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            held.push(tcp);
            count.fetch_add(1, Ordering::Relaxed);
        }
    });
    (addr, accepted)
}

async fn wait_for(accepted: &AtomicUsize, n: usize) {
    while accepted.load(Ordering::Relaxed) < n {
        sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn closed_connection_frees_its_slot_with_every_stream_held() {
    let (host, accepted) = sink().await;
    let (_router, client, addr) = pair(host, 1, 2).await;
    let first = dial(&client, &addr).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (mut send, recv) = first.open_bi().await.unwrap();
        send.write_all(&HEADER).await.unwrap();
        held.push((send, recv));
    }
    timeout(LIMIT, wait_for(&accepted, 2)).await.unwrap();
    first.close(0, b"");
    timeout(LIMIT, async {
        loop {
            let next = dial(&client, &addr).await;
            if let Ok((mut send, _recv)) = next.open_bi().await {
                if send.write_all(&HEADER).await.is_ok()
                    && timeout(Duration::from_secs(1), wait_for(&accepted, 3))
                        .await
                        .is_ok()
                {
                    break;
                }
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("connection slot leaked after close");
}
