//! Runs the `rawayan-relay` binary and has two clients exchange frames through it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod client;

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use client::Client;
use rawayan_p2p::id::{NodeId, SecretKey};
use rawayan_p2p::wire::relay::Frame;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(10);

/// Kills the relay when the test ends, passed or not.
struct Relay(Child);

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Starts the relay on a free port and reads its `<id>@<addr>` line.
fn start(dir: &std::path::Path) -> (Relay, NodeId, SocketAddr) {
    let ports = format!("{},{}", free_udp_port(), free_udp_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_rawayan-relay"))
        .args(["--key", dir.join("relay.key").to_str().unwrap()])
        .args(["--listen", "127.0.0.1:0", "--reflector-ports", &ports])
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let relay = Relay(child);
    let mut lines = BufReader::new(stderr).lines();
    let line = lines
        .find_map(|l| {
            l.ok()?
                .strip_prefix("rawayan-relay: relay ")
                .map(String::from)
        })
        .expect("the relay printed no address");
    // Keep reading stderr so the relay never blocks on a full pipe.
    std::thread::spawn(move || lines.for_each(drop));
    let (id, addr) = line.split_once('@').unwrap();
    (relay, id.parse().unwrap(), addr.parse().unwrap())
}

#[tokio::test]
async fn two_clients_exchange_frames_through_the_binary() {
    let dir = std::env::temp_dir().join(format!("rawayan-relay-bin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (_relay, relay_id, addr) = start(&dir);
    let (ka, kb) = (SecretKey::generate(), SecretKey::generate());
    let (a_id, b_id) = (*ka.node_id().as_bytes(), *kb.node_id().as_bytes());
    let mut a = timeout(LIMIT, Client::connect(addr, relay_id, &ka))
        .await
        .unwrap()
        .unwrap();
    let mut b = timeout(LIMIT, Client::connect(addr, relay_id, &kb))
        .await
        .unwrap()
        .unwrap();
    for n in 0..100u8 {
        a.send(&Frame::Send {
            dst: b_id,
            datagram: &[n; 1200],
        })
        .await
        .unwrap();
        let msg = timeout(LIMIT, b.next()).await.unwrap().unwrap();
        assert_eq!(
            Frame::decode(&msg),
            Ok(Frame::Recv {
                src: a_id,
                datagram: &[n; 1200]
            })
        );
        b.send(&Frame::Send {
            dst: a_id,
            datagram: &[n],
        })
        .await
        .unwrap();
        let msg = timeout(LIMIT, a.next()).await.unwrap().unwrap();
        assert_eq!(
            Frame::decode(&msg),
            Ok(Frame::Recv {
                src: b_id,
                datagram: &[n]
            })
        );
    }
    // A client pinned to another key fails the TLS handshake.
    let wrong = SecretKey::generate().node_id();
    assert!(Client::connect(addr, wrong, &ka).await.is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
