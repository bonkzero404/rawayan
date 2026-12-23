//! Two `rawayan-pipe` processes carry a TCP echo service over a local relay.
//!
//! The relay is the `rawayan-relay` binary from the same target directory;
//! `cargo test --workspace` builds it, `cargo test -p rawayan-pipe` alone needs
//! `cargo build -p rawayan-relay` first.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rawayan_p2p::id::SecretKey;

const LIMIT: Duration = Duration::from_secs(30);

/// Kills the child when the test ends, passed or not.
struct Kill(Child);

impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pipe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rawayan-pipe")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rawayan-pipe-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Spawns `cmd` and returns the rest of the first stderr line starting with
/// `prefix`, draining stderr afterwards so the child never blocks on it.
fn spawn_and_read(mut cmd: Command, prefix: &'static str) -> (Kill, String) {
    let mut child = cmd.stderr(Stdio::piped()).spawn().unwrap();
    let stderr = child.stderr.take().unwrap();
    let child = Kill(child);
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut tx = Some(tx);
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else { break };
            eprintln!("{line}");
            if let Some(rest) = line.strip_prefix(prefix) {
                if let Some(tx) = tx.take() {
                    let _ = tx.send(rest.to_owned());
                }
            }
        }
    });
    let line = rx.recv_timeout(LIMIT).expect("no startup line");
    (child, line)
}

fn relay(dir: &Path) -> (Kill, String) {
    relay_with(dir, &[])
}

/// The relay with `extra` flags after the defaults.
fn relay_with(dir: &Path, extra: &[String]) -> (Kill, String) {
    let name = format!("rawayan-relay{}", std::env::consts::EXE_SUFFIX);
    let bin = Path::new(pipe_bin()).with_file_name(name);
    assert!(
        bin.exists(),
        "{} is missing: run cargo build -p rawayan-relay first",
        bin.display()
    );
    let mut cmd = Command::new(bin);
    cmd.args(["--key", dir.join("relay.key").to_str().unwrap()])
        .args(["--listen", "127.0.0.1:0", "--reflector-ports"])
        .arg(format!("{},{}", free_udp_port(), free_udp_port()))
        .args(extra);
    spawn_and_read(cmd, "rawayan-relay: relay ")
}

fn free_tcp_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The relay's `reflector_replies` counter from its `--metrics` port, or `None` while it does not answer.
fn reflector_replies(port: u16) -> Option<u64> {
    let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    tcp.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").ok()?;
    let mut body = String::new();
    tcp.read_to_string(&mut body).ok()?;
    body.lines().find_map(|line| {
        line.strip_prefix("rawayan_relay_reflector_replies ")?
            .trim()
            .parse()
            .ok()
    })
}

/// A blocking TCP echo service on loopback.
fn echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { break };
            std::thread::spawn(move || {
                let mut back = tcp.try_clone().unwrap();
                let _ = std::io::copy(&mut tcp, &mut back);
            });
        }
    });
    addr
}

/// A key file with mode 0600 and the NodeId it holds.
fn key_file(dir: &Path, name: &str) -> (PathBuf, String) {
    let key = SecretKey::generate();
    let path = dir.join(name);
    std::fs::write(&path, key.to_bytes().as_slice()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    (path, key.node_id().to_string())
}

#[test]
fn tcp_echo_through_two_pipes_over_the_relay() {
    let dir = temp_dir("echo");
    let (_relay, relay_addr) = relay(&dir);
    let (client_key, client_id) = key_file(&dir, "client.key");
    let mut listen = Command::new(pipe_bin());
    listen
        .arg("listen-tcp")
        .args(["--key", dir.join("listen.key").to_str().unwrap()])
        .args(["--host", &echo().to_string(), "--relay", &relay_addr])
        .args(["--allow", &client_id]);
    let (_listen, listen_id) = spawn_and_read(listen, "rawayan-pipe: node ");

    let mut connect = Command::new(pipe_bin());
    connect
        .args(["connect", &listen_id, "--relay", &relay_addr])
        .args(["--key", client_key.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let (mut connect, connect_id) = spawn_and_read(connect, "rawayan-pipe: node ");
    assert_eq!(connect_id, client_id);
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 13 % 253) as u8).collect();
    let mut stdin = connect.0.stdin.take().unwrap();
    let sent = data.clone();
    let writer = std::thread::spawn(move || stdin.write_all(&sent).unwrap());
    let mut stdout = connect.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        let _ = tx.send(out);
    });
    let out = rx.recv_timeout(LIMIT).expect("connect did not finish");
    writer.join().unwrap();
    assert!(out == data, "echo differs: {} bytes back", out.len());
    let status = connect.0.wait().unwrap();
    assert!(status.success(), "{status}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Each end asks both reflector ports once its home relay session is up, so two
/// pipes make four replies. A `connect` without a home relay leaves it at two.
#[test]
fn a_connecting_pipe_asks_the_reflector_like_the_listener() {
    let dir = temp_dir("reflect");
    let metrics = free_tcp_port();
    let (_relay, relay_addr) = relay_with(
        &dir,
        &["--metrics".to_owned(), format!("127.0.0.1:{metrics}")],
    );
    let (client_key, client_id) = key_file(&dir, "client.key");
    let mut listen = Command::new(pipe_bin());
    listen
        .arg("listen-tcp")
        .args(["--key", dir.join("listen.key").to_str().unwrap()])
        .args(["--host", &echo().to_string(), "--relay", &relay_addr])
        .args(["--allow", &client_id]);
    let (_listen, listen_id) = spawn_and_read(listen, "rawayan-pipe: node ");

    let mut connect = Command::new(pipe_bin());
    connect
        .args(["connect", &listen_id, "--relay", &relay_addr])
        .args(["--key", client_key.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    // The piped stdin stays open, so the connection outlives the check.
    let (_connect, _) = spawn_and_read(connect, "rawayan-pipe: node ");

    let start = Instant::now();
    let mut last = None;
    while start.elapsed() < LIMIT {
        last = reflector_replies(metrics);
        if last >= Some(4) {
            std::fs::remove_dir_all(&dir).unwrap();
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("the relay counted {last:?} reflector replies, want at least 4");
}

/// Runs the binary to completion and returns its exit code and stderr.
fn run(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(pipe_bin()).args(args).output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn listen_refuses_to_start_without_an_allow_flag() {
    let dir = temp_dir("noallow");
    let key = dir.join("listen.key");
    let relay = format!("{}@127.0.0.1:1", SecretKey::generate().node_id());
    let (code, stderr) = run(&[
        "listen-tcp",
        "--key",
        key.to_str().unwrap(),
        "--host",
        "127.0.0.1:22",
        "--relay",
        &relay,
    ]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(
        stderr.contains("--allow <node-id> or --allow-any"),
        "{stderr}"
    );
    assert!(!key.exists(), "a refused start wrote a key");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(unix)]
#[test]
fn key_file_open_to_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("openkey");
    let (key, _) = key_file(&dir, "open.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let id = SecretKey::generate().node_id().to_string();
    let (code, stderr) = run(&[
        "connect",
        &id,
        "--key",
        key.to_str().unwrap(),
        "--addr",
        "127.0.0.1:9",
    ]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("group or others"), "{stderr}");
    assert!(!stderr.contains("rawayan-pipe: node "), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}
