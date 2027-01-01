//! Sends one file per connection, ALPN `rawayan-file/1`.
//!
//! ```text
//! file-send recv --key <file> [--relay <relay-addr>] (--allow <node-id>)... | --allow-any
//!                [--dir <dir>] [--max-size <bytes>]
//! file-send send <node-id> <file> --key <file> [--relay <relay-addr>] [--addr <ip:port>]...
//! ```
//!
//! The sender opens one bidirectional stream and writes a header, then the bytes:
//!
//! ```text
//! name_len u8 (1..=255) | name [name_len] (UTF-8) | size u64 | size bytes
//! ```
//!
//! Neither side takes a name with a separator or control character, or one
//! that starts with a dot.
//!
//! The receiver takes at most 8 files at once and refuses a header that takes
//! more than 10 s or names more than `--max-size` bytes (1 GiB by default). It
//! writes the bytes to a hidden `.file-send-*.part` file in `--dir` (the
//! current directory by default) and, once exactly `size` bytes arrived and the
//! stream ended there, links that file to its name and answers `ok\n`. It never
//! replaces an existing file. A failed transfer removes the part file and
//! closes the connection with code 1. A receiver killed mid-transfer leaves the
//! part file behind, never a truncated file under the real name.

#[path = "common/mod.rs"]
mod common;
#[path = "common/name.rs"]
mod name;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{Args, Result, close, path_kind, printable, read_line, watch_path};
use name::safe_name;
use rawayan::RecvStream;
use rawayan_p2p::{Connection, Router};
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::sync::Semaphore;
use tokio::time::timeout;

const ALPN: &[u8] = b"rawayan-file/1";
const FLAGS: &[&str] = &[
    "--key",
    "--relay",
    "--allow",
    "--addr",
    "--dir",
    "--max-size",
    "--stun",
];
const USAGE: &str = "usage: file-send recv --key <file> [--relay <relay-addr>] [--stun <ip:port>]... (--allow <node-id>)... | --allow-any [--dir <dir>] [--max-size <bytes>]
       file-send send <node-id> <file> --key <file> [--relay <relay-addr>] [--stun <ip:port>]... [--addr <ip:port>]...";
const DEFAULT_MAX_SIZE: u64 = 1 << 30;
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// A sender that trickles bytes holds its slot for as long as it keeps sending.
const MAX_RECEIVES: usize = 8;

/// Numbers the part files, so two transfers of one name never share one.
static PARTS: AtomicU64 = AtomicU64::new(0);

#[tokio::main]
async fn main() -> std::process::ExitCode {
    common::exit(run().await)
}

async fn run() -> Result<()> {
    let args = Args::parse(std::env::args().skip(1), FLAGS)?;
    match args.pos.first().map(String::as_str) {
        Some("recv") => {
            let _router = listen(&args).await?;
            std::future::pending::<()>().await;
        }
        Some("send") => {
            let file = args.pos.get(2).ok_or(USAGE)?;
            let peer = args.peer()?;
            let ep = args.bind(false).await?;
            let conn = ep.connect(peer, ALPN).await?;
            eprintln!("connected over {}", path_kind(&conn));
            watch_path(&conn, Instant::now());
            let size = send(&conn, Path::new(file)).await?;
            println!("sent {file} ({size} bytes)");
            close(&conn).await;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

async fn listen(args: &Args) -> Result<Router> {
    let dir = PathBuf::from(args.one("--dir").unwrap_or("."));
    let max_size = args
        .one("--max-size")
        .map_or(Ok(DEFAULT_MAX_SIZE), str::parse)?;
    let slots = Arc::new(Semaphore::new(MAX_RECEIVES));
    let ep = args.bind(true).await?;
    Ok(Router::builder(ep)
        .accept(ALPN, move |conn: Connection| {
            let (peer, dir, slots) = (conn.remote_node_id(), dir.clone(), Arc::clone(&slots));
            async move {
                let done = match slots.try_acquire_owned() {
                    Ok(_slot) => receive(conn, dir, max_size).await,
                    Err(_) => Err(format!("already receiving {MAX_RECEIVES} files").into()),
                };
                if let Err(e) = &done {
                    eprintln!("{peer}: refused: {e}");
                }
                done
            }
        })
        .spawn()?)
}

async fn receive(conn: Connection, dir: PathBuf, max_size: u64) -> Result<()> {
    let peer = conn.remote_node_id();
    watch_path(&conn, Instant::now());
    let header = async {
        let (send, mut recv) = conn.accept_bi().await?;
        let mut name = vec![0; usize::from(recv.read_u8().await?)];
        recv.read_exact(&mut name).await?;
        let size = recv.read_u64().await?;
        Result::Ok((send, recv, name, size))
    };
    let (mut send, mut recv, name, size) = timeout(HEADER_TIMEOUT, header)
        .await
        .map_err(|_| "no header within 10 s")??;
    let name = safe_name(&name).ok_or_else(|| format!("refused file name {}", printable(&name)))?;
    if size > max_size {
        return Err(format!("{name}: {size} bytes is above --max-size {max_size}").into());
    }
    let path = dir.join(name);
    let part = dir.join(format!(
        ".file-send-{}-{}.part",
        std::process::id(),
        PARTS.fetch_add(1, Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part)
        .await?;
    let mut done = copy_exact(&mut recv, &mut file, size).await;
    drop(file);
    if done.is_ok() {
        // Unlike rename, hard_link fails when the name exists, so no file is ever replaced.
        // Known limit: needs hard links (FAT has none), use a no-replace rename if that matters.
        done = tokio::fs::hard_link(&part, &path).await.map_err(Into::into);
    }
    let _ = tokio::fs::remove_file(&part).await;
    done.map_err(|e| format!("{name}: {e}"))?;
    eprintln!(
        "{peer}: received {name} ({size} bytes) over {}",
        path_kind(&conn)
    );
    send.write_all(b"ok\n").await?;
    send.finish()?;
    let _ = send.finished().await;
    Ok(())
}

/// Copies exactly `size` bytes and checks that the stream ends right after them.
async fn copy_exact(recv: &mut RecvStream, file: &mut File, size: u64) -> Result<()> {
    let got = tokio::io::copy(&mut (&mut *recv).take(size), file).await?;
    if got != size {
        return Err(format!("the stream ended after {got} of {size} bytes").into());
    }
    if recv.read(&mut [0; 1]).await? != 0 {
        return Err(format!("more than the {size} bytes the header named").into());
    }
    file.sync_all().await?;
    Ok(())
}

/// Sends the file at `path` and returns its size once the receiver confirmed it.
async fn send(conn: &Connection, path: &Path) -> Result<u64> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| safe_name(n.as_bytes()))
        .ok_or(
            "the file name must be 1 to 255 bytes of UTF-8, without separators or a leading dot",
        )?;
    let mut file = File::open(path).await?;
    let size = file.metadata().await?.len();
    let mut header = vec![u8::try_from(name.len())?];
    header.extend_from_slice(name.as_bytes());
    header.extend_from_slice(&size.to_be_bytes());
    let (mut send, recv) = conn.open_bi().await?;
    send.write_all(&header).await?;
    let sent = tokio::io::copy(&mut (&mut file).take(size), &mut send).await?;
    if sent != size {
        return Err(format!("the file shrank to {sent} bytes while sending").into());
    }
    send.finish()?;
    match read_line(&mut BufReader::new(recv)).await {
        Ok(Some(reply)) if reply == b"ok" => Ok(size),
        _ => Err("the receiver refused the file".into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use crate::common::relay;
    use rawayan::ConnectionError;
    use rawayan::SendStream;
    use rawayan_p2p::{Endpoint, HANDLER_ERROR, NodeAddr};

    const LIMIT: Duration = Duration::from_secs(20);
    const MAX_SIZE: u64 = 400_000;

    fn args(list: &[&str]) -> Args {
        Args::parse(list.iter().map(|s| (*s).to_owned()), FLAGS).unwrap()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rawayan-file-send-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A receiver on the in-process relay writing into `dir`, and a sender endpoint with the receiver's address.
    async fn setup(name: &str, dir: &Path) -> (Router, Endpoint, NodeAddr) {
        let relay = relay::spawn().await.to_string();
        let server_key = relay::key_path(&format!("{name}-recv"));
        let dir = dir.to_str().unwrap();
        let router = listen(&args(&[
            "recv",
            "--key",
            &server_key,
            "--relay",
            &relay,
            "--allow-any",
            "--dir",
            dir,
            "--max-size",
            &MAX_SIZE.to_string(),
        ]))
        .await
        .unwrap();
        let server_id = common::load_key(server_key.as_ref())
            .unwrap()
            .node_id()
            .to_string();
        let client_key = relay::key_path(&format!("{name}-send"));
        let a = args(&["send", &server_id, "--key", &client_key, "--relay", &relay]);
        (router, a.bind(false).await.unwrap(), a.peer().unwrap())
    }

    /// The address names no direct path, so the dial goes through the relay.
    async fn dial(ep: &Endpoint, peer: &NodeAddr) -> Connection {
        let conn = timeout(LIMIT, ep.connect(peer.clone(), ALPN))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(path_kind(&conn), "relay");
        conn
    }

    #[tokio::test]
    async fn a_file_crosses_the_relay_intact_and_is_never_overwritten() {
        let (src, dst) = (temp_dir("src"), temp_dir("dst"));
        let body: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        let file = src.join("data.bin");
        std::fs::write(&file, &body).unwrap();
        let (_router, ep, peer) = setup("intact", &dst).await;
        let conn = dial(&ep, &peer).await;
        let size = timeout(LIMIT, send(&conn, &file)).await.unwrap().unwrap();
        assert_eq!(size, body.len() as u64);
        assert!(std::fs::read(dst.join("data.bin")).unwrap() == body);

        std::fs::write(&file, b"other").unwrap();
        let conn = dial(&ep, &peer).await;
        assert!(timeout(LIMIT, send(&conn, &file)).await.unwrap().is_err());
        assert!(std::fs::read(dst.join("data.bin")).unwrap() == body);
    }

    /// Opens a stream, writes `header_size` in the header and `body` after it, and returns how the connection ended.
    async fn lie(conn: &Connection, header_size: u64, body: &[u8]) -> ConnectionError {
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        let mut msg = vec![4];
        msg.extend_from_slice(b"liar");
        msg.extend_from_slice(&header_size.to_be_bytes());
        msg.extend_from_slice(body);
        // The receiver may close before the body is out.
        let _ = send.write_all(&msg).await;
        let _ = send.finish();
        timeout(LIMIT, conn.closed()).await.unwrap()
    }

    fn refused(closed: &ConnectionError) -> bool {
        matches!(closed, ConnectionError::PeerApplicationClose { code, .. } if *code == HANDLER_ERROR)
    }

    fn entries(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[tokio::test]
    async fn a_size_that_does_not_match_the_bytes_is_refused() {
        for (name, header_size, body) in [("short", 10, &b"12345"[..]), ("long", 3, b"12345")] {
            let dst = temp_dir(name);
            let (_router, ep, peer) = setup(name, &dst).await;
            let closed = lie(&dial(&ep, &peer).await, header_size, body).await;
            assert!(refused(&closed), "{name}: {closed:?}");
            assert_eq!(entries(&dst), Vec::<String>::new(), "{name}");
        }
    }

    #[tokio::test]
    async fn a_size_above_max_size_is_refused_before_any_file_exists() {
        let dst = temp_dir("big");
        let (_router, ep, peer) = setup("big", &dst).await;
        let body = vec![7; usize::try_from(MAX_SIZE + 1).unwrap()];
        let closed = lie(&dial(&ep, &peer).await, MAX_SIZE + 1, &body).await;
        assert!(refused(&closed), "{closed:?}");
        assert_eq!(entries(&dst), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_header_that_stalls_is_refused_after_the_timeout() {
        let dst = temp_dir("slow");
        let (_router, ep, peer) = setup("slow", &dst).await;
        let conn = dial(&ep, &peer).await;
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&[4]).await.unwrap();
        let start = Instant::now();
        let closed = timeout(LIMIT, conn.closed()).await.unwrap();
        assert!(refused(&closed), "{closed:?}");
        assert!(start.elapsed() >= HEADER_TIMEOUT - Duration::from_millis(500));
    }

    /// Starts a transfer of 10 bytes, sends 5 and holds the stream open.
    /// Errors are ignored: a refused connection may close before or during the write.
    async fn stall(conn: &Connection) -> Option<(SendStream, RecvStream)> {
        let (mut send, recv) = conn.open_bi().await.ok()?;
        let mut msg = vec![4];
        msg.extend_from_slice(b"slow");
        msg.extend_from_slice(&10u64.to_be_bytes());
        msg.extend_from_slice(b"12345");
        let _ = send.write_all(&msg).await;
        Some((send, recv))
    }

    async fn wait_for_parts(dir: &Path, n: usize) {
        let parts = || entries(dir).iter().filter(|e| e.ends_with(".part")).count();
        timeout(LIMIT, async {
            while parts() < n {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn a_transfer_in_progress_is_not_under_its_name() {
        let dst = temp_dir("part");
        let (_router, ep, peer) = setup("part", &dst).await;
        let conn = dial(&ep, &peer).await;
        let _held = stall(&conn).await;
        wait_for_parts(&dst, 1).await;
        assert!(!dst.join("slow").exists());
    }

    #[tokio::test]
    async fn a_transfer_above_the_concurrency_cap_is_refused() {
        let dst = temp_dir("busy");
        let (_router, ep, peer) = setup("busy", &dst).await;
        let mut held = Vec::new();
        for _ in 0..MAX_RECEIVES {
            let conn = dial(&ep, &peer).await;
            held.push((stall(&conn).await, conn));
        }
        wait_for_parts(&dst, MAX_RECEIVES).await;
        let conn = dial(&ep, &peer).await;
        let _held = stall(&conn).await;
        let closed = timeout(LIMIT, conn.closed()).await.unwrap();
        assert!(refused(&closed), "{closed:?}");
    }

    #[test]
    fn names_that_leave_the_directory_are_refused() {
        for bad in [
            &b""[..],
            b".",
            b"..",
            b"../x",
            b"a/b",
            b"a\\b",
            b"c:x",
            b"a\0b",
            b"a\x1b[2Jb",
            b"\xff",
            &[b'a'; 256],
        ] {
            assert_eq!(safe_name(bad), None, "{bad:?}");
        }
        assert_eq!(safe_name(b"report 2026.pdf"), Some("report 2026.pdf"));
        for dotfile in [&b".hidden"[..], b".config", b"..hidden"] {
            assert_eq!(safe_name(dotfile), None, "{dotfile:?}");
        }
    }
}
