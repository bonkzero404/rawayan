//! Line chat over one bidirectional stream, ALPN `rawayan-chat/1`. The
//! listener prints each line it gets and sends it back.
//!
//! ```text
//! p2p-chat listen --key <file> [--relay <relay-addr>] (--allow <node-id>)... | --allow-any
//! p2p-chat connect <node-id> --key <file> [--relay <relay-addr>] [--addr <ip:port>]...
//!          [--batch <lines> [--wait <seconds>]]
//! ```
//!
//! Both sides print the path, relay or direct, and every change of it to stderr.
//! `--batch` sends that many lines, checks the echo, waits up to `--wait`
//! seconds (10 by default) from the dial for a direct path, prints one result
//! line and exits:
//!
//! ```text
//! batch lines=20 echoed=20 handshake_ms=41 path=direct direct_ms=780
//! batch lines=20 echoed=20 handshake_ms=38 path=relay direct_ms=relay-only
//! batch lines=20 echoed=20 handshake_ms=12 path=direct direct_ms=direct-dial
//! ```
//!
//! `path` is the path at exit. `direct_ms` is the time from the start of the
//! dial until the connection is first seen on a direct path: PathValidated,
//! then up to 50 ms of the punch agent's switch window and a 20 ms poll.
//! `direct-dial` means the dial itself went direct, so no path was validated.

#[path = "common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::{Args, Result, close, path_kind, printable, read_line, watch_path};
use rawayan_p2p::{Connection, Endpoint, Router};
use tokio::io::BufReader;
use tokio::time::sleep;

const ALPN: &[u8] = b"rawayan-chat/1";
const FLAGS: &[&str] = &[
    "--key", "--relay", "--allow", "--addr", "--batch", "--wait", "--stun",
];
const USAGE: &str = "usage: p2p-chat listen --key <file> [--relay <relay-addr>] [--stun <ip:port>]... (--allow <node-id>)... | --allow-any
       p2p-chat connect <node-id> --key <file> [--relay <relay-addr>] [--stun <ip:port>]... [--addr <ip:port>]... [--batch <lines> [--wait <seconds>]]";

#[tokio::main]
async fn main() -> std::process::ExitCode {
    common::exit(run().await)
}

async fn run() -> Result<()> {
    let args = Args::parse(std::env::args().skip(1), FLAGS)?;
    match args.pos.first().map(String::as_str) {
        Some("listen") => {
            let _router = listen(&args).await?;
            std::future::pending::<()>().await;
        }
        Some("connect") => {
            let batch_flags = batch_flags(&args)?;
            let (_ep, conn, start) = dial(&args).await?;
            match batch_flags {
                Some((lines, wait)) => println!("{}", batch(&conn, start, lines, wait).await?),
                None => interactive(&conn).await?,
            }
            close(&conn).await;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

async fn listen(args: &Args) -> Result<Router> {
    let ep = args.bind(true).await?;
    Ok(Router::builder(ep).accept(ALPN, echo).spawn()?)
}

/// Prints each line from the peer and sends it back, until the peer finishes its side.
async fn echo(conn: Connection) -> Result<()> {
    let peer = conn.remote_node_id();
    eprintln!("{peer} connected over {}", path_kind(&conn));
    watch_path(&conn, Instant::now());
    let (mut send, recv) = conn.accept_bi().await?;
    let mut recv = BufReader::new(recv);
    while let Some(line) = read_line(&mut recv).await? {
        println!("{peer}: {}", printable(&line));
        send.write_all(&line).await?;
        send.write_all(b"\n").await?;
    }
    send.finish()?;
    let _ = send.finished().await;
    Ok(())
}

/// `--batch <lines>` and `--wait <seconds>`, 10 s by default.
fn batch_flags(args: &Args) -> Result<Option<(usize, Duration)>> {
    let Some(lines) = args.one("--batch") else {
        return Ok(None);
    };
    let wait = args.one("--wait").map_or(Ok(10), str::parse)?;
    Ok(Some((lines.parse()?, Duration::from_secs(wait))))
}

/// Dials the peer; the returned instant is the start of the dial.
async fn dial(args: &Args) -> Result<(Endpoint, Connection, Instant)> {
    let peer = args.peer()?;
    let ep = args.bind(false).await?;
    let start = Instant::now();
    let conn = ep.connect(peer, ALPN).await?;
    eprintln!("connected over {}", path_kind(&conn));
    Ok((ep, conn, start))
}

/// Sends stdin line by line and prints what comes back.
async fn interactive(conn: &Connection) -> Result<()> {
    watch_path(conn, Instant::now());
    let (mut send, recv) = conn.open_bi().await?;
    let printer = tokio::spawn(async move {
        let mut recv = BufReader::new(recv);
        while let Ok(Some(line)) = read_line(&mut recv).await {
            println!("{}", printable(&line));
        }
    });
    let mut stdin = BufReader::new(tokio::io::stdin());
    while let Some(line) = read_line(&mut stdin).await? {
        send.write_all(&line).await?;
        send.write_all(b"\n").await?;
    }
    send.finish()?;
    printer.await?;
    Ok(())
}

/// Sends `lines` lines, checks that each comes back, then waits until `wait`
/// after `start` for a direct path and reports.
async fn batch(conn: &Connection, start: Instant, lines: usize, wait: Duration) -> Result<String> {
    let handshake = start.elapsed();
    let dialed_direct = path_kind(conn) == "direct";
    let direct = watch_path(conn, start);
    let (mut send, recv) = conn.open_bi().await?;
    let write = async {
        for i in 0..lines {
            send.write_all(format!("line {i}\n").as_bytes()).await?;
        }
        send.finish()?;
        Result::Ok(())
    };
    let read = async {
        let mut recv = BufReader::new(recv);
        let mut echoed = 0;
        while let Some(line) = read_line(&mut recv).await? {
            if line != format!("line {echoed}").as_bytes() {
                return Err(format!("echo {echoed} differs: {}", printable(&line)).into());
            }
            echoed += 1;
        }
        Result::Ok(echoed)
    };
    let ((), echoed) = tokio::try_join!(write, read)?;
    if echoed != lines {
        return Err(format!("only {echoed} of {lines} lines came back").into());
    }
    while direct.get().is_none() && start.elapsed() < wait {
        sleep(Duration::from_millis(20)).await;
    }
    let direct_ms = match direct.get() {
        _ if dialed_direct => "direct-dial".to_owned(),
        Some(d) => d.as_millis().to_string(),
        None => "relay-only".to_owned(),
    };
    Ok(format!(
        "batch lines={lines} echoed={echoed} handshake_ms={} path={} direct_ms={direct_ms}",
        handshake.as_millis(),
        path_kind(conn),
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use crate::common::relay;
    use rawayan::ConnectionError;
    use rawayan_p2p::HANDLER_ERROR;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(20);

    fn args(list: &[&str]) -> Args {
        Args::parse(list.iter().map(|s| (*s).to_owned()), FLAGS).unwrap()
    }

    /// A listener on the in-process relay and the `connect` arguments that reach it through it only.
    async fn setup(name: &str) -> (Router, Vec<String>) {
        let relay = relay::spawn().await.to_string();
        let server_key = relay::key_path(&format!("{name}-server"));
        let router = listen(&args(&[
            "listen",
            "--key",
            &server_key,
            "--relay",
            &relay,
            "--allow-any",
        ]))
        .await
        .unwrap();
        let server_id = common::load_key(server_key.as_ref())
            .unwrap()
            .node_id()
            .to_string();
        let client_key = relay::key_path(&format!("{name}-client"));
        let connect = [
            "connect",
            &server_id,
            "--key",
            &client_key,
            "--relay",
            &relay,
        ];
        (router, connect.map(str::to_owned).to_vec())
    }

    #[tokio::test]
    async fn batch_over_the_relay_gets_every_line_back() {
        let (_router, connect) = setup("batch").await;
        let mut connect: Vec<&str> = connect.iter().map(String::as_str).collect();
        connect.extend(["--batch", "50", "--wait", "0"]);
        let a = args(&connect);
        let (lines, wait) = batch_flags(&a).unwrap().unwrap();
        let (_ep, conn, start) = timeout(LIMIT, dial(&a)).await.unwrap().unwrap();
        assert_eq!(path_kind(&conn), "relay");
        let report = timeout(LIMIT, batch(&conn, start, lines, wait))
            .await
            .unwrap()
            .unwrap();
        assert!(
            report.starts_with("batch lines=50 echoed=50 handshake_ms="),
            "{report}"
        );
        let tail = report.split(" path=").nth(1).unwrap();
        // The test endpoints let loopback candidates through, so the punching
        // agent may move this pair to a direct path before the report.
        assert!(
            tail == "relay direct_ms=relay-only"
                || tail
                    .strip_prefix("direct direct_ms=")
                    .is_some_and(|ms| ms.parse::<u64>().is_ok()),
            "{report}"
        );
    }

    #[test]
    fn batch_flags_default_the_wait_to_10_s() {
        let a = args(&["connect", "id", "--batch", "5"]);
        assert_eq!(batch_flags(&a).unwrap(), Some((5, Duration::from_secs(10))));
        assert_eq!(batch_flags(&args(&["connect", "id"])).unwrap(), None);
        assert!(batch_flags(&args(&["connect", "id", "--batch", "x"])).is_err());
    }

    #[tokio::test]
    async fn batch_reports_the_upgrade_to_direct() {
        let (_router, connect) = setup("upgrade").await;
        let connect: Vec<&str> = connect.iter().map(String::as_str).collect();
        let (_ep, conn, start) = timeout(LIMIT, dial(&args(&connect)))
            .await
            .unwrap()
            .unwrap();
        let report = timeout(LIMIT, batch(&conn, start, 5, Duration::from_secs(10)))
            .await
            .unwrap()
            .unwrap();
        assert!(report.contains(" path=direct direct_ms="), "{report}");
    }

    #[tokio::test]
    async fn a_line_above_the_limit_closes_the_connection() {
        let (_router, connect) = setup("long").await;
        let connect: Vec<&str> = connect.iter().map(String::as_str).collect();
        let (_ep, conn, _) = timeout(LIMIT, dial(&args(&connect)))
            .await
            .unwrap()
            .unwrap();
        let (mut send, _recv) = conn.open_bi().await.unwrap();
        send.write_all(&[b'x'; common::MAX_LINE]).await.unwrap();
        let closed = timeout(LIMIT, conn.closed()).await.unwrap();
        assert!(
            matches!(closed, ConnectionError::PeerApplicationClose { code, .. } if code == HANDLER_ERROR),
            "{closed:?}"
        );
    }

    #[tokio::test]
    async fn listen_needs_an_allow_rule() {
        let key = relay::key_path("no-allow");
        assert!(listen(&args(&["listen", "--key", &key])).await.is_err());
        let any_and_list = [
            "listen",
            "--key",
            &key,
            "--allow-any",
            "--allow",
            &common::load_key(key.as_ref())
                .unwrap()
                .node_id()
                .to_string(),
        ];
        assert!(listen(&args(&any_and_list)).await.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let key = relay::key_path("mode");
        let id = common::load_key(key.as_ref()).unwrap().node_id();
        assert_eq!(common::load_key(key.as_ref()).unwrap().node_id(), id);
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(common::load_key(key.as_ref()).is_err());
    }
}
