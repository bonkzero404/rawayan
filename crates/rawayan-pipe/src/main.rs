//! `rawayan-pipe`: pipe bytes between a TCP service and stdin/stdout over a P2P connection (SPEC §12.9).
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rawayan::{ReadError, RecvStream, SendStream};
use rawayan_p2p::id::{NodeId, SecretKey};
use rawayan_p2p::relay_client::RelayAddr;
use rawayan_p2p::tls::Allow;
use rawayan_p2p::wire::domain;
use rawayan_p2p::{Connection, Discovery, Endpoint, MAX_STUN_SERVERS, NodeAddr, Router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use zeroize::Zeroizing;

const USAGE: &str = "usage: rawayan-pipe listen-tcp --key <file> --host <ip:port> --relay <relay-addr> [--stun <host:port>]... ((--allow <node-id>)... | --allow-any)
       rawayan-pipe connect <node-id> --key <file> [--relay <relay-addr> [--stun <host:port>]...] [--addr <ip:port>]... [--domain <domain>]";

const ALPN: &[u8] = b"rawayan-pipe/1";
/// Written first by the client, so the server learns of the stream before an
/// ssh client that waits for the banner sends anything.
const HEADER: [u8; 8] = *b"RWPIPE1\0";
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
/// Reset code for a wrong or late header.
const BAD_HEADER: u64 = 1;
/// Reset code when the TCP connect to `--host` fails.
const TCP_FAILED: u64 = 2;
const MAX_STREAMS: usize = 64;
const MAX_CONNS: usize = 256;
/// How long the lookup of one `--stun` name may take.
const STUN_LOOKUP: Duration = Duration::from_secs(3);

#[derive(Debug)]
enum Command {
    Listen {
        key: PathBuf,
        host: SocketAddr,
        relay: RelayAddr,
        allow: Allow,
        stun: Vec<String>,
    },
    Connect {
        node: NodeId,
        key: PathBuf,
        relay: Option<RelayAddr>,
        addrs: Vec<SocketAddr>,
        domain: Option<String>,
        stun: Vec<String>,
    },
}

impl Command {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut args = args.into_iter();
        let mode = args.next().ok_or("no command")?;
        let node = match mode.as_str() {
            "listen-tcp" => None,
            "connect" => {
                let id = args.next().ok_or("connect needs a node id")?;
                Some(id.parse().map_err(|e| format!("{id}: {e}"))?)
            }
            _ => return Err(format!("unknown command {mode}")),
        };
        let (mut key, mut host, mut relay, mut domain) = (None, None, None, None);
        let (mut allow, mut allow_any, mut addrs) = (HashSet::new(), false, Vec::new());
        let mut stun = Vec::new();
        while let Some(flag) = args.next() {
            if flag == "--allow-any" && node.is_none() {
                allow_any = true;
                continue;
            }
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            let bad = |e: &dyn std::fmt::Display| format!("{flag} {value}: {e}");
            match (flag.as_str(), node.is_none()) {
                ("--key", _) => key = Some(PathBuf::from(&value)),
                ("--relay", _) => relay = Some(value.parse().map_err(|e| bad(&e))?),
                ("--host", true) => host = Some(value.parse().map_err(|e| bad(&e))?),
                ("--allow", true) => {
                    allow.insert(value.parse().map_err(|e| bad(&e))?);
                }
                ("--addr", false) => addrs.push(value.parse().map_err(|e| bad(&e))?),
                ("--stun", _) => {
                    if stun.len() >= MAX_STUN_SERVERS {
                        return Err(bad(&format!("at most {MAX_STUN_SERVERS} servers")));
                    }
                    let shaped = value.rsplit_once(':').is_some_and(|(host, port)| {
                        !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
                    });
                    if !shaped {
                        return Err(bad(&"want host:port"));
                    }
                    stun.push(value);
                }
                ("--domain", false) => {
                    if !domain::is_valid(&value) {
                        return Err(bad(&"want lowercase LDH labels, at most 150 bytes"));
                    }
                    domain = Some(value);
                }
                _ => return Err(format!("unknown flag {flag} for {mode}")),
            }
        }
        let key = key.ok_or("--key is required")?;
        let Some(node) = node else {
            let allow = match (allow.is_empty(), allow_any) {
                (false, false) => Allow::Only(allow),
                (true, true) => Allow::Any,
                (true, false) => {
                    return Err("listen-tcp needs --allow <node-id> or --allow-any".into());
                }
                (false, true) => return Err("--allow and --allow-any exclude each other".into()),
            };
            return Ok(Self::Listen {
                key,
                host: host.ok_or("--host is required")?,
                relay: relay.ok_or("--relay is required")?,
                allow,
                stun,
            });
        };
        if relay.is_none() && addrs.is_empty() && domain.is_none() {
            return Err("connect needs --relay, --addr or --domain".into());
        }
        if relay.is_none() && !stun.is_empty() {
            return Err(
                "--stun needs --relay: the STUN requests use the home relay's socket".into(),
            );
        }
        Ok(Self::Connect {
            node,
            key,
            relay,
            addrs,
            domain,
            stun,
        })
    }
}

/// The first IPv4 address of each `host:port`, each lookup capped at
/// [`STUN_LOOKUP`]. The endpoint's socket is IPv4, and STUN is an extra: a name
/// that does not resolve is reported and skipped, so the pipe still connects
/// over the relay.
// Known limit: names resolve once at start, so a listener keeps the old address if the server moves; resolve again on each gathering if that matters.
async fn resolve_stun(names: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for name in names {
        let found = timeout(STUN_LOOKUP, tokio::net::lookup_host(name.as_str())).await;
        let v4 = match found {
            Ok(Ok(mut addrs)) => addrs
                .find(SocketAddr::is_ipv4)
                .ok_or_else(|| "no IPv4 address".to_owned()),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("lookup timed out".to_owned()),
        };
        match v4 {
            Ok(addr) => out.push(addr),
            Err(why) => eprintln!("rawayan-pipe: --stun {name}: {why}; going on without it"),
        }
    }
    out
}

/// Loads the 32-byte seed at `path`, or creates it with mode 0600 if it is missing.
fn load_key(path: &Path) -> io::Result<SecretKey> {
    let invalid = |what: &str| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("--key {}: {what}", path.display()),
        )
    };
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(path)?.write_all(key.to_bytes().as_slice())?;
            return Ok(key);
        }
        Err(e) => return Err(e),
    };
    // The opened file's own metadata, so a swap of the path after the check cannot slip past it.
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(invalid("open to group or others, chmod 600 it"));
        }
    }
    if meta.len() != 32 {
        return Err(invalid("want a 32-byte file"));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(seed.as_mut_slice())?;
    Ok(SecretKey::from_bytes(&seed))
}

fn main() -> ExitCode {
    let command = match Command::parse(std::env::args().skip(1)) {
        Ok(command) => command,
        Err(e) => {
            eprintln!("rawayan-pipe: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("rawayan-pipe: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(command));
    // The stdin reader is a blocking thread that may never return; do not wait for it.
    runtime.shutdown_background();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rawayan-pipe: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> Result<(), String> {
    match command {
        Command::Listen {
            key,
            host,
            relay,
            allow,
            stun,
        } => {
            let key = load_key(&key).map_err(|e| e.to_string())?;
            let mut builder = Endpoint::builder()
                .secret_key(key)
                .relay(relay)
                .allow(allow);
            for server in resolve_stun(&stun).await {
                builder = builder.stun(server);
            }
            let ep = builder.bind().await.map_err(|e| format!("bind: {e}"))?;
            eprintln!("rawayan-pipe: node {}", ep.node_id());
            let _router = router(ep, host, MAX_CONNS, MAX_STREAMS).map_err(|e| e.to_string())?;
            std::future::pending().await
        }
        Command::Connect {
            node,
            key,
            relay,
            addrs,
            domain,
            stun,
        } => {
            let key = load_key(&key).map_err(|e| e.to_string())?;
            let mut builder = Endpoint::builder().secret_key(key);
            for server in resolve_stun(&stun).await {
                builder = builder.stun(server);
            }
            // Without a home relay the endpoint gathers no candidates, so only the listener punches.
            if let Some(relay) = &relay {
                builder = builder.relay(relay.clone());
            }
            if let Some(domain) = domain {
                let discovery = Discovery::new(&domain).map_err(|e| format!("--domain: {e}"))?;
                builder = builder.discovery(discovery);
            }
            let ep = builder.bind().await.map_err(|e| format!("bind: {e}"))?;
            eprintln!("rawayan-pipe: node {}", ep.node_id());
            let addr = NodeAddr {
                node_id: node,
                relay,
                direct: addrs,
            };
            let conn = ep
                .connect(addr, ALPN)
                .await
                .map_err(|e| format!("dial {node}: {e}"))?;
            let done = connect(&conn, tokio::io::stdin(), tokio::io::stdout()).await;
            conn.close(0, b"");
            // Known limit: rawayan_p2p::Endpoint has no wait_idle, so give the close a moment to leave; expose one if this proves short.
            sleep(Duration::from_millis(200)).await;
            done
        }
    }
}

/// Serves `rawayan-pipe/1` on `ep`, piping each stream to `host`.
fn router(
    ep: Endpoint,
    host: SocketAddr,
    max_conns: usize,
    max_streams: usize,
) -> Result<Router, rawayan_p2p::RouterError> {
    let conns = Arc::new(Semaphore::new(max_conns));
    Router::builder(ep)
        .accept(ALPN, move |conn| {
            serve(conn, host, Arc::clone(&conns), max_streams)
        })
        .spawn()
}

/// One connection. Past `conns` it closes with the router's code 1; past
/// `max_streams` open streams it accepts the next only when one ends, so the
/// rest wait inside QUIC's own stream and flow-control limits.
async fn serve(
    conn: Connection,
    host: SocketAddr,
    conns: Arc<Semaphore>,
    max_streams: usize,
) -> Result<(), ()> {
    let _conn = conns.try_acquire_owned().map_err(drop)?;
    let streams = Arc::new(Semaphore::new(max_streams));
    let mut tasks = JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
        let permit = tokio::select! {
            permit = Arc::clone(&streams).acquire_owned() => permit,
            // Pipes idle on a TCP service never end, so with every slot taken only this sees the close.
            _ = conn.closed() => break,
        };
        let Ok(permit) = permit else { break };
        let Ok((send, recv)) = conn.accept_bi().await else {
            break;
        };
        tasks.spawn(async move {
            pipe(send, recv, host).await;
            drop(permit);
        });
    }
    Ok(())
}

/// Checks the header, connects to `host` and copies both ways until both end.
async fn pipe(mut send: SendStream, mut recv: RecvStream, host: SocketAddr) {
    let mut header = [0u8; 8];
    let read = timeout(HEADER_TIMEOUT, recv.read_exact(&mut header)).await;
    if !matches!(read, Ok(Ok(_))) || header != HEADER {
        return refuse(&mut send, &mut recv, BAD_HEADER);
    }
    let Ok(Ok(tcp)) = timeout(TCP_TIMEOUT, TcpStream::connect(host)).await else {
        return refuse(&mut send, &mut recv, TCP_FAILED);
    };
    let (mut from_tcp, mut to_tcp) = tcp.into_split();
    let up = async {
        let _ = tokio::io::copy(&mut recv, &mut to_tcp).await;
        let _ = to_tcp.shutdown().await;
    };
    let down = async {
        match tokio::io::copy(&mut from_tcp, &mut send).await {
            Ok(_) => {
                let _ = send.finish();
                let _ = send.finished().await;
            }
            Err(_) => {
                let _ = send.reset(0);
            }
        }
    };
    tokio::join!(up, down);
}

fn refuse(send: &mut SendStream, recv: &mut RecvStream, code: u64) {
    let _ = send.reset(code);
    let _ = recv.stop(code);
}

/// The client side: one stream, `input` to it and it to `output`, until both end.
async fn connect(
    conn: &Connection,
    mut input: impl tokio::io::AsyncRead + Unpin,
    mut output: impl tokio::io::AsyncWrite + Unpin,
) -> Result<(), String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("open: {e}"))?;
    send.write_all(&HEADER)
        .await
        .map_err(|e| format!("send: {e}"))?;
    let up = async {
        tokio::io::copy(&mut input, &mut send)
            .await
            .map_err(|e| format!("send: {e}"))?;
        send.finish().map_err(|e| format!("send: {e}"))?;
        send.finished().await.map_err(|e| format!("send: {e}"))
    };
    let down = async {
        loop {
            let chunk = recv.read_chunk().await.map_err(|e| match e {
                ReadError::Reset(BAD_HEADER) => "the listener refused the stream header".into(),
                ReadError::Reset(TCP_FAILED) => {
                    "the listener could not reach its TCP service".into()
                }
                e => format!("receive: {e}"),
            })?;
            let Some(chunk) = chunk else { break };
            output
                .write_all(&chunk)
                .await
                .map_err(|e| format!("output: {e}"))?;
            // Interactive protocols such as ssh need every chunk delivered at once.
            output.flush().await.map_err(|e| format!("output: {e}"))?;
        }
        Ok(())
    };
    tokio::try_join!(up, down).map(drop)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
