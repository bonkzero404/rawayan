//! Flags, key files, path reporting and the test relay shared by `p2p-chat` and `file-send`.

use std::collections::HashSet;
use std::error::Error;
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rawayan::Overlay;
use rawayan_p2p::id::{NodeId, SecretKey};
use rawayan_p2p::relay_client::RelayAddr;
use rawayan_p2p::tls::Allow;
use rawayan_p2p::{Connection, Endpoint, NodeAddr};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};
use tokio::time::sleep;

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

/// Prints an error as one line on stderr and turns it into a failing exit code.
pub fn exit(result: Result<()>) -> std::process::ExitCode {
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Longest line either example reads, newline included.
pub const MAX_LINE: usize = 4096;

/// Positional arguments and `--flag value` pairs in command-line order.
pub struct Args {
    pub pos: Vec<String>,
    flags: Vec<(String, String)>,
}

impl Args {
    /// `known` lists the flags that take a value; `--allow-any` takes none.
    pub fn parse<I: IntoIterator<Item = String>>(args: I, known: &[&str]) -> Result<Self> {
        let (mut pos, mut flags) = (Vec::new(), Vec::new());
        let mut it = args.into_iter();
        while let Some(a) = it.next() {
            if a == "--allow-any" {
                flags.push((a, String::new()));
            } else if known.contains(&a.as_str()) {
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                flags.push((a, v));
            } else if a.starts_with("--") {
                return Err(format!("unknown flag {a}").into());
            } else {
                pos.push(a);
            }
        }
        Ok(Self { pos, flags })
    }

    pub fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.flags
            .iter()
            .filter(move |(f, _)| f == name)
            .map(|(_, v)| v.as_str())
    }

    /// The last value given for `name`.
    pub fn one(&self, name: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(f, _)| f == name)
            .map(|(_, v)| v.as_str())
    }

    fn relay(&self) -> Result<Option<RelayAddr>> {
        Ok(self.one("--relay").map(str::parse).transpose()?)
    }

    /// The endpoint for `--key` and `--relay`. `listen` also needs `--allow`
    /// or `--allow-any`, since an endpoint with no rule accepts nobody.
    pub async fn bind(&self, listen: bool) -> Result<Endpoint> {
        let key = load_key(Path::new(self.one("--key").ok_or("--key is required")?))?;
        let mut b = Endpoint::builder().secret_key(key);
        // The smoke tests run both peers on one host, where punching needs loopback candidates.
        if cfg!(test) {
            b = b.test_loopback();
        }
        let relay = self.relay()?;
        if relay.is_none() && self.all("--stun").next().is_some() {
            return Err(
                "--stun needs --relay: the STUN requests use the home relay's socket".into(),
            );
        }
        if let Some(relay) = relay {
            b = b.relay(relay);
        }
        for server in self.all("--stun") {
            b = b.stun(server.parse()?);
        }
        if listen {
            let ids: HashSet<NodeId> = self
                .all("--allow")
                .map(str::parse)
                .collect::<std::result::Result<_, _>>()?;
            let allow = match (self.all("--allow-any").next(), ids.is_empty()) {
                (Some(_), true) => Allow::Any,
                (None, false) => Allow::Only(ids),
                _ => return Err("give --allow <node-id> at least once, or --allow-any".into()),
            };
            b = b.allow(allow);
        }
        let ep = b.bind().await?;
        eprintln!("node id {} on udp {}", ep.node_id(), ep.local_addr()?);
        Ok(ep)
    }

    /// The peer named by the first positional argument after the mode, with `--relay` and `--addr`.
    pub fn peer(&self) -> Result<NodeAddr> {
        let id = self.pos.get(1).ok_or("the peer's node id is missing")?;
        Ok(NodeAddr {
            node_id: id.parse()?,
            relay: self.relay()?,
            direct: self
                .all("--addr")
                .map(str::parse)
                .collect::<std::result::Result<_, _>>()?,
        })
    }
}

/// Loads the 32-byte seed in `path`, or creates the file with a fresh key, mode 0600 on Unix.
pub fn load_key(path: &Path) -> Result<SecretKey> {
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    match open.open(path) {
        Ok(mut file) => {
            let key = SecretKey::generate();
            file.write_all(&*key.to_bytes())?;
            file.sync_all()?;
            return Ok(key);
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(format!("{} is readable by group or others", path.display()).into());
        }
    }
    let seed = zeroize::Zeroizing::new(std::fs::read(path)?);
    let seed: &[u8; 32] = seed
        .as_slice()
        .try_into()
        .map_err(|_| format!("{} does not hold 32 bytes", path.display()))?;
    Ok(SecretKey::from_bytes(seed))
}

pub fn path_kind(conn: &Connection) -> &'static str {
    if Overlay::is_virtual(conn.remote_address()) {
        "relay"
    } else {
        "direct"
    }
}

/// Prints every change of the connection's path to stderr until it closes.
/// The returned cell gets the time from `start` to the first direct path.
pub fn watch_path(conn: &Connection, start: Instant) -> Arc<OnceLock<Duration>> {
    let first_direct = Arc::new(OnceLock::new());
    let (conn, cell) = (conn.clone(), Arc::clone(&first_direct));
    tokio::spawn(async move {
        let mut last = None;
        let poll = async {
            loop {
                let addr = conn.remote_address();
                if last != Some(addr) {
                    let kind = path_kind(&conn);
                    eprintln!("path to {}: {kind} {addr}", conn.remote_node_id());
                    if kind == "direct" {
                        let _ = cell.set(start.elapsed());
                    }
                    last = Some(addr);
                }
                sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::select! {
            () = poll => {}
            _ = conn.closed() => {}
        }
    });
    first_direct
}

/// Closes with code 0 and gives the driver a moment to send CONNECTION_CLOSE before the process exits.
pub async fn close(conn: &Connection) {
    conn.close(0, b"");
    sleep(Duration::from_millis(100)).await;
}

/// One line without its `\n`, `None` at the end of the stream. A line above
/// [`MAX_LINE`] is an error, so a peer cannot make us buffer without bound.
pub async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    (&mut *r)
        .take(MAX_LINE as u64)
        .read_until(b'\n', &mut line)
        .await?;
    if line.last() == Some(&b'\n') {
        line.pop();
        return Ok(Some(line));
    }
    if line.len() >= MAX_LINE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
    }
    Ok((!line.is_empty()).then_some(line))
}

/// Peer bytes made safe for a terminal: control characters, escapes included, become `?`.
pub fn printable(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// A forwarding relay built from the `rawayan-p2p` wire codecs, since
/// `rawayan-relay` is a binary crate and cannot run inside a test.
#[cfg(test)]
pub mod relay {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use rawayan_p2p::id::SecretKey;
    use rawayan_p2p::relay_client::RelayAddr;
    use rawayan_p2p::tls::{Allow, Allowlist, server_config};
    use rawayan_p2p::wire::relay::Frame;
    use rawayan_p2p::wire::upgrade;
    use rawayan_p2p::wire::ws::{self, Opcode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::server::TlsStream;

    type Peers = Arc<Mutex<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>>;

    /// Starts a relay on loopback and returns its address.
    pub async fn spawn() -> RelayAddr {
        let key = SecretKey::from_bytes(&[0x52; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = format!("{}@{}", key.node_id(), listener.local_addr().unwrap());
        let allow = Arc::new(Allowlist::default());
        allow.set(Allow::Any);
        let acceptor = TlsAcceptor::from(server_config(&key, allow, Vec::new()).unwrap());
        let peers = Peers::default();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let (acceptor, peers) = (acceptor.clone(), Arc::clone(&peers));
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        session(tls, peers).await;
                    }
                });
            }
        });
        addr.parse().unwrap()
    }

    struct Reader {
        io: ReadHalf<TlsStream<TcpStream>>,
        buf: Vec<u8>,
    }

    impl Reader {
        async fn fill(&mut self) -> bool {
            let mut tmp = [0u8; 4096];
            match self.io.read(&mut tmp).await {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    true
                }
            }
        }

        async fn next(&mut self) -> Option<Vec<u8>> {
            loop {
                if let Some((f, used)) = ws::decode(&mut self.buf, ws::Sender::Client).ok()? {
                    let out = (f.opcode == Opcode::Binary).then(|| f.payload.to_vec());
                    self.buf.drain(..used);
                    match out {
                        Some(msg) => return Some(msg),
                        None => continue,
                    }
                }
                if !self.fill().await {
                    return None;
                }
            }
        }
    }

    fn message(frame: &Frame<'_>) -> Vec<u8> {
        let mut body = Vec::new();
        frame.encode(&mut body).unwrap();
        let mut out = Vec::new();
        ws::encode(Opcode::Binary, &body, None, &mut out).unwrap();
        out
    }

    /// Takes the client's Auth on trust: these tests check the endpoints, not the relay.
    async fn session(tls: TlsStream<TcpStream>, peers: Peers) {
        let (rd, mut wr) = tokio::io::split(tls);
        let mut rd = Reader {
            io: rd,
            buf: Vec::new(),
        };
        let accept = loop {
            if let Ok(Some((accept, len))) = upgrade::parse_request(&rd.buf) {
                rd.buf.drain(..len);
                break accept;
            }
            if !rd.fill().await {
                return;
            }
        };
        wr.write_all(&upgrade::response(&accept)).await.unwrap();
        wr.write_all(&message(&Frame::Challenge { nonce: [5; 32] }))
            .await
            .unwrap();
        let Some(msg) = rd.next().await else { return };
        let Ok(Frame::Auth { node_id, .. }) = Frame::decode(&msg) else {
            return;
        };
        let ready = Frame::Ready {
            epoch: 1,
            udp_key: [1; 32],
            port_a: 3478,
            port_b: 3479,
        };
        wr.write_all(&message(&ready)).await.unwrap();
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
        peers.lock().unwrap().insert(node_id, tx);
        tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if wr.write_all(&m).await.is_err() {
                    return;
                }
            }
        });
        while let Some(msg) = rd.next().await {
            let Ok(Frame::Send { dst, datagram }) = Frame::decode(&msg) else {
                continue;
            };
            let peer = peers.lock().unwrap().get(&dst).cloned();
            if let Some(peer) = peer {
                let _ = peer.try_send(message(&Frame::Recv {
                    src: node_id,
                    datagram,
                }));
            }
        }
    }

    /// A key file path in the temp dir that does not exist yet.
    pub fn key_path(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rawayan-example-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        path.to_str().unwrap().to_owned()
    }
}
