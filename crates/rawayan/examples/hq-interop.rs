//! HTTP/0.9 over QUIC (ALPN `hq-interop`) for the quic-interop-runner, which
//! runs it through `interop/runner/run_endpoint.sh`.
//!
//! ```text
//! hq-interop server                  # serves /www on [::]:443 with /certs/cert.pem and /certs/priv.key
//! hq-interop client URL...           # fetches https://host:port/path into /downloads/path
//! ```
//!
//! `TESTCASE` picks the behaviour; an unknown one exits with 127, which the
//! runner reads as unsupported. `SSLKEYLOGFILE` turns on TLS key logging and,
//! with the `qlog` feature, `QLOGDIR` gets one trace per connection.
//!
//! The client accepts any server certificate. It exists for interop tests only.

use std::error::Error;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rawayan::rustls::{self, pki_types::CertificateDer, pki_types::PrivateKeyDer};
use rawayan::{Connection, Endpoint, EndpointConfig, tls};
use rustls::pki_types::pem::PemObject;
use tokio::io::AsyncReadExt;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const ALPN: &[u8] = b"hq-interop";
const WWW: &str = "/www";
const DOWNLOADS: &str = "/downloads";
/// A request line is `GET /path\r\n`; nothing longer is read.
const MAX_REQUEST: u64 = 4096;

#[tokio::main]
async fn main() -> ExitCode {
    let testcase = std::env::var("TESTCASE").unwrap_or_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("server") => match testcase.as_str() {
            "handshake"
            | "transfer"
            | "chacha20"
            | "retry"
            | "resumption"
            | "zerortt"
            | "keyupdate"
            | "ecn"
            | "multiconnect"
            | "longrtt"
            | "connectionmigration" => server(&testcase).await,
            _ => return ExitCode::from(127),
        },
        Some("client") => match testcase.as_str() {
            "handshake" | "transfer" | "chacha20" | "retry" | "resumption" | "zerortt"
            | "keyupdate" | "ecn" | "multiconnect" | "longrtt" => {
                client(&testcase, args.get(1..).unwrap_or_default()).await
            }
            _ => return ExitCode::from(127),
        },
        _ => Err("usage: hq-interop server | client URL...".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hq-interop: {e}");
            ExitCode::FAILURE
        }
    }
}

fn endpoint_config(testcase: &str) -> EndpointConfig {
    let mut key = [0u8; 32];
    rawayan::proto::random::Random::fill(&mut rawayan::proto::random::OsRandom, &mut key);
    let mut c = EndpointConfig::new(key);
    c.require_retry = testcase == "retry";
    if testcase == "zerortt" {
        // The runner caps the client's 1-RTT bytes, and a PMTU probe alone is 1452 of them.
        c.transport = Arc::new(rawayan::TransportConfig {
            mtu_upper_bound: 1200,
            ..(*c.transport).clone()
        });
    }
    #[cfg(feature = "qlog")]
    if let Ok(dir) = std::env::var("QLOGDIR") {
        let _ = std::fs::create_dir_all(&dir);
        c.qlog = Some(Arc::new(move |server, odcid| {
            let hex: String = odcid.iter().map(|b| format!("{b:02x}")).collect();
            let side = if server { "server" } else { "client" };
            let file = std::fs::File::create(Path::new(&dir).join(format!("{hex}_{side}.sqlog")));
            let out: Box<dyn std::io::Write + Send> = Box::new(std::io::BufWriter::new(file.ok()?));
            Some(out)
        }));
    }
    c
}

// ---- server ----

async fn server(testcase: &str) -> Result<()> {
    let certs = CertificateDer::pem_file_iter("/certs/cert.pem")?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file("/certs/priv.key")?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.key_log = Arc::new(rustls::KeyLogFile::new());
    // RFC 9001 §4.6.1: a QUIC server that takes 0-RTT advertises 0xffffffff.
    tls.max_early_data_size = u32::MAX;
    let socket = std::net::UdpSocket::bind("[::]:443")?;
    let mut config = endpoint_config(testcase);
    if testcase == "connectionmigration" {
        // run_endpoint.sh redirects port 4433 to this socket.
        let v4 = tokio::net::lookup_host("server4:4433").await?;
        let v6 = tokio::net::lookup_host("server6:4433").await?;
        for addr in v4.chain(v6) {
            match addr {
                SocketAddr::V4(a) => config.preferred_ipv4 = Some(a),
                SocketAddr::V6(a) => config.preferred_ipv6 = Some(a),
            }
        }
    }
    let endpoint = Endpoint::new(socket, config, Some(Arc::new(tls)))?;
    if testcase == "connectionmigration" {
        endpoint.disable_gso();
    }
    while let Some(connecting) = endpoint.accept().await {
        tokio::spawn(async move {
            match connecting.await {
                Ok(conn) => serve(conn).await,
                Err(e) => eprintln!("handshake failed: {e}"),
            }
        });
    }
    Ok(())
}

async fn serve(conn: Connection) {
    while let Ok((mut send, recv)) = conn.accept_bi().await {
        tokio::spawn(async move {
            let mut request = Vec::new();
            if recv
                .take(MAX_REQUEST)
                .read_to_end(&mut request)
                .await
                .is_err()
            {
                return;
            }
            match requested_file(&request).and_then(|p| std::fs::read(p).ok()) {
                Some(body) => {
                    let _ = send.write_all(&body).await;
                    let _ = send.finish();
                }
                None => {
                    let _ = send.reset(1);
                }
            }
        });
    }
}

/// The file under [`WWW`] named by `GET /path`, refusing any path that leaves it.
fn requested_file(request: &[u8]) -> Option<PathBuf> {
    let line = std::str::from_utf8(request).ok()?.lines().next()?;
    let path = line.strip_prefix("GET ")?.trim();
    let mut file = PathBuf::from(WWW);
    for c in Path::new(path.trim_start_matches('/')).components() {
        match c {
            Component::Normal(part) => file.push(part),
            _ => return None,
        }
    }
    Some(file)
}

// ---- client ----

/// Accepts any certificate; the handshake signature is still checked against it.
#[derive(Debug)]
struct AnyServer(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyServer {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_tls(testcase: &str) -> Result<Arc<rustls::ClientConfig>> {
    let mut provider = tls::provider();
    if testcase == "chacha20" {
        provider
            .cipher_suites
            .retain(|s| s.suite() == rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
    }
    let provider = Arc::new(provider);
    let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyServer(provider)))
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    c.key_log = Arc::new(rustls::KeyLogFile::new());
    c.enable_early_data = testcase == "zerortt";
    Ok(Arc::new(c))
}

struct Request {
    host: String,
    authority: String,
    path: String,
}

fn parse(url: &str) -> Result<Request> {
    let rest = url
        .strip_prefix("https://")
        .ok_or("URL must start with https://")?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = match authority.rsplit_once(':') {
        Some((h, _)) => h.trim_start_matches('[').trim_end_matches(']'),
        None => authority,
    };
    Ok(Request {
        host: host.to_string(),
        authority: authority.to_string(),
        path: if path.is_empty() {
            "/".into()
        } else {
            path.into()
        },
    })
}

async fn client(testcase: &str, urls: &[String]) -> Result<()> {
    let requests = urls.iter().map(|u| parse(u)).collect::<Result<Vec<_>>>()?;
    let Some(first) = requests.first() else {
        return Err("no URLs".into());
    };
    let addr: SocketAddr = tokio::net::lookup_host(first.authority.as_str())
        .await?
        .next()
        .ok_or("no address for the server")?;
    let host = first.host.clone();
    let endpoint = Endpoint::new(
        std::net::UdpSocket::bind(any_port(addr))?,
        endpoint_config(testcase),
        None,
    )?;
    let tls = client_tls(testcase)?;
    let connect = || endpoint.connect(tls.clone(), addr, &host);
    match testcase {
        "multiconnect" => {
            for r in &requests {
                let conn = connect()?.await?;
                fetch_all(&conn, std::slice::from_ref(r)).await?;
                conn.close(0, b"");
            }
        }
        "resumption" | "zerortt" => {
            let (one, rest) = requests.split_at(1);
            let conn = connect()?.await?;
            fetch_all(&conn, one).await?;
            conn.close(0, b"");
            let conn = match connect()?.into_0rtt() {
                Ok(conn) => conn,
                Err(connecting) => connecting.await?,
            };
            fetch_all(&conn, rest).await?;
            conn.close(0, b"");
        }
        _ => {
            let conn = connect()?.await?;
            if testcase == "keyupdate" {
                // Possible once the server confirms the handshake, one round trip on.
                let update = conn.clone();
                tokio::spawn(async move {
                    for _ in 0..500 {
                        if update.force_key_update() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                });
            }
            // The runner's connectionmigration tells a client only `transfer`.
            let (moving, ep) = (conn.clone(), endpoint.clone());
            tokio::spawn(async move {
                for _ in 0..500 {
                    if let Some(to) = moving.preferred_address() {
                        if let Ok(socket) = std::net::UdpSocket::bind(any_port(to)) {
                            let _ = ep.rebind_preferred(socket);
                        }
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
            fetch_all(&conn, &requests).await?;
            conn.close(0, b"");
        }
    }
    endpoint.wait_idle().await;
    Ok(())
}

/// Any port on the wildcard address of `to`'s family.
fn any_port(to: SocketAddr) -> SocketAddr {
    let ip: std::net::IpAddr = if to.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    SocketAddr::new(ip, 0)
}

/// Fetches every request on its own stream, all at once.
async fn fetch_all(conn: &Connection, requests: &[Request]) -> Result<()> {
    let tasks: Vec<_> = requests
        .iter()
        .map(|r| tokio::spawn(fetch(conn.clone(), r.path.clone())))
        .collect();
    for t in tasks {
        t.await??;
    }
    Ok(())
}

async fn fetch(conn: Connection, path: String) -> Result<()> {
    let (mut send, mut recv) = conn.open_bi().await?;
    send.write_all(format!("GET {path}\r\n").as_bytes()).await?;
    send.finish()?;
    let mut body = Vec::new();
    recv.read_to_end(&mut body).await?;
    let file = requested_file(format!("GET {path}").as_bytes())
        .and_then(|p| {
            p.strip_prefix(WWW)
                .ok()
                .map(|p| Path::new(DOWNLOADS).join(p))
        })
        .ok_or("bad path")?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(file, body)?;
    Ok(())
}
