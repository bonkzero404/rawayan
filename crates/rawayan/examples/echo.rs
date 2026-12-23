//! Echo over QUIC: the server sends back whatever each bidirectional stream carries.
//!
//! ```text
//! cargo run -p rawayan --example echo                       # server and client in one process
//! cargo run -p rawayan --example echo -- server 127.0.0.1:4433
//! cargo run -p rawayan --example echo -- client 127.0.0.1:4433 hello
//! ```
//!
//! The certificate is the test one from `rawayan-proto/testdata`, issued for
//! `localhost`; replace it with your own outside a test.

use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;

use rawayan::rustls::{self, pki_types::CertificateDer, pki_types::PrivateKeyDer};
use rawayan::{Connection, Endpoint, tls};
use tokio::io::AsyncReadExt;

const ALPN: &[u8] = b"rawayan-echo";
const CA: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../rawayan-proto/testdata/test_leaf_key.pk8");
/// Largest message either side reads from one stream. A peer can still make the server
/// hold this much for each open stream, 100 by default.
const MAX_MESSAGE: u64 = 1 << 20;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {
            let server = Endpoint::server("127.0.0.1:0".parse()?, server_tls()?)?;
            let addr = server.local_addr()?;
            tokio::spawn(serve(server));
            let reply = client(addr, b"hello from rawayan").await?;
            println!("{}", String::from_utf8_lossy(&reply));
        }
        ["server", addr] => {
            let server = Endpoint::server(addr.parse()?, server_tls()?)?;
            println!("listening on {}", server.local_addr()?);
            serve(server).await;
        }
        ["client", addr, message] => {
            let reply = client(addr.parse()?, message.as_bytes()).await?;
            println!("{}", String::from_utf8_lossy(&reply));
        }
        _ => return Err("usage: echo [server ADDR | client ADDR MESSAGE]".into()),
    }
    Ok(())
}

async fn serve(server: Endpoint) {
    while let Some(connecting) = server.accept().await {
        tokio::spawn(async move {
            match connecting.await {
                Ok(conn) => {
                    let peer = conn.remote_address();
                    let why = echo_streams(conn).await;
                    println!("{peer}: {why}");
                }
                Err(e) => println!("handshake failed: {e}"),
            }
        });
    }
}

async fn echo_streams(conn: Connection) -> rawayan::ConnectionError {
    loop {
        let (mut send, recv) = match conn.accept_bi().await {
            Ok(s) => s,
            Err(e) => return e,
        };
        tokio::spawn(async move {
            let mut data = Vec::new();
            if recv.take(MAX_MESSAGE).read_to_end(&mut data).await.is_ok() {
                let _ = send.write_all(&data).await;
            }
        });
    }
}

async fn client(addr: SocketAddr, message: &[u8]) -> Result<Vec<u8>> {
    let any: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let endpoint = Endpoint::client(any)?;
    let conn = endpoint.connect(client_tls()?, addr, "localhost")?.await?;
    let (mut send, recv) = conn.open_bi().await?;
    send.write_all(message).await?;
    send.finish()?;
    let mut reply = Vec::new();
    recv.take(MAX_MESSAGE).read_to_end(&mut reply).await?;
    conn.close(0, b"done");
    endpoint.wait_idle().await;
    Ok(reply)
}

fn server_tls() -> Result<Arc<rustls::ServerConfig>> {
    let key = PrivateKeyDer::Pkcs8(KEY.to_vec().into());
    let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from(LEAF.to_vec())], key)?;
    c.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(c))
}

fn client_tls() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec()))?;
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(tls::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(c))
}
