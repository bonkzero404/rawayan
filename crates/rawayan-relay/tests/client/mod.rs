//! A relay client for tests: TLS pinned to the relay key, the upgrade, Auth
//! and relay frames. The server's unit tests and the binary test share it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    dead_code,
    missing_docs
)]

use std::io;
use std::net::SocketAddr;

use rawayan_p2p::id::{NodeId, SecretKey, SignContext};
use rawayan_p2p::tls::{SERVER_NAME, client_config};
use rawayan_p2p::wire::relay::Frame;
use rawayan_p2p::wire::{upgrade, ws};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

const MASK: [u8; 4] = [0x31, 0x41, 0x59, 0x26];

pub struct Client {
    pub tls: TlsStream<TcpStream>,
    buf: Vec<u8>,
    /// Ready's epoch, key and reflector ports, once authenticated.
    pub ready: Option<(u32, [u8; 32], [u16; 2])>,
}

/// The Auth signature over `relay`'s pinned key and the Challenge nonce.
pub fn auth_sig(key: &SecretKey, relay: &NodeId, nonce: &[u8; 32]) -> [u8; 64] {
    let signed = [relay.as_bytes().as_slice(), nonce].concat();
    key.sign_with_context(SignContext::RelayAuth, &signed)
}

fn other(what: impl std::fmt::Display) -> io::Error {
    io::Error::other(what.to_string())
}

impl Client {
    /// TLS over `tcp` and the upgrade; returns the Challenge nonce.
    pub async fn upgraded_over(
        tcp: TcpStream,
        relay: NodeId,
        key: &SecretKey,
    ) -> io::Result<(Self, [u8; 32])> {
        let connector =
            tokio_rustls::TlsConnector::from(client_config(key, relay, vec![]).unwrap());
        let name = ServerName::try_from(SERVER_NAME).unwrap().to_owned();
        let mut tls = connector.connect(name, tcp).await?;
        let (request, ws_key) = upgrade::request("relay.test", &[7; 16]).unwrap();
        tls.write_all(&request).await?;
        tls.flush().await?;
        let mut c = Self {
            tls,
            buf: Vec::new(),
            ready: None,
        };
        loop {
            if let Some(len) = upgrade::parse_response(&c.buf, &ws_key).map_err(other)? {
                c.buf.drain(..len);
                break;
            }
            c.fill().await?;
        }
        let msg = c.next().await?;
        match Frame::decode(&msg) {
            Ok(Frame::Challenge { nonce }) => Ok((c, nonce)),
            f => Err(other(format!("want Challenge, got {f:?}"))),
        }
    }

    pub async fn upgraded(
        addr: SocketAddr,
        relay: NodeId,
        key: &SecretKey,
    ) -> io::Result<(Self, [u8; 32])> {
        Self::upgraded_over(TcpStream::connect(addr).await?, relay, key).await
    }

    /// TLS, upgrade, Auth and Ready over `tcp`.
    pub async fn connect_over(tcp: TcpStream, relay: NodeId, key: &SecretKey) -> io::Result<Self> {
        let (mut c, nonce) = Self::upgraded_over(tcp, relay, key).await?;
        let node_id = *key.node_id().as_bytes();
        let sig = auth_sig(key, &relay, &nonce);
        c.send(&Frame::Auth { node_id, sig }).await?;
        let msg = c.next().await?;
        match Frame::decode(&msg) {
            Ok(Frame::Ready {
                epoch,
                udp_key,
                port_a,
                port_b,
            }) => c.ready = Some((epoch, udp_key, [port_a, port_b])),
            f => return Err(other(format!("want Ready, got {f:?}"))),
        }
        Ok(c)
    }

    pub async fn connect(addr: SocketAddr, relay: NodeId, key: &SecretKey) -> io::Result<Self> {
        Self::connect_over(TcpStream::connect(addr).await?, relay, key).await
    }

    async fn fill(&mut self) -> io::Result<()> {
        let mut tmp = [0u8; 4096];
        let n = self.tls.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(())
    }

    /// The next WebSocket frame from the relay, control frames included.
    pub async fn frame(&mut self) -> io::Result<(ws::Opcode, Vec<u8>)> {
        loop {
            if let Some((frame, used)) =
                ws::decode(&mut self.buf, ws::Sender::Relay).map_err(other)?
            {
                let out = (frame.opcode, frame.payload.to_vec());
                self.buf.drain(..used);
                return Ok(out);
            }
            self.fill().await?;
        }
    }

    /// The next relay frame's bytes. Pings are answered on the way; a close
    /// is an error naming its code.
    pub async fn next(&mut self) -> io::Result<Vec<u8>> {
        loop {
            match self.frame().await? {
                (ws::Opcode::Binary, msg) => return Ok(msg),
                (ws::Opcode::Ping, payload) => self.send_ws(ws::Opcode::Pong, &payload).await?,
                (ws::Opcode::Pong, _) => {}
                (ws::Opcode::Close, payload) => return Err(other(format!("closed {payload:?}"))),
            }
        }
    }

    pub async fn send(&mut self, frame: &Frame<'_>) -> io::Result<()> {
        let mut body = Vec::new();
        frame.encode(&mut body).unwrap();
        self.send_ws(ws::Opcode::Binary, &body).await
    }

    pub async fn send_ws(&mut self, opcode: ws::Opcode, payload: &[u8]) -> io::Result<()> {
        let mut out = Vec::new();
        ws::encode(opcode, payload, Some(MASK), &mut out).unwrap();
        self.tls.write_all(&out).await?;
        self.tls.flush().await
    }

    /// Waits for the relay to close: the close code, or `None` when the
    /// connection ends without a close frame.
    pub async fn closed(&mut self) -> Option<u16> {
        loop {
            match self.frame().await {
                Ok((ws::Opcode::Close, p)) => {
                    return p.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
                }
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }
}
