//! What a relay can read (SPEC §12.10): a transfer through an in-process
//! relay, tapped on the datagrams inside the decoded `Send` frames.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::{HashMap, HashSet};
use std::net::UdpSocket as StdUdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rawayan::{Endpoint, EndpointConfig, Overlay, TransportConfig};
use rawayan_p2p::id::{NodeId, SecretKey, SignContext};
use rawayan_p2p::relay_client::{RelayAddr, RelayClient, Relays};
use rawayan_p2p::tls::{
    Allow, Allowlist, SERVER_NAME, client_config, server_config, transport_config,
};
use rawayan_p2p::wire::relay::Frame;
use rawayan_p2p::wire::upgrade;
use rawayan_p2p::wire::ws::{self, Opcode};
use rawayan_proto::crypto::{initial_secrets, unprotect};
use rawayan_proto::frame::{Frame as QuicFrame, FrameIter, PacketKind};
use rawayan_proto::packet::{Header, decode_partial};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

const LIMIT: Duration = Duration::from_secs(10);
const ALPN: &[u8] = b"capture-test-alpn/7";
const DATAGRAM_MARKER: &[u8] = b"datagram marker: no relay may ever read this line";
const WINDOW: usize = 16;

/// A forwarding relay built from the same wire codecs as `rawayan-relay`,
/// which is a binary crate and cannot run inside this test.
struct Relay {
    key: SecretKey,
    peers: Mutex<HashMap<[u8; 32], mpsc::Sender<Vec<u8>>>>,
    /// `(src, datagram)` for every Send; the Recv it becomes carries the same bytes.
    tap: Mutex<Vec<([u8; 32], Vec<u8>)>>,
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

    async fn next(&mut self) -> Option<(Opcode, Vec<u8>)> {
        loop {
            if let Some((f, used)) = ws::decode(&mut self.buf, ws::Sender::Client).unwrap() {
                let out = (f.opcode, f.payload.to_vec());
                self.buf.drain(..used);
                return Some(out);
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

async fn serve(listener: TcpListener, relay: Arc<Relay>) {
    let allow = Arc::new(Allowlist::default());
    allow.set(Allow::Any);
    let acceptor = TlsAcceptor::from(server_config(&relay.key, allow, Vec::new()).unwrap());
    loop {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(session(acceptor.clone(), tcp, Arc::clone(&relay)));
    }
}

async fn session(acceptor: TlsAcceptor, tcp: TcpStream, relay: Arc<Relay>) {
    let (rd, mut wr) = tokio::io::split(acceptor.accept(tcp).await.unwrap());
    let mut rd = Reader {
        io: rd,
        buf: Vec::new(),
    };
    let accept = loop {
        if let Some((accept, len)) = upgrade::parse_request(&rd.buf).unwrap() {
            rd.buf.drain(..len);
            break accept;
        }
        assert!(rd.fill().await, "closed during the upgrade");
    };
    wr.write_all(&upgrade::response(&accept)).await.unwrap();
    let nonce = [5; 32];
    wr.write_all(&message(&Frame::Challenge { nonce }))
        .await
        .unwrap();
    let (_, msg) = rd.next().await.unwrap();
    let Ok(Frame::Auth { node_id, sig }) = Frame::decode(&msg) else {
        panic!("want Auth");
    };
    let signed = [relay.key.node_id().as_bytes().as_slice(), &nonce].concat();
    assert!(NodeId::from_bytes(&node_id).unwrap().verify_with_context(
        SignContext::RelayAuth,
        &signed,
        &sig
    ));
    let ready = Frame::Ready {
        epoch: 1,
        udp_key: [1; 32],
        port_a: 3478,
        port_b: 3479,
    };
    wr.write_all(&message(&ready)).await.unwrap();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(1024);
    relay.peers.lock().unwrap().insert(node_id, tx);
    tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if wr.write_all(&m).await.is_err() {
                return;
            }
        }
    });
    while let Some((op, msg)) = rd.next().await {
        let Ok(Frame::Send { dst, datagram }) = Frame::decode(&msg) else {
            assert_ne!(
                op,
                Opcode::Binary,
                "the client sent a frame other than Send"
            );
            continue;
        };
        relay.tap.lock().unwrap().push((node_id, datagram.to_vec()));
        let peer = relay.peers.lock().unwrap().get(&dst).cloned();
        if let Some(peer) = peer {
            let _ = peer.try_send(message(&Frame::Recv {
                src: node_id,
                datagram,
            }));
        }
    }
}

fn endpoint(server: Option<Arc<rawayan::rustls::ServerConfig>>) -> Endpoint {
    let mut config = EndpointConfig::new([7; 32]);
    config.transport = Arc::new(TransportConfig {
        max_datagram_frame_size: 1200,
        ..transport_config()
    });
    Endpoint::new(StdUdpSocket::bind("127.0.0.1:0").unwrap(), config, server).unwrap()
}

async fn ready(relays: &Relays, relay: &RelayAddr) -> RelayClient {
    let c = relays.connect(relay);
    assert!(timeout(LIMIT, c.wait_ready()).await.unwrap());
    c
}

/// Bounds-checked reads over a TLS message.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn uint(&mut self, n: usize) -> Option<usize> {
        Some(
            self.take(n)?
                .iter()
                .fold(0, |acc, &b| (acc << 8) | usize::from(b)),
        )
    }

    fn vec(&mut self, len_bytes: usize) -> Option<Cursor<'a>> {
        let n = self.uint(len_bytes)?;
        self.take(n).map(Cursor)
    }
}

/// The protocol names in the ClientHello's ALPN extension (RFC 8446 §4.1.2, RFC 7301).
fn client_hello_alpn(handshake: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut msg = Cursor(handshake);
    (msg.uint(1)? == 1).then_some(())?;
    let mut hello = msg.vec(3)?;
    hello.take(2 + 32)?;
    hello.vec(1)?;
    hello.vec(2)?;
    hello.vec(1)?;
    let mut exts = hello.vec(2)?;
    while !exts.0.is_empty() {
        let ty = exts.uint(2)?;
        let mut body = exts.vec(2)?;
        if ty == 16 {
            let mut list = body.vec(2)?;
            let mut names = Vec::new();
            while !list.0.is_empty() {
                names.push(list.vec(1)?.0.to_vec());
            }
            return Some(names);
        }
    }
    None
}

/// The client's Initial CRYPTO stream, from datagrams in the order it sent them.
fn client_initial_crypto(datagrams: &[&[u8]]) -> Vec<u8> {
    let first = decode_partial(datagrams[0], 0).unwrap().0;
    let Header::Long {
        kind: PacketKind::Initial,
        dcid,
        ..
    } = first.header
    else {
        panic!("the client's first datagram holds no Initial");
    };
    // Every client Initial uses keys from the first DCID (RFC 9001 §5.2).
    let keys = initial_secrets(dcid.as_slice()).client.keys();
    let mut crypto = Vec::new();
    for &datagram in datagrams {
        let mut rest = datagram;
        while let Ok((packet, next)) = decode_partial(rest, 0) {
            if let Header::Long {
                kind: PacketKind::Initial,
                ..
            } = packet.header
            {
                let mut buf = packet.bytes.to_vec();
                let (_, plain) = unprotect(&mut buf, packet.pn_offset, &keys, None).unwrap();
                for frame in FrameIter::new(&buf[plain]) {
                    if let Ok(QuicFrame::Crypto { offset, data }) = frame {
                        let at = usize::try_from(offset).unwrap();
                        let end = at + data.len();
                        assert!(end <= 1 << 16, "ClientHello past 64 KiB");
                        if crypto.len() < end {
                            crypto.resize(end, 0);
                        }
                        crypto[at..end].copy_from_slice(data);
                    }
                }
            }
            rest = next;
        }
    }
    crypto
}

#[tokio::test]
async fn relay_sees_no_plaintext_and_the_alpn_only_after_unprotecting_initials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = Arc::new(Relay {
        key: SecretKey::from_bytes(&[0x52; 32]),
        peers: Mutex::default(),
        tap: Mutex::default(),
    });
    let relay_addr: RelayAddr =
        format!("{}@{}", relay.key.node_id(), listener.local_addr().unwrap())
            .parse()
            .unwrap();
    tokio::spawn(serve(listener, Arc::clone(&relay)));

    let (ka, kb) = (
        SecretKey::from_bytes(&[1; 32]),
        SecretKey::from_bytes(&[2; 32]),
    );
    let allow = Arc::new(Allowlist::default());
    allow.set(Allow::Any);
    let ep_b = endpoint(Some(
        server_config(&kb, allow, vec![ALPN.to_vec()]).unwrap(),
    ));
    let ep_a = endpoint(None);
    let relays_a = Relays::new(ka.clone(), ep_a.overlay());
    let relays_b = Relays::new(kb.clone(), ep_b.overlay());
    ready(&relays_a, &relay_addr).await;
    ready(&relays_b, &relay_addr).await;

    let server = tokio::spawn(async move {
        let conn = ep_b.accept().await.unwrap().await.unwrap();
        let echo = conn.clone();
        tokio::spawn(async move {
            while let Ok(d) = echo.read_datagram().await {
                let _ = echo.send_datagram(d);
            }
        });
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        tokio::io::copy(&mut recv, &mut send).await.unwrap();
        send.finish().unwrap();
        let _ = send.finished().await;
        conn.remote_address()
    });
    let to = relays_a.addr(&relay_addr.node_id, &kb.node_id()).unwrap();
    assert!(relays_a.pin(to));
    let tls = client_config(&ka, kb.node_id(), vec![ALPN.to_vec()]).unwrap();
    let conn = timeout(LIMIT, ep_a.connect(tls, to, SERVER_NAME).unwrap())
        .await
        .unwrap()
        .unwrap();

    // Datagrams may be dropped, so resend until the echo comes back.
    let mut echoed = None;
    for _ in 0..50 {
        conn.send_datagram(DATAGRAM_MARKER.to_vec()).unwrap();
        if let Ok(d) = timeout(Duration::from_millis(100), conn.read_datagram()).await {
            echoed = Some(d.unwrap());
            break;
        }
    }
    assert_eq!(echoed.as_deref(), Some(DATAGRAM_MARKER));

    let marker: Vec<u8> = (0..64 << 10).map(|i| (i % 251) as u8).collect();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let back = timeout(LIMIT, async {
        let write = async {
            send.write_all(&marker).await.unwrap();
            send.finish().unwrap();
        };
        let read = async {
            let mut out = Vec::new();
            recv.read_to_end(&mut out).await.unwrap();
            out
        };
        tokio::join!(write, read).1
    })
    .await
    .unwrap();
    assert!(back == marker, "stream echo differs");
    let seen_from = timeout(LIMIT, server).await.unwrap().unwrap();
    assert!(Overlay::is_virtual(seen_from) && Overlay::is_virtual(conn.remote_address()));

    let tap = relay.tap.lock().unwrap().clone();
    let relayed: usize = tap.iter().map(|(_, d)| d.len()).sum();
    assert!(
        relayed > 2 * marker.len(),
        "only {relayed} bytes went through the relay"
    );
    let windows: HashSet<&[u8]> = marker
        .windows(WINDOW)
        .chain(DATAGRAM_MARKER.windows(WINDOW))
        .collect();
    for (i, (_, datagram)) in tap.iter().enumerate() {
        assert!(
            !datagram.windows(WINDOW).any(|w| windows.contains(w)),
            "relayed datagram {i} holds a 16-byte window of a marker"
        );
    }
    for (i, (_, datagram)) in tap.iter().enumerate() {
        assert!(
            !datagram.windows(ALPN.len()).any(|w| w == ALPN),
            "relayed datagram {i} holds the ALPN in clear"
        );
    }

    let from_client: Vec<&[u8]> = tap
        .iter()
        .filter(|(src, _)| src == ka.node_id().as_bytes())
        .map(|(_, d)| d.as_slice())
        .collect();
    let hello = client_initial_crypto(&from_client);
    assert_eq!(client_hello_alpn(&hello), Some(vec![ALPN.to_vec()]));
}
