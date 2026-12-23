#![no_main]
//! Frames from an authenticated peer, fed into both ends of an established
//! connection: up to 16 packets per input, with real traffic and clock steps
//! between them, so one handshake explores several steps of state. Decryption
//! is bypassed through the `fuzzing` feature.
//!
//! Input: records of `[control][len lo][len hi][payload]`. Bit 0 of `control`
//! picks the side that receives the payload, bit 1 drops the replies it
//! causes (so loss recovery and timers run), bit 2 marks the payload and the
//! replies that follow it CE (so ECN validation and the CE response run),
//! bits 3-6 advance the clock in milliseconds before the next record, and bit 7
//! moves the client to the next address in `CLIENT_ADDRS` before the payload
//! (so migration, CID rotation, path validation and fallback run) and probes `SERVER_ALT`. With bit 6
//! set, a payload for the client comes from `SERVER_ALT`, so the P2P rule for probing frames from
//! other addresses runs. Bit 15 of the length puts the CANDIDATES frame type in front of the payload
//! and makes the receiving side send its own CANDIDATES round, so both ends of the extension run.
//! Other datagrams keep the
//! codepoint they were sent with, and a datagram reaches a side only when sent to its address.
//! DATAGRAM is on, and the receiving side also sends each payload back as a DATAGRAM.
//! After each record, every congestion controller must count exactly its path's packets in flight.
//! The server runs BBR and the client CUBIC.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use rawayan_proto::cc::Algorithm;
use rawayan_proto::coding::put_varint;
use rawayan_proto::conn::{Connection, Event, TransportConfig};
use rawayan_proto::ecn::EcnCodepoint;
use rawayan_proto::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::frame::CANDIDATES_TYPE;
use rawayan_proto::random::TestRandom;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const CA: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf_key.pk8");
/// Start, port-only change, IP change; the cycle then returns to the start, the server's saved path.
const CLIENT_ADDRS: [&str; 3] = ["10.0.0.1:1", "10.0.0.1:3", "10.0.0.3:1"];
/// A second server address, as a direct path beside the relay would be; nothing answers there.
const SERVER_ALT: &str = "10.0.0.4:2";

type Datagram = (Vec<u8>, Option<EcnCodepoint>, SocketAddr);

struct Side {
    addr: SocketAddr,
    ep: Endpoint,
    conns: BTreeMap<ConnectionHandle, Connection>,
    confirmed: bool,
}

impl Side {
    fn pump(&mut self, now: Instant, out: &mut Vec<Datagram>) {
        let mut buf = Vec::new();
        for (h, c) in &mut self.conns {
            while let Some(t) = c.poll_transmit(now, &mut buf) {
                out.push((buf.clone(), t.ecn, t.destination));
            }
            while let Some(e) = c.poll_endpoint_event() {
                self.ep.handle_event(*h, e);
            }
            while let Some(e) = c.poll_event() {
                self.confirmed |= e == Event::HandshakeConfirmed;
            }
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
        }
    }

    fn receive(&mut self, now: Instant, from: SocketAddr, (mut d, ecn, to): Datagram) {
        if to != self.addr {
            return;
        }
        match self.ep.handle(now, from, &d) {
            Some(DatagramEvent::Known(h)) => {
                if let Some(c) = self.conns.get_mut(&h) {
                    c.handle_datagram_ecn(now, from, ecn, &mut d);
                }
            }
            Some(DatagramEvent::New(h, c)) => {
                let mut c = *c;
                c.handle_datagram_ecn(now, from, ecn, &mut d);
                self.conns.insert(h, c);
            }
            _ => {}
        }
    }
}

/// TLS configs are built once; certificate parsing and key loading would
/// otherwise cost as much as the handshake itself.
fn tls() -> &'static (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    static TLS: OnceLock<(Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>)> = OnceLock::new();
    TLS.get_or_init(|| build_tls().expect("test certificates load"))
}

fn build_tls() -> Option<(Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>)> {
    let provider = Arc::new(rawayan_proto::tls::provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(CA.to_vec())).ok()?;
    let mut ctls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    ctls.alpn_protocols = vec![b"f".to_vec()];
    // Each input must start from a full handshake, or a crash would not reproduce in a new process.
    ctls.resumption = rustls::client::Resumption::disabled();
    let mut stls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(LEAF.to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY.to_vec())),
        )
        .ok()?;
    stls.alpn_protocols = vec![b"f".to_vec()];
    Some((Arc::new(ctls), Arc::new(stls)))
}

/// DATAGRAM and the P2P extension are on, so DATAGRAM frames in the input reach the receive queue. The server (seed 2)
/// runs BBR and the client CUBIC, so the in-flight check covers both kinds of controller.
fn config(seed: u64) -> EndpointConfig {
    let mut c = EndpointConfig::new([seed as u8; 32]);
    c.transport = Arc::new(TransportConfig {
        max_datagram_frame_size: 1200,
        active_connection_id_limit: 10,
        keep_alive_interval: Some(Duration::from_millis(50)),
        p2p: true,
        congestion_controller: if seed == 2 {
            Algorithm::Bbr
        } else {
            Algorithm::Cubic
        },
        ..TransportConfig::default()
    });
    c
}

fn established(now: Instant) -> Option<(Side, Side)> {
    let (ctls, stls) = tls();
    let mk = |addr: &str, seed, server| Side {
        addr: addr.parse().unwrap(),
        ep: Endpoint::new(
            Arc::new(config(seed)),
            server,
            Box::new(TestRandom::new(seed)),
            now,
        ),
        conns: BTreeMap::new(),
        confirmed: false,
    };
    let mut client = mk(CLIENT_ADDRS[0], 1, None);
    let mut server = mk("10.0.0.2:2", 2, Some(stls.clone()));
    let (h, c) = client
        .ep
        .connect(now, ctls.clone(), server.addr, "localhost")
        .ok()?;
    client.conns.insert(h, c);
    for _ in 0..20 {
        let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
        client.pump(now, &mut to_s);
        server.pump(now, &mut to_c);
        for d in to_s {
            server.receive(now, client.addr, d);
        }
        for d in to_c {
            client.receive(now, server.addr, d);
        }
        if client.confirmed && server.confirmed {
            return Some((client, server));
        }
    }
    None
}

/// A few rounds of real traffic both ways, as a network with no delay would carry it; `ce` marks every ECN-capable datagram CE.
fn exchange(client: &mut Side, server: &mut Side, now: Instant, ce: bool) {
    let mark = |(d, e, to): Datagram| (d, if ce { e.map(|_| EcnCodepoint::Ce) } else { e }, to);
    for _ in 0..4 {
        let (mut to_s, mut to_c) = (Vec::new(), Vec::new());
        client.pump(now, &mut to_s);
        server.pump(now, &mut to_c);
        if to_s.is_empty() && to_c.is_empty() {
            return;
        }
        for d in to_s {
            server.receive(now, client.addr, mark(d));
        }
        for d in to_c {
            client.receive(now, server.addr, mark(d));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let Some((mut client, mut server)) = established(now) else {
        panic!("handshake failed")
    };
    let mut rest = data;
    let mut addr = 0;
    let alt: SocketAddr = SERVER_ALT.parse().unwrap();
    if let Some(c) = client.conns.values_mut().next() {
        c.set_fallback_path(server.addr);
    }
    let mut framed = Vec::new();
    for round in 1..=16u64 {
        let [control, lo, hi, tail @ ..] = rest else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi & 0x7f])).min(tail.len());
        let candidates = *hi & 0x80 != 0;
        let (payload, next) = tail.split_at(len);
        rest = next;
        if control & 0x80 != 0 {
            addr = (addr + 1) % CLIENT_ADDRS.len();
            client.addr = CLIENT_ADDRS[addr].parse().unwrap();
            // The IP change is the client's own move, with a new CID; the others look like NAT rebinding.
            if let Some(c) = client.conns.values_mut().next() {
                if addr == 2 {
                    let _ = c.migrate(now);
                }
                let _ = c.probe_path(now, alt);
            }
        }
        let (side, from) = if control & 1 == 0 {
            let from = if control & 0x40 != 0 {
                alt
            } else {
                server.addr
            };
            (&mut client, from)
        } else {
            (&mut server, client.addr)
        };
        let ce = control & 4 != 0;
        let payload = if candidates {
            framed.clear();
            put_varint(&mut framed, CANDIDATES_TYPE);
            framed.extend_from_slice(payload);
            framed.as_slice()
        } else {
            payload
        };
        if let Some(c) = side.conns.values_mut().next() {
            if candidates {
                let _ = c.set_local_candidates(round, &[alt, from]);
            }
            c.fuzz_frames(now, from, ce.then_some(EcnCodepoint::Ce), payload);
            // The same bytes go back out as a datagram, so the send queue and its bounds run too.
            let _ = c.send_datagram(payload.to_vec());
        }
        if control & 2 != 0 {
            let mut lost = Vec::new();
            client.pump(now, &mut lost);
            server.pump(now, &mut lost);
        }
        now += Duration::from_millis(u64::from((control >> 3) & 0x0f));
        exchange(&mut client, &mut server, now, ce);
        for c in client.conns.values().chain(server.conns.values()) {
            c.fuzz_check_flight();
        }
    }
    // Let ACK delays, loss timers and idle timeouts fire.
    exchange(
        &mut client,
        &mut server,
        now + Duration::from_millis(30),
        false,
    );
    let mut sink = Vec::new();
    client.pump(now + Duration::from_secs(60), &mut sink);
    server.pump(now + Duration::from_secs(60), &mut sink);
});
