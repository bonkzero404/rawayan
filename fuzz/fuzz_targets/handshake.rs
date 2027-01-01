#![no_main]
//! Packets from an unauthenticated peer while a handshake runs. A real client
//! and server start a handshake, and each input record is injected between
//! their real datagrams, up to 16 per input.
//!
//! Input: records of `[control][len lo][len hi][payload]`. Bit 0 of `control`
//! picks the side that receives the record. Bit 1 sends the payload as a raw
//! datagram; otherwise the payload is the plaintext of an Initial packet sealed
//! with the right Initial keys and padded to 1200 bytes. Bit 2 sends the record
//! to the server from a stranger's address instead of the real client's, so it
//! opens a second connection. Bit 3 drops the real datagrams that follow, so
//! timers and loss recovery run. Bits 4-7 advance the clock by 64 ms steps.
//! A sealed packet for the client carries the real server's source CID, or
//! another one with bit 2 set.
//! After each record, every congestion controller must count exactly its
//! path's packets in flight.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use rawayan_proto::cid::ConnectionId;
use rawayan_proto::conn::Connection;
use rawayan_proto::crypto::{TAG_LEN, initial_secrets, protect};
use rawayan_proto::endpoint::{ConnectionHandle, DatagramEvent, Endpoint, EndpointConfig};
use rawayan_proto::packet::{Header, decode_partial};
use rawayan_proto::random::TestRandom;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::quic::DirectionalKeys;

const CA: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_ca.der");
const LEAF: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf.der");
const KEY: &[u8] = include_bytes!("../../crates/rawayan-proto/testdata/test_leaf_key.pk8");
const CLIENT: &str = "10.0.0.1:1";
const SERVER: &str = "10.0.0.2:2";
const STRANGER: &str = "10.0.0.9:9";
/// CIDs of the stranger's connection, and a source CID the real server does not use.
const STRANGER_DCID: [u8; 8] = [7; 8];
const INJECTED_SCID: [u8; 8] = [6; 8];

struct Side {
    addr: SocketAddr,
    ep: Endpoint,
    conns: BTreeMap<ConnectionHandle, Connection>,
}

impl Side {
    fn pump(&mut self, now: Instant, out: &mut Vec<(Vec<u8>, SocketAddr)>) {
        let mut buf = Vec::new();
        for (h, c) in &mut self.conns {
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
            while let Some(t) = c.poll_transmit(now, &mut buf) {
                out.push((buf.clone(), t.destination));
            }
            while let Some(e) = c.poll_endpoint_event() {
                self.ep.handle_event(*h, e);
            }
            while c.poll_event().is_some() {}
        }
    }

    fn receive(&mut self, now: Instant, from: SocketAddr, mut d: Vec<u8>) {
        match self.ep.handle(now, from, &d) {
            Some(DatagramEvent::Known(h)) => {
                if let Some(c) = self.conns.get_mut(&h) {
                    c.handle_datagram(now, from, &mut d);
                }
            }
            Some(DatagramEvent::New(h, c)) => {
                let mut c = *c;
                c.handle_datagram(now, from, &mut d);
                self.conns.insert(h, c);
            }
            _ => {}
        }
    }
}

/// TLS configs are built once; certificate parsing would otherwise dominate each run.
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

/// An Initial packet carrying `plain` as its frames, padded so the datagram is 1200 bytes.
fn initial(dcid: &[u8], scid: &[u8], pn: u64, plain: &[u8], keys: &DirectionalKeys) -> Vec<u8> {
    // A two-byte Length field holds at most 16383 bytes.
    let plain = &plain[..plain.len().min(16000)];
    let mut p = vec![0xc3, 0, 0, 0, 1, dcid.len() as u8];
    p.extend_from_slice(dcid);
    p.push(scid.len() as u8);
    p.extend_from_slice(scid);
    p.push(0);
    let pn_offset = p.len() + 2;
    let payload = plain.len().max(1200 - pn_offset - 4 - TAG_LEN);
    p.extend_from_slice(&(0x4000 | (4 + payload + TAG_LEN) as u16).to_be_bytes());
    p.extend_from_slice(&(pn as u32).to_be_bytes());
    p.extend_from_slice(plain);
    p.resize(pn_offset + 4 + payload + TAG_LEN, 0);
    protect(&mut p, pn_offset, pn, keys).expect("well-formed packet");
    p
}

/// The source CID of the server's first datagram to `client`, if it has a long header.
fn server_scid(sent: &[(Vec<u8>, SocketAddr)], client: SocketAddr) -> Option<ConnectionId> {
    let (d, _) = sent.iter().find(|(_, to)| *to == client)?;
    match decode_partial(d, 8).ok()?.0.header {
        Header::Long { scid, .. } => Some(scid),
        _ => None,
    }
}

/// A few rounds of real traffic both ways; with `drop`, it is sent and lost.
/// `held` is what the server has sent and not yet delivered.
fn exchange(
    client: &mut Side,
    server: &mut Side,
    now: Instant,
    drop: bool,
    held: &mut Vec<(Vec<u8>, SocketAddr)>,
    sscid: &mut Option<ConnectionId>,
) {
    for _ in 0..4 {
        let (mut to_s, mut to_c) = (Vec::new(), std::mem::take(held));
        client.pump(now, &mut to_s);
        server.pump(now, &mut to_c);
        if sscid.is_none() {
            *sscid = server_scid(&to_c, client.addr);
        }
        if drop || (to_s.is_empty() && to_c.is_empty()) {
            return;
        }
        for (d, to) in to_s {
            if to == server.addr {
                server.receive(now, client.addr, d);
            }
        }
        for (d, to) in to_c {
            if to == client.addr {
                client.receive(now, server.addr, d);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut now = Instant::now();
    let (ctls, stls) = tls();
    let mk = |addr: &str, seed, server| Side {
        addr: addr.parse().unwrap(),
        ep: Endpoint::new(
            Arc::new(EndpointConfig::new([seed; 32])),
            server,
            Box::new(TestRandom::new(u64::from(seed))),
            now,
        ),
        conns: BTreeMap::new(),
    };
    let mut client = mk(CLIENT, 1, None);
    let mut server = mk(SERVER, 2, Some(stls.clone()));
    let (h, c) = client
        .ep
        .connect(now, ctls.clone(), server.addr, "localhost")
        .unwrap();
    client.conns.insert(h, c);
    let mut first = Vec::new();
    client.pump(now, &mut first);
    // The client's first CIDs pick the Initial keys and the CIDs injected packets use.
    let (odcid, cscid) = match decode_partial(&first[0].0, 8).unwrap().0.header {
        Header::Long { dcid, scid, .. } => (dcid, scid),
        _ => panic!("first packet is not an Initial"),
    };
    let secrets = initial_secrets(odcid.as_slice());
    let (to_server, to_client) = (secrets.client.keys(), secrets.server.keys());
    let stranger_keys = initial_secrets(&STRANGER_DCID).client.keys();
    for (d, _) in first {
        server.receive(now, client.addr, d);
    }
    // The client drops any source CID but the server's own, learned from what the server sends.
    let (mut held, mut sscid) = (Vec::new(), None);

    // Above the real packet numbers, so injected packets are not dropped as duplicates.
    let mut pn = 64;
    let mut rest = data;
    for _ in 0..16 {
        let [control, lo, hi, tail @ ..] = rest else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi])).min(tail.len());
        let (payload, next) = tail.split_at(len);
        rest = next;
        now += Duration::from_millis(64 * u64::from(control >> 4));
        let raw = control & 2 != 0;
        if control & 1 != 0 {
            let d = if raw {
                payload.to_vec()
            } else {
                let other = control & 4 != 0;
                if !other && sscid.is_none() {
                    // Only a record that needs the server's CID makes it send this early.
                    server.pump(now, &mut held);
                    sscid = server_scid(&held, client.addr);
                }
                let scid = match &sscid {
                    Some(s) if !other => s.as_slice(),
                    _ => &INJECTED_SCID[..],
                };
                initial(cscid.as_slice(), scid, pn, payload, &to_client)
            };
            client.receive(now, server.addr, d);
        } else if control & 4 != 0 {
            let d = if raw {
                payload.to_vec()
            } else {
                initial(&STRANGER_DCID, &INJECTED_SCID, pn, payload, &stranger_keys)
            };
            server.receive(now, STRANGER.parse().unwrap(), d);
        } else {
            let d = if raw {
                payload.to_vec()
            } else {
                initial(odcid.as_slice(), cscid.as_slice(), pn, payload, &to_server)
            };
            server.receive(now, client.addr, d);
        }
        pn += 1;
        let drop = control & 8 != 0;
        exchange(&mut client, &mut server, now, drop, &mut held, &mut sscid);
        for c in client.conns.values().chain(server.conns.values()) {
            c.fuzz_check_flight();
        }
    }
});
