//! Connection state machine (RFC 9000 §4-§13, RFC 9001, RFC 9002 §5-§7).
//!
//! Sans-IO: feed datagrams to [`Connection::handle_datagram`], send what
//! [`Connection::poll_transmit`] returns, and call
//! [`Connection::handle_timeout`] at [`Connection::poll_timeout`].

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::ops::{Index, IndexMut, Range, RangeInclusive};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::Side;
use rustls::pki_types::ServerName;
use rustls::quic::{self, DirectionalKeys, KeyChange, Keys, PacketKeySet, Secrets};

use crate::assembler::{Assembler, AssemblerError};
use crate::cc::{Algorithm, Controller, DeliveryRate, SentRate};
use crate::cid::ConnectionId;
use crate::coding::{VARINT_MAX, put_varint_prefixed};
use crate::crypto::{
    CryptoError, TAG_LEN, initial_secrets, open_payload, protect, unprotect_header, verify_retry,
};
use crate::ecn::{self, EcnCodepoint, EcnCounts, EcnFailure, EcnState};
use crate::endpoint::{EndpointConfig, MIN_INITIAL_SIZE};
use crate::error::{FrameError, TransportErrorCode};
use crate::frame::{AckFrame, Candidates, Frame, FrameIter, MAX_CANDIDATES, PacketKind};
use crate::packet::{Header, VERSION_1, decode_partial, packet_number_len};
use crate::random::Random;
use crate::ranges::RangeSet;
use crate::recovery::{PACKET_THRESHOLD, Pacer, PersistentCongestion, RttEstimator};
use crate::stream::{SentFrames, StreamEvent, StreamId, Streams};
use crate::transport_params::{PreferredAddress, TransportParameters, TransportParamsError};

/// Enters the connection's `tracing` span for the rest of the scope, when the feature is on.
macro_rules! enter_span {
    ($conn:ident) => {
        #[cfg(feature = "tracing")]
        let _span = $conn.span.clone().entered();
    };
}

/// Runs `$e` with the connection's qlog writer, when the `qlog` feature is on and a trace is open.
macro_rules! qlog {
    ($conn:ident, $q:ident => $e:expr) => {
        #[cfg(feature = "qlog")]
        if let Some($q) = $conn.qlog.as_mut() {
            $e;
        }
    };
}

/// Datagram size every QUIC path must carry (RFC 9000 §14).
const BASE_MTU: usize = 1200;
/// Largest permitted UDP payload (RFC 9000 §18.2).
const MAX_UDP_PAYLOAD: u64 = 65527;
/// RFC 8899 MAX_PROBES: lost probes of one size before that size counts as too big.
const MAX_PROBES: u8 = 3;
/// The PMTU search ends once its bounds are this close.
const MTU_SEARCH_STEP: usize = 20;
/// RFC 8899 PMTU_RAISE_TIMER: wait before probing again above a size that failed.
const PMTU_RAISE_INTERVAL: Duration = Duration::from_secs(600);
const BLACK_HOLE_COOLDOWN: Duration = Duration::from_secs(60);
/// Loss bursts of large packets, with none that large acknowledged between, that mean a black hole.
const BLACK_HOLE_BURSTS: u8 = 3;
/// A 1-RTT packet this close to full is padded to full, so GSO segments come out equal.
const FILL_SLACK: usize = 32;
const CRYPTO_BUFFER_LIMIT: u64 = 64 * 1024;
/// Out-of-order chunks per CRYPTO buffer; a handshake needs a few, and each costs heap.
const CRYPTO_MAX_CHUNKS: usize = 256;
const MAX_ACK_RANGES: usize = 64;
/// Connection IDs we keep issued at once when our own `active_connection_id_limit` is lower.
const MAX_ISSUED_CIDS: u64 = 4;
/// Paths besides the active one: 8 probed, plus the fallback path (SPEC §12.7).
const MAX_PATHS: usize = 9;
/// When `probe_path` sends its PATH_CHALLENGE tries, in milliseconds from the call.
const PROBE_TRIES_MS: [u64; 5] = [0, 250, 500, 1000, 2000];
/// `probe_path` reports failure this long after the call, a second after its last try.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// `Event::PeerReflexive` waiting in the queue; further ones are dropped until the application reads them.
const MAX_REFLEXIVE_EVENTS: u8 = 8;
const MAX_PTO_BACKOFF: u32 = 16;
/// 0-RTT datagrams a server holds until it can decrypt them.
pub(crate) const MAX_EARLY_PACKETS: usize = 8;
const MAX_NEW_TOKEN_EVENTS: u8 = 4;
/// PATH_CHALLENGE frames waiting for an answer; further ones are dropped (SPEC §11).
const MAX_PATH_RESPONSES: usize = 4;
/// Bounds of each DATAGRAM queue, in and out; the oldest entries go first when full (SPEC §10).
const MAX_DATAGRAMS: usize = 128;
const DATAGRAM_QUEUE_BYTES: usize = 1 << 20;
/// Stream frame records kept for reuse; acks free a few at a time, so a short pool covers steady sending.
const FRAME_POOL: usize = 32;
/// Records an idle connection keeps, so request/response traffic still reuses them.
const IDLE_FRAME_POOL: usize = 2;
/// ACK scratch entries kept while nothing is in flight.
const IDLE_ACKED: usize = 16;

/// Local transport settings, sent to the peer as transport parameters.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Idle timeout we offer. The connection uses the smaller of both sides' values, or the other side's if ours is zero (RFC 9000 §10.1).
    pub max_idle_timeout: Duration,
    /// Longest we hold back an ACK for an ack-eliciting packet.
    pub max_ack_delay: Duration,
    /// Scale of the ACK Delay field in the ACK frames we send (RFC 9000 §18.2).
    pub ack_delay_exponent: u8,
    /// Peer connection IDs we keep at once.
    pub active_connection_id_limit: u64,
    /// Largest UDP payload we accept.
    pub max_udp_payload_size: u64,
    /// Connection-level receive window (MAX_DATA).
    pub max_data: u64,
    /// Receive window of each stream (MAX_STREAM_DATA).
    pub max_stream_data: u64,
    /// Streams the peer may have open at once, per direction.
    pub max_streams_bidi: u64,
    /// Like `max_streams_bidi`, for unidirectional streams.
    pub max_streams_uni: u64,
    /// Upper bounds for receive windows that grow when the peer fills them
    /// faster than every two round trips.
    pub stream_window_limit: u64,
    /// Like `stream_window_limit`, for the connection-level window.
    pub connection_window_limit: u64,
    /// Largest datagram DPLPMTUD probes for; both sides' max_udp_payload_size
    /// cap it too. 1452 fits a 1500-byte Ethernet MTU over IPv4 or IPv6; 1200 turns probing off.
    pub mtu_upper_bound: u64,
    /// CUBIC by default: same cost per packet as NewReno, 12 to 20% quicker through 0.1 to 1% loss at 20 ms RTT.
    pub congestion_controller: Algorithm,
    /// Largest DATAGRAM frame we accept (RFC 9221), type and length included; 0 turns DATAGRAM off.
    pub max_datagram_frame_size: u64,
    /// Most stream bytes written but not yet acknowledged, over all streams.
    /// Writes block past it whatever credit the peer grants.
    pub send_window: u64,
    /// Sends a PING on the active path after this long without an ack-eliciting packet, so NAT
    /// mappings stay open. `None` (the default) turns it off; P2P uses 15 s.
    pub keep_alive_interval: Option<Duration>,
    /// The P2P extension (SPEC §12.7), announced in `rawayan_p2p` and on only when the peer sent
    /// it too. Then CANDIDATES frames flow, a client processes datagrams of probing frames only from
    /// addresses other than the active path once the handshake is confirmed, and both sides
    /// raise [`Event::PeerReflexive`].
    pub p2p: bool,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            max_idle_timeout: Duration::from_secs(30),
            max_ack_delay: Duration::from_millis(25),
            ack_delay_exponent: 3,
            active_connection_id_limit: 4,
            max_udp_payload_size: 1472,
            max_data: 8 << 20,
            max_stream_data: 1 << 20,
            max_streams_bidi: 100,
            max_streams_uni: 100,
            stream_window_limit: 8 << 20,
            connection_window_limit: 32 << 20,
            mtu_upper_bound: 1452,
            congestion_controller: Algorithm::default(),
            max_datagram_frame_size: 0,
            send_window: 16 << 20,
            keep_alive_interval: None,
            p2p: false,
        }
    }
}

impl TransportConfig {
    pub(crate) fn params(&self) -> TransportParameters {
        TransportParameters {
            max_idle_timeout_ms: self.max_idle_timeout.as_millis() as u64,
            max_ack_delay_ms: self.max_ack_delay.as_millis() as u64,
            ack_delay_exponent: u64::from(self.ack_delay_exponent),
            active_connection_id_limit: self.active_connection_id_limit,
            max_udp_payload_size: self.max_udp_payload_size,
            initial_max_data: self.max_data,
            initial_max_stream_data_bidi_local: self.max_stream_data,
            initial_max_stream_data_bidi_remote: self.max_stream_data,
            initial_max_stream_data_uni: self.max_stream_data,
            initial_max_streams_bidi: self.max_streams_bidi,
            initial_max_streams_uni: self.max_streams_uni,
            max_datagram_frame_size: (self.max_datagram_frame_size > 0)
                .then_some(self.max_datagram_frame_size),
            rawayan_p2p: self.p2p,
            ..TransportParameters::default()
        }
    }
}

/// Packet number space (RFC 9000 §12.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceId {
    /// Initial packets.
    Initial,
    /// Handshake packets.
    Handshake,
    /// 0-RTT and 1-RTT packets.
    Data,
}

const SPACES: [SpaceId; 3] = [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data];

/// Why the connection was closed by us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError {
    /// Code for the CONNECTION_CLOSE frame.
    pub code: TransportErrorCode,
    /// Type of the frame that caused the error, when one did.
    pub frame_type: Option<u64>,
    /// Reason phrase for the CONNECTION_CLOSE frame.
    pub reason: String,
}

impl TransportError {
    pub(crate) fn new(code: TransportErrorCode, reason: &str) -> Self {
        Self {
            code,
            frame_type: None,
            reason: reason.to_owned(),
        }
    }

    pub(crate) fn protocol(reason: &str) -> Self {
        Self::new(TransportErrorCode::PROTOCOL_VIOLATION, reason)
    }
}

impl From<FrameError> for TransportError {
    fn from(e: FrameError) -> Self {
        Self {
            code: e.code,
            frame_type: Some(e.frame_type),
            reason: e.reason.to_owned(),
        }
    }
}

impl From<TransportParamsError> for TransportError {
    fn from(e: TransportParamsError) -> Self {
        Self::new(e.code(), e.0)
    }
}

/// Why [`Connection::send_datagram`] refused a datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendDatagramError {
    /// The peer has not allowed DATAGRAM frames, or its transport parameters have not arrived.
    Unsupported,
    /// Larger than [`Connection::max_datagram_payload`].
    TooLarge,
    /// The connection is closing or closed.
    Closed,
}

/// Why [`Connection::migrate`] refused to move the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateError {
    /// Only a client moves (RFC 9000 §9).
    NotClient,
    /// The handshake is not confirmed yet (RFC 9000 §9).
    NotConfirmed,
    /// The connection is closing or closed.
    Closed,
    /// The server sent `disable_active_migration`.
    Disabled,
    /// One side has no connection ID from the other that is still unused (RFC 9000 §9.5).
    NoConnectionId,
    /// [`Connection::preferred_address`] has nothing to move to.
    NoPreferredAddress,
}

/// Why [`Connection::probe_path`] or [`Connection::switch_path`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// `switch_path` is for clients; a server follows the client (RFC 9000 §9).
    NotClient,
    /// The handshake is not confirmed yet.
    NotConfirmed,
    /// The connection is closing or closed.
    Closed,
    /// `switch_path` needs a path that [`Event::PathValidated`] reported.
    NotValidated,
    /// One side did not send `rawayan_p2p`, so CANDIDATES frames are off.
    NotNegotiated,
    /// The address is the active path already.
    ActivePath,
    /// No connection ID from the peer is left for the path (RFC 9000 §9.5).
    NoConnectionId,
    /// A CANDIDATES round must be above the last one set, so 0 is never valid (SPEC §12.7).
    InvalidRound,
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The peer closed the connection with a transport error code.
    PeerTransportClose {
        /// Code from the peer's CONNECTION_CLOSE.
        code: TransportErrorCode,
        /// Frame type the peer blamed, if it named one.
        frame_type: Option<u64>,
        /// Reason phrase, as the peer sent it: not validated as UTF-8.
        reason: Vec<u8>,
    },
    /// The peer's application closed the connection.
    PeerApplicationClose {
        /// Application-defined code.
        code: u64,
        /// Reason phrase, as the peer sent it: not validated as UTF-8.
        reason: Vec<u8>,
    },
    /// We closed the connection: the peer broke the protocol, or our packet numbers ran out.
    Local(TransportError),
    /// The application called [`Connection::close`].
    LocallyClosed,
    /// The idle timeout expired.
    TimedOut,
    /// The peer sent a stateless reset.
    Reset,
    /// The server speaks none of our versions.
    VersionMismatch,
}

impl std::fmt::Display for SendDatagramError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "peer does not accept datagrams",
            Self::TooLarge => "datagram too large",
            Self::Closed => "connection closed",
        })
    }
}

impl std::error::Error for SendDatagramError {}

impl std::fmt::Display for MigrateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotClient => "only a client migrates",
            Self::NotConfirmed => "handshake not confirmed",
            Self::Closed => "connection closed",
            Self::Disabled => "server disabled migration",
            Self::NoConnectionId => "no unused connection ID",
            Self::NoPreferredAddress => "no preferred address to move to",
        })
    }
}

impl std::error::Error for MigrateError {}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotClient => "only a client switches paths",
            Self::NotConfirmed => "handshake not confirmed",
            Self::Closed => "connection closed",
            Self::NotValidated => "path not validated",
            Self::NotNegotiated => "P2P extension not negotiated",
            Self::ActivePath => "already the active path",
            Self::NoConnectionId => "no unused connection ID",
            Self::InvalidRound => "candidates round not above the last one",
        })
    }
}

impl std::error::Error for PathError {}

/// Peer-sent reason phrases are printed lossily and cut to 64 bytes.
fn reason_text(r: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(r.get(..r.len().min(64)).unwrap_or_default())
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PeerTransportClose { code, reason, .. } => write!(
                f,
                "peer closed with transport error {:#x}: {}",
                code.0,
                reason_text(reason)
            ),
            Self::PeerApplicationClose { code, reason } => {
                write!(f, "peer closed with code {code}: {}", reason_text(reason))
            }
            Self::Local(e) => write!(f, "protocol error {:#x}: {}", e.code.0, e.reason),
            Self::LocallyClosed => f.write_str("closed locally"),
            Self::TimedOut => f.write_str("timed out"),
            Self::Reset => f.write_str("peer sent a stateless reset"),
            Self::VersionMismatch => f.write_str("no common QUIC version"),
        }
    }
}

impl std::error::Error for ConnectionError {}

/// What [`Connection::poll_event`] reports to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// TLS finished; 1-RTT data can flow.
    HandshakeComplete,
    /// RFC 9001 §4.1.2: the peer has the handshake too (HANDSHAKE_DONE for clients).
    HandshakeConfirmed,
    /// The connection is closing or closed. No more data will flow.
    ConnectionLost(ConnectionError),
    /// Client: a token for [`crate::endpoint::Endpoint::connect_with_token`]
    /// on a later connection to this server.
    NewToken(Vec<u8>),
    /// Client: the server refused 0-RTT. Every stream opened before the
    /// handshake is gone; open them again and resend.
    ZeroRttRejected,
    /// A datagram is waiting in [`Connection::recv_datagram`], which was empty before.
    DatagramReceived,
    /// A stream changed state.
    Stream(StreamEvent),
    /// [`Connection::probe_path`] got its answer from the address and a 1200-byte round trip
    /// through it; [`Connection::switch_path`] may use it now.
    PathValidated(SocketAddr),
    /// [`Connection::probe_path`] got no valid answer in time, or the path left the table.
    PathFailed(SocketAddr),
    /// A PATH_CHALLENGE came from an address the connection does not know, with the P2P extension on.
    /// Filter it as a candidate before probing it (SPEC §12.7).
    PeerReflexive(SocketAddr),
    /// The peer sent a new candidate list, read with [`Connection::peer_candidates`]. One waits in
    /// the queue at most.
    Candidates,
}

/// Routing changes for the [`crate::endpoint::Endpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointEvent {
    /// A local connection ID now routes to this connection.
    NewCid(ConnectionId),
    /// A local connection ID no longer routes to this connection.
    RetireCid(ConnectionId),
    /// A stateless reset token the peer may use; resets carry random CIDs,
    /// so the endpoint routes them by token.
    PeerResetToken([u8; 16]),
    /// The peer CID that carried this reset token is retired.
    ForgetResetToken([u8; 16]),
    /// The connection now sends to this peer address.
    PeerAddressChanged(SocketAddr),
    /// The handshake finished; it no longer counts toward the Retry threshold.
    HandshakeComplete,
    /// All state can be dropped.
    Drained,
}

/// What [`Connection::poll_transmit`] wrote to the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transmit {
    /// Peer address to send to.
    pub destination: SocketAddr,
    /// Bytes written to the buffer.
    pub size: usize,
    /// Set when `size` holds several datagrams for one GSO send: each is this
    /// long except the last, which may be shorter.
    pub segment_size: Option<usize>,
    /// ECN codepoint for every datagram of this send; a driver that cannot set it sends Not-ECT and ECN validation turns marking off.
    pub ecn: Option<EcnCodepoint>,
}

/// Counters and path state for one connection, read with [`Connection::stats`].
/// Byte counts are UDP payload bytes, so they include QUIC headers and padding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConnectionStats {
    /// UDP datagrams sent.
    pub datagrams_sent: u64,
    /// UDP datagrams received.
    pub datagrams_received: u64,
    /// Bytes sent.
    pub bytes_sent: u64,
    /// Bytes received.
    pub bytes_received: u64,
    /// QUIC packets sent.
    pub packets_sent: u64,
    /// Packets declared lost (RFC 9002 §6.1), not counting MTU probes.
    pub packets_lost: u64,
    /// Bytes in the packets counted by `packets_lost`.
    pub bytes_lost: u64,
    /// Probe timeouts that fired (RFC 9002 §6.2).
    pub ptos: u64,
    /// Smoothed RTT of the active path; 333 ms (RFC 9002 §6.2.2) until the first sample.
    pub rtt: Duration,
    /// Smallest RTT sample; also 333 ms until the first sample.
    pub min_rtt: Duration,
    /// Congestion window of the active path, in bytes.
    pub congestion_window: u64,
    /// Bytes in flight on the active path.
    pub bytes_in_flight: u64,
    /// Size of full datagrams on the active path.
    pub max_datagram_size: usize,
}

/// What an in-flight packet carried, so it can be resent if lost.
#[derive(Debug)]
struct SentPacket {
    time: Instant,
    size: u64,
    ack_eliciting: bool,
    in_flight: bool,
    zero_rtt: bool,
    mtu_probe: bool,
    path_challenge: bool,
    /// The path state the packet was sent under; a packet from an older path neither grows nor cuts the new one.
    path_gen: u64,
    /// Sent with ECT(0).
    ecn: bool,
    /// Delivery counters when it left; `None` unless in flight.
    rate: Option<SentRate>,
    /// A packet another space sent after this space's previous packet, and before this one, was acknowledged.
    cross_acked: bool,
    crypto: Vec<Range<u64>>,
    handshake_done: bool,
    new_token: bool,
    new_cids: Vec<u64>,
    retire_cids: Vec<u64>,
    /// Round of the CANDIDATES frame carried, 0 for none; a peer ignores round 0 anyway.
    candidates: u64,
    streams: SentFrames,
}

/// Packets awaiting an ACK, in packet-number order. Numbers only grow, so a
/// deque replaces a tree; taken packets leave holes until they reach the front.
#[derive(Debug, Default)]
struct SentPackets(VecDeque<(u64, Option<SentPacket>)>);

impl SentPackets {
    fn push(&mut self, pn: u64, p: SentPacket) {
        self.0.push_back((pn, Some(p)));
    }

    /// Position of the first packet numbered `pn` or higher.
    fn position(&self, pn: u64) -> usize {
        self.0.partition_point(|(n, _)| *n < pn)
    }

    /// Takes the next packet from position `*at` on, numbered at most `last`.
    fn take_next(&mut self, at: &mut usize, last: u64) -> Option<(u64, SentPacket)> {
        while let Some((pn, slot)) = self.0.get_mut(*at) {
            if *pn > last {
                return None;
            }
            *at += 1;
            if let Some(p) = slot.take() {
                return Some((*pn, p));
            }
        }
        None
    }

    fn trim_front(&mut self) {
        while self.0.front().is_some_and(|(_, p)| p.is_none()) {
            self.0.pop_front();
        }
        // An idle connection should not keep a deque sized for its last flight.
        if self.0.is_empty() {
            self.0 = VecDeque::new();
        }
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn iter(&self) -> impl Iterator<Item = &SentPacket> {
        self.0.iter().filter_map(|(_, p)| p.as_ref())
    }
}

/// DPLPMTUD (RFC 8899, RFC 9000 §14.3). After the handshake is confirmed,
/// PING+PADDING probes search from 1200 bytes up to `max`: the top first, then
/// by halving. Repeated losses of large packets fall back to 1200.
#[derive(Debug)]
struct Mtud {
    /// Size of ordinary datagrams; only an acknowledged probe raises it.
    current: usize,
    max: usize,
    /// Smallest size that failed; the search stays below it.
    too_big: usize,
    /// Size to probe next while a search runs.
    next: Option<usize>,
    probe_pn: Option<u64>,
    /// Lost probes of size `next`.
    lost: u8,
    restart_at: Option<Instant>,
    /// Loss bursts since a packet of `suspect_size` or more was acknowledged.
    suspect_bursts: u8,
    suspect_size: usize,
}

impl Mtud {
    fn new() -> Self {
        Self {
            current: BASE_MTU,
            max: BASE_MTU,
            too_big: usize::MAX,
            next: None,
            probe_pn: None,
            lost: 0,
            restart_at: None,
            suspect_bursts: 0,
            suspect_size: usize::MAX,
        }
    }

    fn start(&mut self, max: usize) {
        self.max = max.max(BASE_MTU);
        self.restart();
    }

    fn restart(&mut self) {
        self.too_big = self.max + 1;
        self.lost = 0;
        self.restart_at = None;
        self.next = (self.max > self.current).then_some(self.max);
    }

    /// Size of the probe to send now, if one is due.
    fn probe_size(&mut self, now: Instant) -> Option<usize> {
        if self.restart_at.is_some_and(|t| now >= t) {
            self.restart();
        }
        self.next.filter(|_| self.probe_pn.is_none())
    }

    /// Picks the middle of what is left, or ends the search.
    fn advance(&mut self, now: Instant) {
        self.lost = 0;
        let gap = self.too_big.saturating_sub(self.current);
        if gap > MTU_SEARCH_STEP {
            self.next = Some(self.current + gap / 2);
        } else {
            self.next = None;
            if self.current < self.max {
                self.restart_at = Some(now + PMTU_RAISE_INTERVAL);
            }
        }
    }

    /// Returns true if `current` grew.
    fn on_probe_acked(&mut self, now: Instant, pn: u64, size: usize) -> bool {
        if self.probe_pn != Some(pn) {
            return false;
        }
        self.probe_pn = None;
        let grew = size > self.current;
        self.current = self.current.max(size);
        self.advance(now);
        grew
    }

    fn on_probe_lost(&mut self, now: Instant, pn: u64, size: usize) {
        if self.probe_pn != Some(pn) {
            return;
        }
        self.probe_pn = None;
        self.lost += 1;
        if self.lost >= MAX_PROBES {
            self.too_big = size;
            self.advance(now);
        }
    }

    /// A packet above 1200 bytes, not a probe, was acknowledged.
    fn on_large_acked(&mut self, size: usize) {
        if size >= self.suspect_size {
            self.suspect_bursts = 0;
            self.suspect_size = usize::MAX;
        }
    }

    /// One loss detection pass lost packets no smaller than `smallest`.
    /// Returns true on a black hole, after falling back to 1200 bytes.
    fn on_loss_burst(&mut self, now: Instant, smallest: usize) -> bool {
        if self.current <= BASE_MTU || smallest <= BASE_MTU {
            return false;
        }
        self.suspect_bursts = self.suspect_bursts.saturating_add(1);
        self.suspect_size = self.suspect_size.min(smallest);
        if self.suspect_bursts < BLACK_HOLE_BURSTS {
            return false;
        }
        self.current = BASE_MTU;
        self.next = None;
        self.probe_pn = None;
        self.suspect_bursts = 0;
        self.suspect_size = usize::MAX;
        self.restart_at = Some(now + BLACK_HOLE_COOLDOWN);
        true
    }
}

#[derive(Debug, Default)]
struct Pending {
    handshake_done: bool,
    new_token: bool,
    new_cids: Vec<u64>,
    retire_cids: Vec<u64>,
    /// Challenge data, the address it came from, how large the reply may be there, and whether
    /// the active peer CID may go there if that address is still off the active path (§9.5).
    path_responses: VecDeque<([u8; 8], SocketAddr, usize, bool)>,
    ping: bool,
    candidates: bool,
}

/// Datagrams waiting to be sent or read, bounded by `MAX_DATAGRAMS` and `DATAGRAM_QUEUE_BYTES`.
#[derive(Default)]
struct DatagramQueue {
    q: VecDeque<Vec<u8>>,
    bytes: usize,
}

impl DatagramQueue {
    /// Adds `d`, dropping the oldest entries to stay within the bounds. True if the queue was empty.
    fn push(&mut self, d: Vec<u8>) -> bool {
        let was_empty = self.q.is_empty();
        while self.q.len() >= MAX_DATAGRAMS || self.bytes + d.len() > DATAGRAM_QUEUE_BYTES {
            if self.pop().is_none() {
                break;
            }
        }
        self.bytes += d.len();
        self.q.push_back(d);
        was_empty
    }

    fn pop(&mut self) -> Option<Vec<u8>> {
        let d = self.q.pop_front()?;
        self.bytes = self.bytes.saturating_sub(d.len());
        Some(d)
    }
}

/// Packets that carry one special frame and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    None,
    Mtu,
    /// PATH_RESPONSE, or PATH_CHALLENGE when `challenge`, to an address that is not the active
    /// path, on that address's peer CID `dcid`; never tracked for loss.
    OffPath {
        data: [u8; 8],
        challenge: bool,
        dcid: ConnectionId,
    },
}

/// The congestion, RTT, MTU and ECN state of one path (RFC 9000 §9.4).
struct PathState {
    rtt: RttEstimator,
    first_rtt_sample: Option<Instant>,
    cc: Box<dyn Controller>,
    rate: DeliveryRate,
    pacer: Pacer,
    mtud: Mtud,
    ecn: EcnState,
    generation: u64,
}

/// A path in the table, besides the active one (SPEC §12.7). `state` is `None` when it shares the
/// active path's state, after a port-only change (NAT rebinding), or has none yet.
struct Path {
    remote: SocketAddr,
    state: Option<PathState>,
    /// Sequence number of the peer CID used toward `remote`, never sent to another address
    /// (RFC 9000 §9.5); `None` asks [`Connection::swap_path`] for a fresh one.
    cid: Option<u64>,
    /// The connection may move here without validating it again.
    validated: bool,
    /// The last validated path, kept while the active one is validated (RFC 9000 §9.3.2).
    saved: bool,
    /// Bytes from and to `remote` while off the active path, for the three-times limit (§8).
    rx_bytes: u64,
    tx_bytes: u64,
    probe: Option<PathProbe>,
}

impl Path {
    fn new(remote: SocketAddr, cid: Option<u64>, state: Option<PathState>) -> Self {
        Self {
            remote,
            state,
            cid,
            validated: false,
            saved: false,
            rx_bytes: 0,
            tx_bytes: 0,
            probe: None,
        }
    }

    /// Packets of a path the connection left that were acknowledged or lost meanwhile leave that
    /// path's flight, so a return there finds its window free.
    fn release(paths: &mut [Path], generation: u64, bytes: u64) {
        if let Some(s) = paths
            .iter_mut()
            .filter_map(|p| p.state.as_mut())
            .find(|s| s.generation == generation)
        {
            s.cc.on_discarded(bytes);
        }
    }
}

/// PATH_CHALLENGE to a path in the table. Its datagrams leave on their own, untracked.
#[derive(Debug)]
struct PathProbe {
    data: [u8; 8],
    /// When [`Connection::probe_path`] started it; `None` for the one try to the saved path (§9.3.3).
    started: Option<Instant>,
    /// When the next try is due; `None` once every try has gone.
    next: Option<Instant>,
    deadline: Option<Instant>,
    /// A PATH_RESPONSE came from the address; a padded 1200-byte round trip comes next.
    answered: bool,
}

#[derive(Debug)]
struct PathChallenge {
    data: [u8; 8],
    pending: bool,
    deadline: Instant,
}

/// Where a datagram came from and how long it was, for replies off the active path.
#[derive(Debug, Clone, Copy)]
struct Rx {
    from: SocketAddr,
    len: usize,
}

struct PacketSpace {
    keys: Option<Keys>,
    next_pn: u64,
    largest_acked: Option<u64>,
    sent: SentPackets,
    in_flight_bytes: u64,
    ack_eliciting_in_flight: u64,
    last_ack_eliciting_sent: Option<Instant>,
    loss_time: Option<Instant>,
    /// The next packet sent here gets `cross_acked`.
    cross_acked_next: bool,

    received: RangeSet,
    /// Packet numbers below this are treated as duplicates.
    received_floor: u64,
    largest_received: Option<(u64, Instant)>,
    /// Reused for each ACK frame, so sending one allocates nothing.
    ack_ranges: Vec<RangeInclusive<u64>>,
    unacked_eliciting: u32,
    ack_immediately: bool,
    ack_deadline: Option<Instant>,

    crypto_send: Vec<u8>,
    crypto_to_send: RangeSet,
    crypto_recv: Assembler,
    probes: u8,
    pending: Pending,

    /// ECN marks on the packets we processed, reported in our ACKs.
    ecn_received: EcnCounts,
    /// Packets we sent with ECT(0).
    ecn_sent: u64,
    /// The peer's counts in the last ACK that passed validation.
    ecn_acked: EcnCounts,
}

impl PacketSpace {
    fn new() -> Self {
        Self {
            keys: None,
            next_pn: 0,
            largest_acked: None,
            sent: SentPackets::default(),
            in_flight_bytes: 0,
            ack_eliciting_in_flight: 0,
            last_ack_eliciting_sent: None,
            loss_time: None,
            cross_acked_next: false,
            received: RangeSet::new(),
            received_floor: 0,
            largest_received: None,
            ack_ranges: Vec::new(),
            unacked_eliciting: 0,
            ack_immediately: false,
            ack_deadline: None,
            crypto_send: Vec::new(),
            crypto_to_send: RangeSet::new(),
            crypto_recv: Assembler::new(),
            probes: 0,
            pending: Pending::default(),
            ecn_received: EcnCounts::default(),
            ecn_sent: 0,
            ecn_acked: EcnCounts::default(),
        }
    }

    fn wants_ack(&self, now: Instant) -> bool {
        self.unacked_eliciting > 0
            && (self.ack_immediately || self.ack_deadline.is_some_and(|d| d <= now))
    }

    fn has_eliciting_data(&self) -> bool {
        !self.crypto_to_send.is_empty()
            || self.probes > 0
            || self.pending.handshake_done
            || self.pending.new_token
            || self.pending.ping
            || !self.pending.new_cids.is_empty()
            || !self.pending.retire_cids.is_empty()
            || !self.pending.path_responses.is_empty()
            || self.pending.candidates
    }

    fn queue_crypto(&mut self, data: &[u8]) {
        let start = self.crypto_send.len() as u64;
        self.crypto_send.extend_from_slice(data);
        self.crypto_to_send
            .insert(start..self.crypto_send.len() as u64);
    }

    /// Initial or Handshake CRYPTO data is queued, as after a loss.
    fn crypto_waits(&self, id: SpaceId) -> bool {
        id != SpaceId::Data && self.keys.is_some() && !self.crypto_to_send.is_empty()
    }

    /// Puts every unacknowledged CRYPTO range and HANDSHAKE_DONE back in the send queue, for probes.
    fn requeue_unacked_handshake(&mut self) {
        for p in self.sent.iter() {
            for r in &p.crypto {
                self.crypto_to_send.insert(r.clone());
            }
            self.pending.handshake_done |= p.handshake_done;
        }
    }

    /// Another space's packet sent at `t` was acknowledged: no persistent congestion here may span it.
    fn on_cross_ack(&mut self, t: Instant) {
        let (mut after, mut before) = (None, false);
        for (_, slot) in self.sent.0.iter_mut().rev() {
            match slot {
                Some(p) if p.time > t => after = Some(p),
                Some(_) => {
                    before = true;
                    break;
                }
                None => {}
            }
        }
        match after {
            Some(p) => p.cross_acked = true,
            None => self.cross_acked_next |= before,
        }
    }
}

struct Spaces([PacketSpace; 3]);

impl Index<SpaceId> for Spaces {
    type Output = PacketSpace;
    fn index(&self, id: SpaceId) -> &PacketSpace {
        match id {
            SpaceId::Initial => &self.0[0],
            SpaceId::Handshake => &self.0[1],
            SpaceId::Data => &self.0[2],
        }
    }
}

impl IndexMut<SpaceId> for Spaces {
    fn index_mut(&mut self, id: SpaceId) -> &mut PacketSpace {
        match id {
            SpaceId::Initial => &mut self.0[0],
            SpaceId::Handshake => &mut self.0[1],
            SpaceId::Data => &mut self.0[2],
        }
    }
}

/// Connection IDs we issued; the peer uses them as Destination CID.
struct LocalCids {
    issued: BTreeMap<u64, ConnectionId>,
    next_seq: u64,
}

/// Connection IDs the peer issued, with their stateless reset tokens.
struct RemoteCids {
    by_seq: BTreeMap<u64, (ConnectionId, Option<[u8; 16]>)>,
    active_seq: u64,
    retire_prior_to: u64,
    /// Highest sequence number any path has used; CIDs above it are unused.
    used: u64,
}

impl RemoteCids {
    fn active(&self) -> ConnectionId {
        self.by_seq
            .get(&self.active_seq)
            .map(|e| e.0)
            .unwrap_or_default()
    }

    /// A CID no path has used exists.
    fn has_spare(&self) -> bool {
        !self.active().is_empty() && self.by_seq.keys().any(|&s| s > self.used)
    }

    /// Takes the lowest unused CID for a path.
    fn take_spare(&mut self) -> Option<u64> {
        let seq = *self.by_seq.range(self.used.saturating_add(1)..).next()?.0;
        self.used = seq;
        Some(seq)
    }

    fn get(&self, seq: u64) -> Option<ConnectionId> {
        self.by_seq.get(&seq).map(|e| e.0)
    }

    fn set_active(&mut self, cid: ConnectionId) {
        self.by_seq.insert(self.active_seq, (cid, None));
    }

    fn is_reset_token(&self, tail: &[u8]) -> bool {
        self.by_seq
            .values()
            .any(|(_, t)| t.as_ref().is_some_and(|t| ct_eq(t, tail)))
    }
}

/// Constant-time comparison for secrets such as reset tokens.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 1-RTT key phase state (RFC 9001 §6).
struct OneRtt {
    secrets: Secrets,
    next: PacketKeySet,
    phase: bool,
    /// Previous read key and its discard time, unset until a packet decrypts under the new key (RFC 9001 §6.1).
    prev_remote: Option<(Box<dyn quic::PacketKey>, Option<Instant>)>,
    first_rx_in_phase: Option<u64>,
    /// Largest packet number opened with keys older than the current ones.
    old_largest: Option<u64>,
    first_tx_in_phase: u64,
    tx_phase_acked: bool,
    sent_in_phase: u64,
}

#[derive(Debug, Clone)]
enum Close {
    Transport(TransportError),
    Application { code: u64, reason: Vec<u8> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Handshake,
    Established,
    Closing { until: Instant },
    Draining { until: Instant },
    Drained,
}

enum Received {
    Processed,
    Dropped,
    AuthFailed,
}

/// One QUIC connection, sans-IO: the caller feeds it datagrams and time, then drains
/// [`poll_transmit`](Self::poll_transmit), [`poll_event`](Self::poll_event) and
/// [`poll_endpoint_event`](Self::poll_endpoint_event).
pub struct Connection {
    side: Side,
    state: State,
    tls: quic::Connection,
    rng: Box<dyn Random>,
    config: Arc<EndpointConfig>,
    remote: SocketAddr,
    spaces: Spaces,
    one_rtt: Option<OneRtt>,
    /// 0-RTT packet keys: ours on a client, the peer's on a server.
    zero_rtt: Option<DirectionalKeys>,
    /// Client: 0-RTT keys were installed, so the data may need resending.
    zero_rtt_attempted: bool,
    /// Server: rustls was asked for 0-RTT keys once.
    zero_rtt_checked: bool,
    /// Server: 0-RTT that came before its keys, whether its bytes were
    /// already counted for the amplification limit, and its ECN codepoint.
    early: Vec<(Vec<u8>, bool, Option<EcnCodepoint>)>,
    /// Server: 1-RTT packets that came before the handshake completed, and their ECN codepoint.
    early_one_rtt: Vec<(Vec<u8>, Option<EcnCodepoint>)>,
    tls_write_space: SpaceId,

    local_cids: LocalCids,
    remote_cids: RemoteCids,
    /// Client: the DCID of its first Initial. Server: the client's original DCID.
    original_dcid: ConnectionId,
    retry_scid: Option<ConnectionId>,
    initial_token: Vec<u8>,
    /// Server: NEW_TOKEN token to hand out once the handshake is confirmed.
    new_token: Vec<u8>,
    new_tokens_seen: u8,
    /// When CONNECTION_CLOSE last went out while closing.
    close_sent_at: Option<Instant>,
    peer_initial_scid: Option<ConnectionId>,
    peer_params: Option<TransportParameters>,
    streams: Streams,

    rtt: RttEstimator,
    /// When the first RTT sample was taken; persistent congestion only counts packets sent after it.
    first_rtt_sample: Option<Instant>,
    /// A trait object; its dynamic calls did not show in the benchmarks.
    cc: Box<dyn Controller>,
    /// The last send attempt stopped for want of data, not for the window or the pacer.
    app_limited: bool,
    rate: DeliveryRate,
    pacer: Pacer,
    /// When the pacer lets waiting data go; reported by `poll_timeout`.
    pace_wake: Option<Instant>,
    mtud: Mtud,
    ecn: EcnState,
    /// Generation of the path state above; bumps whenever a migration resets it.
    path_gen: u64,
    paths_made: u64,
    /// Paths besides the active one, at most `MAX_PATHS`.
    paths: Vec<Path>,
    /// Validation of the active path.
    challenge: Option<PathChallenge>,
    /// The relay path: never evicted, and where two PTOs on another path send a client back.
    fallback: Option<SocketAddr>,
    /// `Event::PeerReflexive` in `events`.
    reflexive_events: u8,
    /// Our newest CANDIDATES round, the only one sent again after a loss.
    local_candidates: Candidates,
    /// The newest round the peer sent; frames with a round not above it are ignored.
    peer_candidates: Candidates,
    /// `Event::Candidates` is in `events`.
    candidates_event: bool,
    /// Our CID the peer used in its newest 1-RTT packet on the active path.
    rx_dcid: ConnectionId,
    datagrams_in: DatagramQueue,
    datagrams_out: DatagramQueue,
    pto_count: u32,
    loss_timer: Option<Instant>,

    address_validated: bool,
    peer_validated_address: bool,
    bytes_received: u64,
    bytes_sent: u64,
    /// Lifetime counters; the path fields are filled in by [`Self::stats`].
    stats: ConnectionStats,

    idle_deadline: Option<Instant>,
    eliciting_sent_since_rx: bool,

    handshake_complete: bool,
    handshake_confirmed: bool,
    close: Option<Close>,
    close_pending: bool,
    integrity_failures: u64,
    /// One 1-RTT packet number we never send; an ACK for it exposes an
    /// optimistic-ACK attack (RFC 9000 §21.4).
    skipped_pn: Option<u64>,
    /// Emptied stream frame records, reused so sending allocates nothing per packet.
    frame_pool: Vec<SentFrames>,
    /// Size and send time of each in-flight packet an ACK covers, replayed to the controller after
    /// ECN and loss processing (RFC 9002 A.7); kept so ACKs allocate nothing.
    acked_scratch: Vec<(u64, Instant)>,

    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEvent>,
    #[cfg(feature = "qlog")]
    qlog: Option<crate::qlog::Qlog>,
    #[cfg(feature = "tracing")]
    span: tracing::Span,
}

impl Connection {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_client(
        config: Arc<EndpointConfig>,
        tls: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
        now: Instant,
        remote: SocketAddr,
        dcid: ConnectionId,
        scid: ConnectionId,
        token: Vec<u8>,
        rng: Box<dyn Random>,
    ) -> Result<Self, rustls::Error> {
        let mut params = config.transport.params();
        params.initial_source_connection_id = Some(scid);
        let mut encoded = Vec::new();
        let mut rng = rng;
        params.encode(&mut encoded, rng.next_u64());
        let tls = quic::ClientConnection::new(tls, quic::Version::V1, server_name, encoded)?;
        let mut conn = Self::new(
            config,
            Side::Client,
            tls.into(),
            now,
            remote,
            dcid,
            scid,
            dcid,
            rng,
        );
        conn.address_validated = true;
        conn.initial_token = token;
        conn.drive_tls(now)?;
        if let Some(keys) = conn.tls.zero_rtt_keys() {
            // RFC 9000 §7.4.1: 0-RTT runs on the stream limits remembered from the ticket.
            let remembered = conn
                .tls
                .quic_transport_parameters()
                .and_then(|b| TransportParameters::decode(b, Side::Server).ok());
            if let Some(p) = remembered {
                conn.streams.set_peer_params(&p);
                conn.zero_rtt = Some(keys);
                conn.zero_rtt_attempted = true;
            }
        }
        Ok(conn)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_server(
        config: Arc<EndpointConfig>,
        tls: Arc<rustls::ServerConfig>,
        now: Instant,
        remote: SocketAddr,
        initial_dcid: ConnectionId,
        original_dcid: ConnectionId,
        retry_scid: Option<ConnectionId>,
        validated: bool,
        client_scid: ConnectionId,
        local_cid: ConnectionId,
        new_token: Vec<u8>,
        early: Vec<Vec<u8>>,
        mut rng: Box<dyn Random>,
    ) -> Result<Self, rustls::Error> {
        let mut params = config.transport.params();
        params.original_destination_connection_id = Some(original_dcid);
        params.initial_source_connection_id = Some(local_cid);
        params.retry_source_connection_id = retry_scid;
        params.stateless_reset_token =
            (!local_cid.is_empty()).then(|| config.reset_token(&local_cid));
        let offered = config.preferred_ipv4.is_some() || config.preferred_ipv6.is_some();
        let preferred_cid = if offered && !local_cid.is_empty() {
            let mut bytes = [0u8; 20];
            let bytes = bytes.get_mut(..local_cid.len()).unwrap_or_default();
            rng.fill(bytes);
            ConnectionId::new(bytes)
        } else {
            None
        };
        params.preferred_address = preferred_cid.map(|cid| PreferredAddress {
            ipv4: config.preferred_ipv4,
            ipv6: config.preferred_ipv6,
            cid,
            reset_token: config.reset_token(&cid),
        });
        let mut encoded = Vec::new();
        params.encode(&mut encoded, rng.next_u64());
        let tls = quic::ServerConnection::new(tls, quic::Version::V1, encoded)?;
        let mut conn = Self::new(
            config,
            Side::Server,
            tls.into(),
            now,
            remote,
            client_scid,
            local_cid,
            initial_dcid,
            rng,
        );
        conn.original_dcid = original_dcid;
        conn.retry_scid = retry_scid;
        conn.peer_initial_scid = Some(client_scid);
        if let Some(cid) = preferred_cid {
            // RFC 9000 §5.1.1: the CID in preferred_address has sequence number 1.
            conn.local_cids.issued.insert(1, cid);
            conn.local_cids.next_seq = 2;
            conn.endpoint_events.push_back(EndpointEvent::NewCid(cid));
        }
        // A Retry or NEW_TOKEN token proves the client owns its address (RFC 9000 §8.1).
        conn.address_validated = validated;
        conn.new_token = new_token;
        // Known limit: 0-RTT the endpoint held before the Initial has no ECN codepoint, so the client may turn ECN off; upgrade by keeping it in Endpoint::early.
        conn.stats.datagrams_received += early.len() as u64;
        conn.stats.bytes_received += early.iter().map(|d| d.len() as u64).sum::<u64>();
        conn.early = early.into_iter().map(|d| (d, false, None)).collect();
        Ok(conn)
    }

    #[allow(clippy::too_many_arguments)]
    fn new(
        config: Arc<EndpointConfig>,
        side: Side,
        tls: quic::Connection,
        now: Instant,
        remote: SocketAddr,
        remote_cid: ConnectionId,
        local_cid: ConnectionId,
        initial_dcid: ConnectionId,
        rng: Box<dyn Random>,
    ) -> Self {
        let mut spaces = Spaces([PacketSpace::new(), PacketSpace::new(), PacketSpace::new()]);
        spaces[SpaceId::Initial].keys = Some(initial_keys(&initial_dcid, side));
        let idle = config.transport.max_idle_timeout;
        let streams = Streams::new(side, &config.transport);
        let cc = config
            .transport
            .congestion_controller
            .build(BASE_MTU as u64);
        let mut remote_by_seq = BTreeMap::new();
        remote_by_seq.insert(0, (remote_cid, None));
        #[cfg(feature = "qlog")]
        let qlog = config.qlog.as_ref().and_then(|f| {
            let server = side == Side::Server;
            let out = f(server, initial_dcid.as_slice())?;
            Some(crate::qlog::Qlog::new(
                out,
                server,
                initial_dcid.as_slice(),
                now,
            ))
        });
        Self {
            side,
            state: State::Handshake,
            tls,
            rng,
            config,
            remote,
            spaces,
            one_rtt: None,
            zero_rtt: None,
            zero_rtt_attempted: false,
            zero_rtt_checked: false,
            early: Vec::new(),
            early_one_rtt: Vec::new(),
            tls_write_space: SpaceId::Initial,
            local_cids: LocalCids {
                issued: BTreeMap::from([(0, local_cid)]),
                next_seq: 1,
            },
            remote_cids: RemoteCids {
                by_seq: remote_by_seq,
                active_seq: 0,
                retire_prior_to: 0,
                used: 0,
            },
            original_dcid: initial_dcid,
            retry_scid: None,
            initial_token: Vec::new(),
            new_token: Vec::new(),
            new_tokens_seen: 0,
            close_sent_at: None,
            peer_initial_scid: None,
            peer_params: None,
            streams,
            rtt: RttEstimator::default(),
            first_rtt_sample: None,
            cc,
            app_limited: false,
            rate: DeliveryRate::default(),
            pacer: Pacer::default(),
            pace_wake: None,
            mtud: Mtud::new(),
            ecn: EcnState::new(),
            path_gen: 0,
            paths_made: 0,
            paths: Vec::new(),
            fallback: None,
            reflexive_events: 0,
            local_candidates: Candidates {
                round: 0,
                addrs: Vec::new(),
            },
            peer_candidates: Candidates {
                round: 0,
                addrs: Vec::new(),
            },
            candidates_event: false,
            rx_dcid: ConnectionId::default(),
            datagrams_in: DatagramQueue::default(),
            datagrams_out: DatagramQueue::default(),
            challenge: None,
            pto_count: 0,
            loss_timer: None,
            address_validated: false,
            peer_validated_address: false,
            bytes_received: 0,
            bytes_sent: 0,
            stats: ConnectionStats::default(),
            idle_deadline: (!idle.is_zero()).then(|| now + idle),
            eliciting_sent_since_rx: false,
            handshake_complete: false,
            handshake_confirmed: false,
            close: None,
            close_pending: false,
            integrity_failures: 0,
            skipped_pn: None,
            frame_pool: Vec::new(),
            acked_scratch: Vec::new(),
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            #[cfg(feature = "qlog")]
            qlog,
            #[cfg(feature = "tracing")]
            span: tracing::debug_span!("conn", side = ?side, dcid = ?initial_dcid),
        }
    }

    /// Whether this end is the client or the server.
    pub fn side(&self) -> Side {
        self.side
    }

    /// Peer address the connection sends to now.
    pub fn remote_address(&self) -> SocketAddr {
        self.remote
    }

    /// True until TLS finishes.
    pub fn is_handshaking(&self) -> bool {
        !self.handshake_complete
    }

    /// True from the moment closing or draining starts.
    pub fn is_closed(&self) -> bool {
        matches!(
            self.state,
            State::Closing { .. } | State::Draining { .. } | State::Drained
        )
    }

    /// True once the draining period is over and the state can be dropped.
    pub fn is_drained(&self) -> bool {
        self.state == State::Drained
    }

    /// Smoothed RTT of the active path; 333 ms until the first sample.
    pub fn rtt(&self) -> Duration {
        self.rtt.smoothed()
    }

    /// Counters and path state, as of now.
    pub fn stats(&self) -> ConnectionStats {
        ConnectionStats {
            rtt: self.rtt.smoothed(),
            min_rtt: self.rtt.min(),
            congestion_window: self.cc.window(),
            bytes_in_flight: self.cc.bytes_in_flight(),
            max_datagram_size: self.mtud.current,
            ..self.stats
        }
    }

    /// Size of full datagrams on this path, as DPLPMTUD found it. MTU probes
    /// are larger but always travel alone.
    pub fn max_datagram_size(&self) -> usize {
        self.mtud.current
    }

    /// Client: 0-RTT keys from a resumed session are in place, so streams opened
    /// and written before the handshake completes travel as 0-RTT.
    pub fn zero_rtt_available(&self) -> bool {
        self.side == Side::Client && self.zero_rtt.is_some()
    }

    /// Client: whether the server took the 0-RTT data. Known once the
    /// handshake completes; a refusal also raises [`Event::ZeroRttRejected`].
    pub fn zero_rtt_accepted(&self) -> bool {
        self.zero_rtt_attempted && self.early_data_accepted()
    }

    /// The protocol ALPN settled on, once TLS has negotiated one.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.tls.alpn_protocol()
    }

    /// Certificates the peer presented, once TLS has them.
    pub fn peer_certificates(&self) -> Option<&[rustls::pki_types::CertificateDer<'static>]> {
        self.tls.peer_certificates()
    }

    /// ECN validation state of the path (RFC 9000 §13.4.2).
    pub fn ecn_state(&self) -> EcnState {
        self.ecn
    }

    /// ECN marks counted on received 0-RTT and 1-RTT packets.
    pub fn ecn_received(&self) -> EcnCounts {
        self.spaces[SpaceId::Data].ecn_received
    }

    /// Current key phase bit of outgoing 1-RTT packets.
    pub fn key_phase(&self) -> bool {
        self.one_rtt.as_ref().is_some_and(|k| k.phase)
    }

    /// Next event for the application, or `None` when the queue is empty.
    pub fn poll_event(&mut self) -> Option<Event> {
        let e = self.events.pop_front();
        match &e {
            Some(Event::PeerReflexive(_)) => {
                self.reflexive_events = self.reflexive_events.saturating_sub(1);
            }
            Some(Event::Candidates) => self.candidates_event = false,
            _ => {}
        }
        if let Some(Event::ConnectionLost(_e)) = &e {
            #[cfg(feature = "tracing")]
            tracing::debug!(parent: &self.span, error = %_e, "connection lost");
            qlog!(self, q => q.closed(_e));
        }
        e.or_else(|| self.streams.poll_event().map(Event::Stream))
    }

    /// Opens, reads and writes streams. Peer limits apply once the handshake
    /// has delivered the peer's transport parameters.
    pub fn streams(&mut self) -> &mut Streams {
        &mut self.streams
    }

    /// Next routing change, for [`crate::endpoint::Endpoint::handle_event`].
    pub fn poll_endpoint_event(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front()
    }

    /// Moves a client to the new local address its socket is now bound to (RFC 9000 §9.2).
    ///
    /// The next packets use a peer connection ID not yet seen on the old path, and congestion
    /// control, RTT, path MTU and ECN start afresh. A PING and a PATH_CHALLENGE go out at once,
    /// so the server follows and the new path is validated (§9.2).
    pub fn migrate(&mut self, now: Instant) -> Result<(), MigrateError> {
        self.can_migrate()?;
        if self
            .peer_params
            .as_ref()
            .is_some_and(|p| p.disable_active_migration)
        {
            return Err(MigrateError::Disabled);
        }
        let old = self.move_to(now, self.remote);
        self.drop_path(old);
        Ok(())
    }

    /// The server's preferred address (RFC 9000 §9.6), in the current family if it offered that one.
    /// `None` until the handshake is confirmed and two peer CIDs are unused, one for the address
    /// and one for the way back, and after the move.
    pub fn preferred_address(&self) -> Option<SocketAddr> {
        let unused = (self.remote_cids.by_seq).range(self.remote_cids.used.saturating_add(1)..);
        if self.side == Side::Server
            || !self.handshake_confirmed
            || self.is_closed()
            || unused.count() < 2
        {
            return None;
        }
        let offer = self.peer_params.as_ref()?.preferred_address.as_ref()?;
        let (v4, v6) = (offer.ipv4.map(Into::into), offer.ipv6.map(Into::into));
        if self.remote.is_ipv4() {
            v4.or(v6)
        } else {
            v6.or(v4)
        }
    }

    /// Moves a client to [`Connection::preferred_address`] from the new local address its socket is
    /// bound to. `disable_active_migration` does not forbid this (RFC 9000 §18.2).
    ///
    /// Only probes go out until the address answers (§9.6.2); if it never does, the connection
    /// returns to the original one on another unused peer CID (§9.6.1).
    // Known limit: the old path carries nothing during validation, since an endpoint has one socket; upgrade with a socket per path.
    pub fn migrate_preferred(&mut self, now: Instant) -> Result<(), MigrateError> {
        self.can_migrate()?;
        let to = self
            .preferred_address()
            .ok_or(MigrateError::NoPreferredAddress)?;
        let mut old = self.move_to(now, to);
        // The original address is the path to return to, on a CID the new local address has not used.
        let seq = old.cid.take();
        old.saved = true;
        self.insert_path(old);
        if let Some(seq) = seq {
            self.retire_peer_cid(seq);
        }
        self.address_validated = false;
        if let Some(p) = self.peer_params.as_mut() {
            p.preferred_address = None;
        }
        Ok(())
    }

    /// Refusals shared by [`Self::migrate`] and [`Self::migrate_preferred`].
    fn can_migrate(&self) -> Result<(), MigrateError> {
        if self.side == Side::Server {
            return Err(MigrateError::NotClient);
        }
        if !self.handshake_confirmed {
            return Err(MigrateError::NotConfirmed);
        }
        if self.is_closed() {
            return Err(MigrateError::Closed);
        }
        // The server must answer the new address with a CID of ours it has not used (§9.5).
        let in_use = self
            .local_cids
            .issued
            .iter()
            .find(|(_, c)| **c == self.rx_dcid)
            .map(|(s, _)| *s);
        let server_has_spare = self
            .local_cids
            .issued
            .keys()
            .any(|&s| in_use.is_none_or(|u| s > u));
        if !server_has_spare || !self.remote_cids.has_spare() {
            return Err(MigrateError::NoConnectionId);
        }
        Ok(())
    }

    /// Moves to `remote` from a new local address, on a fresh path and peer CID; returns the path
    /// it left. Paths validated from the old local address lose their CIDs and need a new probe.
    fn move_to(&mut self, now: Instant, remote: SocketAddr) -> Path {
        let old_pto = self.pto();
        let state = self.fresh_path_state();
        self.forget_path_cids();
        let old = self.swap_path(Path::new(remote, None, Some(state)));
        self.ping();
        self.start_challenge(now, old_pto);
        old
    }

    /// Queues an unreliable datagram (RFC 9221). It goes out in 1-RTT under congestion control,
    /// is never resent, and is dropped when the queue overflows or the path MTU shrinks below it.
    pub fn send_datagram(&mut self, data: Vec<u8>) -> Result<(), SendDatagramError> {
        if self.is_closed() {
            return Err(SendDatagramError::Closed);
        }
        let Some(room) = self.max_datagram_payload() else {
            return Err(SendDatagramError::Unsupported);
        };
        if data.len() > room {
            return Err(SendDatagramError::TooLarge);
        }
        self.datagrams_out.push(data);
        Ok(())
    }

    /// The oldest datagram received and not yet read.
    pub fn recv_datagram(&mut self) -> Option<Vec<u8>> {
        self.datagrams_in.pop()
    }

    /// Largest datagram [`Connection::send_datagram`] takes now: the peer's limit or one 1-RTT
    /// packet at the current path MTU, whichever is smaller. `None` until the peer allows DATAGRAM.
    pub fn max_datagram_payload(&self) -> Option<usize> {
        let peer = self
            .peer_params
            .as_ref()
            .and_then(|p| p.max_datagram_frame_size)
            .filter(|&m| m > 0)?;
        // Short header with the longest packet number, then the AEAD tag.
        let overhead = 1 + self.remote_cids.active().len() + 4 + TAG_LEN;
        let frame = peer.min(self.mtud.current.saturating_sub(overhead) as u64);
        Some((frame.saturating_sub(1 + crate::coding::varint_size(frame) as u64)) as usize)
    }

    /// Sends our direct addresses to the peer in a CANDIDATES frame (SPEC §12.7); only the first
    /// [`MAX_CANDIDATES`] are kept. `round` must grow with each call, since the peer ignores a round
    /// not above the last one it processed; a round of 0 or one not above the last is refused with
    /// [`PathError::InvalidRound`]. After a loss only the newest round is sent again.
    pub fn set_local_candidates(
        &mut self,
        round: u64,
        addrs: &[SocketAddr],
    ) -> Result<(), PathError> {
        if self.is_closed() {
            return Err(PathError::Closed);
        }
        if !self.handshake_confirmed {
            return Err(PathError::NotConfirmed);
        }
        if !self.p2p() {
            return Err(PathError::NotNegotiated);
        }
        if round <= self.local_candidates.round {
            return Err(PathError::InvalidRound);
        }
        self.local_candidates.round = round;
        self.local_candidates.addrs.clear();
        (self.local_candidates.addrs).extend(addrs.iter().take(MAX_CANDIDATES));
        self.spaces[SpaceId::Data].pending.candidates = true;
        Ok(())
    }

    /// The newest candidate list the peer sent, at most [`MAX_CANDIDATES`] addresses and not yet
    /// filtered (SPEC §12.7). [`Event::Candidates`] reports a change.
    pub fn peer_candidates(&self) -> &[SocketAddr] {
        &self.peer_candidates.addrs
    }

    /// Sends an ack-eliciting PING in 1-RTT.
    pub fn ping(&mut self) {
        self.spaces[SpaceId::Data].pending.ping = true;
    }

    /// Starts a key update now, if the rules in RFC 9001 §6.1 allow it.
    pub fn force_key_update(&mut self, _now: Instant) -> bool {
        self.try_key_update(true)
    }

    /// Closes with an application error code. The peer sees it in CONNECTION_CLOSE.
    pub fn close(&mut self, now: Instant, code: u64, reason: &[u8]) {
        enter_span!(self);
        if self.is_closed() {
            return;
        }
        let reason = reason
            .get(..reason.len().min(256))
            .unwrap_or_default()
            .to_vec();
        self.enter_closing(
            now,
            Close::Application {
                code: code.min(VARINT_MAX),
                reason,
            },
        );
        self.events
            .push_back(Event::ConnectionLost(ConnectionError::LocallyClosed));
    }
}

#[cfg(feature = "qlog")]
fn packet_kind(id: SpaceId, zero_rtt: bool) -> PacketKind {
    match id {
        SpaceId::Initial => PacketKind::Initial,
        SpaceId::Handshake => PacketKind::Handshake,
        SpaceId::Data if zero_rtt => PacketKind::ZeroRtt,
        SpaceId::Data => PacketKind::OneRtt,
    }
}

fn build_ack(space: &mut PacketSpace, now: Instant, exponent: u32) -> Option<AckFrame> {
    let mut ranges = std::mem::take(&mut space.ack_ranges);
    ranges.clear();
    ranges.extend(space.received.iter().rev().map(|r| r.start..=r.end - 1));
    let delay = space
        .largest_received
        .map_or(Duration::ZERO, |(_, t)| now.saturating_duration_since(t));
    let delay = (delay.as_micros() as u64) >> exponent;
    // RFC 9000 §13.4.1: type 0x03 once any count is non-zero; a path without ECN keeps the shorter 0x02.
    let ecn = (space.ecn_received != EcnCounts::default()).then_some(space.ecn_received);
    AckFrame::new(ranges, delay.min(VARINT_MAX), ecn)
}

fn initial_keys(dcid: &ConnectionId, side: Side) -> Keys {
    let s = initial_secrets(dcid.as_slice());
    match side {
        Side::Client => Keys {
            local: s.client.keys(),
            remote: s.server.keys(),
        },
        Side::Server => Keys {
            local: s.server.keys(),
            remote: s.client.keys(),
        },
    }
}

/// The parts of a packet header the connection needs after decoding.
#[derive(Debug, Clone, Copy)]
enum PacketHeader {
    Long {
        kind: PacketKind,
        dcid: ConnectionId,
        scid: ConnectionId,
    },
    Short {
        dcid: ConnectionId,
    },
}

impl PacketHeader {
    fn from(h: &Header<'_>) -> Option<Self> {
        match h {
            Header::Long {
                kind, dcid, scid, ..
            } => Some(Self::Long {
                kind: *kind,
                dcid: *dcid,
                scid: *scid,
            }),
            Header::Short { dcid } => Some(Self::Short { dcid: *dcid }),
            _ => None,
        }
    }

    fn dcid(&self) -> ConnectionId {
        match self {
            Self::Long { dcid, .. } | Self::Short { dcid } => *dcid,
        }
    }
}

mod handshake;
mod loss;
mod paths;
mod recv;
mod send;

#[cfg(test)]
#[path = "conn_tests.rs"]
mod tests;
