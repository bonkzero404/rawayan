//! Datagram routing for many connections on one socket (RFC 9000 §5.2):
//! connection lookup by CID, new server connections, Retry, Version
//! Negotiation and stateless reset.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use hmac::{Hmac, Mac};
use rustls::pki_types::ServerName;
use sha2::Sha256;

use crate::cid::ConnectionId;
use crate::coding::put_varint_prefixed;
use crate::conn::{Connection, EndpointEvent, MAX_EARLY_PACKETS, TransportConfig, ct_eq};
use crate::crypto::{TAG_LEN, initial_secrets, protect, retry_tag};
use crate::error::TransportErrorCode;
use crate::frame::Frame;
use crate::packet::{Header, VERSION_1, decode_partial};
use crate::random::Random;

/// Client Initial datagrams below this size are dropped (RFC 9000 §14.1).
pub const MIN_INITIAL_SIZE: usize = 1200;
const MIN_RESET_SIZE: usize = 21;
const RETRY_TOKEN_LIFETIME: Duration = Duration::from_secs(10);
const NEW_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 3600);
/// Seconds per token key epoch. A key seals for one epoch and opens for two.
const TOKEN_KEY_EPOCH: u64 = 3 * 24 * 3600;
// The previous epoch's key must still open every unexpired token.
const _: () = assert!(TOKEN_KEY_EPOCH >= NEW_TOKEN_LIFETIME.as_secs());
const TOKEN_NONCE_LEN: usize = 24;
/// Seconds a token's issue time may be ahead of this endpoint's clock.
const TOKEN_CLOCK_SKEW: u64 = 5;
/// 0-RTT datagrams held for Initials that have not arrived yet, endpoint-wide.
pub(crate) const EARLY_DATAGRAMS: usize = 16;
/// NEW_TOKEN tokens [`MemoryUsedTokens`] remembers. Pushing one out takes
/// this many fresh tokens, each of which costs the attacker a full handshake.
const USED_TOKENS: usize = 16_384;

/// Remembers which NEW_TOKEN tokens were already used (RFC 9000 §8.1.4).
/// The default, [`MemoryUsedTokens`], forgets them when the process exits;
/// back this with storage that survives restarts and is shared by every
/// endpoint using the same `reset_key` to refuse every reuse.
pub trait UsedTokens: Send {
    /// Records the token identified by `tag` at token-clock second `now`.
    /// Returns `false` if it was recorded before. Records older than a day
    /// (plus a few seconds of clock skew) may be dropped: those tokens have
    /// expired anyway.
    fn first_use(&mut self, tag: [u8; 16], now: u64) -> bool;
}

/// In-memory [`UsedTokens`] keeping the last 16 384 tokens.
#[derive(Default)]
pub struct MemoryUsedTokens {
    seen: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

impl UsedTokens for MemoryUsedTokens {
    fn first_use(&mut self, tag: [u8; 16], _now: u64) -> bool {
        if !self.seen.insert(tag) {
            return false;
        }
        self.order.push_back(tag);
        if self.order.len() > USED_TOKENS {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }
}

/// What an address validation token proves (RFC 9000 §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    /// From a Retry: the client's original DCID.
    Retry(ConnectionId),
    /// From NEW_TOKEN, for a later connection from the same IP address.
    NewToken,
    /// One of our Retry tokens, but expired or from another port.
    StaleRetry,
}

/// Settings shared by the endpoint and its connections.
#[derive(Clone)]
pub struct EndpointConfig {
    /// Length of connection IDs this endpoint issues: 0, or 8 to 20.
    pub local_cid_len: usize,
    /// Root key for stateless reset tokens and address validation tokens.
    /// Keep it stable across restarts so peers of a crashed process get a
    /// reset instead of a timeout. Retry and NEW_TOKEN tokens are accepted
    /// across restarts, and by other endpoints with the same key, only after
    /// [`Endpoint::set_unix_time`]; see there.
    pub reset_key: [u8; 32],
    /// Transport settings for every connection on this endpoint.
    pub transport: Arc<TransportConfig>,
    /// Server only: demand a Retry round trip before creating state.
    pub require_retry: bool,
    /// Server only: once this many handshakes are in progress, new clients
    /// without a valid token get a Retry first (SPEC §11).
    pub retry_after_handshakes: usize,
    /// Connections held at once. Past this, [`Endpoint::connect`] fails and new clients are turned away.
    pub max_connections: usize,
    /// Stateless resets and Version Negotiation packets per second, together;
    /// both reflect off spoofed source addresses.
    pub max_resets_per_second: u32,
    /// Server only: addresses for `preferred_address` (RFC 9000 §9.6), not sent with zero-length CIDs.
    /// The endpoint binds nothing for them, so the network must map them to and from its socket.
    pub preferred_ipv4: Option<SocketAddrV4>,
    /// The IPv6 address for `preferred_address`, under the same rules as `preferred_ipv4`.
    pub preferred_ipv6: Option<SocketAddrV6>,
    /// Where each new connection writes its qlog trace; `None` for no traces.
    #[cfg(feature = "qlog")]
    pub qlog: Option<crate::qlog::QlogFactory>,
}

impl EndpointConfig {
    /// Default settings around `reset_key`, which must be random and secret.
    pub fn new(reset_key: [u8; 32]) -> Self {
        Self {
            local_cid_len: 8,
            reset_key,
            transport: Arc::new(TransportConfig::default()),
            require_retry: false,
            retry_after_handshakes: 256,
            max_connections: 10_000,
            max_resets_per_second: 100,
            preferred_ipv4: None,
            preferred_ipv6: None,
            #[cfg(feature = "qlog")]
            qlog: None,
        }
    }

    pub(crate) fn reset_token(&self, cid: &ConnectionId) -> [u8; 16] {
        reset_token(&self.reset_key, cid)
    }

    /// Token key for one key epoch. The HMAC input starts with a label longer
    /// than any connection ID, so no reset token (HMAC over a CID) can reveal
    /// it. `run` ties the key to one process whose token times are uptime.
    fn token_key(&self, epoch: u64, run: Option<&[u8; 16]>) -> XChaCha20Poly1305 {
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&self.reset_key)
            .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
        mac.update(TOKEN_KEY_LABEL);
        mac.update(&epoch.to_be_bytes());
        if let Some(run) = run {
            mac.update(run);
        }
        XChaCha20Poly1305::new(&mac.finalize().into_bytes())
    }
}

const TOKEN_KEY_LABEL: &[u8] = b"rawayan address validation token key";
const _: () = assert!(TOKEN_KEY_LABEL.len() > crate::cid::MAX_CID_LEN);

fn reset_token_slot(key: &[u8; 32], token: &[u8; 16]) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(token);
    let mut out = [0u8; 16];
    out.copy_from_slice(mac.finalize().into_bytes().get(..16).unwrap_or(&[0; 16]));
    out
}

/// HMAC-SHA256(key, cid) truncated to 16 bytes (SPEC §7).
fn reset_token(key: &[u8; 32], cid: &ConnectionId) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(cid.as_slice());
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(full.get(..16).unwrap_or(&[0; 16]));
    out
}

/// Names one connection inside an [`Endpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConnectionHandle(pub u64);

/// What to do with a datagram passed to [`Endpoint::handle`].
pub enum DatagramEvent {
    /// Pass the datagram to this existing connection.
    Known(ConnectionHandle),
    /// A new server connection; pass the same datagram to it.
    New(ConnectionHandle, Box<Connection>),
    /// Send these bytes back to the sender.
    Respond(Vec<u8>),
}

/// Why [`Endpoint::connect`] failed.
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectError {
    /// `server_name` is not a valid DNS name or IP address.
    InvalidServerName,
    /// rustls refused the client config.
    Tls(rustls::Error),
    /// [`EndpointConfig::max_connections`] are open.
    TooManyConnections,
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidServerName => f.write_str("invalid server name"),
            Self::Tls(e) => write!(f, "TLS setup failed: {e}"),
            Self::TooManyConnections => f.write_str("connection limit reached"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// Routes datagrams to connections by connection ID, and answers those no connection
/// owns with Version Negotiation, Retry or a stateless reset. Sans-IO, like
/// [`Connection`].
pub struct Endpoint {
    config: Arc<EndpointConfig>,
    server: Option<Arc<rustls::ServerConfig>>,
    rng: Box<dyn Random>,
    /// Per-run salt for token keys, dropped by `set_unix_time`.
    token_salt: Option<[u8; 16]>,
    epoch: Instant,
    epoch_unix: u64,
    routes: HashMap<ConnectionId, ConnectionHandle>,
    cids_by_handle: HashMap<ConnectionHandle, Vec<ConnectionId>>,
    remotes: HashMap<ConnectionHandle, SocketAddr>,
    /// Peer reset tokens, keyed by a secret hash of the token so the map
    /// lookup leaks no timing about token bytes; the match is then checked
    /// in constant time.
    reset_tokens: HashMap<[u8; 16], ([u8; 16], ConnectionHandle)>,
    /// The `reset_tokens` slots each connection added, so a close removes
    /// its own without scanning everyone's.
    slots_by_handle: HashMap<ConnectionHandle, Vec<[u8; 16]>>,
    /// Server connections whose handshake has not completed.
    handshaking: HashSet<ConnectionHandle>,
    lookup_key: [u8; 32],
    next_handle: u64,
    reset_window: (Instant, u32),
    /// 0-RTT datagrams that beat their Initial, oldest first. The cap is
    /// endpoint-wide, so a flood costs at most `EARLY_DATAGRAMS` copies.
    pub(crate) early: VecDeque<(ConnectionId, SocketAddr, Vec<u8>)>,
    used_tokens: Box<dyn UsedTokens>,
    /// Token ciphers by key epoch, so a token costs one AEAD call rather than
    /// a key derivation as well. At most three epochs are live.
    token_keys: Vec<(u64, XChaCha20Poly1305)>,
}

impl Endpoint {
    /// `server` is the TLS config for incoming connections; `None` accepts none
    /// until [`Endpoint::set_server_config`].
    /// `rng` supplies connection IDs, tokens and each connection's own generator.
    pub fn new(
        config: Arc<EndpointConfig>,
        server: Option<Arc<rustls::ServerConfig>>,
        mut rng: Box<dyn Random>,
        now: Instant,
    ) -> Self {
        let mut lookup_key = [0u8; 32];
        rng.fill(&mut lookup_key);
        let mut run = [0u8; 16];
        rng.fill(&mut run);
        Self {
            lookup_key,
            token_salt: Some(run),
            config,
            server,
            rng,
            epoch: now,
            epoch_unix: 0,
            routes: HashMap::new(),
            cids_by_handle: HashMap::new(),
            remotes: HashMap::new(),
            reset_tokens: HashMap::new(),
            slots_by_handle: HashMap::new(),
            handshaking: HashSet::new(),
            next_handle: 0,
            reset_window: (now, 0),
            early: VecDeque::new(),
            used_tokens: Box::new(MemoryUsedTokens::default()),
            token_keys: Vec::new(),
        }
    }

    /// Sets the TLS config for incoming connections, replacing the one given to
    /// [`Endpoint::new`]. The next Initial that opens a connection uses it;
    /// connections already open keep the config they started with.
    pub fn set_server_config(&mut self, server: Arc<rustls::ServerConfig>) {
        self.server = Some(server);
    }

    /// Replaces the in-memory record of used NEW_TOKEN tokens.
    pub fn set_used_tokens(&mut self, store: Box<dyn UsedTokens>) {
        self.used_tokens = store;
    }

    /// Anchors token timestamps to the wall clock, so Retry and NEW_TOKEN
    /// tokens are accepted after a restart and by every endpoint that shares
    /// `reset_key` and calls this (several processes on one port, say).
    /// Without it, token times are uptime and each endpoint salts its token
    /// key per run: only the issuing endpoint accepts its tokens.
    /// Call it once at startup: tokens issued before the call stop being
    /// valid. The core never reads a clock itself; pass `SystemTime` seconds
    /// that match `now`, from clocks kept in sync across endpoints.
    /// The default record of used tokens is in memory; see
    /// [`Endpoint::set_used_tokens`] to make reuse impossible across restarts.
    pub fn set_unix_time(&mut self, now: Instant, unix_secs: u64) {
        self.epoch = now;
        self.epoch_unix = unix_secs;
        self.token_salt = None;
        self.token_keys.clear();
    }

    /// Connections held now, handshakes included.
    pub fn connection_count(&self) -> usize {
        self.cids_by_handle.len()
    }

    /// Server connections still in their handshake.
    pub fn handshake_count(&self) -> usize {
        self.handshaking.len()
    }

    fn random_cid(&mut self, len: usize) -> ConnectionId {
        loop {
            let mut b = [0u8; 20];
            let b = b.get_mut(..len).unwrap_or_default();
            self.rng.fill(b);
            let cid = ConnectionId::new(b).unwrap_or_default();
            if !self.routes.contains_key(&cid) || len == 0 {
                return cid;
            }
        }
    }

    fn register(&mut self, handle: ConnectionHandle, cid: ConnectionId) {
        if !cid.is_empty() {
            self.routes.insert(cid, handle);
        }
        self.cids_by_handle.entry(handle).or_default().push(cid);
    }

    /// Starts a client connection. Send its first datagram with `poll_transmit`.
    pub fn connect(
        &mut self,
        now: Instant,
        tls: Arc<rustls::ClientConfig>,
        remote: SocketAddr,
        server_name: &str,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        self.connect_with_token(now, tls, remote, server_name, Vec::new())
    }

    /// Like [`Endpoint::connect`], with a token from an earlier
    /// [`crate::conn::Event::NewToken`] by the same server, which spares the
    /// Retry round trip.
    pub fn connect_with_token(
        &mut self,
        now: Instant,
        tls: Arc<rustls::ClientConfig>,
        remote: SocketAddr,
        server_name: &str,
        token: Vec<u8>,
    ) -> Result<(ConnectionHandle, Connection), ConnectError> {
        if self.connection_count() >= self.config.max_connections {
            return Err(ConnectError::TooManyConnections);
        }
        let name = ServerName::try_from(server_name.to_owned())
            .map_err(|_| ConnectError::InvalidServerName)?;
        // RFC 9000 §7.2: the first Destination CID is at least 8 random bytes.
        let dcid = self.random_cid(8);
        let scid = self.random_cid(self.config.local_cid_len);
        let mut seed = [0u8; 32];
        self.rng.fill(&mut seed);
        let conn = Connection::new_client(
            self.config.clone(),
            tls,
            name,
            now,
            remote,
            dcid,
            scid,
            token,
            Box::new(crate::random::ChaChaRandom::new(seed)),
        )
        .map_err(ConnectError::Tls)?;
        let handle = ConnectionHandle(self.next_handle);
        self.next_handle += 1;
        self.register(handle, scid);
        self.remotes.insert(handle, remote);
        Ok((handle, conn))
    }

    /// Routes one incoming datagram.
    pub fn handle(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        data: &[u8],
    ) -> Option<DatagramEvent> {
        let (pkt, _) = match decode_partial(data, self.config.local_cid_len) {
            Ok(p) => p,
            Err(_) => {
                return self
                    .route_reset(remote, data)
                    .or_else(|| self.maybe_reset(now, data));
            }
        };
        let dcid = match &pkt.header {
            Header::Long { dcid, .. } | Header::Short { dcid } | Header::Retry { dcid, .. } => {
                *dcid
            }
            Header::VersionNegotiation { dcid, .. } => ConnectionId::new(dcid)?,
            Header::UnsupportedVersion { dcid, scid, .. } => {
                if self.server.is_none()
                    || data.len() < MIN_INITIAL_SIZE
                    || !self.reply_allowed(now)
                {
                    return None;
                }
                return Some(DatagramEvent::Respond(version_negotiation(
                    scid,
                    dcid,
                    self.rng.next_u64() as u8,
                )));
            }
        };
        if let Some(&h) = self.routes.get(&dcid) {
            return Some(DatagramEvent::Known(h));
        }
        if self.config.local_cid_len == 0 {
            // Known limit: zero-length local CIDs route only one connection, by address; upgrade with a 4-tuple map.
            if let Some((&h, _)) = self.cids_by_handle.iter().next() {
                return Some(DatagramEvent::Known(h));
            }
        }
        match pkt.header {
            Header::Long {
                kind: crate::frame::PacketKind::Initial,
                scid,
                token,
                ..
            } => self.accept(now, remote, data, dcid, scid, token),
            Header::Long {
                kind: crate::frame::PacketKind::ZeroRtt,
                ..
            } => {
                let max = self.config.transport.max_udp_payload_size as usize;
                if self.server.is_some() && data.len() <= max {
                    if self.early.len() >= EARLY_DATAGRAMS {
                        self.early.pop_front();
                    }
                    self.early.push_back((dcid, remote, data.to_vec()));
                }
                None
            }
            Header::Short { .. } => self
                .route_reset(remote, data)
                .or_else(|| self.maybe_reset(now, data)),
            _ => None,
        }
    }

    /// A short packet with an unknown CID may be a stateless reset for one of ours.
    fn route_reset(&self, remote: SocketAddr, data: &[u8]) -> Option<DatagramEvent> {
        let tail: [u8; 16] = data.get(data.len().checked_sub(16)?..)?.try_into().ok()?;
        let (token, handle) = self.reset_tokens.get(&self.token_slot(&tail))?;
        (ct_eq(token, &tail) && self.remotes.get(handle) == Some(&remote))
            .then_some(DatagramEvent::Known(*handle))
    }

    fn accept(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        data: &[u8],
        dcid: ConnectionId,
        scid: ConnectionId,
        token: &[u8],
    ) -> Option<DatagramEvent> {
        let tls = self.server.clone()?;
        if data.len() < MIN_INITIAL_SIZE
            || dcid.len() < 8
            || self.connection_count() >= self.config.max_connections
        {
            return None;
        }
        let token = (!token.is_empty())
            .then(|| self.open_token(now, remote, token))
            .flatten()
            .filter(|t| *t != TokenKind::NewToken || self.first_use(now, token));
        // RFC 9000 §8.1.3: an invalid token counts as no token.
        let (original_dcid, retry_scid, validated) = match token {
            Some(TokenKind::Retry(odcid)) => (odcid, Some(dcid), true),
            Some(TokenKind::NewToken) => (dcid, None, true),
            // The client ignores a second Retry, so tell it now instead of letting it time out.
            // No rate limit, as for Retry: about 60 bytes for a 1200-byte Initial.
            Some(TokenKind::StaleRetry) => {
                let scid_out = self.random_cid(self.config.local_cid_len.max(8));
                return invalid_token_close(&dcid, &scid, &scid_out).map(DatagramEvent::Respond);
            }
            // No rate limit: a Retry (136 bytes at most) never amplifies its 1200-byte Initial, and a cap would starve real clients in a flood.
            None if self.config.require_retry
                || self.handshaking.len() >= self.config.retry_after_handshakes =>
            {
                return Some(DatagramEvent::Respond(
                    self.retry(now, remote, &dcid, &scid),
                ));
            }
            None => (dcid, None, false),
        };
        let new_token = self.seal_token(now, remote, TokenKind::NewToken);
        let mut early = Vec::new();
        self.early.retain(|(d, r, bytes)| {
            let mine = *d == dcid && *r == remote && early.len() < MAX_EARLY_PACKETS;
            if mine {
                early.push(bytes.clone());
            }
            !mine
        });
        let local = self.random_cid(self.config.local_cid_len);
        let mut seed = [0u8; 32];
        self.rng.fill(&mut seed);
        let conn = Connection::new_server(
            self.config.clone(),
            tls,
            now,
            remote,
            dcid,
            original_dcid,
            retry_scid,
            validated,
            scid,
            local,
            new_token,
            early,
            Box::new(crate::random::ChaChaRandom::new(seed)),
        )
        .ok()?;
        let handle = ConnectionHandle(self.next_handle);
        self.next_handle += 1;
        self.register(handle, local);
        self.remotes.insert(handle, remote);
        self.handshaking.insert(handle);
        // The client keeps using its chosen DCID until it sees our SCID.
        self.register(handle, dcid);
        Some(DatagramEvent::New(handle, Box::new(conn)))
    }

    /// Applies what a connection reported through `poll_endpoint_event`.
    pub fn handle_event(&mut self, handle: ConnectionHandle, event: EndpointEvent) {
        match event {
            EndpointEvent::NewCid(cid) => self.register(handle, cid),
            EndpointEvent::RetireCid(cid) => {
                if self.routes.get(&cid) == Some(&handle) {
                    self.routes.remove(&cid);
                }
                if let Some(cids) = self.cids_by_handle.get_mut(&handle) {
                    cids.retain(|c| *c != cid);
                }
            }
            EndpointEvent::ForgetResetToken(token) => {
                let slot = self.token_slot(&token);
                if self.reset_tokens.get(&slot).is_some_and(|e| e.1 == handle) {
                    self.reset_tokens.remove(&slot);
                }
                if let Some(slots) = self.slots_by_handle.get_mut(&handle) {
                    slots.retain(|s| *s != slot);
                }
            }
            EndpointEvent::PeerResetToken(token) => {
                let slot = self.token_slot(&token);
                self.reset_tokens.insert(slot, (token, handle));
                let slots = self.slots_by_handle.entry(handle).or_default();
                if !slots.contains(&slot) {
                    slots.push(slot);
                }
            }
            EndpointEvent::PeerAddressChanged(addr) => {
                self.remotes.insert(handle, addr);
            }
            EndpointEvent::HandshakeComplete => {
                self.handshaking.remove(&handle);
            }
            EndpointEvent::Drained => {
                self.handshaking.remove(&handle);
                for cid in self.cids_by_handle.remove(&handle).unwrap_or_default() {
                    if self.routes.get(&cid) == Some(&handle) {
                        self.routes.remove(&cid);
                    }
                }
                self.remotes.remove(&handle);
                for slot in self.slots_by_handle.remove(&handle).unwrap_or_default() {
                    if self.reset_tokens.get(&slot).is_some_and(|e| e.1 == handle) {
                        self.reset_tokens.remove(&slot);
                    }
                }
            }
        }
    }

    fn retry(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        odcid: &ConnectionId,
        client_scid: &ConnectionId,
    ) -> Vec<u8> {
        let new_scid = self.random_cid(self.config.local_cid_len.max(8));
        let token = self.seal_token(now, remote, TokenKind::Retry(*odcid));
        let mut p = vec![0xf0];
        p.extend_from_slice(&VERSION_1.to_be_bytes());
        p.push(client_scid.len() as u8);
        p.extend_from_slice(client_scid.as_slice());
        p.push(new_scid.len() as u8);
        p.extend_from_slice(new_scid.as_slice());
        p.extend_from_slice(&token);
        let tag = retry_tag(odcid.as_slice(), &p);
        p.extend_from_slice(&tag);
        p
    }

    fn token_slot(&self, token: &[u8; 16]) -> [u8; 16] {
        reset_token_slot(&self.lookup_key, token)
    }

    /// Records a NEW_TOKEN token as used; `false` if it was used before.
    fn first_use(&mut self, now: Instant, token: &[u8]) -> bool {
        let Some(tag) = token
            .len()
            .checked_sub(TAG_LEN)
            .and_then(|i| token.get(i..))
            .and_then(|t| <[u8; TAG_LEN]>::try_from(t).ok())
        else {
            return false;
        };
        let time = self.token_time(now);
        self.used_tokens.first_use(tag, time)
    }

    fn token_cipher(&mut self, epoch: u64) -> &XChaCha20Poly1305 {
        if !self.token_keys.iter().any(|(e, _)| *e == epoch) {
            if self.token_keys.len() >= 3 {
                // The oldest epoch is the one that can no longer open tokens.
                if let Some(i) = (0..self.token_keys.len())
                    .min_by_key(|&i| self.token_keys.get(i).map_or(u64::MAX, |(e, _)| *e))
                {
                    self.token_keys.swap_remove(i);
                }
            }
            let key = self.config.token_key(epoch, self.token_salt.as_ref());
            self.token_keys.push((epoch, key));
        }
        match self.token_keys.iter().find(|(e, _)| *e == epoch) {
            Some((_, key)) => key,
            None => unreachable!("the key was just inserted"),
        }
    }

    /// Seconds on the clock tokens are stamped with: Unix time after
    /// [`Endpoint::set_unix_time`], otherwise time since the endpoint started.
    fn token_time(&self, now: Instant) -> u64 {
        self.epoch_unix
            .saturating_add(now.saturating_duration_since(self.epoch).as_secs())
    }

    /// Token = kind || key epoch (low byte) || nonce || AEAD(issued seconds ||
    /// Retry only: port || odcid), with the IP address in the AAD. The port sits
    /// inside so a Retry token from another port still opens and is known as
    /// ours. Spoofed Initials mint tokens at will, hence 192-bit nonces.
    fn seal_token(&mut self, now: Instant, remote: SocketAddr, kind: TokenKind) -> Vec<u8> {
        let time = self.token_time(now);
        let epoch = time / TOKEN_KEY_EPOCH;
        let mut nonce = [0u8; TOKEN_NONCE_LEN];
        self.rng.fill(&mut nonce);
        let mut body = time.to_be_bytes().to_vec();
        let kind_byte = match kind {
            TokenKind::Retry(odcid) => {
                body.extend_from_slice(&remote.port().to_be_bytes());
                put_varint_prefixed(&mut body, odcid.as_slice());
                0
            }
            TokenKind::NewToken | TokenKind::StaleRetry => 1,
        };
        let head = [kind_byte, epoch as u8];
        let Ok(tag) = self.token_cipher(epoch).encrypt_inout_detached(
            &nonce.into(),
            &token_aad(head, remote),
            body.as_mut_slice().into(),
        ) else {
            return Vec::new();
        };
        let mut token = head.to_vec();
        token.extend_from_slice(&nonce);
        token.extend_from_slice(&body);
        token.extend_from_slice(tag.as_slice());
        token
    }

    fn open_token(&mut self, now: Instant, remote: SocketAddr, token: &[u8]) -> Option<TokenKind> {
        let (head, rest) = token.split_first_chunk::<2>()?;
        let &[kind, epoch_byte] = head;
        let (nonce, rest) = rest.split_first_chunk::<TOKEN_NONCE_LEN>()?;
        let split = rest.len().checked_sub(TAG_LEN)?;
        let (sealed, tag) = rest.split_at(split);
        let time = self.token_time(now);
        let current = time / TOKEN_KEY_EPOCH;
        // The epoch byte names the previous, current or (within the clock skew) next key; three
        // consecutive epochs differ in their low byte, so opening needs one AEAD attempt at most.
        let next = current.saturating_add(1);
        let next_started =
            next.saturating_mul(TOKEN_KEY_EPOCH) <= time.saturating_add(TOKEN_CLOCK_SKEW);
        let epoch = [current, current.saturating_sub(1)]
            .into_iter()
            .chain(next_started.then_some(next))
            .find(|e| *e as u8 == epoch_byte)?;
        let mut body = sealed.to_vec();
        let tag = chacha20poly1305::Tag::try_from(tag).ok()?;
        self.token_cipher(epoch)
            .decrypt_inout_detached(
                &(*nonce).into(),
                &token_aad(*head, remote),
                body.as_mut_slice().into(),
                &tag,
            )
            .ok()?;
        let mut r = crate::coding::Reader::new(&body);
        let issued = u64::from_be_bytes(r.array().ok()?);
        // Workers sharing a key may run slightly different clocks.
        let age = (issued <= time.saturating_add(TOKEN_CLOCK_SKEW))
            .then(|| Duration::from_secs(time.saturating_sub(issued)));
        if kind != 0 {
            return age
                .filter(|a| *a <= NEW_TOKEN_LIFETIME)
                .map(|_| TokenKind::NewToken);
        }
        let port = u16::from_be_bytes(r.array().ok()?);
        let odcid = ConnectionId::new(r.varint_prefixed().ok()?)?;
        if port != remote.port() || age.is_none_or(|a| a > RETRY_TOKEN_LIFETIME) {
            return Some(TokenKind::StaleRetry);
        }
        Some(TokenKind::Retry(odcid))
    }

    /// Takes one slot of the per-second budget for stateless replies.
    fn reply_allowed(&mut self, now: Instant) -> bool {
        if now.saturating_duration_since(self.reset_window.0) >= Duration::from_secs(1) {
            self.reset_window = (now, 0);
        }
        if self.reset_window.1 >= self.config.max_resets_per_second {
            return false;
        }
        self.reset_window.1 += 1;
        true
    }

    /// Stateless reset for a short header packet nobody claims (RFC 9000 §10.3).
    fn maybe_reset(&mut self, now: Instant, data: &[u8]) -> Option<DatagramEvent> {
        let first = *data.first()?;
        let cid_len = self.config.local_cid_len;
        // Never answer something that could itself be a reset of the same size.
        if first & 0x80 != 0 || data.len() <= MIN_RESET_SIZE + 1 || cid_len == 0 {
            return None;
        }
        let cid = ConnectionId::new(data.get(1..1 + cid_len)?)?;
        // A malformed packet can carry a live CID; its token would let an observer forge a reset.
        if self.routes.contains_key(&cid) {
            return None;
        }
        if !self.reply_allowed(now) {
            return None;
        }
        let len = (data.len() - 1).min(43);
        let mut out = vec![0u8; len];
        self.rng.fill(&mut out);
        if let Some(b) = out.first_mut() {
            *b = 0x40 | (*b & 0x3f);
        }
        let token = self.config.reset_token(&cid);
        out.get_mut(len - 16..)?.copy_from_slice(&token);
        Some(DatagramEvent::Respond(out))
    }
}

/// The clear token head (kind, key epoch) plus the address it is bound to.
fn token_aad(head: [u8; 2], addr: SocketAddr) -> Vec<u8> {
    let mut v = head.to_vec();
    match addr {
        SocketAddr::V4(a) => v.extend_from_slice(&a.ip().octets()),
        SocketAddr::V6(a) => v.extend_from_slice(&a.ip().octets()),
    }
    v
}

/// A server Initial carrying CONNECTION_CLOSE(INVALID_TOKEN), sealed with the
/// Initial keys of the client's `dcid` (RFC 9000 §8.1.3, §10.2.3).
fn invalid_token_close(
    dcid: &ConnectionId,
    client_scid: &ConnectionId,
    scid: &ConnectionId,
) -> Option<Vec<u8>> {
    let mut p = vec![0xc0];
    p.extend_from_slice(&VERSION_1.to_be_bytes());
    for cid in [client_scid, scid] {
        p.push(cid.len() as u8);
        p.extend_from_slice(cid.as_slice());
    }
    p.push(0);
    let mut payload = vec![0];
    Frame::ConnectionClose {
        error_code: TransportErrorCode::INVALID_TOKEN.0,
        frame_type: Some(0),
        reason: &[],
    }
    .encode(&mut payload);
    // A two-byte Length varint covering the packet number, payload and tag.
    let len = (payload.len() + TAG_LEN) as u16;
    p.extend_from_slice(&(0x4000 | len).to_be_bytes());
    let pn_offset = p.len();
    p.extend_from_slice(&payload);
    p.resize(p.len() + TAG_LEN, 0);
    let keys = initial_secrets(dcid.as_slice()).server.keys();
    protect(&mut p, pn_offset, 0, &keys).ok()?;
    Some(p)
}

/// Version Negotiation listing QUIC v1 plus one reserved version (RFC 9000 §6.3).
fn version_negotiation(client_scid: &[u8], client_dcid: &[u8], random: u8) -> Vec<u8> {
    let mut p = vec![0x80 | (random & 0x7f)];
    p.extend_from_slice(&0u32.to_be_bytes());
    p.push(client_scid.len() as u8);
    p.extend_from_slice(client_scid);
    p.push(client_dcid.len() as u8);
    p.extend_from_slice(client_dcid);
    p.extend_from_slice(&VERSION_1.to_be_bytes());
    p.extend_from_slice(&0x1a2a_3a4au32.to_be_bytes());
    p
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::random::TestRandom;

    #[test]
    fn retry_tokens_bind_address_and_expire() {
        let now = Instant::now();
        let mut ep = Endpoint::new(
            Arc::new(EndpointConfig::new([1; 32])),
            None,
            Box::new(TestRandom::new(5)),
            now,
        );
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let b: SocketAddr = "192.0.2.1:1001".parse().unwrap();
        let odcid = ConnectionId::new(&[9; 8]).unwrap();
        let token = ep.seal_token(now, a, TokenKind::Retry(odcid));
        assert_eq!(
            ep.open_token(now + Duration::from_secs(3), a, &token),
            Some(TokenKind::Retry(odcid))
        );
        // Still ours from another port or once expired, so the client can be told.
        assert_eq!(ep.open_token(now, b, &token), Some(TokenKind::StaleRetry));
        assert_eq!(
            ep.open_token(now + Duration::from_secs(11), a, &token),
            Some(TokenKind::StaleRetry)
        );
        let other_ip: SocketAddr = "192.0.2.7:1000".parse().unwrap();
        assert_eq!(ep.open_token(now, other_ip, &token), None);
        for i in [5, 30] {
            let mut bad = token.clone();
            bad[i] ^= 1;
            assert_eq!(ep.open_token(now, a, &bad), None, "byte {i}");
        }
        assert_eq!(ep.open_token(now, a, &token[..30]), None);

        // NEW_TOKEN tokens survive a port change and last a day.
        let nt = ep.seal_token(now, a, TokenKind::NewToken);
        assert_eq!(
            ep.open_token(now + Duration::from_secs(3600), b, &nt),
            Some(TokenKind::NewToken)
        );
        assert_eq!(
            ep.open_token(now + Duration::from_secs(25 * 3600), a, &nt),
            None
        );
        let mut flipped = nt.clone();
        flipped[0] = 0;
        assert_eq!(ep.open_token(now, a, &flipped), None);
    }

    #[test]
    fn new_tokens_survive_a_restart_with_the_same_key() {
        let mk = |now| {
            let mut ep = Endpoint::new(
                Arc::new(EndpointConfig::new([1; 32])),
                None,
                Box::new(TestRandom::new(5)),
                now,
            );
            ep.set_unix_time(now, 1_800_000_000);
            ep
        };
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let t0 = Instant::now();
        let token = mk(t0).seal_token(t0, a, TokenKind::NewToken);
        let odcid = ConnectionId::new(&[9; 8]).unwrap();
        let retry = mk(t0).seal_token(t0, a, TokenKind::Retry(odcid));
        let later = t0 + Duration::from_secs(5);
        let mut restarted = mk(later);
        restarted.set_unix_time(later, 1_800_000_005);
        assert_eq!(
            restarted.open_token(later, a, &token),
            Some(TokenKind::NewToken)
        );
        assert_eq!(
            restarted.open_token(later, a, &retry),
            Some(TokenKind::Retry(odcid))
        );
        let mut other = Endpoint::new(
            Arc::new(EndpointConfig::new([2; 32])),
            None,
            Box::new(TestRandom::new(5)),
            later,
        );
        assert_eq!(other.open_token(later, a, &token), None);

        // Without wall-clock time, token times are uptime: a restart, or a
        // second process with the same reset key, must reject them.
        let mut plain = Endpoint::new(
            Arc::new(EndpointConfig::new([1; 32])),
            None,
            Box::new(TestRandom::new(6)),
            t0,
        );
        let token = plain.seal_token(t0, a, TokenKind::NewToken);
        let retry = plain.seal_token(t0, a, TokenKind::Retry(odcid));
        assert_eq!(plain.open_token(t0, a, &token), Some(TokenKind::NewToken));
        let mut restarted = Endpoint::new(
            Arc::new(EndpointConfig::new([1; 32])),
            None,
            Box::new(TestRandom::new(8)),
            t0,
        );
        assert_eq!(restarted.open_token(t0, a, &token), None);
        assert_eq!(restarted.open_token(t0, a, &retry), None);
    }

    /// A fresh NEW_TOKEN token sealed under the key of epoch `key`, sent
    /// with epoch byte `clear` and authenticated with epoch byte `aad`.
    fn raw_token(
        ep: &Endpoint,
        now: Instant,
        to: SocketAddr,
        key: u64,
        clear: u64,
        aad: u64,
    ) -> Vec<u8> {
        let nonce = [7u8; TOKEN_NONCE_LEN];
        let mut body = ep.token_time(now).to_be_bytes().to_vec();
        let tag = ep
            .config
            .token_key(key, ep.token_salt.as_ref())
            .encrypt_inout_detached(
                &nonce.into(),
                &token_aad([1, aad as u8], to),
                body.as_mut_slice().into(),
            )
            .unwrap();
        [&[1, clear as u8][..], &nonce, &body, tag.as_slice()].concat()
    }

    /// An endpoint whose token clock sits 5 s before epoch `e + 1` begins.
    fn near_epoch_end(e: u64, now: Instant) -> Endpoint {
        let mut ep = Endpoint::new(
            Arc::new(EndpointConfig::new([1; 32])),
            None,
            Box::new(TestRandom::new(5)),
            now,
        );
        ep.set_unix_time(now, (e + 1) * TOKEN_KEY_EPOCH - 5);
        ep
    }

    #[derive(Clone, Default)]
    struct SharedUsed(Arc<std::sync::Mutex<HashSet<[u8; 16]>>>);

    impl UsedTokens for SharedUsed {
        fn first_use(&mut self, tag: [u8; 16], _now: u64) -> bool {
            self.0.lock().unwrap().insert(tag)
        }
    }

    #[test]
    fn a_persistent_used_token_store_refuses_reuse_after_restart() {
        let t0 = Instant::now();
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let store = SharedUsed::default();
        let mk = || {
            let mut ep = Endpoint::new(
                Arc::new(EndpointConfig::new([4; 32])),
                None,
                Box::new(TestRandom::new(3)),
                t0,
            );
            ep.set_unix_time(t0, 1_800_000_000);
            ep.set_used_tokens(Box::new(store.clone()));
            ep
        };
        let mut first = mk();
        let token = first.seal_token(t0, a, TokenKind::NewToken);
        assert!(first.first_use(t0, &token));
        assert!(!first.first_use(t0, &token));
        let mut restarted = mk();
        assert_eq!(
            restarted.open_token(t0, a, &token),
            Some(TokenKind::NewToken)
        );
        assert!(
            !restarted.first_use(t0, &token),
            "the store outlives the process"
        );
    }

    #[test]
    fn token_cipher_cache_stays_small() {
        let t0 = Instant::now();
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let mut ep = Endpoint::new(
            Arc::new(EndpointConfig::new([4; 32])),
            None,
            Box::new(TestRandom::new(3)),
            t0,
        );
        ep.set_unix_time(t0, 1_800_000_000);
        for i in 0..10u64 {
            let now = t0 + Duration::from_secs(i * TOKEN_KEY_EPOCH);
            let token = ep.seal_token(now, a, TokenKind::NewToken);
            assert_eq!(ep.open_token(now, a, &token), Some(TokenKind::NewToken));
        }
        assert!(ep.token_keys.len() <= 3);
    }

    #[test]
    fn clock_skew_holds_across_an_epoch_boundary() {
        let t0 = Instant::now();
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let boundary = 1_800_000_000 / TOKEN_KEY_EPOCH * TOKEN_KEY_EPOCH + TOKEN_KEY_EPOCH;
        let mk = |unix| {
            let mut ep = Endpoint::new(
                Arc::new(EndpointConfig::new([4; 32])),
                None,
                Box::new(TestRandom::new(3)),
                t0,
            );
            ep.set_unix_time(t0, unix);
            ep
        };
        // The sealer's clock already crossed into the next epoch; the opener's has not.
        let token = mk(boundary + 1).seal_token(t0, a, TokenKind::NewToken);
        assert_eq!(
            mk(boundary - 2).open_token(t0, a, &token),
            Some(TokenKind::NewToken)
        );
        let token = mk(boundary + 30).seal_token(t0, a, TokenKind::NewToken);
        assert_eq!(mk(boundary - 2).open_token(t0, a, &token), None);
    }

    #[test]
    fn tokens_tolerate_small_clock_skew() {
        let t0 = Instant::now();
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let mk = |unix| {
            let mut ep = Endpoint::new(
                Arc::new(EndpointConfig::new([4; 32])),
                None,
                Box::new(TestRandom::new(3)),
                t0,
            );
            ep.set_unix_time(t0, unix);
            ep
        };
        let token = mk(1_800_000_003).seal_token(t0, a, TokenKind::NewToken);
        assert_eq!(
            mk(1_800_000_000).open_token(t0, a, &token),
            Some(TokenKind::NewToken)
        );
        let token = mk(1_800_000_060).seal_token(t0, a, TokenKind::NewToken);
        assert_eq!(mk(1_800_000_000).open_token(t0, a, &token), None);
    }

    #[test]
    fn token_keys_rotate_by_epoch() {
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let t0 = Instant::now();
        let e = 7_000;
        let mut ep = near_epoch_end(e, t0);
        let old = ep.seal_token(t0, a, TokenKind::NewToken);
        let after = t0 + Duration::from_secs(10);
        let new = ep.seal_token(after, a, TokenKind::NewToken);
        assert_eq!((old[1], new[1]), (e as u8, (e + 1) as u8));
        assert_ne!(old[2..], new[2..]);
        assert_eq!(ep.open_token(after, a, &old), Some(TokenKind::NewToken));
        assert_eq!(ep.open_token(after, a, &new), Some(TokenKind::NewToken));

        // Unexpired tokens under older keys: one epoch back opens, two do
        // not, nor does a key 256 epochs back that shares the epoch byte.
        assert_eq!(
            ep.open_token(after, a, &raw_token(&ep, after, a, e, e, e)),
            Some(TokenKind::NewToken)
        );
        let two_back = raw_token(&ep, after, a, e - 1, e - 1, e - 1);
        assert_eq!(ep.open_token(after, a, &two_back), None);
        let wrapped = raw_token(&ep, after, a, e - 255, e - 255, e - 255);
        assert_eq!(wrapped[1], new[1]);
        assert_eq!(ep.open_token(after, a, &wrapped), None);
    }

    #[test]
    fn token_epoch_byte_is_authenticated() {
        let a: SocketAddr = "192.0.2.1:1000".parse().unwrap();
        let t0 = Instant::now();
        let e = 7_000;
        let mut ep = near_epoch_end(e, t0);
        let after = t0 + Duration::from_secs(10);
        let mut token = ep.seal_token(after, a, TokenKind::NewToken);
        token[1] = e as u8;
        assert_eq!(ep.open_token(after, a, &token), None);

        // Same key, epoch byte changed only in the AAD: the tag must fail.
        let good = raw_token(&ep, after, a, e + 1, e + 1, e + 1);
        assert_eq!(ep.open_token(after, a, &good), Some(TokenKind::NewToken));
        let mismatch = raw_token(&ep, after, a, e + 1, e + 1, e);
        assert_eq!(ep.open_token(after, a, &mismatch), None);
    }

    #[test]
    fn a_drained_connection_takes_only_its_reset_tokens() {
        let now = Instant::now();
        let cfg = Arc::new(EndpointConfig::new([7; 32]));
        let mut ep = Endpoint::new(cfg, None, Box::new(TestRandom::new(1)), now);
        let (a, b) = (ConnectionHandle(1), ConnectionHandle(2));
        for (h, t) in [(a, 1), (a, 2), (a, 2), (b, 3)] {
            ep.handle_event(h, EndpointEvent::PeerResetToken([t; 16]));
        }
        ep.handle_event(a, EndpointEvent::ForgetResetToken([1; 16]));
        assert_eq!(ep.slots_by_handle[&a].len(), 1);
        ep.handle_event(a, EndpointEvent::Drained);
        let owners: Vec<_> = ep.reset_tokens.values().map(|e| e.1).collect();
        assert_eq!(owners, [b]);
        assert!(!ep.slots_by_handle.contains_key(&a));
    }

    #[test]
    fn reset_tokens_are_keyed() {
        let cid = ConnectionId::new(&[3; 8]).unwrap();
        assert_eq!(reset_token(&[1; 32], &cid), reset_token(&[1; 32], &cid));
        assert_ne!(reset_token(&[1; 32], &cid), reset_token(&[2; 32], &cid));
    }

    #[test]
    fn stateless_reset_shape_and_rate_limit() {
        let now = Instant::now();
        let mut cfg = EndpointConfig::new([7; 32]);
        cfg.max_resets_per_second = 2;
        let cfg = Arc::new(cfg);
        let mut ep = Endpoint::new(cfg.clone(), None, Box::new(TestRandom::new(1)), now);
        let mut pkt = vec![0x40];
        pkt.extend_from_slice(&[5; 8]);
        pkt.resize(60, 0xaa);
        let addr: SocketAddr = "192.0.2.9:9".parse().unwrap();
        let Some(DatagramEvent::Respond(reset)) = ep.handle(now, addr, &pkt) else {
            panic!()
        };
        assert!(reset.len() < pkt.len() && reset.len() >= MIN_RESET_SIZE);
        assert_eq!(reset[0] & 0xc0, 0x40);
        assert_eq!(
            &reset[reset.len() - 16..],
            &cfg.reset_token(&ConnectionId::new(&[5; 8]).unwrap())
        );
        assert!(ep.handle(now, addr, &pkt).is_some());
        assert!(ep.handle(now, addr, &pkt).is_none(), "rate limited");
        assert!(
            ep.handle(now + Duration::from_secs(1), addr, &pkt)
                .is_some()
        );
        assert!(
            ep.handle(now, addr, &pkt[..22]).is_none(),
            "too small to answer"
        );
    }

    #[test]
    fn malformed_packets_for_a_live_cid_get_no_reset() {
        let now = Instant::now();
        let mut ep = Endpoint::new(
            Arc::new(EndpointConfig::new([7; 32])),
            None,
            Box::new(TestRandom::new(1)),
            now,
        );
        let cid = ConnectionId::new(&[5; 8]).unwrap();
        ep.routes.insert(cid, ConnectionHandle(1));
        let addr: SocketAddr = "192.0.2.9:9".parse().unwrap();
        let mut no_fixed_bit = vec![0x00];
        no_fixed_bit.extend_from_slice(&[5; 8]);
        no_fixed_bit.resize(60, 0xaa);
        let mut short = vec![0x40];
        short.extend_from_slice(&[5; 8]);
        short.resize(25, 0xaa);
        for pkt in [no_fixed_bit, short] {
            assert!(
                ep.handle(now, addr, &pkt).is_none(),
                "a reset would hand out the live connection's token"
            );
        }
    }

    #[test]
    fn version_negotiation_for_unknown_versions() {
        let now = Instant::now();
        let mut ep = Endpoint::new(
            Arc::new(EndpointConfig::new([0; 32])),
            None,
            Box::new(TestRandom::new(1)),
            now,
        );
        let mut pkt = vec![0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8];
        pkt.extend_from_slice(&[1; 8]);
        pkt.push(4);
        pkt.extend_from_slice(&[2; 4]);
        pkt.resize(1200, 0);
        // Clients do not answer.
        assert!(
            ep.handle(now, "192.0.2.1:1".parse().unwrap(), &pkt)
                .is_none()
        );
        let vn = version_negotiation(&[2; 4], &[1; 8], 3);
        let (p, _) = decode_partial(&vn, 0).unwrap();
        let Header::VersionNegotiation {
            dcid,
            scid,
            versions,
        } = p.header
        else {
            panic!()
        };
        assert_eq!((dcid, scid), (&[2u8; 4][..], &[1u8; 8][..]));
        assert_eq!(&versions[..4], &VERSION_1.to_be_bytes());
    }
}
