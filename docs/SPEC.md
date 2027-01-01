# rawayan: Technical Specification

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are to be interpreted as described in RFC 2119.

---

## 1. Scope

rawayan is a from-scratch QUIC v1 implementation in Rust, with a peer-to-peer connectivity layer on top. The P2P layer provides node identity by public key, relays, hole punching, and discovery.

Design principles:

1. No `unsafe` in any rawayan crate.
2. Bytes from the network can never trigger a panic.
3. The protocol core is a pure state machine. IO, time, and randomness are injected from outside.
4. The dependency tree contains no C or assembly built through `build.rs`.
5. Crypto primitives come from RustCrypto crates, never from our own code. The `graviola` feature (on by default) and the opt-in `graviola-aead` feature swap in graviola's primitives on supported CPUs (see §5.3); graviola is not audited, and `default-features = false` keeps RustCrypto only.

The default build has no C in its dependency tree. On x86_64 and aarch64 it does have inline assembly: graviola's, and the small `asm!` blocks of the RustCrypto support crates `cmov` and `zeroize`. A `default-features = false` build has no graviola and keeps those blocks.

## 2. Standards compliance

| Standard | Content | Requirement |
|---|---|---|
| RFC 8999 | Version-independent invariants | MUST |
| RFC 9000 | QUIC transport | MUST, complete |
| RFC 9001 | QUIC + TLS 1.3 | MUST |
| RFC 9002 | Loss detection, congestion control | MUST |
| RFC 8446 | TLS 1.3 (via rustls) | MUST |
| RFC 7250 | TLS raw public keys | MUST for P2P |
| RFC 9221 | Unreliable DATAGRAM | MUST |
| RFC 9287 | Greasing the QUIC bit | SHOULD |
| RFC 8899 | DPLPMTUD | SHOULD |
| RFC 9368 / 9369 | Compatible version negotiation / QUIC v2 | MAY, after 1.0 |
| draft-ietf-quic-address-discovery | Observed address | MAY, after 1.0; the P2P layer uses its own UDP reflector (§12.5) |
| RFC 5389 | STUN Binding, client side only | MAY: opt-in extra reflexive candidates (§12.5) |
| RFC 6455 | WebSocket, for the relay | MUST for the relay |
| draft-ietf-quic-multipath | Multipath QUIC | MAY, after 1.0 |
| draft-ietf-quic-qlog | Structured logging | MAY |

HTTP/3 (RFC 9114) is out of scope, and so are WebTransport and browser support, FFI bindings, a second encryption layer or compression inside the transport, wire compatibility with iroh or other P2P projects, FIPS validation, and kernel bypass (DPDK, AF_XDP).

## 3. Architecture

```
┌────────────────────────────────────────────────────────────┐
│ application                                                │
├────────────────────────────────────────────────────────────┤
│ rawayan-p2p    NodeId, dial(NodeId), relay client,         │
│                hole punching, discovery                    │
├────────────────────────────────────────────────────────────┤
│ rawayan        async Endpoint (tokio): UDP socket, timers, │
│                demux by CID, Connection/Stream API         │
├────────────────────────────────────────────────────────────┤
│ rawayan-proto  sans-IO: wire, crypto, connection, stream,  │
│                recovery, congestion                        │
├────────────────────────────────────────────────────────────┤
│ rustls (TLS 1.3 handshake) · RustCrypto (AEAD, HKDF, HP)   │
│ (`graviola`, default: key exchange, P-256; `-aead`: AEAD)  │
└────────────────────────────────────────────────────────────┘

rawayan-relay  relay server: WebSocket over TLS on TCP 443, UDP reflector,
               optional DNS for discovery records
rawayan-pipe   dumbpipe-style TCP and stdin/stdout tool on rawayan-p2p
rawayan-fuzz   cargo-fuzz targets (outside the main workspace)
```

### 3.1 `rawayan-proto` modules

| Module | Responsibility |
|---|---|
| `coding` | Bounds-checked `Reader`, varint |
| `cid` | `ConnectionId` (≤ 20 bytes, allocation-free) |
| `error` | `DecodeError`, `FrameError`, `TransportErrorCode` |
| `frame` | Encode/decode of all frames, frame permission table |
| `packet` | Header parsing, coalescing, packet numbers |
| `crypto` | Initial secrets, AEAD, header protection, key update, Retry tag |
| `tls` | rustls crypto provider with QUIC suites backed by `crypto` |
| `transport_params` | Encode/decode/validation per §18 |
| `conn` | Connection state machine, PN spaces, ACK, CID, key update, close. One `impl Connection` per file: `recv`, `handshake`, `paths`, `loss`, `send` |
| `stream` | Stream state, reassembly, flow control, stream limits |
| `recovery` | RTT estimator, pacer, persistent congestion rule; loss detection and PTO run in `conn` |
| `cc` | `Controller` trait, NewReno, CUBIC, BBRv3 |
| `ecn` | ECN codepoints, counts, path validation state |
| `path` | Path validation, migration, DPLPMTUD, datagrams (in `conn`) |
| `endpoint` | Datagram routing, Retry, VN, stateless reset |
| `token` | Retry and NEW_TOKEN tokens (inside `endpoint`) |
| `ranges`, `assembler` | Range sets for ACKs and send queues; bounded byte reassembly |
| `random` | Injected RNG: OS RNG, per-connection ChaCha20, deterministic test RNG |

### 3.2 Sans-IO contract

The core MUST NOT read a clock, open a socket, or draw from global randomness. Everything comes in through parameters.

```rust
// Connection (simplified)
impl Connection {
    fn handle_datagram(&mut self, now: Instant, remote: SocketAddr, data: &mut [u8]);
    fn handle_datagram_ecn(&mut self, now: Instant, remote: SocketAddr, ecn: Option<EcnCodepoint>, data: &mut [u8]);
    fn poll_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<Transmit>;
    fn poll_transmit_batch(&mut self, now: Instant, buf: &mut Vec<u8>, max_segments: usize) -> Option<Transmit>;
    fn max_datagram_size(&self) -> usize;
    fn poll_timeout(&self) -> Option<Instant>;
    fn handle_timeout(&mut self, now: Instant);
    fn poll_event(&mut self) -> Option<Event>;
    fn ecn_state(&self) -> EcnState;
    fn ecn_received(&self) -> EcnCounts;
    fn streams(&mut self) -> &mut Streams;
    fn close(&mut self, now: Instant, code: u64, reason: &[u8]);
}

// Endpoint: demux and connection setup
impl Endpoint {
    fn handle(&mut self, now: Instant, remote: SocketAddr, data: &mut [u8]) -> Option<DatagramEvent>;
    fn connect(&mut self, now: Instant, cfg: ClientConfig, remote: SocketAddr, server_name: &str)
        -> Result<(ConnectionHandle, Connection), ConnectError>;
}

pub struct Transmit {
    pub destination: SocketAddr,
    pub size: usize,
    pub segment_size: Option<usize>,
    pub ecn: Option<EcnCodepoint>,
}
```

- Randomness is injected through the `random::Random` trait. Production uses `OsRandom` for the endpoint and a `ChaChaRandom` per connection seeded from it; tests use `TestRandom` with a fixed seed.
- Decryption is in place (`&mut [u8]`), so payloads are never copied.
- `poll_transmit_batch` writes up to `max_segments` full-size 1-RTT datagrams back to back, described by `segment_size`, ready for GSO or `sendmmsg`. All segments but the last are exactly `segment_size`; packets within 32 bytes of full are padded inside encryption, and a short one ends the batch. The caller keeps a batch under 65 507 bytes. `poll_transmit` is the one-segment case.
- ECN: the driver passes the codepoint it read from the IP header to `handle_datagram_ecn` (`handle_datagram` means unknown) and sets `Transmit::ecn` on the send. A driver that cannot set it sends Not-ECT; validation then fails and the connection stops marking. `ecn_state` reports the validation state and why it failed, `ecn_received` the counts received.

## 4. Wire format

- Varint: decoding accepts non-minimal encodings. Encoding is always minimal. `put_varint` panics only on a local bug (value > 2^62−1).
- Frame types MUST be minimally encoded. Otherwise the result is `PROTOCOL_VIOLATION`.
- Unknown frames produce `FRAME_ENCODING_ERROR`.
- Validation at decode time:
  - ACK ranges must not underflow.
  - `offset + len` on STREAM/CRYPTO ≤ 2^62−1.
  - MAX_STREAMS and STREAMS_BLOCKED ≤ 2^60.
  - NEW_CONNECTION_ID: length 1..=20 and `retire_prior_to ≤ seq`.
  - NEW_TOKEN must not be empty.
- Allocation for ACK ranges is bounded by `remaining / 2` bytes, not by the peer-supplied `count`.
- Headers:
  - Packets with fixed bit 0 are dropped (until RFC 9287 is negotiated).
  - v1 CIDs longer than 20 bytes are dropped.
  - Packets too short for the header protection sample (`pn_offset + 4 + 16`) are dropped.
  - Retry with an empty token is dropped.
- An unknown version produces `Header::UnsupportedVersion`. The endpoint answers it with Version Negotiation.

## 5. Cryptography

### 5.1 Cipher suites

| Suite | Status | Crates |
|---|---|---|
| TLS_AES_128_GCM_SHA256 | MUST (used by Initial) | `aes-gcm`, `aes`, `hkdf`, `sha2` |
| TLS_AES_256_GCM_SHA384 | MUST | same |
| TLS_CHACHA20_POLY1305_SHA256 | MUST | `chacha20poly1305`, `chacha20` |

Key exchange: X25519 MUST (`x25519-dalek`). secp256r1 SHOULD (`p256`). X25519MLKEM768 MAY, once an audited pure-Rust crate exists.
Signatures: Ed25519 MUST (`ed25519-dalek`). ECDSA P-256 SHOULD.

### 5.2 Rules

- Initial salt v1 `0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`. Labels: `client in`, `server in`, `quic key`, `quic iv`, `quic hp`, `quic ku`.
- Nonce = IV XOR packet number (big-endian, right-aligned).
- Header protection: AES-ECB or ChaCha20 over a 16-byte sample. The first byte is masked with 0x0f (long header) or 0x1f (short header).
- AEAD limits (RFC 9001 §6.6) MUST be enforced:
  - AES-GCM: confidentiality limit 2^23 packets, integrity limit 2^52 forged packets.
  - ChaCha20-Poly1305: integrity limit 2^36 forged packets.
  - Near the confidentiality limit: key update. At the integrity limit: close the connection with `AEAD_LIMIT_REACHED`.
- Key update:
  - Initiated automatically at 2^22 packets for AES-GCM.
  - Old keys are retained for 3×PTO.
  - A packet under newer keys numbered below one opened with older keys is a `KEY_UPDATE_ERROR` (RFC 9001 §6.4). An older-key packet numbered above a newer-key one already received is tried with the newer keys, fails and is dropped.
  - Two peer updates in a row without waiting for an ACK are accepted; RFC 9001 §6.2 makes that error optional.
- Packets that fail decryption are dropped silently and counted toward the integrity limit.
- Key material is zeroized on drop (`zeroize`).
- Stateless reset tokens MUST be compared in constant time (`conn::ct_eq`). Retry, NEW_TOKEN and Retry integrity tags are checked by the AEAD crates, which compare tags in constant time.
- The Retry integrity tag uses AES-128-GCM with the fixed key and nonce from RFC 9001 §5.8.
- RFC 9001 Appendix A test vectors (A.1 to A.5) MUST pass.

### 5.3 TLS

- The handshake uses `rustls` with `default-features = false` and a RustCrypto provider, so `aws-lc-rs` and `ring` are excluded.
- The rustls `CryptoProvider` lives in-tree (`rawayan_proto::tls::rustcrypto`) and glues current RustCrypto crates together; it writes no primitive itself. It replaced `rustls-rustcrypto`, whose last release (an alpha from 2024) pulled in crates with open advisories. Each TLS 1.3 suite carries a `rustls::quic::Algorithm` backed by the `crypto` module, so every QUIC packet key comes from our code.
- The `graviola` feature (on by default; `default-features = false` turns it off) routes three things through graviola, and `graviola-aead` (off by default, implies `graviola`) a fourth when `fast_available()` finds the CPU features its assembly needs (graviola's own check: x86_64 AES, PCLMULQDQ, BMI1, ADX, AVX, AVX2, plus BMI2 added here; aarch64 AES, PMULL, SHA2, NEON; graviola panics on a CPU that lacks them, so this gate is what keeps such a CPU on RustCrypto): X25519 and secp256r1 key exchange, P-256 ECDSA signing and verification, and with `graviola-aead` the packet AEAD (AES-GCM and ChaCha20-Poly1305). The AEAD is a separate feature, off by default ([bench/RESULTS.md](../bench/RESULTS.md) has the measurements). Elsewhere, and for everything else (hashes, HKDF, header protection, Ed25519, P-384, RSA verification), the RustCrypto code runs. A key graviola cannot decode falls back to RustCrypto; a signature it rejects stays rejected. Ed25519 stays on dalek because graviola's documentation does not say that its verifier matches `verify_strict`. Tests in `tls/fast.rs` and `crypto.rs` run both backends against each other in every direction. They fail on a CPU that fails `fast_available()`, so a skipped comparison never passes; `RAWAYAN_ALLOW_NO_GRAVIOLA=1` skips them on purpose. The graviola version is pinned at `=0.4.4`. Its ephemeral key is wiped when a key exchange completes, and a test in `interop/` fails without that (it checks that rawayan wipes the key, not what the allocator does with the block afterwards). The fuzz crate has the same features, with graviola on by default.
- Key exchange checks peer input beyond the crates: an all-zero X25519 shared secret and compressed P-256 points are rejected (RFC 8446 §7.4.2, §4.2.8.2).
- Peer certificates verify with ECDSA P-256 and P-384, Ed25519, and RSA PKCS#1 v1.5 and PSS (keys of at least 2048 bits). Our own certificate keys may be ECDSA P-256 or P-384 or Ed25519; RSA private keys are refused, so RSA code only ever handles public keys and the Marvin attack (RUSTSEC-2023-0071) cannot be reached. Signing keys report their public key, so a certificate whose key does not match is refused when the config is built.
- Checks that need connection IDs (RFC 9000 §7.3: `initial_source_connection_id`, `original_destination_connection_id`, `retry_source_connection_id` must match the packets) run in the connection layer.
- A long-header packet whose Source CID differs from the one in the peer's first Initial is dropped (RFC 9000 §7.2).
- TLS 1.3 only. ALPN is REQUIRED.
- A server drops 1-RTT packets until the handshake is complete, because the client is unauthenticated until its Finished (RFC 9001 §5.7).
- New CRYPTO data at a level the handshake has left (Initial once Handshake keys exist, Handshake once the handshake is complete) is a `PROTOCOL_VIOLATION` (RFC 9001 §4.1.3).
- Server mode uses X.509 certificates or raw public keys (P2P).
- 0-RTT: a client sends stream data in 0-RTT when its ticket allows it (rustls `enable_early_data`), using the stream limits remembered from the ticket. A server accepts 0-RTT only when the application sets rustls `max_early_data_size = u32::MAX`; the default 0 keeps it off because of replay risk. The switch is per `ServerConfig`, not per ALPN.
- If the server rejects 0-RTT, every stream the client opened is dropped and stream IDs start again from zero (RFC 9001 §4.6.2). The client raises `Event::ZeroRttRejected`; the application opens its streams again and resends. `Connection::zero_rtt_accepted` reports the outcome.
- A server holds 0-RTT that arrives before it can decrypt it: up to 16 datagrams endpoint-wide while the Initial is missing, then up to 8 per connection until the ClientHello is complete. It also holds up to 8 1-RTT packets that arrive before the client's Finished, since they often carry the first request, and processes them once the handshake completes. Each one it holds also queues a Handshake PING: the client has sent its Finished, which was probably lost, and the PING's ACK of the client's later Handshake packets lets the client see that. Each held datagram is at most `max_udp_payload_size` bytes.
- A resuming client reads the server's transport parameters only once 1-RTT keys exist. Before that, rustls returns the remembered ones, whose connection IDs belong to the old connection.
- Session resumption with tickets is supported.
- TLS alerts map to error `0x0100 | alert`.

## 6. Transport parameters

| ID | Name | Our default | Validation |
|---|---|---|---|
| 0x00 | original_destination_connection_id | none | server only, must match |
| 0x01 | max_idle_timeout | 30 s | none |
| 0x02 | stateless_reset_token | none | server only, 16 bytes |
| 0x03 | max_udp_payload_size | 1472 | ≥ 1200 |
| 0x04 | initial_max_data | 8 MiB | none |
| 0x05 | initial_max_stream_data_bidi_local | 1 MiB | none |
| 0x06 | initial_max_stream_data_bidi_remote | 1 MiB | none |
| 0x07 | initial_max_stream_data_uni | 1 MiB | none |
| 0x08 | initial_max_streams_bidi | 100 | ≤ 2^60 |
| 0x09 | initial_max_streams_uni | 100 | ≤ 2^60 |
| 0x0a | ack_delay_exponent | 3 | ≤ 20 |
| 0x0b | max_ack_delay | 25 ms | < 2^14 |
| 0x0c | disable_active_migration | not sent | length 0 |
| 0x0d | preferred_address | `EndpointConfig::preferred_ipv4`/`preferred_ipv6`, not sent by default | server only; client rejects it from a server with zero-length CIDs |
| 0x0e | active_connection_id_limit | 4 | ≥ 2 |
| 0x0f | initial_source_connection_id | none | must match SCID |
| 0x10 | retry_source_connection_id | none | required after Retry |
| 0x20 | max_datagram_frame_size | `TransportConfig::max_datagram_frame_size`; not sent when 0 | RFC 9221 |
| 0x2ab2 | grease_quic_bit | sent | length 0 |

- A duplicate parameter produces `TRANSPORT_PARAMETER_ERROR`.
- Unknown parameters are ignored.
- We MUST send one random GREASE parameter, with ID `31*N + 27`.

## 7. Connection

- Three packet number spaces: Initial, Handshake, Application. Each has its own PNs, ACKs, and keys.
- Clients MUST pad datagrams carrying Initial packets to ≥ 1200 bytes. Servers drop smaller Initials.
- Anti-amplification: before the address is validated, a server MUST NOT send more than 3× the bytes it received. When the allowance left is too small for a padded Initial, the datagram leaves the Initial out and still carries a Handshake probe; the Initial's probe stays pending until the client's next bytes make room.
- A sender whose next packet number in any space reaches 2^62-1 closes without sending CONNECTION_CLOSE or any later packet (RFC 9000 §12.3). The application sees a local `INTERNAL_ERROR`.
- Initial keys are discarded when Handshake starts. Handshake keys are discarded once the handshake is confirmed (HANDSHAKE_DONE).
- ACK:
  - Send an ACK every 2 ack-eliciting packets, or after `max_ack_delay`.
  - Out-of-order packets are acknowledged immediately.
  - Tracked ranges are capped at `MAX_ACK_RANGES = 64`. The oldest ranges are dropped first, and packet numbers below them still count as duplicates (RFC 9000 §12.3).
- CID management:
  - Store at most `active_connection_id_limit` peer CIDs.
  - Exceeding the limit produces `CONNECTION_ID_LIMIT_ERROR`.
  - Retire according to `retire_prior_to`. A retired peer CID's reset token is dropped from the endpoint.
  - More than twice `active_connection_id_limit` retirements waiting to be sent produce `CONNECTION_ID_LIMIT_ERROR` (RFC 9000 §5.1.2).
- Stateless reset:
  - Token = HMAC-SHA256(static_key, CID)[..16].
  - A reset packet looks like a random short header, ≥ 21 bytes long and smaller than the packet that triggered it.
  - Rate limited (one budget with Version Negotiation, §11), and never sent in reply to a stateless reset.
- Tokens:
  - Retry tokens and NEW_TOKEN tokens are sealed with XChaCha20-Poly1305 and random 192-bit nonces. Anyone can make a server mint Retry tokens with spoofed Initials, and nonces that size cannot collide at any realistic rate.
  - Layout: kind (1 byte), key epoch (low byte), nonce (24 bytes), sealed body, tag (16 bytes). The sealed body is the issue time, followed in a Retry token by the client port and the ODCID. The AAD covers kind, epoch byte and the client IP address.
  - Key = HMAC-SHA256(`reset_key`, label || epoch, plus a per-run salt without `set_unix_time`). The label is longer than any CID, so a reset token can never reveal a token key. An epoch lasts 3 days: tokens are sealed with the current key and opened with the current or previous one, so a key is retired after 6 days.
  - Retry tokens expire after 10 s. NEW_TOKEN tokens expire after 24 h. Issue times up to 5 s ahead of the local clock are accepted.
  - Without `Endpoint::set_unix_time`, token times are uptime, so tokens die with the process and only the endpoint that issued them accepts them. Endpoints that share a `reset_key` accept each other's tokens only if each calls `set_unix_time` with synchronised clocks.
  - Retry is not rate limited: a Retry is at most 136 bytes against an Initial of at least 1200, and a cap would let an attacker deny Retry to real clients.
  - The server sends one NEW_TOKEN after the handshake is confirmed. The client surfaces it as `Event::NewToken`; `Endpoint::connect_with_token` puts it in the next Initial, and a valid one skips Retry.
  - A Retry token that has expired, or that comes from another port, still opens: the server answers with `CONNECTION_CLOSE(INVALID_TOKEN)` in an Initial and creates no state. That reply is not rate limited either (about 60 bytes). Every other invalid or expired token counts as no token (RFC 9000 §8.1.3), including one from another IP address, which fails to open.
  - A NEW_TOKEN token is accepted once. The endpoint remembers the last 16 384 used tokens; pushing one out needs that many fresh tokens, each from a completed handshake. The set lives in memory, so after a restart with `set_unix_time` a token can be used once more.
  - A server sends Retry to a new client without a valid token once `EndpointConfig::retry_after_handshakes` handshakes (default 256) are in progress. `EndpointConfig::require_retry` turns Retry on for every such client.
- Connection close:
  - Idle timeout = min(local, peer), and never less than 3×PTO.
  - Closing state: answer incoming packets with CONNECTION_CLOSE at most once per smoothed RTT.
  - Draining state lasts 3×PTO.
- Frame errors produce CONNECTION_CLOSE 0x1c carrying `frame_type`. Application errors use 0x1d.

## 8. Streams and flow control

- Stream ID: bit 0 marks the initiator (0 = client), bit 1 marks the direction (0 = bidi).
- Send/receive states follow RFC 9000 §3.
- State violations produce `STREAM_STATE_ERROR`. Opening a stream above the limit produces `STREAM_LIMIT_ERROR`.
- Reassembly:
  - Per-stream buffering is bounded by the flow-control window.
  - Overlaps with different content produce `PROTOCOL_VIOLATION`, for STREAM and CRYPTO data. Only bytes still buffered can be compared; delivered bytes are gone.
  - Buffered chunks never overlap, so a stream never holds more than its window. A chunk grows in place up to 4 KiB; past that, in-order data starts a new chunk of up to twice the previous size, rounded down to a power of two, at most 64 KiB, so nothing is reallocated and copied again. An idle stream with a few unread bytes holds a buffer of exactly their size. Chunks of 8, 16, 32 and 64 KiB come from process-wide spare lists, up to 16 buffers of each size, and `rawayan_proto::assembler::recycle` returns them; the async layer's `Chunk` does that when dropped. Without them glibc trims and regrows the heap for every batch a reader frees, and the receiver stalls long enough to overflow its socket buffer. A chunk's spare capacity never reaches into the next chunk: inserting a chunk shrinks the one before it first, so reserved space and the data inside it are never held twice.
  - Per-chunk heap overhead is bounded: the first two chunks of each stream (the one ready to read and one more) are free; every further chunk, out of order or unread in-order data past 64 KiB, counts against a cap of one per 64 bytes of connection window (minimum 256). Going past the cap closes the connection with `PROTOCOL_VIOLATION`. Every processed packet is acknowledged.
  - Data outside the window produces `FLOW_CONTROL_ERROR`.
- The final size must not change and must not be smaller than data already received. Violations produce `FINAL_SIZE_ERROR`.
- Window updates are sent once consumption passes 50% of the window. When an application read uses up a window within two RTTs of the previous update, the window doubles, up to `stream_window_limit` (8 MiB) and `connection_window_limit` (32 MiB); updates resent after loss or caused by a reset never grow it. While the smoothed RTT is over twice the minimum RTT, the path holds a standing queue and more credit would only lengthen it: no window grows, and each update an application read causes halves that stream's window back toward its initial size. After persistent congestion the minimum RTT restarts from the newest sample (RFC 9002 §5.2), so a path whose RTT rose for good does not stay marked as queued. The connection window never shrinks, because the chunk budget scales with it and the peer may still hold credit granted under the larger one. On loopback, where the receiver's CPU is the bottleneck, windows that grew to 8 MiB let the sender's congestion window reach 4 to 12 MB and overflow the receiver's socket buffer; rounds varied from 8.5 to 14.4 Gbit/s with up to 6,221 packets lost. With the rule, upload rounds held 10.5 to 10.7 Gbit/s on the default build and 13.6 to 14.1 with `graviola-aead`. On the paths of `bench/netem.sh` (20 and 80 ms, 100 Mbit/s, 0 to 1% loss) throughput stayed within the spread of the build without it: 90.3 and 75 Mbit/s without loss, as quinn.
- A blocked write sends DATA_BLOCKED or STREAM_DATA_BLOCKED, and a blocked `open` sends STREAMS_BLOCKED, once per limit value.
- Local send window: `TransportConfig::send_window` (16 MiB, at least 1) caps bytes written but not yet acknowledged or reset, over all streams, whatever credit the peer grants. DATA_BLOCKED goes out only when the peer's limit stopped a write, not the local one.
- Waking blocked writers: a writer stopped by its own stream credit is woken by that stream's MAX_STREAM_DATA. Writers stopped by a connection-wide limit (MAX_DATA or `send_window`) wait in one queue, highest priority first and in the order they blocked within a priority; `set_priority` on a waiting writer moves it to its new priority and keeps its arrival order. Freed credit from an ack, a reset, MAX_DATA, or a write that took less than it was offered wakes them in turn, as far as the credit covers what each still wanted, so an ack's cost follows the credit it frees. Credit is not reserved for a woken writer, and a woken writer may never write (a cancelled async write). So an outside event that leaves nothing unacknowledged wakes every waiting writer, because no later ack would. An all-or-nothing `write_owned` that does not fit yet keeps the head of the queue. While data is in flight, streams of its priority or lower get no connection credit until it fits, so the free credit can grow enough; a writer the queue woke ahead of it still writes once, since its turn came first. A higher-priority writer, new or raised by `set_priority`, goes past it and takes credit first, so a lower-priority hold never keeps a higher priority waiting; the holder waits longer instead, as any lower priority does; with nothing in flight no ack would end the hold, so there is none. A `write_owned` longer than `send_window` is refused without queueing, and one longer than the peer's credit waits for MAX_DATA.
- A peer stream slot is released, and MAX_STREAMS raised, only after the application has read the stream to the end or seen its reset.
- CRYPTO buffering per level is capped at 64 KiB and 256 out-of-order chunks. Going past either produces `CRYPTO_BUFFER_EXCEEDED`.
- Priority: `Streams::set_priority` and `SendStream::set_priority` take an `i32`, 0 by default. A packet takes STREAM data from the highest priority with data first, so a stream that keeps writing holds lower ones back; streams of equal priority share packets round-robin. Priority is local and never sent to the peer. It also orders writers waiting for connection credit (MAX_DATA, `send_window`): freed credit goes to the highest priority first (see waking blocked writers above).
- Send buffer: a queue of owned segments with their offsets. `write` copies into spare capacity and new segments that double up to 64 KiB; `write_owned` takes a `Vec<u8>` without copying it, all or nothing within the flow-control credit, and hands it back with the error otherwise. STREAM frames split at segment boundaries, and acknowledged segments are freed whole.
- API on `Connection::streams()`: `open(dir)`, `accept(dir)`, `write`, `write_owned`, `finish`, `reset(code)`, `read`, `stop(code)`. Readiness arrives as `Event::Stream` (`Opened`, `Readable`, `Writable`, `Stopped`, `Available`, and `Finished` once the peer has acknowledged all of a stream and its end). Datagrams use `Connection::send_datagram` and `recv_datagram` (§10).

## 9. Recovery and congestion control

RFC 9002 constants:

| Constant | Value |
|---|---|
| kPacketThreshold | 3 |
| kTimeThreshold | 9/8 |
| kGranularity | 1 ms |
| kInitialRtt | 333 ms |
| kPersistentCongestionThreshold | 3 |
| kLossReductionFactor | 0.5 |
| initial window | min(10×MDS, max(14720, 2×MDS)) |
| minimum window | 2×MDS |

- RTT: `smoothed_rtt`, `rttvar`, `min_rtt`. `ack_delay` is clamped to `max_ack_delay` once the handshake is confirmed.
- PTO = smoothed_rtt + max(4×rttvar, kGranularity) + max_ack_delay, with exponential backoff.
- PTO probes carry new or retransmitted data: unacknowledged CRYPTO data and HANDSHAKE_DONE are queued again, and a 1-RTT probe with nothing new takes the stream frames of the oldest packet in flight. During the handshake, Initial and Handshake are probed together when both have data in flight, sharing datagrams (RFC 9002 §6.2.4).
- A handshake space with CRYPTO data waiting, none of it in flight, gets a PTO even when the window is full, so a lost Finished goes out as a probe instead of the connection idling out.
- ACKs are not repeated on other packets in the Initial and Handshake spaces: their ack delay is ignored, so an old packet acknowledged again becomes a huge RTT sample (measured: more failed handshakes at 30% loss, not fewer).
- A packet whose frames confirm the handshake stops being processed once its space is discarded (RFC 9001 §4.9.2).
- The congestion controller is the `cc::Controller` trait, selected through `TransportConfig::congestion_controller`. CUBIC (RFC 9438) is the default: same cost per packet as NewReno and 12 to 20% faster in the lossy simulations. It uses the 0.7 decrease, fast convergence and the Reno-friendly region, cuts at most once per round trip, and does not grow while application-limited or idle. NewReno remains available and also holds its window while application-limited. `Algorithm::Custom` takes an application's `cc::ControllerFactory`, which builds a controller for the first path and for each migration that resets path state; the connection keeps its `bytes_in_flight` and stops new sends while `available()` is below one full datagram, apart from probes, so a window that stays below one datagram stalls the connection. Pacing stays the connection's and follows the controller's window. HyStart++ is not implemented (its RTT-rise signal never appears on loopback).
- BBR (`Algorithm::Bbr`) is BBRv3 as draft-ietf-ccwg-bbr-07 specifies it: Startup, Drain, ProbeBW (DOWN, CRUISE, REFILL, UP) and ProbeRTT, a max-bandwidth filter over two ProbeBW cycles, a 10 s min-RTT filter, long-term and short-term bounds on bandwidth and inflight, the 2% loss threshold and the 0.7 decrease. Its filters are fixed-size and all its arithmetic saturates.
- The connection runs the draft's delivery-rate sampler (§4.1) on every path for a controller whose `Controller::uses_rate_samples` returns true, which is the default. BBR uses it; NewReno and CUBIC return false, so their connections skip the per-packet bookkeeping. Each in-flight packet records the path's delivered and lost bytes, delivery time, first send time, bytes in flight and whether the sender was application-limited, and each ACK that acknowledges packets on the path yields a `cc::RateSample`. Controllers get it through `Controller::on_rate_sample`, each lost packet through `on_packet_lost`, and can set their own pacing rate with `pacing_rate`. All four have default bodies, so custom controllers compile unchanged, and NewReno and CUBIC behave exactly as before: the ignored 100 MiB, 10% loss simulation (`hundred_mib_at_10_percent_loss_and_reordering`) ends at the same 596.855 s of virtual time with the default CUBIC. With a controller's rate, the pacer's bucket holds 2 ms of sending and at least two datagrams.
- In the simulator, over a 20 Mbit/s bottleneck at 20 ms RTT, a 4 MB upload takes BBR 1.8, 2.0 and 3.8 s at 1%, 3% and 5% random loss, and CUBIC 5.4, 8.6 and 14.1 s; the link alone needs 1.6 s. Behind a buffer of four bandwidth-delay products, BBR's mean RTT is 24 ms and CUBIC's 80 ms, at the same throughput.
- BBR shortcuts, each marked in the code: no undo after a spurious loss, since rawayan detects none; a CE mark counts as one loss event, with no L4S response and no Startup exit of its own; ProbeRTT's application-limited mark lives in the controller and also covers packets sent just before ProbeRTT; a ProbeRTT that ends while idle ends at the next ACK; the send quantum is 2 ms of sending, not 1 ms. Persistent congestion stands in for TCP's RTO response (window = bytes in flight + one datagram). The random part of the ProbeBW wait is mixed from timing rather than the connection's RNG, so simulations repeat.
- An ACK is processed in the order of RFC 9002 Appendix A.7: RTT sample, ECN, loss detection, then window growth for the packets it newly acknowledges. A cut that the same ACK triggers therefore starts from the window before that ACK, and packets sent before the cut do not grow it. The old order could leave the window larger after a CE mark than before it.
- Persistent congestion follows RFC 9002 §7.6.2 in full: two ack-eliciting packets declared lost, more than the persistent-congestion duration apart, nothing sent between them acknowledged in any space, and an RTT sample from before the first of them.
- Pacing (RFC 9002 §7.7): a token bucket filling at 1.25 × cwnd / smoothed RTT, or at the controller's `pacing_rate` when it has one, and holding about 2 ms of sending (10 to 256 datagrams, 2 to 256 at a controller's rate). It also holds at least one millisecond of sending, because a tokio timer fires no sooner and a smaller bucket would cap the rate at 256 datagrams per millisecond. It never holds more than cwnd. Below an RTT of 1.25 ms that is all of cwnd, past RFC 9002's advice to limit bursts to the initial window (shortcut). A cap of 1024 datagrams cost 10% of loopback upload throughput and dropped no fewer datagrams. Data waiting on the pacer sets a wakeup that `poll_timeout` reports. ACK-only packets and PTO probes are not paced. With an RTT of zero (in-memory tests) pacing is off, and with a tiny RTT on a frozen clock the wakeup is always strictly later, so a driver cannot spin.
- ECN (RFC 9000 §13.4, Appendix A.4):
  - Receive: ECT(0), ECT(1) and CE are counted per packet number space, only for packets that were processed (not duplicates or packets that failed to decrypt). ACKs carry counts (type 0x03) once one is non-zero. A CE-marked packet is acknowledged at once.
  - Testing: the first 10 datagrams are marked ECT(0), or fewer if a PTO fires first, so probes go unmarked on a path that drops ECT. After that nothing is marked until an ACK validates a marked packet; from then on every datagram is marked.
  - Validation runs only on ACKs that raise the largest acknowledged, because a reordered ACK can carry older counts. A CE count that grows in any other ACK that newly acknowledges packets still counts as a congestion event (RFC 9002 B.7). It fails when an ACK newly acknowledges marked packets with no counts, a count goes down, ECT(0)+CE grows by less than the marked packets newly acknowledged, ECT(0)+CE exceeds the packets marked, or any ECT(1) count appears. A failure stops marking on that path.
  - A CE increase is a congestion event, dated by the send time of the newest newly acknowledged packet, so NewReno and CUBIC cut at most once per round trip. After a failure, CE is ignored.
  - ECN state belongs to a path: after an IP change or a client migration the new path runs its own test (§10). Limit: 0-RTT the endpoint buffers before the Initial loses its codepoint, which can make the client turn ECN off.

## 10. Paths

- Only a client migrates, and only once the handshake is confirmed (RFC 9000 §9). A client drops packets from any other server address, and so does a server before confirmation.
- Server side, passive: the newest packet with a non-probing frame from a new address moves the connection there (§9.3). A packet of only PADDING, PATH_CHALLENGE, PATH_RESPONSE and NEW_CONNECTION_ID frames never does.
- The new path is validated with PATH_CHALLENGE (8 random bytes) in a datagram padded to 1200 bytes. Until the PATH_RESPONSE arrives, the server sends that address at most three times what it received from it, and no MTU probes.
- A port-only change (NAT rebinding) keeps the congestion, RTT, MTU and ECN state. Any other change starts a fresh controller, RTT estimate, 1200-byte MTU search and ECN test, and packets sent on the old path stop feeding them. Packets of the saved path that are acknowledged or lost meanwhile still leave its controller's flight, so a return there finds the window free.
- The last validated path is kept. A newer packet from it moves the connection back without another validation, so an attacker who forwards a copy from elsewhere gains nothing (§9.3.3). The server also sends one PATH_CHALLENGE to the old address, in its own 1200-byte datagram, so the real peer answers there within a round trip (§9.3.3). Validation without an answer within 3×PTO, the largest of the old path's, the new path's and a fresh path's, falls back to the old path too, when the CID rules below allow it.
- PATH_RESPONSE goes to the address its PATH_CHALLENGE came from, in a datagram padded to 1200 bytes. One for an address other than the active path leaves in its own unmarked datagram of at most min(1200, 3 × the datagram that carried the challenge), outside congestion control and never resent. Off the active path one answer per address goes out, and the others queued for that address are dropped with it, so several challenges in one datagram cannot exceed the three-times limit together, even ones queued while the address was the active path. When the active peer CID changes, by migration or by the peer's `retire_prior_to`, queued answers for other addresses and the old-path probe are dropped, since they would carry it there. At most 4 responses wait.
- Client side, active: after the driver binds a new socket it calls `Connection::migrate`. The client switches to the lowest unused peer CID, retires the old one with RETIRE_CONNECTION_ID, forgets its reset token, starts fresh path state as for an IP change, and sends a PING so the server follows plus a PATH_CHALLENGE to validate the new path (§9.2). It refuses with `MigrateError` on a server, before confirmation, after close, when the server sent `disable_active_migration`, and when either side has no unused CID from the other. A client whose new path never answers has no old socket to return to: the challenge lapses after 3×PTO and the idle timeout ends the connection.
- A peer CID goes to a second address only where §9.5 allows it: when the peer kept its DCID across the move, as in NAT rebinding. Every path in the table (§12.7) keeps the peer CID it used, so a return to the saved path, after a forwarded copy or a failed validation, goes back on that path's own CID. A saved path whose CID the peer retired takes an unused one; with none left, a failed validation does not send the server back and starts another validation of the current path instead, and a packet from the saved address on the current path's DCID moves the server back with the current CID, which §9.5 allows for a peer that kept its DCID. When the peer moves with a new DCID, the server switches to the new address's own CID from the table or to an unused one. When it moves with the same DCID (NAT rebinding), the server keeps its own. With no CID for the new address, the server stays on the old path and tries again on the next packet, as §9.5 says an endpoint without CIDs cannot answer a migration.
- Off the active path, a PATH_CHALLENGE on the active path's DCID is answered with the active CID. One on a fresh DCID from a new address gives that address a table entry with an unused peer CID, and the answer goes there on it; with no unused CID left it gets no answer. A server puts a PATH_CHALLENGE of its own in that answer, since it must probe toward a client that reached its preferred address (§9.6.2); the answer to it goes unused, because the move that follows validates the path again. After a move the old path is probed on its own CID, whether or not the move came on a new DCID.
- The client refuses to migrate when the server holds no CID of ours newer than the one it uses, because the server could not follow.
- The active peer CID is always the lowest one held, so a NEW_CONNECTION_ID below it names a CID already retired: it is retired again, never reused.
- `preferred_address` (§9.6). A server offers one when `EndpointConfig::preferred_ipv4` or `preferred_ipv6` is set and its CIDs are not zero-length; its CID is sequence 1, with a reset token from the reset key. The endpoint binds no socket for it: the network must deliver datagrams for that address to the endpoint's socket and rewrite replies to leave from it, as the interop runner image does with an iptables REDIRECT. A client that reaches it is a passive migration like any other: the server moves on the client's first non-probing packet there and validates the path, and a probe there first gets its answer, with a PATH_CHALLENGE of the server's own, on that address's own peer CID from the path table.
- A client takes the server's CID at sequence 1 as an unused peer CID. `Connection::preferred_address` names the address in the family of the current path, falling back to the other, once the handshake is confirmed and at least two peer CIDs are unused: one for the new address, one for the way back. `Endpoint::rebind_preferred` (proto: `Connection::migrate_preferred`) moves there from the new socket as `migrate` does, on a fresh path and the lowest unused peer CID, with a PING and a PATH_CHALLENGE, even when the server sent `disable_active_migration` (§18.2). The original address stays in the path table as the saved path, without its old CID, which the new local address may not use (§9.5). Until the address answers, only probes, ACKs and control frames go out, no stream data or datagrams (§9.6.2). Without an answer within 3×PTO the client returns to the saved path on another unused CID (§9.6.1) and the failed address leaves the table with its CID. The old address carries nothing meanwhile, because the endpoint has one socket (shortcut).
- A pending PATH_CHALLENGE on the active path goes out even when the congestion window or the pacer holds everything else back, so the first packet on a new path carries it.
- DPLPMTUD (RFC 8899, RFC 9000 §14.2-14.4):
  - Datagrams start at 1200 bytes. Once the handshake is confirmed, PING+PADDING probes try the upper bound first: the smallest of the peer's and our `max_udp_payload_size` and `TransportConfig::mtu_upper_bound` (default 1452). A failed bound is searched by halving the gap until it is under 20 bytes. A size fails after 3 lost probes.
  - Lost probes are not congestion signals and never shrink the window.
  - Black holes: three loss bursts of packets over 1200 bytes with nothing that large acknowledged in between drop the size to 1200. Probing resumes after 60 s, or 600 s after a search that ended below the bound (PMTU_RAISE_TIMER). PTO probes stay at 1200 bytes so they get through a black hole.
  - The controller's initial and minimum windows follow the current datagram size (RFC 9002 §7.2).
  - Probing only means something if the driver sets the don't-fragment bit; `quinn-udp` does on Linux.
- Datagrams (RFC 9221), off until `TransportConfig::max_datagram_frame_size` is set above 0:
  - A DATAGRAM frame when we advertised none, or one larger than our limit (type and length included), closes with PROTOCOL_VIOLATION.
  - `send_datagram` refuses before the peer's parameters arrive, when the peer allows none, and above `max_datagram_payload`: the peer's limit or one 1-RTT packet at the current path MTU, whichever is smaller. A queued datagram that no longer fits after the MTU shrinks is dropped.
  - Datagrams leave only in 1-RTT packets, ahead of stream data, and only once the handshake is complete, so a client never gets one it cannot decrypt yet. None go in 0-RTT. They are ack-eliciting and congestion controlled, but never resent.
  - Each queue, in and out, holds at most 128 datagrams and 1 MiB; a full queue drops its oldest entry. `Event::DatagramReceived` fires when the incoming queue goes from empty to non-empty.
  - A server that accepts 0-RTT must not lower `max_datagram_frame_size` while tickets it issued are live (RFC 9221 §3). rawayan does not check this, as for the other 0-RTT limits.

## 11. Endpoint and IO

- `rawayan::Endpoint`: one UDP socket, one driver task, many connections. The same endpoint connects out and, given a server config, accepts.
- Driver: one tokio task per endpoint, spawned by `Endpoint::new`, owns the socket through `quinn-udp` (GRO receives, GSO sends, ECN, don't-fragment). All protocol state sits behind one mutex. The task visits only connections that a datagram, a timer or a handle touched; timers sit in a set ordered by deadline. Each poll reads at most 256 datagrams and makes at most 256 sends, then yields. While the driver keeps up, which a receive call that filled under half its slots shows, a poll also stops reading once more than 4 more connections have something to service and keeps the rest of the batch for the next poll, so a few busy connections never split their batches: their applications answer before the driver decrypts a burst meant for other connections. With 10,000 connections each sending a request a second, that cut the request latency p50 from about 380 to about 310 µs and p99 from about 1,050 to about 930 µs. A busier driver works in whole batches: with 64 connections at full load, applying the bound always cost 13% of the request rate, and applying it below a full batch cost 3% and raised p99 by a quarter. A full socket parks the unsent transmit until the socket is writable again. Send errors other than a full socket drop the datagram, and loss recovery resends it. Receive errors are counted against the read budget and skipped.
- Handles: `Connecting` (await for the handshake), `Connection`, `SendStream` (`AsyncWrite`), `RecvStream` (`AsyncRead`). A handle locks the state, calls the core, and wakes the driver when it queued something to send. A task waiting on a stream, an accept, an open, a datagram or the close registers a waker. The matching core event wakes it, and a connection loss wakes every waiter with the error.
- Lifetimes: the last handle of a connection, streams included, closes it with code 0. A dropped `SendStream` finishes its stream; a dropped `RecvStream` that has not reached the end sends STOP_SENDING 0. Dropping the last `Endpoint` clone refuses connections nobody accepted; the driver keeps serving the others and exits, releasing the socket, once the endpoint is gone and every connection has drained and lost its handles. `Endpoint::close` closes every connection and refuses new ones. `wait_idle` waits until every connection has drained.
- Reads return data that arrived before a connection loss, and report the loss after it. Writes report the loss at once. A local close is visible to every handle as soon as the call returns, before the driver runs; `accept` returns `None` after `Endpoint::close`.
- Reading data, the end of a stream or a reset wakes the driver, so the MAX_STREAM_DATA or MAX_STREAMS it frees leaves at once.
- `Endpoint::rebind` is for client endpoints: server connections on the endpoint are lost, since a client drops packets from a server address it does not know (RFC 9000 §9).
- `Endpoint::rebind` swaps in a new socket. Each client connection that can migrates to a fresh CID (§10); the others keep their CID and look like a NAT rebinding to the peer.
- Demux:
  - Short headers are routed by DCID (fixed local CID length, default 8 random bytes).
  - Long headers are routed by DCID or by (address, initial DCID).
- Packets for an unknown connection:
  - Initial ≥ 1200 bytes: create a connection, send Retry, or refuse.
  - Short header ≥ 23 bytes: send a stateless reset.
  - Anything else: drop.
- Version Negotiation is sent only in reply to long headers ≥ 1200 bytes.
- Default resource limits:

| Limit | Default |
|---|---|
| Concurrent connections | 10 000 |
| Concurrent handshakes before Retry (`retry_after_handshakes`) | 256 |
| Incoming streams per connection | 100 bidi + 100 uni |
| Queued datagrams per connection, each direction | 128 and 1 MiB |
| Stream bytes written but not acknowledged, per connection (`send_window`) | 16 MiB |
| Pending path challenges | 4 |
| Stateless resets and Version Negotiation packets per second, together (`max_resets_per_second`) | 100 |

- Past `retry_after_handshakes` server connections still in their handshake, a client without a valid token gets a Retry. A connection leaves the count on `EndpointEvent::HandshakeComplete` or `Drained`.
- Platforms: Linux, macOS, and Windows MUST be supported. iOS and Android SHOULD be. The CI workflow has test jobs for Linux, macOS and Windows. Windows has also been checked by cross-compiling for `x86_64-pc-windows-gnu` and running `examples/echo` there by hand.
- GSO/GRO and `recvmmsg` MAY be used through existing crates; the UDP benchmark driver in `interop/` uses `quinn-udp` with `poll_transmit_batch` (44 segments per send was best). Without them, fall back to `std::net::UdpSocket`/tokio.
- A client MAY use a connected socket: on macOS a connected `send` costs about half an unconnected `sendto`. It must then reconnect or open a second socket for migration and NAT rebinding.

## 12. P2P layer

Crates: `rawayan-p2p` (the library, with every wire codec as sans-IO code in `rawayan_p2p::wire`), `rawayan-relay` (the relay binary, built on `rawayan-p2p`) and `rawayan-pipe` (§12.9). The relay does not use QUIC, so the one-lock shortcut in `rawayan::Endpoint` (§11) does not limit it. All integers on the wire are big-endian. Every format here carries a version, and an unknown version is refused, never guessed (§16).

### 12.1 Identity

- `NodeId` is an Ed25519 public key, 32 bytes. `SecretKey` holds the 32-byte seed, zeroizes on drop, and loads from or saves to those 32 bytes. `SecretKey::generate` draws from `random::OsRandom`. Applications store the key; rawayan does no identity storage or management.
- Text form: z-base-32, written by hand in `rawayan_p2p::id` (no crate). 32 bytes are 256 bits, so the text is 52 characters and the last character carries 4 padding bits.
- Decoding accepts exactly 52 characters from the alphabet `ybndrfg8ejkmcpqxot1uwisza345h769`, lowercase only, and the 4 padding bits must be zero. Anything else is an error. So each NodeId has one spelling, and a NodeId that compares equal as text is equal as bytes.
- A decoded key must also be a valid Ed25519 point that is not of small order (`VerifyingKey::is_weak`). A NodeId failing that is refused at parse time, so no weak key reaches TLS, the relay or discovery.
- Every signature in the P2P layer is Ed25519 `verify_strict` over a message that starts with its own context string ending in a zero byte. The context strings are `rawayan-relay-auth-v1\0` (§12.4) and `rawayan-dns-v1\0` (§12.8). No message is valid under two contexts.

### 12.2 TLS and dialing

- Both sides present raw public keys (RFC 7250): the certificate is the 44-byte SubjectPublicKeyInfo, the 12-byte RFC 8410 Ed25519 prefix `30 2a 30 05 06 03 2b 65 70 03 21 00` followed by the key. A verifier accepts a certificate only if it is exactly 44 bytes with that prefix, and the signature scheme is `ed25519`. X.509 chains, other key types and missing client certificates are refused, so the handshake fails with a TLS alert (`0x0100 | alert`, §5.3).
- Dial (client): `connect(node_addr, alpn)` builds a fresh `ClientConfig` whose verifier holds the dialed NodeId and accepts only that key. The handshake fails unless the key the server proved in CertificateVerify equals the NodeId the application asked for. rustls matches stored sessions only by verifier `Arc` identity, so a verifier shared across dials with a check after the handshake could let a ticket from one peer resume a dial to another; one verifier per dial and no resumption rule this out.
- No resumption and no 0-RTT in P2P configs: `Resumption::disabled()` on the client, `send_tls13_tickets = 0` and `max_early_data_size = 0` on the server. The cost is one round trip per new connection.
- SNI is not sent (`enable_sni = false`). The `ServerName` passed to rustls is the fixed name `rawayan.invalid`, never the NodeId.
- Accept (server): the client verifier requires a client certificate and checks it against the allowlist (§12.3) inside `verify_client_cert`, so a refused NodeId never completes a handshake.
- After the handshake, `rawayan::Connection::peer_certificates()` returns the SPKI, and `rawayan_p2p::Connection::remote_node_id()` decodes it. Both sides learn the peer's NodeId only from the key TLS proved, never from the relay, a record or the application.
- The P2P `TransportConfig` sets `active_connection_id_limit = 10` (§12.7), sends the empty `rawayan_p2p` transport parameter (`0x3f5250`), and sets `keep_alive_interval = 15 s`. Our own keys are Ed25519 only.
- No encryption or compression is added above QUIC. Payloads are protected once, by QUIC packet protection under keys from this TLS handshake, end to end between the two NodeIds.

### 12.3 ALPN router and allowlist

- One `rawayan_p2p::Endpoint` serves many application protocols. `Router::builder(endpoint).accept(alpn, handler)` registers one handler per ALPN (at most 32 ALPNs, each 1 to 255 bytes, no duplicates); `spawn()` builds a server config that offers exactly the registered ALPNs, installs it with `Endpoint::set_server_config` (in `rawayan` and in the `rawayan-proto` endpoint, applied to the next Initial), and starts the accept loop. Until then the endpoint has no server config and accepts nothing. A client offering none of the registered ALPNs gets `no_application_protocol` (TLS alert 120, error `0x178`) and no connection.
- After the handshake the router reads `alpn_protocol()` and calls that handler's `accept(conn)` in its own task. A handler returning an error closes that connection with application code 1; it never affects other connections or handlers. `Router::shutdown` closes the endpoint and waits for handler tasks. Dropping the router closes the endpoint without waiting, since its accept loop holds an endpoint clone.
- Allowlist: the accepting side holds `Allow::Only(set)` or `Allow::Any`. It is checked in the client certificate verifier (§12.2), so it runs before the router, before any handler, and before any stream data is read. With no allowlist set, the endpoint accepts nothing: `Allow::Any` must be chosen explicitly. The set lives behind an `RwLock`, `Endpoint::set_allow` replaces it, and changes apply to the next handshake and the relay pre-filter; connections already accepted stay up unless the application closes them.
API:

```rust
use rawayan_p2p::tls::Allow;
use rawayan_p2p::{Endpoint, NodeAddr, Router};

// `sk`, `peers`, `relay_addr` and `node_id` come from the application, and each
// handler is an `async fn(rawayan_p2p::Connection) -> Result<(), E>`.
let ep = Endpoint::builder()
    .secret_key(sk)
    .relay(relay_addr.clone())
    .allow(Allow::Only(peers))
    .bind()
    .await?;
let router = Router::builder(ep.clone())
    .accept(b"ssh/1", ssh_handler)
    .accept(b"chat/1", chat_handler)
    .spawn()?;
let addr = NodeAddr { node_id, relay: Some(relay_addr), direct: vec![] };
let conn = ep.connect(addr, b"chat/1").await?;
let (mut send, mut recv) = conn.open_bi().await?;
```

- Relay pre-filter: datagrams from the relay whose stamped source NodeId is not allowed and that would open a new connection (a long-header Initial on a relay address with no connection) are dropped before the core sees them. This saves handshake work; it is not the security check, because the relay chooses the stamp.

### 12.4 Relay protocol

Transport: WebSocket over TLS 1.3 on TCP 443. The relay has its own Ed25519 key, and clients pin it: a relay address is `RelayAddr { node_id, host, port }`, written `<z32>@<host>:<port>`, and the client verifies the relay's raw public key exactly as a dial does (§12.2). No CA, no `webpki-roots`, no certificate files. The cost is that no CDN or TLS-terminating proxy can sit in front of a relay.

Upgrade, client to relay, one HTTP/1.1 request parsed with `httparse`:

```text
GET /rawayan/v1 HTTP/1.1
Host: <host>
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: <base64 of 16 random bytes>
Sec-WebSocket-Version: 13
Sec-WebSocket-Protocol: rawayan-relay-1
```

The relay answers `101` with `Sec-WebSocket-Accept` (SHA-1 per RFC 6455, crate `sha1`) and the same subprotocol, or `400` and closes. The request is at most 4 KiB with at most 32 headers; anything else, a wrong path, version or subprotocol, closes the TCP connection without an answer.

WebSocket frames (RFC 6455, codec written in `rawayan_p2p::wire::ws`, no WebSocket crate):
- Accepted opcodes: binary `0x2`, close `0x8`, ping `0x9`, pong `0xA`. Text, continuation and reserved opcodes, `FIN = 0`, any `RSV` bit, and extensions close the connection with status 1002.
- Client frames are masked and relay frames are not; the wrong one closes with 1002.
- Length uses the 7-bit or 16-bit form only. The 64-bit form, a 16-bit length below 126, a binary payload above 1536 bytes or a control payload above 125 bytes close with 1009 or 1002.
- One binary message is one relay frame. The relay sends a WebSocket ping every 30 s; a client that sends nothing, pong included, for 90 s is dropped. Clients answer pings and may ping too.

Relay frames, `type u8 | body`:

| Type | Direction | Name | Body |
|---|---|---|---|
| `0x01` | R→C | Challenge | `version u8 = 1 \| nonce[32]` |
| `0x02` | C→R | Auth | `node_id[32] \| sig[64]` |
| `0x03` | R→C | Ready | `epoch u32 \| udp_key[32] \| port_a u16 \| port_b u16` |
| `0x04` | R→C | KeyUpdate | `epoch u32 \| udp_key[32]` |
| `0x10` | C→R | Send | `dst[32] \| datagram` (1 to 1472 bytes) |
| `0x11` | R→C | Recv | `src[32] \| datagram` (1 to 1472 bytes) |
| `0x12` | R→C | PeerGone | `node_id[32]` |
| `0x20` | C→R | Publish | `record` (§12.8, at most 253 bytes) |

- Auth: `sig` is Ed25519 over `"rawayan-relay-auth-v1\0" || relay_id[32] || nonce[32]`, where `relay_id` is the key the client pinned. A relay that forwards another relay's challenge gets a signature for the wrong `relay_id`, and a fresh 32-byte nonce per connection stops replay. The relay checks `node_id` (§12.1) and `verify_strict`.
- Before Ready only Auth is valid. Any other frame, a second Auth, an unknown type, a body of the wrong length, or a Publish body above 253 bytes closes with 1008.
- Ready carries the reflector key and ports (§12.5). `epoch` counts hours since the Unix epoch.
- KeyUpdate is valid only after Ready. The relay sends it to every session at each epoch change, with the new `epoch` and `udp_key`. The client keeps the key with the highest epoch and uses it for its next reflector request, so a session that lasts for days keeps getting reflexive addresses. A KeyUpdate before Ready, or with an epoch not above the client's current one, makes the client close with 1008.
- Send: the relay stamps `src` with the authenticated NodeId; a client cannot choose it. A `dst` with no session gets PeerGone, at most once per second per sender, else the frame is dropped.
- A second session for a NodeId replaces the first (newest Auth wins), at most once per 10 s per NodeId; inside that window the new session is refused.

### 12.5 UDP reflector

The relay answers on two UDP ports (`port_a`, `port_b`, default 3478 and 3479). The client sends from its QUIC socket, so the reply names the NAT mapping that QUIC traffic uses. Different mapped ports for the two relay ports mean an endpoint-dependent mapping. The draft for QUIC address discovery is not used: it needs QUIC to the relay, and this reflector gives the same address.

```text
request  "RWR1" | node_id[32] | epoch u32 | nonce[12] | tag[16]                         68 bytes
reply    "RWR2" | nonce[12] | family u8 (4|6) | ip[16] | port u16 | tag[16]           51 bytes
udp_key  = HMAC-SHA256(reflector_root, node_id || epoch)
tag      = HMAC-SHA256(udp_key, every byte before tag)[..16]
```

- The relay keeps no per-request state. It recomputes `udp_key` for the current or previous `epoch`, compares the tag in constant time, and drops anything that fails, so only nodes that passed Auth get replies. An IPv4 address is sent as IPv4-mapped IPv6 in `ip`.
- A reply is smaller than its request. The relay sends at most 4 replies per second per NodeId, 64 per second per /24 (IPv4) or /48 (IPv6) source prefix, and 5000 per second in total. The per-NodeId and per-prefix limits use the fixed limiter tables of §12.11, so spoofed source prefixes cannot grow memory, and the total cap bounds what spoofing many victim prefixes can make the relay send.
- The client checks the source address (one of the relay's two reflector addresses), the nonce it sent, and the tag. `rawayan::Endpoint` hands datagrams from registered reflector addresses to the P2P layer instead of the core (§12.6). The relay runs no QUIC, so nothing else arrives from those addresses.

**STUN servers (opt-in).** The reflector sees this node from one destination address. A node behind an ISP or NAT that picks the external IP by destination looks different to a host at another IP, and a peer that gets only the relay-facing address probes the wrong one: its probes open nothing in the node's NAT, and the node's own probes are filtered at the peer. `Builder::stun(addr)` names up to 2 STUN servers (RFC 5389, `MAX_STUN_SERVERS`). Each is asked for a Binding from the QUIC socket, in parallel with the reflector, and the address it reports joins the local candidates (§12.7). Nothing is asked unless the application names a server, because the server learns the node's address, and a node without a home relay asks none, since the requests use the home relay's overlay.

```text
request  type 0x0001 | length 0 | cookie 0x2112A442 | transaction ID[12]                        20 bytes
reply    type 0x0101 | length | cookie | transaction ID | attributes (XOR-MAPPED-ADDRESS 0x0020, or MAPPED-ADDRESS 0x0001)
```

- The client checks the source address (the server it asked), the transaction ID (random, 96 bits, one per request) and the cookie. Up to three tries wait 1 s each, as for the reflector, and every try sends the same request, so a slow answer to an early try still counts. A reply is read only up to 548 bytes and attributes must fit the message. An address attribute is exactly 8 bytes (IPv4) or 20 bytes (IPv6), a zero port is refused, and unknown attributes are skipped. A bad address attribute counts only when no other one in the reply is good. The parser has its own fuzz target (`stun_reply`).
- A gathering waits for its STUN servers for 2 s at most and goes on with the answers it has. A server that is down loses only its own address, and delays the first candidate list by up to 2 s. An IPv6 server needs an IPv6 socket; on the default IPv4 socket it is refused at once.
- STUN has no authentication here, so a server or an on-path host can name any address as the node's. That is the trust the relay's reflector already gets: such an address only makes a peer probe it, and the peer's probe budget (§12.7) bounds that. A STUN address passes the same candidate filter as the others.
- Server addresses use 2 of the 8 diverted addresses of §12.6, next to the reflector's 2. A diverted address stays diverted, so a QUIC peer at a STUN server's address stops working: name a server that no peer uses.

### 12.6 Relay path inside `rawayan`

The core never learns that a path is relayed. Each relayed peer gets a virtual address, and QUIC treats it as one more `SocketAddr`.

- Virtual addresses are `[fd72:6177:6179::<index>]:1`, inside the prefix `fd72:6177:6179::/96`, with a 32-bit `index` from a counter that is never reused during the endpoint's life. `rawayan-p2p` maps each index to `(relay, NodeId)` in a table of at most 1024 entries; an entry a connection uses is pinned, unpinned entries go least recently used first, and with every entry pinned a new source is dropped. Only a dial, or a received Initial that passes the pre-filter (§12.3), adds an entry; any other datagram from a source without one is dropped. A connection whose entry was already evicted therefore ends without a stateless reset over the relay. Known limit: without an allowlist that fits the table, only the counter bounds the indexes used.
- `rawayan::Endpoint::overlay()` returns an `Overlay` handle:
  - A `Transmit` whose destination is in the prefix is split into its GSO segments and each segment is pushed to a bounded queue of 256 datagrams that `Overlay::recv` drains. A full queue drops the datagram, and loss recovery resends it. ECN is not set on these segments.
  - `Overlay::inject(from, datagram)` queues a datagram (at most 256 waiting, the oldest dropped) that the driver hands to the core as if read from the socket, ECN unknown, counted in the 256-datagram read budget of each poll (§11).
  - A datagram read from the real socket with a source in the prefix is dropped, so a LAN host cannot pose as a relay path.
  - `Overlay::send_raw(addr, bytes)` sends one datagram from the QUIC socket, and `Overlay::divert(addr)` registers up to 8 source addresses whose datagrams go to `Overlay::recv_raw` (64 queued, newest dropped) instead of the core. The reflector uses both (§12.5).
- Relay sessions: the home relay's session runs for the endpoint's life. A dial through another relay starts a session that ends with the last connection using it, and at most 16 dialed sessions run at once; past that the dial has no relay path. Each relay NodeId has one session, which keeps up to 4 addresses. It tries them in order, up to 10 s each and at most 4 attempts in a round, and backs off after a round that failed. An address the application names goes to the front and is not filtered. An address from a discovery record goes behind those, before older ones from records, and is filtered on every attempt (§12.8); when the list is full, the last one from a record gives way. If the application names an address during an attempt, the round starts over with that address. If an address the application named answers with the relay's key and the session still fails there, the rest of the round skips addresses from records: they lead to the same relay, and a hostile one could use the attempt to renew its hold on the session. While the session is connected through a record's address, it checks whether an address the application named answers with the relay's key (TCP and TLS only) and moves there if one does. The first check comes once the connection is 10 s old, because the relay refuses an earlier takeover (§12.4), and a failed check is repeated every 60 s, or at once when the application names another address. A record can therefore delay the application's use of a relay it named, but not prevent it while a named address works. This covers only addresses the application names. Records can still disturb each other: a hostile proxy in one can hold a session that other dials know only from their records, and four later records with other addresses push an earlier one out of the list. The home relay is dialed only at the address the application gave it.
- Without an `Overlay`, the driver does no prefix check or lookup. With one, each send pays one prefix comparison and each receive one comparison plus a lookup in a set of at most 8 addresses. This is a hot path.

### 12.7 Candidates and hole punching

Candidates travel inside the QUIC connection, which is already encrypted and bound to the peer's NodeId. No separate signed or encrypted signalling message is needed, so there is no new cryptography.

Transport parameter `rawayan_p2p` (`0x3f5250`, empty value) turns the extension on. Without it from both sides, the frame below is an unknown frame (`FRAME_ENCODING_ERROR`, §4).

```text
CANDIDATES frame, type 0x3f5250 (varint), 1-RTT only, ack-eliciting, not a probing frame
  round      varint
  count      u8, at most 8
  count × {  family u8 (4 | 6) | ip [4 | 16] | port u16  }
```

- A `count` above 8, another family, or a truncated entry is `FRAME_ENCODING_ERROR`. A frame whose `round` is not above the last one processed is ignored. On loss only the newest round is sent again, as for MAX_DATA. The core keeps the newest list (at most 8 addresses) and raises `Event::Candidates` when it changes.
- A side sends round 1 once the handshake is confirmed, then a new round when its set changes, at most once per 30 s.
- Local candidates, at most 8: the address the OS picks toward the relay (a UDP `connect` then `local_addr`, std only), and the reflexive addresses from both reflector ports, then those from the STUN servers the application named (§12.5), in that order and without duplicates. Each port and each server is asked on its own, so one that does not answer loses only its own address. One endpoint-wide task gathers them and the connections read its newest list, so no connection waits on the reflector. rawayan gathers no peer-reflexive local addresses: a PATH_RESPONSE does not say which address the peer saw. The side that receives a PATH_CHALLENGE learns the sender's address as `Event::PeerReflexive` and probes it as a peer candidate.
- Filter before any packet goes to a candidate, on both lists: refuse unspecified, loopback, multicast, broadcast, link-local, IPv4-mapped IPv6 and virtual-prefix addresses, and ports below 1024. Private and CGNAT addresses (RFC 1918, `100.64.0.0/10`, `fc00::/7`, `fec0::/10`) pass only when they share a /24 (IPv4) or /64 (IPv6) with one of our local addresses. An IPv6 address that carries an IPv4 one is judged by that IPv4 address: 6to4 (`2002::/16`), and NAT64 in the /96 form under `64:ff9b::/96` and `64:ff9b:1::/48`. A NAT64 prefix that a network picked from its own space cannot be told apart from other global addresses.

Core support in `rawayan-proto`:
- Path table: one table of at most 10 paths (8 probing, the active path, the fallback path). Each path holds its address, its own peer CID (sequence number), its challenge data and tries, and its `PathState` once validated. So a probe on a fresh CID from an address we stay off gets its answer on that address's own CID, and after a move on a new CID the old path is probed on its own CID. With no unused peer CID, a new path waits for NEW_CONNECTION_ID; a failed path retires its CID. The core issues `min(peer limit, max(own active_connection_id_limit, 4))` CIDs, so two P2P endpoints give each other 10 and the default stays 4. With 10 CIDs an idle pair takes 52.2 KiB (26.1 KiB per connection), within the target of 32 KiB per idle connection (§15).
- `Connection::probe_path(addr)`, both sides: PATH_CHALLENGE at 0, 0.25, 0.5, 1 and 2 s, then `Event::PathFailed(addr)`. Until something arrives from `addr`, these datagrams are not padded, because the address has sent nothing and so has no amplification allowance (RFC 9000 §8.2.1). A path is validated only by a PATH_RESPONSE that arrives from the address its challenge went to, followed by one padded 1200-byte round trip, which proves the path carries full-size datagrams; then `Event::PathValidated(addr)`.
- A client with `rawayan_p2p` negotiated processes packets from addresses other than the active path when every frame in them is a probing frame (PADDING, PATH_CHALLENGE, PATH_RESPONSE, NEW_CONNECTION_ID). Any other frame from such an address is still dropped (RFC 9000 §9). This rule applies only after the handshake is confirmed. A PATH_CHALLENGE from an address not in the table raises `Event::PeerReflexive(addr)`; the P2P layer passes the address through the candidate filter above and may probe it, within the 8 and within the probe budget below.
- `Connection::switch_path(addr)`, client only, to a validated path: send on it with its CID. The server follows through the existing passive migration (§10). `Connection::set_fallback_path(addr)` marks the relay path; it is never evicted from the table.
- `TransportConfig::keep_alive_interval` (default off, P2P 15 s): a PING on the active path after that long with nothing sent, so NAT mappings stay open.
- Punching does not use `preferred_address` (§10). The move to it is a path-table entry like any other: the original address is the saved path, and the server answers probes there on that address's own CID.

Connect and upgrade flow:
1. With direct addresses known, the dialer sends its Initial to the first direct address at once and to the relay path 150 ms later, as two connections; the first to complete the handshake wins and the other is closed with code 0. Without direct addresses it dials the relay path only.
2. Once confirmed, both sides send CANDIDATES. The server probes the client's candidates as soon as it gets them; the client probes the server's candidates when they arrive, so the server's packets have usually opened its own NAT mapping by then.
3. The client switches to the first validated path, or to a lower-RTT one validated within 50 ms after it. The relay path stays the fallback.
4. Two PTOs in a row on the direct path with nothing acknowledged switch the client back to the fallback path; the server follows. While on relay, a new probe round runs every 60 s and when a local address changes, at most once per 30 s.
5. Only plain punching from the one QUIC socket is done. Port prediction and extra sockets are not, so symmetric NAT against port-restricted or symmetric NAT stays on the relay (§15).

Each connection runs at most one probe round per 30 s, whether the peer's CANDIDATES, the 60 s retry or a local address change starts it. A list that arrives sooner waits until the 30 s have passed, and only the newest one is probed then.

Probe budget, per `rawayan_p2p::Endpoint` and shared by all its connections:
- At most 4 `probe_path` calls per second toward one destination /24 (IPv4) or /64 (IPv6), counting every probe of an address that has not yet answered the peer (by NodeId) that names it. That is at most 20 PATH_CHALLENGE datagrams per second, since each call sends at most 5. A probe that would exceed it is skipped for that round. The limiter is a fixed table of 4096 token buckets (§12.11), so the total stays bounded however many connections and peers name the same victim.
- A candidate address whose probe failed twice for one peer backs off for that peer: no probe for 60 s, doubling on each further failure up to 30 min. The backoff table holds at most 1024 (NodeId, address) pairs, oldest dropped first. A response from the address clears that peer's entry. One peer's failures do not stop another's probes; across peers the limiter alone bounds the probes.

### 12.8 Discovery

Discovery is off until the application sets `Discovery { domain, resolver }` (there is no default domain). `domain` is 1 to 150 bytes of lowercase LDH labels, each 1 to 63 bytes, with no leading or trailing `-` and no trailing dot; `Discovery::new` and `rawayan-relay --domain` refuse anything else, both through `rawayan_p2p::wire::domain::is_valid`. `resolver` defaults to the first `nameserver` in `/etc/resolv.conf`; on systems without that file the application must set it.

Name: TXT record at `_rawayan.<z32-node-id>.<domain>`, class IN, one character-string holding the record bytes.

```text
record  version u8 = 1 | flags u8 = 0 | seq u64 | expires u32 (Unix seconds)
        | relay_id[32] | host_len u8 (1..=63) | host | port u16
        | count u8 (0..=4) | count × { family u8 (4 | 6) | ip [4 | 16] | port u16 }
        | sig[64]
sig     = Ed25519 over "rawayan-dns-v1\0" || domain_len u8 || domain || node_id[32] || every record byte before sig
```

- At most 253 bytes, so one string. A reply is about 345 bytes plus the domain length, which the 150-byte domain bound keeps under 512; no EDNS or TCP. `host` is lowercase letters, digits, `-` and `.`. Non-zero `flags`, another version, trailing bytes, or `expires` in the past or more than 24 h ahead make the record invalid.
- The record names the home relay. Direct addresses are opt-in (`Discovery::publish_direct`), because they reveal an IP address to anyone who knows the NodeId.
- A resolver refuses a `seq` lower than the highest one in its cache entry for that NodeId. The entry keeps it after the record goes stale, but the cache is in memory and holds at most 1024 entries, so a restart or an eviction forgets it. Direct addresses from a record pass the whole candidate filter (§12.7). The relay host from a record is looked up first, and only the resulting addresses the filter allows are dialed, again on every reconnect. For them the port rule also lets 443 through, since relays listen there. A relay the application names itself is not filtered. An endpoint with a wildcard bind and no home relay knows no local address, so it refuses every private relay a record names, and a relay in `100.64.0.0/10` passes only within the endpoint's own /24; for a relay on a LAN or a VPN, name it explicitly.
- Publish: the client sends Publish (`0x20`) to its home relay over the authenticated session, at start, on change and every 12 h. The relay accepts a record only for the session's NodeId and its own configured domain, with a valid signature and a `seq` above the stored one, at most one per 10 s per NodeId. It checks the publish rate first and the signature second, then stores. A Publish does not spend the send rate (§12.11), so a node at its limit can still publish. It takes the NodeId that Auth proved, so it does not decode the key again. The publish rate is kept exactly per NodeId, not in a limiter table: a client publishes only at start, on change and every 12 h, so a shared bucket would refuse honest publishes from NodeIds that collide. The relay keeps the NodeIds that passed the check in the last 10 s, at most the session limit; a check that passes spends the 10 s even if the record is then refused. It holds at most 100 000 records, and at most 256 from sessions whose TCP source shares a /24 (IPv4) or /48 (IPv6). A publisher at its prefix cap replaces its own prefix's record that expires soonest. So the nodes of one IPv6 /48 (or IPv4 /24) share 256 records, and past that they replace each other's. 256 is below the 1024 connections a /48 may hold: a relay that serves more than 256 publishing nodes in one /48 needs a higher `--records-per-prefix`. When the store is full, the record that expires soonest within the prefix holding the most records is evicted, so free NodeIds from one network cannot push out records from others.
- Serve: `rawayan-relay --dns <addr>:53 --domain <domain>` answers queries for its zone, parsed and built with `simple-dns`. One question, class IN, type TXT, under `_rawayan.` in the zone; anything else gets REFUSED, and there is no recursion. A query whose QTYPE or QCLASS `simple-dns` does not know fails to parse and is dropped instead (a shortcut). Answers carry TTL 300. Replies are limited to 20 per second per /24 (IPv4) or /48 (IPv6) and 2000 per second in total, with the limiter tables of §12.11; the rest are dropped.
- Resolve: one query over UDP from a fresh socket with a random ID, 2 s timeout, two tries. The answer must come from the resolver address and match the ID and the question. The record is cached until the earlier of its TTL and `expires`.

### 12.9 rawayan-pipe

`rawayan-pipe` (crate `crates/rawayan-pipe`) pipes bytes between a TCP service and stdin/stdout over a P2P connection, like dumbpipe. ALPN `rawayan-pipe/1`.

```text
rawayan-pipe listen-tcp --key <file> --host <ip:port> --relay <relay-addr> (--allow <node-id>)... | --allow-any [--stun <host:port>]...
rawayan-pipe connect <node-id> --key <file> [--relay <relay-addr>] [--addr <ip:port>]... [--domain <domain>] [--stun <host:port>]...
```

- `--key` loads the 32-byte seed, or creates the file with mode 0600 if it is missing. A key file readable by group or others is refused on Unix. Both modes print their own NodeId to stderr at start.
- `listen-tcp` needs at least one `--allow` or an explicit `--allow-any`, and checks it in TLS (§12.3). For each bidi stream it accepts it opens one TCP connection to `--host` and copies both ways. At most 64 streams per connection and 256 connections.
- `connect` opens one bidi stream and copies stdin to it and it to stdout, so it works as an ssh `ProxyCommand`. It exits 0 when both directions end, and non-zero with one line on stderr when the dial fails. With `--relay` the relay is also its home relay (§12.6), so it asks the reflector and sends its candidates like the listener does, and hole punching starts from both ends. Discovery publishes whenever a node has a home relay, so `connect` with both `--relay` and `--domain` also publishes its own record (§12.8).
- `--stun host:port` (up to 2, either mode) names STUN servers (§12.5). `connect` takes it only with `--relay`, since the requests use the home relay's socket. Each name is looked up once at start for 3 s at most, and the first IPv4 address is used. A name that does not resolve is reported on stderr and skipped, so the pipe still connects over the relay.
- Stream header: the client writes the 8 bytes `52 57 50 49 50 45 31 00` (`RWPIPE1\0`) first, since QUIC tells the server about a stream only once data arrives, and an ssh client waits for the server's banner. The server resets the stream with code 1 if the header is wrong or takes more than 10 s, and with code 2 if the TCP connect fails.

### 12.10 What a relay can see

The relay forwards QUIC datagrams it cannot decrypt past the Initial packets. What it can see or infer:

- The source NodeId of every session (it checked the signature) and the destination NodeId of every Send, so it knows who talks to whom, when, how often and how much.
- The TCP source address and port of each client, and the reflexive UDP address its reflector returns.
- Datagram sizes and timing, including when a pair stops using the relay after a direct path wins.
- Initial packets: their keys come from the DCID (RFC 9001 §5.2), so the relay can read the ClientHello and the ServerHello. From the ClientHello: the offered ALPN list, the client's key share and supported groups, and the client's QUIC transport parameters, including `rawayan_p2p`. From the ServerHello: the chosen cipher suite and the server's key share. The server's transport parameters and chosen ALPN (EncryptedExtensions) and the certificates, which carry the raw public keys, are in Handshake packets and stay encrypted.
- Connection IDs, which QUIC sends in clear. Header protection masks packet number lengths (RFC 9001 §5.4.1), so the relay reads them only in Initial packets, whose keys it can derive.
- Published discovery records, which are public anyway.

It cannot read stream data, datagram payloads, CANDIDATES frames, or anything after the Initial. It can drop, delay or reorder datagrams, which QUIC treats as loss; a pair with no direct path has no way around a relay that drops everything. A test (§15) runs a transfer through an in-process relay and taps the decoded relay frames: the datagram inside every `Send` and `Recv` body, after the WebSocket decode and under the relay's TLS. It checks that no 16-byte window of a 64 KiB marker pattern sent on a stream, or of a marker sent in a datagram, appears in those datagrams. It also removes Initial protection from the captured Initials with `rawayan_proto::crypto::initial_secrets` and `unprotect`, and checks that the ClientHello inside holds the ALPN, as this list says. The ALPN never appears in the raw datagrams, because Initials are sealed too.

### 12.11 The `rawayan-relay` binary

```text
rawayan-relay --key <file> --listen <ip:port> [--reflector-ports 3478,3479]
              [--dns <ip:port> --domain <domain>] [--metrics 127.0.0.1:<port>]
```

- One tokio runtime. Each session owns a reader task and a writer task; the reader never waits on another session's queue, so a slow receiver cannot stall a sender.
- Limits, all configurable, with these defaults:

| Limit | Default |
|---|---|
| Sessions | 20 000 |
| TCP connections per source IPv4 address or IPv6 /64 | 16 |
| TCP connections per source IPv6 /48 (IPv4 is not counted) | 1024 |
| Connections not yet past Auth | 1024 in total, 8 per IPv4 address or IPv6 /64, 64 per IPv6 /48 (IPv4 is not counted) |
| TLS handshakes in progress | 64 in total, 4 per IPv4 address or IPv6 /64. At the total, a new connection ends the oldest handshake of the IPv4 address or IPv6 /48 that holds the most. If that source holds only one and it is under 500 ms old, the new connection is refused |
| Time from TCP accept to the end of the TLS handshake | 2 s |
| Time from TCP accept to Auth | 5 s |
| Signature checks per /24 (IPv4) or /48 (IPv6) | 200 per second |
| Reflector replies | 4 per second per NodeId, 64 per second per /24 or /48, 5000 per second in total |
| DNS replies | 20 per second per /24 or /48, 2000 per second in total |
| Discovery records | 100 000, 256 per publishing /24 or /48 |
| Send rate per NodeId | 1 MiB/s, burst 128 KiB; each Send costs its length plus 64 bytes |
| Queued frames per destination | 32, newest dropped |
| Queued bytes, whole relay | 256 MiB |
| Read buffer per session | 2 KiB plus rustls' record buffer |

- The limit of 64 connections before Auth slows a large site that reconnects at once, because its nodes take turns through the 64 slots. A relay that serves more than about 128 nodes in one /48 should raise `--pre-auth-per-48`.
- Limiter tables: every limiter keyed by an address prefix or a NodeId is a fixed table of 4096 token buckets, indexed by SipHash-1-3 of the key under a random key drawn at start. Keys that collide share a bucket, which can only make the limit stricter for them. The table never grows, whatever a peer sends or spoofs. Two limits are kept exactly instead: the publish rate of §12.8, and the send rate, a bucket in each session, which is per NodeId because a NodeId has one session. The per-address and per-/48 connection counts are kept in maps with one entry per address or /48 that holds an open connection, so open connections bound them.
- At each epoch change the relay sends KeyUpdate (§12.4) to every authenticated session.
- `--domain` is refused above 150 bytes (§12.8).
- The reflector and DNS server reply from the address their socket is bound to. With an unspecified `--listen` or `--dns` IP, the kernel picks a reply's source by route lookup, and on a host with more than one address that can differ from the address the request went to. Clients check the source (§12.5, §12.8) and drop such replies, so a relay with more than one address must give a specific one. The relay prints a warning at start for an unspecified IP.

- Metrics: with `--metrics`, plain-text Prometheus format at `GET /metrics` on that address, written by hand: sessions, sessions before Auth, TLS handshakes, connections refused by reason, handshakes evicted, Auth failures by reason, frames and bytes forwarded, frames dropped by reason (rate, queue, no session), queued bytes, reflector replies and drops, DNS answers and drops, records stored. It refuses a non-loopback address unless `--metrics-public` is given. Without `--metrics` the relay prints the same counters as one log line every 60 s.

## 13. Errors and observability

- Core errors are typed enums (`thiserror` or hand-written). No `anyhow` in libraries.
- Every close records its cause (code, frame_type, reason) and passes it to the application as `ConnectionError`.
- The `tracing` feature (in `rawayan-proto`, and in `rawayan` together with `quinn-udp`'s) gives each connection a debug span, entered on every call that receives, sends, times out or closes, and debug events for handshake completion, key updates and the close cause, plus trace events for dropped packets.
- The `qlog` feature (in `rawayan-proto`, and passed through by `rawayan`) writes a JSON-SEQ qlog 0.3 trace per connection to the writer `EndpointConfig::qlog` returns for it: packets sent, received, dropped and lost (header, number, length; no frame list yet), congestion window and RTT after each ACK, and the close with its owner, code and reason. Without the feature none of this code is built.
- `Connection::stats()` (core and async) returns a `ConnectionStats`: datagrams and bytes sent and received, packets sent, packets and bytes declared lost (MTU probes not counted), PTOs fired, and the active path's smoothed and minimum RTT (333 ms until the first sample), congestion window, bytes in flight and datagram size. `remote_address()` gives the active path. The async call returns zeros once the connection has left the endpoint.

## 14. Security

### 14.1 Code rules

- `#![forbid(unsafe_code)]` in every rawayan crate.
- Clippy deny: `unwrap_used`, `expect_used`, `indexing_slicing`. Test modules may allow them.
- `overflow-checks = true` in release. Arithmetic on peer values uses `checked_*` or `saturating_*`.
- Peer-sized allocations must be bounded. See the limit tables in §8 and §11.
- The code is required to meet every MUST in RFC 9000, 9001 and 9002; no independent conformance review has been done. Known gaps are marked in the code with `Known limit:`.
- Event queues the application drains are bounded as well.
- Work per packet and per frame is bounded by the size of that packet. It does not grow with counts the peer chooses, or with the number of streams or connections.
- Secrets are compared in constant time (`ct_eq`). A map keyed by secret material from the network is keyed by a keyed hash of it.
- Keys derived from one root key use labels that no attacker-chosen input can equal.
- Stateless replies (Retry, Version Negotiation, stateless reset, the `INVALID_TOKEN` close) are smaller than the packet that triggered them. Version Negotiation and stateless reset share one rate limit (§11); Retry and the `INVALID_TOKEN` close have none.

For a change to protocol code:

- Every parser, and every handler of untrusted bytes, has a cargo-fuzz target. Run the affected targets for at least 60 seconds after a change.
- Every security fix lands with a regression test. Remove the fix temporarily and confirm the test fails.
- Before and after a change to a hot path (send, receive, ACK handling, loss recovery, crypto, stream scheduling), run the relevant benchmark ([bench/README.md](../bench/README.md)) and put both numbers in the commit message. A change that makes a scenario more than 5% slower needs its reason there.
- The steady-state send and receive paths reuse buffers the connection owns and allocate nothing per packet. Inside the core, payload bytes are copied at most once in each direction (on the send side that holds for `write_owned`).

### 14.2 Supply chain

- `cargo deny`:
  - Licenses limited to MIT, Apache-2.0, BSD-3-Clause, ISC, and Unicode-3.0 (`deny.toml`).
  - `ring`, `aws-lc-rs`, `aws-lc-sys`, `openssl`, `openssl-sys`, and `cc` are banned.
- `cargo audit` runs in `scripts/ci.sh`. Any advisory fails the build, and none is ignored. RUSTSEC-2023-0071 (RSA private-key timing) was ignored while `rsa` was a 0.10 release candidate; `rsa` 0.10.0 is its patched release.
- RSA private keys are still refused, so RSA code only handles public keys, and a test proves the refusal. No dependency is a pre-release.
- A new dependency needs a recorded reason in the PR.

### 14.3 Threat model (summary)

| Threat | Mitigation |
|---|---|
| Amplification/reflection | 3× limit, 1200-byte padding, Retry |
| Handshake flood | Concurrent handshake limit, Retry above threshold |
| Memory exhaustion | Limits on CRYPTO buffers, reassembly chunks, streams, ACK ranges, datagrams, CIDs, pending CID retirements, early 0-RTT and 1-RTT datagrams |
| Optimistic ACK | Skip one random PN and treat an ACK for a never-sent PN as `PROTOCOL_VIOLATION` |
| Reflection through stateless replies | Version Negotiation and stateless reset share 100 per second; Retry and the `INVALID_TOKEN` close are unlimited, and smaller than the 1200-byte Initial that triggers them |
| Stateless reset spoofing | HMAC tokens; the endpoint looks tokens up by a secret hash and compares them in constant time |
| Tracking across migration | A migrating endpoint uses a fresh CID; a NAT rebinding keeps the CID |
| 0-RTT replay | Off by default on servers; opt-in through rustls `max_early_data_size` |
| Forged or replayed address tokens | XChaCha20-Poly1305 with 192-bit random nonces, keys rotated every 3 days, NEW_TOKEN accepted once |
| Fragmented reassembly | Chunks past the first two per stream capped per connection window; over the cap closes the connection |
| Malicious relay | End-to-end encrypted payloads, identity verified through NodeId (§14.4) |
| Peer key compromise | Out of scope; applications handle rotation |

Known limit (RFC 9000 §21.2): Initial packets are not authenticated against an on-path attacker, who can make a handshake time out.

### 14.4 P2P threat model

Each row is a requirement on the implementation: the risk, and the bound or check that stops it. A fix for any row lands with a regression test (§14.1).

| Risk | Bound or check |
|---|---|
| Dial reaches a peer with a different key | Per-dial verifier compares the proven SPKI with the dialed NodeId byte for byte; mismatch fails the handshake. Test: wrong NodeId, X.509 chain, non-Ed25519 key, no client key are each refused |
| Session ticket from one peer resumes a dial to another | Resumption off on clients, `send_tls13_tickets = 0`, no 0-RTT, one verifier per dial |
| Two spellings or weak keys for one NodeId | z-base-32 decode: 52 lowercase characters, zero padding bits; `is_weak` keys refused at parse |
| Signature reused across protocols | Distinct `\0`-terminated context per use; `verify_strict`; signed bytes are the received bytes |
| Unlisted peer reaches a handler | Allowlist checked in the TLS client verifier; no allowlist means no accept; `Allow::Any` is explicit |
| Relay Auth replayed or forwarded | Signature covers the pinned `relay_id` and a fresh 32-byte nonce |
| Relay connection flood | Per IPv4 address or IPv6 /64: 16 TCP connections, 8 before Auth, 4 TLS handshakes in progress. Per IPv6 /48: 1024 TCP connections, 64 before Auth. In total: 1024 before Auth, 64 TLS handshakes; at that total a new connection ends the oldest handshake of the source that holds the most (§12.11). The limits bound memory and keep one source from holding every slot against a newcomer; they do not promise a slot to every newcomer while many sources connect at once. 2 s to finish TLS, 5 s to Auth, 200 signature checks per second per /24 or /48 |
| Limiter state grown by spoofed sources | Every prefix or NodeId limiter is a fixed table of 4096 keyed-hash token buckets; colliding keys share a bucket (§12.11) |
| Oversized or malformed relay input | Upgrade request ≤ 4 KiB and 32 headers; WebSocket payload ≤ 1536, control ≤ 125, no 64-bit length, no fragments; wrong frame closes the session |
| Relay forwarding flood or slow receiver | 1 MiB/s per NodeId, each Send charged its length plus 64 bytes; 32 queued frames per destination; 256 MiB queued in total; drop, never block the reader |
| Session takeover flapping | Newest Auth wins, at most once per 10 s per NodeId |
| PeerGone used to probe who is online | Sent only after a Send to an absent NodeId, at most once per second per sender |
| Reflector used for reflection | Tag from the Ready key, checked in constant time; reply 51 bytes for a 68-byte request; 4 replies per second per NodeId, 64 per /24 or /48, 5000 per second in total |
| Relay path spoofed from the LAN | Socket datagrams with a source in `fd72:6177:6179::/96` dropped |
| Overlay queues grow without bound | 256 datagrams each way, 64 diverted, 1024 virtual addresses with pinning; full means drop |
| Peer names a victim as a candidate | At most 8 candidates, filtered (§12.7); probes unpadded until the address sends something; one probe round per 30 s per connection, 5 tries per candidate |
| Many connections name the same victim | Endpoint-wide probe budget: 4 `probe_path` calls (20 datagrams) per second per destination /24 or /64, shared by all connections and peers; only the peer an address has answered skips it. A candidate that failed twice backs off for that peer from 60 s, doubling to 30 min (§12.7) |
| Peer redirects us to an address it does not hold | Path adopted only after a PATH_RESPONSE from the address the challenge went to and a padded 1200-byte round trip; then congestion controlled |
| Client accepts packets from new addresses | Only datagrams of probing frames, only with `rawayan_p2p` negotiated, only after confirmation; answers stay within 3× and 4 pending responses (§10); peer-reflexive addresses go through the candidate filter before any probe |
| Linking paths through a shared CID | Each path in the table uses its own peer CID; no CID goes to two addresses (RFC 9000 §9.5) |
| CANDIDATES frame abuse | At most 8 entries, fixed families, stale rounds ignored, only the newest round retransmitted |
| Forged or rolled-back discovery record | Signature over domain, NodeId and body; highest cached `seq` kept (§12.8); `expires` at most 24 h ahead |
| Discovery record names a relay inside the dialer's network | The relay host is looked up first and only the addresses the candidate filter allows (port 443 passes too) are dialed, again on every reconnect; a relay the application names is not filtered (§12.8) |
| Discovery publish flood | Publish rate check, then signature check, then store; the NodeId comes from Auth; one per 10 s per NodeId; 100 000 records, at most 256 per publishing /24 or /48; when full, the soonest expiry in the largest prefix is evicted |
| DNS server used for amplification | Exact TXT names in the zone only, no recursion, no ANY; domain at most 150 bytes, so the reply stays under 512 bytes; 20 replies per second per /24 or /48, 2000 per second in total |
| Forged DNS answer | Random ID, fresh socket per query, answer must match ID, question and resolver address; the record signature decides anyway |
| Malicious relay | Payloads end to end under QUIC keys; identity from TLS, never from the relay's `src` stamp; metadata the relay sees is listed in §12.10 |
| rawayan-pipe open to anyone | `listen-tcp` refuses to start without `--allow` or `--allow-any`; key file must be 0600 |
| rawayan-pipe stream flood | 64 streams per connection, 256 connections, 10 s for the header |
| STUN server names a wrong address | Opt-in, at most 2 servers; the reply must match source address, transaction ID and cookie; the address passes the candidate filter and the peer's probe budget (§12.5, §12.7); a fuzz target covers the parser |

## 15. Testing

| Layer | Method | Criteria |
|---|---|---|
| Unit | Test vectors from RFC 9000 Appendix A and RFC 9001 Appendix A; behavior matches RFC 9002 Appendix A/B pseudocode | All pass |
| Property | Encode/decode roundtrips, ACK/flow-control invariants | Custom generators, no heavy dependencies |
| Fuzz | cargo-fuzz: `packet`, `frame`, `unprotect`, `transport_params`, `conn_frames` (up to 16 packets of frames per input into an established connection, with real traffic and clock steps in between, through the `fuzzing` feature; covers stream reassembly), `token`, `handshake` (up to 16 Initial packets sealed with the right keys, or raw datagrams, injected into a real handshake from the client side, the server side and a stranger) | Each target at least 1 h and until coverage stops growing, without a crash, before 1.0 |
| Simulation | Two `Connection`s on a deterministic virtual network (loss, reorder, duplication, delay, corruption, rebinding) | 100 MB transfer correct at 10% loss |
| Interop | quic-interop-runner: handshake, transfer, retry, resumption, zerortt, chacha20, keyupdate, ecn, multiplexing, transferloss, handshakeloss, blackhole, handshakecorruption, transfercorruption, amplificationlimit, rebind-port, rebind-addr, connectionmigration | Pass against quinn, quiche, ngtcp2, msquic, in both roles, apart from failures that are the peer's ([README](../README.md#interop) lists them). `crates/rawayan/examples/hq-interop.rs` is the endpoint and `interop/runner/Dockerfile` builds its image. In connectionmigration `hq-interop` moves to the preferred address the server offers |
| P2P | Docker NAT lab on a Linux host (`lab/nat/`): `--internal` bridges, NAT gateway containers with `NET_ADMIN`, no `--network host`, no sudo. Five types: none, full cone (DNAT plus fixed SNAT), address-restricted (DNAT gated by `-m recent`), port-restricted (`MASQUERADE`), symmetric (`MASQUERADE --random-fully`). Every gateway drops input on its WAN side (`iptables -A INPUT -i <wan> -j DROP`); without it conntrack takes the tuple and port-restricted pairs fail falsely | 15 unordered pairs. Direct path for every pair without a symmetric side, and for symmetric against none, full cone and address-restricted; the rest on relay with the connection intact. Reports time to `PathValidated` |
| P2P security | In-process relay capture test on the decoded `Send`/`Recv` datagrams, with the ALPN checked after removing Initial protection (§12.10); attack tests for the §14.4 rows; fuzz targets `node_id`, `ws_frame`, `http_upgrade`, `relay_frame`, `reflector`, `dns_record`, `dns_message`, `stun_reply`, `file_name` (the file-send example), and CANDIDATES in `frame` and `conn_frames` | No plaintext marker in the capture; every row has a test |
| Relay load | Relay in `docker run --cpus=2 --memory=2g --memory-swap=2g --ulimit nofile=70000:70000`, load generator in another container: 10 000 real TLS, WebSocket and Auth sessions at 500 per second, pings, 1% of nodes sending 1200-byte datagrams at 100 per second, held 10 minutes; then 10 000 reconnects in 60 s | All sessions authenticated, no disconnects, `oom_kill` 0, `memory.peak` under 1.8 GiB, p99 forward delay under 50 ms; `cpu.stat` throttling reported |
| Benchmark | `cargo bench` on loopback | The targets below |

Fuzzing stops on coverage, not on the clock: at least 1 hour per target, then until coverage has not grown for several hours. Targets that drive connection state (`conn_frames`, `token`) keep running as long as they find new coverage. Long runs keep overflow checks on. `scripts/fuzz-plateau.sh` records each target's coverage and reports how long it has been flat.

Performance targets:

- At least 1 Gbit/s on one connection over loopback (AES-128-GCM, modern x86_64 CPU).
- 1-RTT handshake; 0-RTT with resumption.
- At most 32 KiB per idle connection, excluding application buffers.
- A relay holds at least 10 000 connected nodes on 2 vCPU and 2 GB.

Every public API has rustdoc, and `rawayan-proto` keeps at least 80% line coverage.

Running quic-interop-runner:

- Build the endpoint image from the repository root with `docker build -f interop/runner/Dockerfile -t rawayan-interop .`, and list `rawayan` with that image in the runner's `implementations_quic.json`.
- Run it with `-i rawayan` so only pairs that include rawayan run, and with `--no-auto-unsupported` naming every implementation in the run. Without that flag the runner relabels a test that a client fails against every server as unsupported, which hides a client bug, and with `-i` it also crashes before writing the JSON.
- Raise the open-file limit of the endpoint containers (`ulimits: nofile` in the runner's `docker-compose.yml`). At the default 1024, the ngtcp2 server answers 404 and the quiche client panics part way through the 2000 files of `multiplexing`.
- A test that loses packets at random can fail by chance. Before calling a failure the peer's, run it again and compare with the same pair in the public matrix at interop.seemann.io.
- For connectionmigration the rawayan server offers server4:4433 and server6:4433 as preferred addresses, and `run_endpoint.sh` redirects UDP port 4433 to its socket on 443 with iptables. GSO is off in that test: segmented sends through the redirect reached the client with bad UDP checksums.

`scripts/ci.sh` runs `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test` (main workspace and `interop/`; the workspace again as a RustCrypto-only build with `--no-default-features`, and with `graviola-aead`), `cargo llvm-cov` with a gate of 80% line coverage on `rawayan-proto`, benchmark builds, `cargo deny check`, `cargo audit`, and a 60-second fuzz smoke run per target. The GitHub workflow in `.github/workflows/ci.yml` is set up to call that script on Ubuntu, to run `scripts/msrv.sh` in a second job, and to run `cargo test` on Ubuntu, macOS and Windows.

## 16. Compatibility and versioning

- MSRV 1.89 (edition 2024), the `rust-version` of graviola 0.4.4, which is on by default; on an older compiler cargo refuses to build it. `scripts/msrv.sh` checks the default and the RustCrypto-only builds on the floor. An MSRV bump counts as a minor version.
- SemVer. Before 1.0, APIs may change in minor versions.
- The P2P wire protocol is versioned from the first release: the relay path and subprotocol (`/rawayan/v1`, `rawayan-relay-1`), the Challenge version byte, the reflector magic (`RWR1`, `RWR2`), the `rawayan_p2p` transport parameter with the CANDIDATES frame, the discovery record version byte and the rawayan-pipe header (`RWPIPE1`).
