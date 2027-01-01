# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions will follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Wire format: varints, every RFC 9000 frame plus DATAGRAM (RFC 9221), long, short, Retry and Version Negotiation headers, coalesced packets, packet number coding, and the frame permission table per packet type.
- Packet protection (RFC 9001): Initial secrets, AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305, header protection, key update, the Retry integrity tag and AEAD limits.
- TLS 1.3 handshake through `rustls::quic` with an in-tree RustCrypto provider, and transport parameters (RFC 9000 §18).
- Connection state machine: three packet number spaces, ACK generation, connection ID management, stateless reset, Retry and address validation, the 3x amplification limit, idle timeout, closing and draining.
- Streams and flow control: the stream state machine, bounded reassembly buffers, stream and connection flow control, and final size checks.
- Loss detection and congestion control (RFC 9002): RTT estimation, PTO, NewReno, CUBIC, pacing, persistent congestion, ECN, and BBRv3 (`Algorithm::Bbr`) with a delivery-rate sampler.
- Paths: path validation, NAT rebinding, server-side migration with fallback, client migration (`Connection::migrate`), per-path congestion, RTT, MTU and ECN state, DPLPMTUD (RFC 8899) and DATAGRAM.
- The `rawayan` crate: one tokio driver task per endpoint over `quinn-udp` (GSO, GRO, ECN), `Connection`, `SendStream` and `RecvStream` handles, `Endpoint::rebind`, a Retry once 256 handshakes are in progress, and `examples/echo`.
- Hardening: a cargo-fuzz target per parser plus the `handshake` target, attack tests for SPEC §14.3, qlog (feature `qlog`), `tracing` spans (feature `tracing`), and `examples/hq-interop` with a quic-interop-runner image. The matrix runs against quinn, quiche, ngtcp2 and msquic in both roles.
- Release files: `LICENSE-MIT`, `LICENSE-APACHE`, `SECURITY.md` and this changelog.
- A CI workflow that runs the tests on Linux, macOS and Windows; `scripts/ci.sh` fails below 80% line coverage on `rawayan-proto`.
- Rustdoc on every public item, enforced by `missing_docs`.
- `RecvStream::read_chunk` returns a `Chunk`. Dropping it hands its buffer back, so a receiver reuses buffers instead of making glibc trim and regrow its heap for every batch it reads.
- Endpoints ask the kernel for 2 MiB socket buffers each way, the pacer's bucket holds at least one millisecond of sending, and the driver keeps each connection's state behind a pointer, so adding connections never moves whole states at once.
- Flow-control windows stop growing while the smoothed RTT is over twice the minimum, and stream windows shrink back toward their initial size then: a full path gains nothing from more credit, and on loopback the larger windows overflowed the receiver's socket buffer.
- While the driver keeps up with its socket, a receive pass ends once more than 4 more connections have something to service, so their answers leave before the driver decrypts the rest of a burst for other connections.
- Stream priority (`SendStream::set_priority`), connection statistics (`Connection::stats`), and `Algorithm::Custom` for an application's own congestion controller.
- Session resumption, `SendStream::finished`, `Connection::force_key_update`, `Connection::peer_certificates` and `Endpoint::set_server_config`.
- 0-RTT: off by default on servers, with `Connecting::into_0rtt` and `Connection::zero_rtt_accepted` on the client.
- `preferred_address` (RFC 9000 §9.6): a server offers it through `EndpointConfig`, and a client moves to it with `Endpoint::rebind_preferred`.
- Path control for P2P: `Connection::probe_path` and `switch_path`, a path table with a peer connection ID per path, keep-alive PINGs, and `Endpoint::overlay` for relayed paths.
- `rawayan-p2p`: peers are Ed25519 NodeIds, proved in TLS as raw public keys (RFC 7250) and checked on every dial. A router serves several ALPNs from one endpoint, and an allowlist decides who may connect (nobody until one is set).
- NAT traversal in `rawayan-p2p`: a relay path as fallback, hole punching from the QUIC socket, and opt-in STUN servers for extra candidate addresses.
- Signed discovery records over DNS, off until the application names a domain. Addresses a record names, the relay's included, are filtered before they are dialed.
- `rawayan-p2p` examples `p2p-chat` and `file-send`.
- `rawayan-relay`: a relay over WebSocket and TLS with a pinned key, a stateless UDP reflector, an optional DNS server for discovery records, rate and connection limits, and Prometheus metrics.
- `rawayan-pipe`: pipes a TCP service to stdin and stdout over a P2P connection, so it works as an ssh `ProxyCommand`.
- The `graviola` feature, on by default: X25519, P-256 key agreement and P-256 ECDSA through graviola on x86_64 and aarch64 CPUs that support it, with RustCrypto as the fallback. `default-features = false` gives a RustCrypto-only build.
- The `graviola-aead` feature, opt-in: packet protection through graviola as well.
- Minimum supported Rust version: 1.89.

### Changed

- A connection closes with `PROTOCOL_VIOLATION` when a packet number decodes above 2^62-1 (RFC 9000 §12.3).
- A connection closes with `KEY_UPDATE_ERROR` when newer keys protect a lower packet number than older keys did (RFC 9001 §6.4), and it drops long-header packets whose source connection ID differs from the peer's first Initial (RFC 9000 §7.2).
- A connection that runs out of packet numbers closes without sending (RFC 9000 §12.3).
- A task waiting in `open_bi` or `open_uni` since 0-RTT wakes when the handshake brings a higher stream limit.
- `rawayan-p2p` counts failed probes per peer and address instead of per address.
- The `file-send` example refuses file names that start with a dot.
- `rawayan-relay` counts each Send as its length plus 64 bytes of `--send-rate`, so a node sending 1200-byte datagrams at the default limit gets about 5% less goodput.
- `rawayan-relay` limits one IPv6 /48 to 1024 TCP connections (`--conns-per-48`) and 64 connections before Auth (`--pre-auth-per-48`), and discovery records count per /48 instead of per /64. A relay that serves many nodes in one /48 may need to raise these and `--records-per-prefix`.
- When `--tls-handshakes-total` is reached, `rawayan-relay` can end the oldest handshake of the source that holds the most to admit a new connection. The metric `rawayan_relay_handshakes_evicted` counts them.
