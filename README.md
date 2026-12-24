<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/rawayan-logo-dark.svg">
    <img alt="rawayan" src="docs/assets/rawayan-logo-light.svg" width="420">
  </picture>
</p>

# rawayan

rawayan is a QUIC library for Rust. QUIC (RFC 9000, 9001 and 9002) is the encrypted transport under HTTP/3: many independent streams over one UDP connection, with TLS 1.3, loss recovery and congestion control built in. On top of it, rawayan has a [peer-to-peer layer](#peer-to-peer) that dials a peer by its public key.

There are five crates:

- `rawayan` runs QUIC on tokio. An `Endpoint` owns one UDP socket and one background task, and serves many connections, as client and server at once. Streams implement `AsyncRead` and `AsyncWrite`.
- `rawayan-proto` is the protocol core and does no I/O of its own. It never opens a socket, reads the clock or draws randomness by itself. You hand it the datagrams you receive and the current time, and you send the datagrams it gives back, so it runs on any socket, async runtime or test harness. `rawayan` is built on it.
- `rawayan-p2p` is the peer-to-peer layer on `rawayan`: NodeIds, relay fallback, hole punching, an ALPN router and DNS discovery.
- `rawayan-relay` is the server that layer relies on: a relay, a UDP reflector that tells a node its public address, and an optional DNS server for discovery.
- `rawayan-pipe` is a command that pipes a TCP service to stdin and stdout over a peer-to-peer connection.

## Features

- TLS 1.3 through rustls, with a crypto provider built on the RustCrypto crates and no C libraries. The `graviola` feature, on by default, uses graviola's faster X25519 and P-256 on x86_64 and aarch64 CPUs that support it, with RustCrypto as the fallback. The opt-in `graviola-aead` feature adds graviola's AES-GCM and ChaCha20-Poly1305. `default-features = false` gives a RustCrypto-only build.
- Bidirectional and unidirectional streams with flow control, 0-RTT data, session resumption and address-validation tokens.
- Loss detection, CUBIC congestion control (NewReno and BBRv3 as options), pacing, ECN and path MTU discovery.
- Connection migration and NAT rebinding, with path validation. An endpoint that migrates uses a fresh connection ID; a NAT rebinding keeps the old one.
- Unreliable datagrams (RFC 9221).
- UDP GSO and GRO on Linux, through `quinn-udp`.
- qlog traces (feature `qlog`) and a `tracing` span per connection (feature `tracing`).

The code has no `unsafe`, and a panic on a malformed packet counts as a bug: the parsers return errors and are fuzzed. [docs/SPEC.md](docs/SPEC.md) describes the design, and [bench/RESULTS.md](bench/RESULTS.md) compares speed and memory with other QUIC libraries, including where rawayan is slower.

## Install

The crates are not on crates.io yet. Add one as a git dependency, with tokio for `rawayan`:

```toml
[dependencies]
rawayan = { git = "https://github.com/bonkzero404/rawayan" }
tokio = { version = "1", features = ["io-util", "macros", "rt-multi-thread"] }
```

`rawayan` re-exports rustls and the core as `rawayan::rustls` and `rawayan::proto`. It needs Rust 1.89 or newer (graviola's floor), on Linux, macOS or Windows.

## Quick start

An echo server and client, with the test certificates in `crates/rawayan-proto/testdata/`:

```sh
cargo run -p rawayan --example echo                          # both in one process; prints "hello from rawayan"
cargo run -p rawayan --example echo -- server 127.0.0.1:4433
cargo run -p rawayan --example echo -- client 127.0.0.1:4433 hello
```

This is the client half of [`examples/echo.rs`](crates/rawayan/examples/echo.rs). TLS configs are built with `rawayan::tls::provider()` and TLS 1.3 only:

```rust
use std::sync::Arc;

use rawayan::{Endpoint, rustls, tls};
use tokio::io::AsyncReadExt;

let mut client_tls = rustls::ClientConfig::builder_with_provider(Arc::new(tls::provider()))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots)
    .with_no_client_auth();
client_tls.alpn_protocols = vec![b"rawayan-echo".to_vec()];

let endpoint = Endpoint::client("0.0.0.0:0".parse()?)?;
let conn = endpoint.connect(Arc::new(client_tls), server, "localhost")?.await?;
let (mut send, recv) = conn.open_bi().await?;
send.write_all(b"hello").await?;
send.finish()?;
let mut reply = Vec::new();
recv.take(1 << 20).read_to_end(&mut reply).await?; // bound what the server can make us buffer
conn.close(0, b"done");
endpoint.wait_idle().await;
```

A server passes its `Arc<rustls::ServerConfig>` to `Endpoint::server(addr, tls)` and takes connections with `endpoint.accept().await`, which yields a `Connecting` to await. Dropping the last handle of a connection closes it at once and loses unacknowledged data, so await `SendStream::finished()` first when that matters.

To drive the protocol core yourself, on another runtime or in a simulation, start from [`echo_client.rs`](crates/rawayan-proto/examples/echo_client.rs) and [`echo_server.rs`](crates/rawayan-proto/examples/echo_server.rs).

## Peer-to-peer

`rawayan-p2p` names a peer by its NodeId, an Ed25519 public key that the peer proves in the TLS handshake. A connection can start over a relay and move to a direct path when hole punching succeeds; the relay stays as the fallback. The accepting side takes only the NodeIds on its allowlist, unless the application chooses to allow any, and one endpoint serves many ALPNs through its router. Discovery through signed DNS records is off until the application sets a domain. There is no public default relay, so you run your own. A relay cannot read stream data, but it does see metadata, such as which NodeIds talk, when and how much ([SPEC §12.10](docs/SPEC.md#1210-what-a-relay-can-see)).

To reach a machine's ssh server, build the two commands, put each on the `PATH` of the hosts that run it, and start a relay on a host that both sides can reach:

```sh
cargo build --release -p rawayan-relay -p rawayan-pipe    # binaries land in target/release/

# on the relay host; 203.0.113.5 stands for its public address
rawayan-relay --key relay.key --listen 203.0.113.5:8443
```

It prints `rawayan-relay: relay <node-id>@203.0.113.5:8443`. The `<node-id>@<host>:<port>` at the end of that line is the `<relay-addr>` (an IPv6 host goes in brackets, and the address then needs quotes in zsh). If the host you bind is not the one clients reach, put the reachable one there. Open TCP 8443 for the relay, and UDP 3478 and 3479 for the reflector (`--reflector-ports` changes them).

Each side of `rawayan-pipe` creates its `--key` file if it is missing and prints its own NodeId to stderr at start. The listener wants the client's NodeId up front, so get it by running `connect` once against any valid NodeId, such as the relay's. That dial prints the client's NodeId at once and fails after about 30 seconds; press Ctrl-C once you have the NodeId. A dial from a NodeId the listener does not allow fails the same way, with no message from the listener.

```sh
# on the client, once, to learn <client-node-id>
rawayan-pipe connect <relay-node-id> --key client.key --relay <relay-addr>

# on the server; prints <server-node-id>
rawayan-pipe listen-tcp --key server.key --host 127.0.0.1:22 --relay <relay-addr> --allow <client-node-id>

# on the client, with ssh running the pipe
ssh -o ProxyCommand='rawayan-pipe connect <server-node-id> --key client.key --relay <relay-addr>' user@server
```

Give each pipe that runs at the same time its own `--key`, and list each NodeId with its own `--allow`: a relay keeps one session per NodeId, so a second pipe with the same key takes over the first one's. If a connection stays on the relay, add `--stun <host:port>` on both sides; the STUN server learns your address.

In code, start with the [`p2p-chat`](crates/rawayan-p2p/examples/p2p-chat.rs) and [`file-send`](crates/rawayan-p2p/examples/file-send.rs) examples; their module docs give the command lines. [SPEC §12](docs/SPEC.md#12-p2p-layer) describes the protocol.

## Tests

```sh
cargo test                          # the workspace
(cd interop && cargo test)          # against quinn
scripts/ci.sh                       # every check the CI workflow calls
```

`scripts/ci.sh` needs `cargo-deny`, `cargo-audit`, `cargo-llvm-cov` and, for the 60-second fuzz run per target, a nightly toolchain with `cargo-fuzz` (`FUZZ_SECONDS=0` skips it). The NAT lab is in [lab/nat](lab/nat/README.md) and the relay load test in [lab/relay-load](lab/relay-load/README.md). [SPEC §15](docs/SPEC.md#15-testing) says how to run quic-interop-runner.

## Interop

The endpoint is [`hq-interop`](crates/rawayan/examples/hq-interop.rs). On 2026-11-05 it was run in quic-interop-runner against quinn, quiche, ngtcp2 and msquic, as client and as server: handshake, transfer, chacha20, retry, resumption, zerortt, keyupdate, ecn, multiplexing, longrtt, ipv6, blackhole, transferloss, handshakeloss, transfercorruption, handshakecorruption, amplificationlimit, rebind-port and rebind-addr. connectionmigration ran on 2026-11-07. rawayan passed, apart from these:

| Server | Client | Test | Why |
|---|---|---|---|
| quiche | rawayan | rebind-port, rebind-addr | quiche resends lost data to the old port only |
| quiche | rawayan | handshakecorruption, sometimes | quiche's ServerHello flight was corrupted three times in a row, within its PTO backoff |
| msquic | rawayan | handshakeloss, 1 of 2 runs | The client's Finished was lost six times while the server sat at its amplification limit, past msquic's 10 s handshake timeout |
| msquic | rawayan | rebind-port, one failure on 2026-11-07; two further runs passed | msquic's PATH_CHALLENGE to the new port was lost, and it sent the next ones to the old port only |
| rawayan | quinn | handshakeloss, 1 of 13 runs | quinn's request was lost twice and not sent again, although rawayan's ACKs showed the loss |
| rawayan | quinn, quiche, msquic | connectionmigration | The client never left the first path |
| ngtcp2 | rawayan | connectionmigration | ngtcp2's first packet on the new path carries no PATH_CHALLENGE, which the runner requires |

Skipped as unsupported by the peer: chacha20 and keyupdate with a quiche client, ecn with quiche or msquic in either role, and connectionmigration with a quinn, quiche or msquic server. `hq-interop` does not run the v2 or http3 cases.

## Status

rawayan is not ready for production use. It has had no external security audit. graviola is young and not audited; the RustCrypto-only build is one flag away. Not every fuzz target has yet run until its coverage stopped growing. The crates are not released, so APIs may change. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

MIT OR Apache-2.0, at your option. See [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE).
