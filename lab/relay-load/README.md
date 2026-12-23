# Relay load test

This test checks that one `rawayan-relay` on 2 vCPU and 2 GB holds 10 000 nodes (SPEC §15). The relay and the load generator run in separate containers on one `--internal` Docker network on one Linux host. Neither container uses `--network host`.

- Relay: `docker run --cpus=2 --memory=2g --memory-swap=2g --ulimit nofile=70000:70000`, image `ubuntu:24.04`, port 4443, Prometheus metrics on the container address.
- Generator: `crates/rawayan-relay/src/bin/load.rs`, in a container with `--cpus=4`, the same nofile limit and `net.ipv4.ip_local_port_range=1024 65000`.

## What the generator does

1. Opens 10 000 real sessions at 500 per second. Each one does TCP, TLS 1.3 pinned to the relay key, the WebSocket upgrade, Challenge, Auth and Ready. Every node has its own Ed25519 key. A refused attempt is retried up to 20 times, and each retry is counted.
2. Holds them for 10 minutes. Every node sends a WebSocket ping every 30 s at its own offset and answers the relay's pings. Node 0, 100, 200 and so on (1%, 100 nodes) each send a 1200-byte datagram every 10 ms to the next node. The first 8 bytes carry the send time, so the receiver measures the forward delay from send to receive on one clock.
3. Reconnects every node over 60 s with the same key. The storm is 10 000 reconnects, about 167 per second.
4. Waits 30 s more, scrapes the relay metrics and prints the checks.

A disconnect is any session that ends without the generator asking for it. The generator exits 1 if a node fails to authenticate or reconnect, if any session disconnects, or if the hold-phase p99 delay is 50 ms or more. `run.sh` then reads `memory.peak`, `memory.events` and `cpu.stat` from the relay's cgroup and fails if `oom_kill` is not 0 or `memory.peak` reaches 1.8 GiB. It also records the relay container's Docker state and fails if the relay is no longer running or Docker reports it OOM-killed, since a dead relay leaves no cgroup files to read.

## Caps raised for the test

All sessions come from the generator's one address, so the per-address caps would stop it at 16 connections. `run.sh` raises each one to the matching global cap and leaves the global caps at their defaults:

| Flag | Default | Test value | Global cap left in place |
|---|---|---|---|
| `--conns-per-addr` | 16 | 20 000 | `--max-sessions` 20 000 |
| `--pre-auth-per-addr` | 8 | 1024 | `--pre-auth-total` 1024 |
| `--tls-handshakes-per-addr` | 4 | 64 | `--tls-handshakes-total` 64 |
| `--sig-checks-per-prefix` (per /24) | 200/s | 100 000/s | none |

## Running it

Build on the Linux host, then run from the repository root there:

```sh
cargo build --release -p rawayan-relay --bins
BIN=$CARGO_TARGET_DIR/release lab/relay-load/run.sh
```

The binaries, logs, the relay key and the cgroup files go to `~/rawayan-relay-load/out/<time>-<pid>/` (`WORK` moves it). Any extra arguments go to the generator, for example `--nodes 500 --hold 20 --storm 5` for a quick check. Run `load` with no flags to print its usage. The containers and the network carry the script's PID in their names, so two runs on one host do not touch each other. The script removes its own containers and network when it exits, also on failure.

## Results, 2026-11-07

The host ran Ubuntu 24.04 with 16 cores and kernel 6.17, with fuzzers running at nice 19 and another relay test at nice 5. The load average was 17.4 at the start and 19.1 at the end.

| Measure | Result | Pass rule |
|---|---|---|
| Authenticated | 10 000 of 10 000 in 20.0 s (500/s), 0 retries | all |
| Disconnects | 0 | 0 |
| Reconnect storm | 10 000 of 10 000 in 60.1 s, 0 retries, 0 failures | all |
| Sessions on the relay at the end | 10 000 | |
| `memory.peak` | 237 125 632 bytes (226 MiB) | under 1.8 GiB |
| `memory.events` `oom_kill` | 0 (`max` 0, `oom` 0) | 0 |
| `cpu.stat` | `usage_usec` 248 528 318 over about 710 s (0.35 CPU on average), `nr_periods` 7113, `nr_throttled` 0, `throttled_usec` 0 | reported |
| Forward delay, hold (5 999 896 datagrams) | p50 1.6 ms, p99 5.1 ms, p99.9 5.8 ms, max 28.7 ms | p99 under 50 ms |
| Forward delay, storm and after (900 627) | p50 1.5 ms, p99 5.4 ms, p99.9 7.2 ms, max 176.2 ms | |
| Session setup, connect to Ready (20 000) | p50 1.5 ms, p99 11.1 ms, max 34.7 ms | |
| Frames forwarded | 7 002 679 (8.4 GB) | |
| Frames dropped | 0 for rate, 0 for a full queue, 110 with no session | |

The 110 frames with no session were sent to a neighbour that had not authenticated yet in the ramp, or was between connections in the storm. Each one was answered with PeerGone. They do not count as disconnects.

### Do the 64 global TLS slots throttle 500/s?

They do not. At 500 per second the relay refused no connection for want of a handshake slot (`conns_refused{reason="handshakes"}` 0), and no TLS handshake failed or timed out. Two short runs (10 000 nodes, 10 s hold, 10 s storm) found where the slots start to bind:

| Target rate | Reached | Refused for a handshake slot | Setup p99 |
|---|---|---|---|
| 2000/s | 1988/s | 17 | 60.8 ms |
| 5000/s | 1967/s | 31 538 | 4.2 s |

With 64 slots and 2 CPUs, the relay completes about 2000 handshakes per second. Above that rate it refuses the extra connections, and the clients' retries spread them out. Neither run throttled the CPU or used more than 231 MiB.

## Limits of this test

- Generator and relay share one host, so the network adds well under a millisecond. The delay numbers measure the relay and the generator's own scheduling, and leave out WAN latency.
- The generator reuses the test client in `crates/rawayan-relay/tests/client/mod.rs`, not `rawayan_p2p::relay_client`. It speaks the same frames and, like the real client, sets `TCP_NODELAY`.
- No discovery Publish, reflector or DNS traffic was sent.
