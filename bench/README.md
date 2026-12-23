# Benchmark suite

Compares rawayan with quinn, quiche, ngtcp2, msquic and quic-go on a Linux host. The latest results are in [RESULTS.md](RESULTS.md). Each peer runs as a server in a container on the host network, pinned to one CPU. The rawayan perf client, pinned to four other CPUs, drives every server the same way, so differences between rows come from the server.

This suite is for comparison with the other implementations. The in-tree benchmarks measure rawayan alone:

- `cargo bench -p rawayan-proto`: the core in memory, client and server on one thread.
- `cargo bench -p rawayan --bench bulk`: one stream through the async API over loopback.
- `cd interop && cargo bench`: bulk transfer over localhost UDP, quinn and rawayan in all four pairings.
- `cargo bench -p rawayan-proto --features alloc-stats -- allocs`: heap allocations per call.

## Protocols

- **perf** ([draft-banks-quic-performance](https://datatracker.ietf.org/doc/html/draft-banks-quic-performance)), ALPN `perf`. Each stream starts with the response size as an 8-byte big-endian integer and carries the upload until FIN; the server then sends that many bytes. rawayan (`crates/rawayan/examples/perf.rs`), quinn (`perf` crate), msquic (`secnetperf`) and quic-go ([quic-go/perf](https://github.com/quic-go/perf)) speak it.
- **hq-interop** (HTTP/0.9), for quiche and ngtcp2, which ship no perf tool. Their interop images serve files from `www/`, and the client sends `GET /<bytes>`. Uploads cannot be measured this way. The `rawayan-hq` row is the rawayan server asked over hq-interop, to show what the change of protocol costs.

## Running it

On the Linux host, from the repository checkout:

```sh
bench/setup.sh                 # build or pull every peer, write a test certificate
bench/run.sh                   # every dimension, every peer, 5 rounds
bench/run.sh bulk ttfb         # some dimensions
PEERS="rawayan quinn" bench/run.sh hs
QUICK=1 FORCE=1 bench/run.sh   # small sizes, 1 round: checks the scripts, not a result
```

Everything the scripts write goes under `~/rawayan-perf` (`BENCH_HOME`; it must match `~/rawayan-*`), apart from docker's own image store. Containers are named `rawayan-bench-*`, and the scripts start and remove only those. `bench/peers.env` pins each peer: a git commit for the tools built from source, an image digest for the quiche and ngtcp2 interop images.

`RAWAYAN_FEATURES=graviola-aead bench/setup.sh rawayan` builds the rawayan image (server and every client) with that cargo feature, tags it with the feature name, and `run.sh` records it in `meta.txt`; export the same variable for `run.sh`. Unset builds the default, which includes graviola. `RAWAYAN_FEATURES=rustcrypto` builds with `--no-default-features`.

`run.sh` refuses to start when the load average is above 1.0 (`MAX_LOAD`), so stop other heavy work, such as fuzzers, first. A run writes `results/<time>-<commit>/`:

- `meta.txt`: date, kernel, CPU model, governor, load at start, CPU sets, socket buffer sysctls, the commit and image ID of every peer, and the settings;
- `results.csv`: one row per measurement (`dim,peer,dir,rep,metric,value`);
- `summary.csv`: median, min, max and count for each metric (`bench/summarize.sh DIR` rebuilds it);
- `raw/`: each client's JSON and each server's log.

## Conditions

- Release builds of every peer.
- The perf client waits between requests only when `--interval` is above 0, since a zero-length tokio sleep still waits for the next 1 ms timer tick.
- The rawayan perf server runs on a current-thread tokio runtime, as quinn's perf tool does; the rawayan perf client (which drives every peer) uses a multi-thread one.
- Server on CPU 2 (`SERVER_CPUS`), client on CPUs 4 to 7 (`CLIENT_CPUS`), through `docker run --cpuset-cpus`, the cgroup form of `taskset`. CPU 2's SMT sibling, CPU 10, is left free. Multithreaded servers (msquic, quic-go) get the same single CPU as the rest; set `SERVER_CPUS=2,3` for a two-core run and say so in the report.
- Socket buffers: the measured host gave no sudo, so every peer ran with the kernel defaults (`net.core.rmem_max` and `wmem_max` were 212992). A peer that asks for a larger buffer is capped at that. `meta.txt` records the values.
- 5 rounds (`REPS`). Rounds are the outer loop and peers the inner one, so drift on the host spreads over every peer. Each measurement starts a fresh server.
- Loopback only, apart from `bench/netem.sh` below. This suite does not cover goodput on a slow link or sharing with TCP.

## Lossy and high-latency links

`bench/netem.sh` times one stream downloading 32 MiB (`NETEM_BYTES`) over an emulated path, for rawayan, quinn and quic-go (`PEERS`), with the rawayan perf client the other dimensions use. It needs docker only. The server and the client sit on two docker networks with a router container between them. A sidecar container with `--cap-add NET_ADMIN` runs `tc qdisc netem` in the router's namespace, and the kernel loads `sch_netem` on first use, so there is no sudo. `bench/setup.sh netem` builds the sidecar image (ubuntu with `tc` and `ethtool`).

```sh
bench/netem.sh                                           # the default conditions, 3 rounds
PEERS="rawayan quinn" REPS=5 bench/netem.sh
CONDITIONS="20:0.5:50 80:2:20:16777216" bench/netem.sh   # rtt_ms:loss_percent:rate_mbit[:bytes]
```

The default conditions are RTT 20 ms with 0, 0.1 and 1% loss (the 1% one downloads 16 MiB) and RTT 80 ms with 0 and 0.1% loss, all behind a 100 Mbit/s bottleneck. Each of the router's two interfaces applies half the RTT as delay, the loss and the rate, so loss and rate hold in both directions. The queue holds rate x RTT / 8 packets (the delay line plus about one bandwidth-delay product, at least 100).

`mbit_per_s` is the bytes over the whole run with the handshake included, like `bulk`. `secs`, `handshake_us_p50` and `ttfb_us_p50` are kept too; the time to first byte minus the handshake time is one RTT, which checks the delay. `router_data_packets` and `router_data_dropped` are the router's counters for the download direction. A drop there is a random loss or a full queue, so at 0% loss it counts queue overflow. A run with no packets through the router in either direction is recorded as `run_failed`.

Both endpoints turn UDP segmentation offload off (`ethtool -K eth0 tx-udp-segmentation off`) so the router sees single datagrams. A first version put netem on the server's own interface. At 1% loss, tc counted 8 drops in 11 847 packets for rawayan and 21 in 11 832 for quinn, well under 1% and different for the two. That fits netem dropping a whole UDP GSO batch as one packet, but the cause was not tested. Through the router, drops were 0.8 to 1.2% of the packets in a short check of all three peers.

## Dimensions

| Dimension | What it measures | Client load | Metrics |
|---|---|---|---|
| `bulk` | Single-connection throughput | 1 connection, 1 stream, 4 GiB down, then 4 GiB up (perf peers only) | `mbit_per_s` |
| `cpu` | Server CPU per byte at a fixed rate | 1 stream at 1000 Mbit/s (`CPU_RATE`) for 20 s, down and up; the server is measured from second 5 to 15 | `server_cycles_per_byte`, `server_cpu_ns_per_byte`, `mbit_per_s` (check that the rate held) |
| `hs` | Full handshakes per second | 32 connections at a time (`HS_CONNS`), each closed after its handshake, for 10 s; no session resumption | `handshakes_per_s`, `handshake_us_p50/p99`, `server_cpu_us_per_handshake` |
| `mem` | Server memory per connection | 1000 connections, one 1-byte request each, then held idle 15 s; server RSS before and while they are open | `server_bytes_per_conn`, `server_rss_idle_bytes` |
| `c10k` | 10 000 active connections | 10 000 connections opened over 10 s, each sending a 1 KiB request every second, 30 times | `requests_per_s`, `request_us_p50/p99`, errors, `server_rss_bytes`, `server_cpu_cores` |
| `ttfb` | Time to first byte | One new connection at a time for 10 s, each asking for 1 byte; time from the connect call to the first response byte | `ttfb_us_p50/p99`, `handshake_us_p50` |
| `rps` | Small-request rate | 4 connections with 32 streams in flight each, 1 KiB responses, for 10 s | `requests_per_s`, `request_us_p50/p99` |
| `own` | Each tool's own client against its own server (quinn, msquic, quic-go) | Bulk download; quic-go also its handshake test | raw logs in `raw/`, read by hand |

Every size and duration above is a variable at the top of `run.sh`.

`cpu` reads hardware cycles with `perf stat -p` when the kernel allows it. The measured host has `kernel.perf_event_paranoid=4`, which blocks `perf` for normal users; with it set to 2 or lower (by someone with sudo) the cycle columns fill in. Until then only `server_cpu_ns_per_byte` is reported: the server's user and system time from `/proc/<pid>/stat`, in 10 ms ticks. Servers run as the invoking user so that `perf` may attach to them.

## Reporting

A result is reportable only from a run without `QUICK` or `FORCE`. Give:

- the hardware, kernel and governor, and the load at start (from `meta.txt`);
- the commit of rawayan and of each peer, or the image digest for quiche and ngtcp2;
- the CPU sets and socket buffer sizes;
- for each metric, the median and the range over the rounds, with the count, for example `4810 Mbit/s (4620 to 4950, n=5)`;
- which rows used hq-interop instead of perf.

Report numbers only. A run with any failed request or handshake records only `run_failed` (counted in `summary.csv`), so it never enters a median. A peer whose runs failed gets "failed" and the reason from its log, not a guess.

## What has and has not been checked

- `examples/perf` passes its tests (`cargo test -p rawayan --example perf`) and every client mode above ran against it on macOS. Its hq-interop mode has been tried against its own server only.
- The scripts have run on one Linux host (16 CPUs, kernel 6.17, docker with buildx, `jq`, `python3`, `perf_event_paranoid=4`).
- Every peer's image has been built and run. quic-go's 10,000-connection run failed in every round of the 2026-11-09 and 2026-11-11 runs, and the cause was not found.
- The quiche app server may read each file into memory before sending it; if so, its `bulk` row includes that read.
- `bench/netem.sh` ran on 2026-11-11 with 5 rounds for rawayan, quinn and quic-go. Not checked: the shaped rate against an independent measurement (the 0% loss runs reach 90 to 91 Mbit/s of QUIC payload on the 20 ms path), queue sizes other than about one bandwidth-delay product, and msquic, quiche and ngtcp2.
