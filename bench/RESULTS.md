# Benchmark results

How rawayan compares with other QUIC implementations on one Linux host, over loopback and over an emulated link. rawayan wins some of these and loses others. The code has changed since these runs, so measure again before relying on a number. [README.md](README.md) describes the harness.

## Setup

- AMD Ryzen 7 8700F (16 logical CPUs), governor `powersave`, Linux 6.17.0-40-generic.
- Loopback, with the server in a container on CPU 2 and the rawayan perf client on CPUs 4 to 7. The same client drives every server.
- Kernel default socket buffers (`rmem_max` and `wmem_max` 212992).
- Peers are pinned in [peers.env](peers.env): quinn `aa61ce996b97`, msquic `53e07b86fbdc` and quic-go/perf `03c9beb39367` (upstream `HEAD` on 2026-11-05), and interop images for quiche and ngtcp2. Those two speak hq-interop, which has no upload.
- Each cell is a median, with the minimum and maximum in parentheses. "Level" below means the two ranges overlap, so the gap between the medians is not a result.

## Against quinn, 2026-11-13

3 rounds per build. "Default" is graviola key exchange and ECDSA with RustCrypto packet protection. Each build has its own quinn column, measured in the same run.

The rawayan perf server ran on a current-thread tokio runtime, as quinn's perf tool does. On a multi-thread runtime with one worker, the default build did 392,462 requests per second against quinn's 418,651 in the same set (6.3% lower). Expect that figure from an application on a multi-thread runtime.

| Measure | rawayan default | quinn | rawayan `graviola-aead` | quinn |
|---|---|---|---|---|
| Handshakes per second (32 at a time) | 8,473 (8,437 to 8,496) | 6,388 (6,356 to 6,450) | 8,341 (8,266 to 8,425) | 6,345 (6,342 to 6,379) |
| Handshake p50, µs | 2,860 (2,830 to 2,870) | 4,137 (4,087 to 4,194) | 2,885 (2,874 to 2,952) | 4,152 (4,150 to 4,173) |
| Handshake p99, µs | 4,817 (4,808 to 4,820) | 6,302 (6,267 to 6,338) | 4,902 (4,825 to 5,023) | 6,344 (6,280 to 6,394) |
| Server CPU per handshake, µs | 101.0 (100.8 to 101.1) | 156.0 (154.5 to 156.0) | 101.8 (101.5 to 104.9) | 155.9 (155.6 to 156.0) |
| First byte p50, µs | 409 (408 to 411) | 460 (459 to 461) | 411 (410 to 412) | 460 (459 to 460) |
| First byte p99, µs | 603 (599 to 623) | 688 (608 to 701) | 578 (561 to 581) | 632 (623 to 680) |
| Request rate, 4 connections of 32 requests | 430,245 (428,369 to 435,766) | 418,241 (418,170 to 426,270) | 468,900 (465,548 to 471,904) | 414,472 (410,148 to 417,023) |
| Request latency p50, µs | 294 (289 to 295) | 303 (297 to 303) | 269 (267 to 271) | 306 (304 to 309) |
| Request latency p99, µs | 444 (441 to 446) | 430 (423 to 430) | 418 (414 to 421) | 433 (433 to 437) |
| Bulk download, Mbit/s | 9,153 (7,933 to 9,272) | 8,404 (8,318 to 8,555) | 11,507 (10,562 to 11,695) | 9,167 (9,045 to 9,376) |
| Bulk upload, Mbit/s | 8,048 (7,983 to 8,106) | 9,608 (9,435 to 9,628) | 11,016 (10,782 to 11,187) | 12,873 (12,797 to 13,087) |
| CPU per byte, download at 1000 Mbit/s, ns | 1.296 (1.296 to 1.312) | 1.384 (1.384 to 1.392) | 1.016 (1.008 to 1.024) | 1.392 (1.392 to 1.408) |
| CPU per byte, upload at 1000 Mbit/s, ns | 1.152 (1.112 to 1.160) | 1.048 (1.024 to 1.064) | 0.944 (0.896 to 0.968) | 1.072 (1.064 to 1.072) |
| 10,000 connections: server CPU, cores | 0.194 (0.193 to 0.194) | 0.219 (0.216 to 0.220) | 0.191 (0.190 to 0.192) | 0.218 (0.217 to 0.220) |
| 10,000 connections: request latency p50, µs | 388 (384 to 397) | 355 (354 to 356) | 383 (380 to 397) | 350 (343 to 354) |
| 10,000 connections: request latency p99, µs | 1,303 (1,209 to 1,379) | 1,154 (1,145 to 1,200) | 1,279 (1,252 to 1,397) | 1,137 (1,104 to 1,142) |
| 10,000 connections: server RSS, MiB | 217.2 (217.1 to 217.6) | 358.5 (358.4 to 358.6) | 220.7 (220.7 to 221.2) | 358.5 (358.4 to 358.6) |
| Memory per idle connection (1000 held), KiB | 24.0 (24.0 to 24.1) | 31.3 (31.2 to 31.3) | 24.4 (24.3 to 24.4) | 31.2 (31.2 to 31.3) |

No request or handshake errors in any round. The 10,000-connection request rate equals the offered load for both, so it is not listed.

- Default build, rawayan ahead, with the current-thread server: handshakes, server CPU per handshake, first byte p50, request rate, request latency p50, CPU per byte downloading, server CPU and RSS at 10,000 connections, memory per idle connection.
- Default build, level: first byte p99 and bulk download.
- Default build, rawayan behind: bulk upload (16.2% lower), CPU per byte uploading (9.9% higher), request latency p99 (3.3% higher), request latency at 10,000 connections (p50 9.3% higher, p99 12.9% higher).
- `graviola-aead`, rawayan behind: bulk upload (14.4% lower) and request latency at 10,000 connections (p50 9.4% higher, p99 12.5% higher).

The causes of the bulk upload gap and the 10,000-connection latency gap were not known at the time of the run. SPEC [§8](../docs/SPEC.md#8-streams-and-flow-control) and [§11](../docs/SPEC.md#11-endpoint-and-io) describe later changes that address them, and this table has not been rerun since.

## Against five implementations, 2026-11-11

5 rounds. This run used the RustCrypto-only rawayan build (`--no-default-features` today) and an older rawayan server and client than the run above. In the request-rate test, the load generator of that date waited for a 1 ms timer tick after every request, which capped every server near 128,000 per second. The wait is not part of the reported latency. Under that load, rawayan against quinn did 109,111 against 91,871 requests per second, with a request latency p50 of 465 against 286 µs and p99 of 1,072 against 645 µs.

| Server | Bulk download, Mbit/s | Bulk upload, Mbit/s | CPU per byte, download, ns | CPU per byte, upload, ns |
|---|---|---|---|---|
| rawayan | 10,119 (9,902 to 10,199) | 10,534 (10,443 to 10,723) | 1.376 (1.352 to 1.384) | 1.280 (1.136 to 1.352) |
| rawayan (hq-interop) | 10,074 (9,520 to 10,148) | n/a | 1.376 (1.352 to 1.392) | n/a |
| quinn | 9,072 (8,789 to 9,562) | 10,418 (10,396 to 10,500) | 1.416 (1.368 to 1.432) | 1.016 (0.992 to 1.216) |
| msquic | 9,287 (9,164 to 9,473) | 10,196 (10,084 to 10,221) | 1.056 (1.032 to 1.056) | 1.016 (0.992 to 1.032) |
| quic-go | 8,258 (8,240 to 8,270) | 6,386 (6,377 to 6,451) | 1.712 (1.552 to 1.720) | 1.784 (1.784 to 1.808) |
| quiche (hq) | 4,357 (4,320 to 4,475) | n/a | 1.400 (1.368 to 1.432) | n/a |
| ngtcp2 (hq) | 5,694 (5,606 to 5,725) | n/a | 2.352 (2.328 to 2.440) | n/a |

| Server | Handshakes per second | Handshake p50, ms | Handshake p99, ms | Server CPU per handshake, µs | Memory per idle connection, KiB |
|---|---|---|---|---|---|
| rawayan | 3,704 (3,687 to 3,728) | 7.60 (7.57 to 7.63) | 10.77 (10.76 to 10.98) | 192.0 (191.2 to 192.9) | 24.8 (24.7 to 24.9) |
| rawayan (hq-interop) | 3,696 (3,643 to 3,699) | 7.63 (7.60 to 7.68) | 10.86 (10.81 to 11.02) | 192.8 (192.0 to 192.9) | 24.7 (24.7 to 24.9) |
| quinn | 5,158 (5,120 to 5,218) | 5.06 (4.94 to 5.12) | 9.12 (9.05 to 9.17) | 168.2 (166.2 to 168.7) | 31.2 (31.1 to 31.2) |
| msquic | 376 (292 to 981) | 0.81 (0.76 to 0.85) | 2,999 (1,001 to 3,001) | 546.2 (522.3 to 724.7) | 66.5 (66.3 to 66.6) |
| quic-go | 1,025 (1,023 to 1,027) | 30.22 (30.17 to 30.31) | 42.83 (42.16 to 43.06) | 975.8 (975.0 to 977.4) | 58.7 (57.9 to 59.9) |
| quiche (hq) | 2,456 (2,438 to 2,482) | 9.96 (9.81 to 10.12) | 29.70 (29.03 to 29.80) | 407.2 (403.0 to 410.1) | 29.1 (29.0 to 29.1) |
| ngtcp2 (hq) | 1,545 (1,524 to 1,566) | 16.86 (16.57 to 16.94) | 20.62 (20.23 to 21.06) | 647.9 (638.7 to 656.3) | 299.4 (299.4 to 299.7) |

| Server | First byte p50, µs | First byte p99, µs | 10,000 connections: p50, µs | p99, µs | RSS, MiB | CPU, cores |
|---|---|---|---|---|---|---|
| rawayan | 894 (887 to 912) | 1,307 (1,152 to 1,381) | 432 (428 to 464) | 1,673 (1,632 to 1,744) | 238.7 (238.6 to 238.9) | 0.281 (0.280 to 0.282) |
| rawayan (hq-interop) | 895 (889 to 901) | 1,347 (1,320 to 1,369) | 431 (424 to 449) | 1,678 (1,610 to 1,752) | 238.7 (238.6 to 239.0) | 0.282 (0.281 to 0.283) |
| quinn | 826 (824 to 845) | 1,145 (1,083 to 1,178) | 297 (293 to 308) | 1,205 (1,060 to 1,245) | 358.3 (358.0 to 358.5) | 0.212 (0.209 to 0.214) |
| msquic | 996 (988 to 999) | 1,413 (1,353 to 1,471) | 444 (438 to 460) | 2,289 (2,155 to 2,434) | 668.8 (664.5 to 671.0) | 0.449 (0.439 to 0.451) |
| quic-go | 1,814 (1,808 to 1,820) | 2,189 (2,171 to 2,210) | n/a | n/a | n/a | n/a |
| quiche (hq) | 807 (801 to 814) | 1,129 (1,072 to 1,172) | 7,437 (7,406 to 7,676) | 16,068 (15,703 to 17,390) | 289.5 (289.3 to 289.8) | 1.000 (0.999 to 1.001) |
| ngtcp2 (hq) | 1,448 (1,442 to 1,516) | 2,741 (2,692 to 2,997) | 1,015 (1,001 to 1,028) | 1,437,470 (1,393,410 to 1,468,880) | 1,965.7 (1,965.4 to 1,966.3) | 0.602 (0.592 to 0.604) |

- rawayan has the least memory per idle connection, and its bulk download range is above msquic's and quinn's.
- quinn does more handshakes per second (5,158 against 3,704) with lower handshake and first byte latency, and less server CPU and latency at 10,000 connections. msquic needs the least CPU per byte downloading.
- msquic's handshake rate is noisy: round to round it ran from 0.78 to 2.61 times its median.
- quic-go's 10,000-connection run failed in all 5 rounds. An earlier run's log points to a likely cause, a receive buffer capped by the host's `rmem_max`; it was not confirmed.
- The client drives every server, and some peers' handshake, first byte and bulk figures moved when the client's build changed. Compare rows within one run only.

## Lossy and high-latency links, 2026-11-11

`netem.sh`, 5 rounds, RustCrypto-only rawayan build. One stream downloads 32 MiB (16 MiB at 1% loss) through a 100 Mbit/s bottleneck. Mbit/s over the whole run, handshake included.

| Path | rawayan | quinn | quic-go |
|---|---|---|---|
| 20 ms RTT, no loss | 90.2 (90.2 to 90.3) | 90.3 (90.3 to 90.4) | 91.4 (91.0 to 91.4) |
| 20 ms, 0.1% loss | 32.0 (23.9 to 33.9) | 28.1 (22.1 to 31.2) | 34.4 (28.4 to 43.2) |
| 20 ms, 1% loss (16 MiB) | 7.3 (7.0 to 9.0) | 6.8 (6.0 to 7.7) | 9.0 (8.6 to 10.3) |
| 80 ms RTT, no loss | 75.1 (75.0 to 75.2) | 74.4 (74.4 to 74.5) | 79.0 (78.9 to 79.0) |
| 80 ms, 0.1% loss | 11.4 (6.9 to 29.4) | 8.1 (6.0 to 11.9) | 10.2 (7.9 to 11.9) |

Without loss rawayan is level with quinn at 20 ms and ahead by under 1% at 80 ms, and quic-go is ahead of both. With loss rawayan's medians are above quinn's, with overlapping ranges in all three conditions. quic-go has the highest median in four of the five.

## Caveats

- One machine, one server CPU, loopback or an emulated path. Nothing here covers real networks, several server cores, other CPUs or long runs.
- The quinn, msquic and quic-go builds are pinned upstream commits, not tuned.
- The host is shared, and a disturbance during a run is not ruled out; the load average was read once, at the start (under 1.0).
- The loopback upload figures in SPEC §8 are from after these runs and were not measured against the other implementations.

## Repeating it

On a Linux host with docker, from the repository root:

```sh
bench/setup.sh                                        # build or pull every peer
bench/run.sh                                          # every dimension, every peer, 5 rounds
PEERS="rawayan quinn" REPS=3 bench/run.sh             # the first table's setting
REPS=5 bench/netem.sh                                 # the lossy links
```

For the `graviola-aead` or RustCrypto-only builds, export `RAWAYAN_FEATURES=graviola-aead` or `rustcrypto` for both `setup.sh` and `run.sh`. Results are written under `~/rawayan-perf/results/`.
