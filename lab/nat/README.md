# NAT lab

A Docker lab on a Linux host that puts two clients behind the five NAT types of SPEC §15 and runs a command in all 15 unordered pairs. It needs the docker group and nothing else: no sudo, no `--network host`. Every container and network is named `rawayan-natlab-*`.

## Layout

```text
                     rawayan-natlab-wan  198.51.100.0/24  (--internal)
   pub .10        gw-a .2        gw-b .3        open-a .21     open-b .22
                    |              |
     rawayan-natlab-lan-a     rawayan-natlab-lan-b   (--internal)
       10.97.1.0/24             10.97.2.0/24
       gw-a .2, host-a .10      gw-b .2, host-b .10
```

- `pub` is the public host. `punch.py` uses `reflect.py` on it, and `run-quic.sh` and `e2e.sh` run the relay there. It may bind ports below 1024 as the invoking user.
- `gw-a` and `gw-b` are the gateways (`NET_ADMIN`, `ip_forward=1`). `nat-types.sh` gives each one its type before every pair.
- `host-a` and `host-b` sit on the LANs with a default route through their gateway. A side of type `none` runs its client on `open-a` or `open-b` instead, which sit on the WAN with no NAT in front. They have `NET_ADMIN` so `run-quic.sh` can block their UDP.
- The WAN uses TEST-NET-2, so reflexive addresses look public to the candidate filter of SPEC §12.7. A 10.x WAN would be filtered out as private.
- Every container mounts this directory at `/lab`.

## NAT types

| Type | Mapping | Filtering | Rules (`nat-types.sh`) |
|---|---|---|---|
| `none` | none | none | client on `open-*`, gateway idle |
| `full` | endpoint-independent, port kept | none | `DNAT` of all inbound UDP to the host, `SNAT --to-source <wan ip>` |
| `addr` | endpoint-independent, port kept | by address | as `full`, plus `-m recent` on outbound destination addresses; other inbound UDP dropped |
| `port` | endpoint-independent | by address and port | `MASQUERADE` |
| `sym` | endpoint-dependent | by address and port | `MASQUERADE --random-fully` |
| `multi` | endpoint-independent per destination address, port kept | by address and port | `SNAT` to the gateway's own address for `pub`, and to a second WAN address (`.102` for gw-a, `.103` for gw-b) for every other host |

`multi` is the home ISP that shows a different external IP to each destination. `run.sh` does not include it in the 15 pairs; `e2e.sh` takes it in a pair name, on either side.

Every gateway also has `iptables -A INPUT -i <wan> -j DROP`. Each call to `nat-types.sh` flushes the old rules and the conntrack table, so one pair's mappings never reach the next.

## Use

From the repository root, with `<linux-host>` standing for the Docker host:

```sh
rsync -az --delete --exclude out lab/nat/ <linux-host>:rawayan-natlab/
ssh <linux-host> 'cd ~/rawayan-natlab && ./up.sh && ./run.sh -p "python3 /lab/reflect.py" "python3 /lab/punch.py"; ./down.sh'
```

- `up.sh` builds the image `rawayan-natlab:lab` (Alpine 3.18 with python3, iptables, iproute2 and conntrack-tools) and starts the seven containers. It calls `down.sh` first.
- `run.sh [-p '<public command>'] '<client command>'` runs the client command on both sides of each pair, at the same time, as the invoking user. With `-p` it first starts the public command on `pub` and stops it at the end; its output goes to `public.log`.
- `down.sh` removes every `rawayan-natlab-*` container and network. The image stays; `docker rmi rawayan-natlab:lab` removes it.
- `check-types.sh` (lab up) prints how side a's gateway maps and filters for each type.

The client command gets these variables:

| Variable | Value |
|---|---|
| `ROLE`, `PEER_ROLE` | `a` or `b` |
| `NAT`, `PEER_NAT` | `none`, `full`, `addr`, `port` or `sym` |
| `PAIR` | `<type a>-<type b>`, for example `port-sym` |
| `PAIR_DIR` | a directory both sides of the pair can read and write, for out-of-band exchange |
| `PUBLIC_IP` | `198.51.100.10` |

A pair passes when both sides exit 0. A side is killed after `TIMEOUT` seconds (default 30). Output lands in `out/$RUN/` (default `RUN=latest`): `<pair>/a.log`, `<pair>/b.log` and `summary.tsv` with both exit codes per pair.

## Plain punch matrix

`punch.py` binds one UDP socket on a random port, learns its mapping from `reflect.py` on 3478 and 3479, swaps it with the peer through `PAIR_DIR`, then sends to the peer's mapping every 50 ms for 5 s. Any source the peer answers from is added as a target (peer-reflexive). It exits 0 once it has received the peer's ack, which the peer sends only after hearing from it.

Measured on 2026-11-07, three runs of all 15 pairs after a fresh `up.sh`, all three identical:

| a \ b | none | full | addr | port | sym |
|---|---|---|---|---|---|
| none | direct | direct | direct | direct | direct |
| full | | direct | direct | direct | direct |
| addr | | | direct | direct | direct |
| port | | | | direct | fail |
| sym | | | | | fail |

13 of 15 pairs (86.7%) are direct, as SPEC §15 predicts: symmetric against port-restricted and against symmetric needs port prediction or more sockets, which rawayan does not do (SPEC §12.7). A direct pair finished in 100 to 650 ms from the start of punching; most of that spread is the start skew between the two `docker exec` calls, not the NAT.

`check-types.sh` on the same day, for side a (host-a maps one socket toward both reflector ports, then `pub` sends from a fresh port and `open-b` sends from another address):

```text
full  mapped 198.51.100.2:51521 and 198.51.100.2:51521, reached by: other-address same-address
addr  mapped 198.51.100.2:55310 and 198.51.100.2:55310, reached by: same-address
port  mapped 198.51.100.2:43057 and 198.51.100.2:43057, reached by: nobody
sym   mapped 198.51.100.2:10984 and 198.51.100.2:42566, reached by: nobody
```

With the `INPUT` drop removed from `nat-types.sh`, `port-port` failed in three of three runs, so 12 of 15 were direct. The peer's first packet reaches the gateway before the local side has sent, conntrack records it, and the outbound mapping then takes another port.

## QUIC matrix

`run-quic.sh <bin dir> [runs]` runs the same 15 pairs with `rawayan-relay` on `pub` (TCP 443, reflector on 3478 and 3479) and `p2p-chat` on the clients, through `quic.py`. The lab image is musl, so the two binaries are built static on the host; the build command is at the top of the script. Each run has three sets: `--batch` with side a listening, `--batch` with side b listening, and a fallback set where the client's UDP is cut, except to `pub`, once its path is direct. Results land in `out/quic-summary.tsv`.

Measured on 2026-11-07 with `run-quic.sh`, three runs, each with all three sets. The result was the same in all 9 runs of every pair, and all 135 pair runs exited 0:

| a \ b | none | full | addr | port | sym |
|---|---|---|---|---|---|
| none | direct | direct | direct | direct | direct |
| full | | direct | direct | direct | direct |
| addr | | | direct | direct | direct |
| port | | | | direct | relay |
| sym | | | | | relay |

13 of 15 pairs are direct (86.7%). `port-sym` and `sym-sym` stayed connected over the relay.

## End to end

`e2e.sh <bin dir> [pair...]` runs `p2p-chat`, `file-send` and `rawayan-pipe` in the given pairs (default `port-port` and `sym-sym`; type `none` is not supported, since both clients sit behind their gateway). `rawayan-relay` runs on `pub`, side a listens on `host-a` and side b dials from `host-b`:

1. `p2p-chat connect --batch 20 --wait 10`, with the listener allowing only b's NodeId.
2. `file-send` of 4 MiB of random bytes, compared by SHA-256 on both sides.
3. ssh through `rawayan-pipe`: an `sshd` started inside `host-a` on 127.0.0.1:2222 (never the Docker host's own sshd), `rawayan-pipe listen-tcp --allow <b>` in front of it, and on `host-b` an `ssh` whose `ProxyCommand` is `rawayan-pipe connect`. It runs `hostname` and hashes 1 MiB sent on stdin. Then a key outside `--allow` dials the same listener.

With `E2E_STUN=1`, `stun.py` runs on `open-a` (198.51.100.21:3478) and every client gets `--stun 198.51.100.21:3478`. Against a `multi` gateway that is the difference between a relay-only path and a direct one: `pub` sees the gateway's first address and `open-a` its second, so with a STUN candidate the peer probes both.

The image carries `openssh` for step 3. `sshd` and `ssh` run as root inside their containers, since OpenSSH needs a passwd entry and the invoking user has none there; their files stay in the containers' `/tmp`. Results land in `out/e2e/summary.tsv`.

Measured on 2026-11-07, load average about 26 on 16 cores (fuzzers at nice 19). The table holds the last two full runs, which gave the same result apart from the chat's time to direct:

| Pair | p2p-chat | file-send | ssh through rawayan-pipe | Unlisted NodeId |
|---|---|---|---|---|
| port-port | 20 of 20 echoed, direct after 317 and 66 ms | 4 MiB intact, moved from the relay to direct during the transfer | login, right hostname, 1 MiB intact | refused |
| sym-sym | 20 of 20 echoed, relay only | 4 MiB intact over the relay | login, right hostname, 1 MiB intact | refused |

The unlisted dial gets no answer at all: the listener's relay pre-filter drops its Initials (SPEC §12.3), so `rawayan-pipe connect` waits until the script's 20 s timeout kills it. The script counts the dial as refused only when all of these hold: the exit is the timeout's (143 from busybox `timeout`, 124 from coreutils), stdout is empty, stderr has no `dial` error, and the `sshd` log (`-E`, `LogLevel VERBOSE`) holds the same number of `Connection from` lines before and after the dial, at least one, from the listed login. Any other result is `NOT-REFUSED`.

## Limits

- IPv4 only.
- One host per LAN, and the two LANs use different subnets, so the private-address case of the candidate filter (same /24 on both sides) is not covered.
- The `addr` recent list never expires and conntrack keeps its default UDP timeouts, so mapping timeouts and keep-alive are not tested here.
- Pairs run one after another on one pair of gateways, so the lab cannot run two pairs at once.
