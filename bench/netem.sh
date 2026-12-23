#!/usr/bin/env bash
# Single-stream bulk download over an emulated link: delay, random loss and a bottleneck rate.
# See bench/README.md. Needs the images from bench/setup.sh (rawayan, the peers, netem).
#
#   bench/netem.sh                                   every condition, rawayan quinn quicgo, REPS rounds
#   PEERS="rawayan quinn" REPS=5 bench/netem.sh
#   CONDITIONS="20:0.5:50 80:2:20:16777216" bench/netem.sh   rtt_ms:loss_percent:rate_mbit[:bytes]
#   QUICK=1 FORCE=1 bench/netem.sh                   one small run per peer: checks the script only
#
# Client and server sit on two docker networks with a router container between them. The router
# shapes each direction with tc netem; no sudo, because a sidecar with NET_ADMIN joins its namespace.
# Endpoints segment UDP in software so netem sees single datagrams; on a sender it dropped far fewer
# packets than the configured loss (see README).
set -euo pipefail
. "$(dirname "$0")/common.sh"

PEERS="${PEERS:-rawayan quinn quicgo}"
PORT="${PORT:-14433}"
SERVER_CPUS="${SERVER_CPUS:-2}"
CLIENT_CPUS="${CLIENT_CPUS:-4-7}"
MAX_LOAD="${MAX_LOAD:-1.0}"
if [ "${QUICK:-0}" = 1 ]; then
    : "${REPS:=1}" "${NETEM_BYTES:=8388608}" "${CONDITIONS:=20:0.1:100}"
fi
REPS="${REPS:-3}"
NETEM_BYTES="${NETEM_BYTES:-33554432}"
RUN_TIMEOUT="${RUN_TIMEOUT:-240}"
CONDITIONS="${CONDITIONS:-20:0:100 20:0.1:100 20:1:100:16777216 80:0:100 80:0.1:100}"

read -ra PEER_LIST <<<"$PEERS"
read -ra COND_LIST <<<"$CONDITIONS"

read -r load _ </proc/loadavg
if [ "${FORCE:-0}" != 1 ] && awk -v l="$load" -v m="$MAX_LOAD" 'BEGIN { exit !(l > m) }'; then
    die "load average $load is above $MAX_LOAD; pause the fuzzers, or FORCE=1 for a run you will not report"
fi
peer_image() {
    case $1 in
        rawayan) echo "$RAWAYAN_IMAGE" ;;
        quinn) echo "$QUINN_IMAGE" ;;
        quicgo) echo "$QUICGO_IMAGE" ;;
        *) die "netem.sh runs rawayan, quinn and quicgo, not $1" ;;
    esac
}
for img in "$RAWAYAN_IMAGE" "$NETEM_IMAGE" $(for p in "${PEER_LIST[@]}"; do peer_image "$p"; done); do
    docker image inspect "$img" >/dev/null 2>&1 || die "no image $img; run bench/setup.sh"
done

OUT="$BENCH_HOME/results/$(date -u +%Y%m%dT%H%M%SZ)-$RAWAYAN_COMMIT-netem"
mkdir -p "$OUT/raw"
CSV="$OUT/results.csv"
echo "dim,peer,dir,rep,metric,value" >"$CSV"
ME="$(id -u):$(id -g)"
NA=rawayan-bench-netem-a NB=rawayan-bench-netem-b
R=rawayan-bench-netem-router S=rawayan-bench-netem-server C=rawayan-bench-netem-client
DIM=netem

rm_containers() { docker rm -f "$R" "$S" "$C" >/dev/null 2>&1 || true; }
cleanup() {
    rm_containers
    docker network rm "$NA" "$NB" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
docker network create "$NA" >/dev/null
docker network create "$NB" >/dev/null
SUBNET_A="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NA")"
SUBNET_B="$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$NB")"

image_id() { docker image inspect --format '{{.Id}}' "$1" 2>/dev/null || echo missing; }
{
    echo "date: $(date -u +%FT%TZ)"
    echo "host: $(hostname)"
    echo "kernel: $(uname -r)"
    echo "cpu: $(lscpu | sed -n 's/^Model name: *//p')"
    echo "load average at start: $load"
    echo "server cpus: $SERVER_CPUS, client cpus: $CLIENT_CPUS"
    echo "rawayan: $RAWAYAN_COMMIT $(image_id "$RAWAYAN_IMAGE") features: ${RAWAYAN_FEATURES:-none}"
    echo "quinn: $QUINN_COMMIT $(image_id "$QUINN_IMAGE")"
    echo "quic-go/perf: $QUICGO_PERF_COMMIT $(image_id "$QUICGO_IMAGE")"
    echo "settings: REPS=$REPS NETEM_BYTES=$NETEM_BYTES RUN_TIMEOUT=$RUN_TIMEOUT PEERS=\"$PEERS\" QUICK=${QUICK:-0} FORCE=${FORCE:-0}"
    echo "conditions (rtt_ms:loss_percent:rate_mbit[:bytes]): $CONDITIONS"
    echo "path: client -> router -> server on two docker bridges; the router's egress on each side is"
    echo "  tc netem delay rtt/2, loss, rate and a queue of rate*rtt/8 packets (min 100), so loss and rate apply"
    echo "  in both directions and the base RTT is the first field. Metric: bytes over wall time, handshake included."
} >"$OUT/meta.txt"

put() { echo "$DIM,$PEER,$1,$REP,$2,$3" >>"$CSV"; }
# A run with failed requests or handshakes records only run_failed, so it stays out of the medians.
record() { # label json metric...
    local label=$1 json=$2 ok
    shift 2
    ok="$(jq -r '((.request_errors // 0) + (.handshake_errors // 0)) == 0' "$json" 2>/dev/null || true)"
    if [ "$ok" != true ]; then
        put "$label" run_failed 1
        return 1
    fi
    for m in "$@"; do put "$label" "$m" "$(jq -r ".$m // empty" "$json" 2>/dev/null)"; done
}

# A sidecar with NET_ADMIN in a container's network namespace; the peer images run as a plain user.
side() { docker run --rm --net "container:$1" --cap-add NET_ADMIN --entrypoint sh "$NETEM_IMAGE" -c "$2"; }
ip_in() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
dev_of() { docker exec "$R" sh -c "ip -o -4 addr show | awk '{ split(\$4, a, \"/\"); if (a[1] == \"$1\") print \$2 }'"; }

start_server() { # peer
    local run=(docker run -d --name "$S" --network "$NB" --cpuset-cpus "$SERVER_CPUS" --user "$ME"
        -v "$BENCH_HOME/certs:/certs:ro")
    case $1 in
        rawayan) "${run[@]}" "$RAWAYAN_IMAGE" server "0.0.0.0:$PORT" ;;
        quinn) "${run[@]}" "$QUINN_IMAGE" server --listen "0.0.0.0:$PORT" ;;
        quicgo) "${run[@]}" "$QUICGO_IMAGE" server "--address=0.0.0.0:$PORT" ;;
    esac >/dev/null
}

build_path() { # peer rtt loss rate
    local rtt=$2 loss=$3 rate=$4 half limit ra rb d
    docker run -d --name "$R" --network "$NA" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
        --entrypoint sleep "$NETEM_IMAGE" infinity >/dev/null
    docker network connect "$NB" "$R"
    start_server "$1"
    docker run -d --name "$C" --network "$NA" --cpuset-cpus "$CLIENT_CPUS" --user "$ME" \
        --entrypoint sleep "$RAWAYAN_IMAGE" infinity >/dev/null
    ra="$(ip_in "$R" "$NA")" rb="$(ip_in "$R" "$NB")" SERVER_IP="$(ip_in "$S" "$NB")"
    side "$S" "for _ in \$(seq 50); do [ -n \"\$(ss -Huln 'sport = :$PORT')\" ] && break; sleep 0.2; done
        [ -n \"\$(ss -Huln 'sport = :$PORT')\" ] || exit 3
        ethtool -K eth0 tx-udp-segmentation off && ip route add $SUBNET_A via $rb"
    side "$C" "ethtool -K eth0 tx-udp-segmentation off && ip route add $SUBNET_B via $ra"
    DEV_A="$(dev_of "$ra")" DEV_B="$(dev_of "$rb")"
    half="$(awk -v r="$rtt" 'BEGIN { print r / 2 }')"
    limit="$(awk -v r="$rtt" -v m="$rate" 'BEGIN { l = int(m * r / 8); print (l < 100 ? 100 : l) }')"
    for d in "$DEV_A" "$DEV_B"; do
        docker exec "$R" tc qdisc add dev "$d" root netem delay "${half}ms" loss "${loss}%" \
            rate "${rate}mbit" limit "$limit"
    done
}

# "sent dropped" packets at a router interface, as tc counts them (a drop is a random loss or a full queue).
qdisc_counts() { awk '/ Sent /{ gsub(/[(),]/, ""); print $4, $7 }' "$1"; }

run_one() { # rtt loss rate bytes
    local label="rtt${1}ms_loss${2}pct_${3}mbit" j sent drop ack rc=0
    TAG="$label.$PEER.$REP"
    j="$OUT/raw/$TAG.json"
    if ! build_path "$PEER" "$1" "$2" "$3"; then
        put "$label" run_failed 1
        return 1
    fi
    timeout "$RUN_TIMEOUT" docker exec "$C" /usr/local/bin/rawayan-perf client "$SERVER_IP:$PORT" \
        --download "$4" >"$j" || rc=$?
    docker exec "$R" tc -s qdisc show dev "$DEV_A" >"$OUT/raw/$TAG.data.tc.txt"
    docker exec "$R" tc -s qdisc show dev "$DEV_B" >"$OUT/raw/$TAG.ack.tc.txt"
    docker logs "$S" >"$OUT/raw/$TAG.server.log" 2>&1 || true
    read -r sent drop <<<"$(qdisc_counts "$OUT/raw/$TAG.data.tc.txt")"
    read -r ack _ <<<"$(qdisc_counts "$OUT/raw/$TAG.ack.tc.txt")"
    # Nothing counted on a side means the packets bypassed the router and the numbers are unshaped.
    if [ "$rc" != 0 ] || [ "${sent:-0}" -eq 0 ] || [ "${ack:-0}" -eq 0 ]; then
        put "$label" run_failed 1
        return 1
    fi
    record "$label" "$j" mbit_per_s secs handshake_us_p50 ttfb_us_p50 request_errors || return 1
    put "$label" router_data_packets "$sent"
    put "$label" router_data_dropped "$drop"
}

# Rounds outermost, then conditions, peers innermost: drift on the host spreads over every peer.
for REP in $(seq "$REPS"); do
    for cond in "${COND_LIST[@]}"; do
        IFS=: read -r rtt loss rate bytes <<<"$cond"
        [ -n "$rate" ] || die "condition $cond is not rtt_ms:loss_percent:rate_mbit[:bytes]"
        for PEER in "${PEER_LIST[@]}"; do
            say "round $REP/$REPS: rtt ${rtt} ms, loss ${loss}%, ${rate} Mbit/s, $PEER"
            run_one "$rtt" "$loss" "$rate" "${bytes:-$NETEM_BYTES}" || say "$TAG failed; see $OUT/raw"
            rm_containers
        done
    done
done

"$REPO/bench/summarize.sh" "$OUT"
