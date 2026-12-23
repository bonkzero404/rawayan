#!/usr/bin/env bash
# Runs the benchmark dimensions against each peer's server, with the rawayan perf client as
# the load generator. See bench/README.md for what each dimension measures.
#
#   bench/run.sh                      every dimension, every peer, REPS rounds
#   bench/run.sh bulk ttfb            only these dimensions
#   PEERS="rawayan quinn" bench/run.sh
#   QUICK=1 FORCE=1 bench/run.sh      tiny sizes, one round, busy host allowed: checks the scripts only
#
# Dimensions: bulk cpu hs mem c10k ttfb rps own. Results: $BENCH_HOME/results/<time>-<commit>/.
set -euo pipefail
. "$(dirname "$0")/common.sh"

PEERS="${PEERS:-rawayan rawayan-hq quinn msquic quicgo quiche ngtcp2}"
PORT="${PORT:-14433}"
SERVER_CPUS="${SERVER_CPUS:-2}"
CLIENT_CPUS="${CLIENT_CPUS:-4-7}"
MAX_LOAD="${MAX_LOAD:-1.0}"
if [ "${QUICK:-0}" = 1 ]; then
    : "${REPS:=1}" "${BULK_BYTES:=268435456}" "${CPU_SECS:=8}" "${CPU_LEAD:=3}" "${CPU_WINDOW:=4}"
    : "${HS_SECS:=4}" "${MEM_CONNS:=100}" "${MEM_RAMP:=1}" "${MEM_HOLD:=6}" "${C10K_CONNS:=500}"
    : "${C10K_REQUESTS:=6}" "${C10K_RAMP:=1}" "${C10K_WINDOW:=3}" "${TTFB_SECS:=3}" "${RPS_SECS:=3}"
    : "${OWN_SECS:=5}"
fi
REPS="${REPS:-5}"
BULK_BYTES="${BULK_BYTES:-4294967296}"
CPU_RATE="${CPU_RATE:-1000}"        # Mbit/s
CPU_SECS="${CPU_SECS:-20}"
CPU_LEAD="${CPU_LEAD:-5}"
CPU_WINDOW="${CPU_WINDOW:-10}"
HS_CONNS="${HS_CONNS:-32}"
HS_SECS="${HS_SECS:-10}"
MEM_CONNS="${MEM_CONNS:-1000}"
MEM_RAMP="${MEM_RAMP:-2}"
MEM_HOLD="${MEM_HOLD:-15}"
C10K_CONNS="${C10K_CONNS:-10000}"
C10K_REQUESTS="${C10K_REQUESTS:-30}"
C10K_RAMP="${C10K_RAMP:-10}"
C10K_WINDOW="${C10K_WINDOW:-10}"
TTFB_SECS="${TTFB_SECS:-10}"
RPS_CONNS="${RPS_CONNS:-4}"
RPS_PARALLEL="${RPS_PARALLEL:-32}"
RPS_SECS="${RPS_SECS:-10}"
OWN_SECS="${OWN_SECS:-20}"

DIMS=("$@")
[ ${#DIMS[@]} -gt 0 ] || DIMS=(bulk cpu hs mem c10k ttfb rps own)
read -ra PEER_LIST <<<"$PEERS"

read -r load _ </proc/loadavg
if [ "${FORCE:-0}" != 1 ] && awk -v l="$load" -v m="$MAX_LOAD" 'BEGIN { exit !(l > m) }'; then
    die "load average $load is above $MAX_LOAD; pause the fuzzers, or FORCE=1 for a run you will not report"
fi
port_bound() { [ -n "$(ss -Huln "sport = :$PORT")" ]; }
port_bound && die "UDP port $PORT is in use"

# The rawayan image is tagged by commit and also runs every client, so check it before anything.
docker image inspect "$RAWAYAN_IMAGE" >/dev/null 2>&1 || die "no image $RAWAYAN_IMAGE; run bench/setup.sh rawayan"
OUT="$BENCH_HOME/results/$(date -u +%Y%m%dT%H%M%SZ)-$RAWAYAN_COMMIT"
mkdir -p "$OUT/raw" "$BENCH_HOME/www"
CSV="$OUT/results.csv"
echo "dim,peer,dir,rep,metric,value" >"$CSV"
CLK_TCK="$(getconf CLK_TCK)"
PERF_OK=0
perf stat -x, -e cycles -- true >/dev/null 2>&1 && PERF_OK=1
ME="$(id -u):$(id -g)"

cleanup() { docker rm -f rawayan-bench-server rawayan-bench-client >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

image_id() { docker image inspect --format '{{.Id}}' "$1" 2>/dev/null || echo missing; }
{
    echo "date: $(date -u +%FT%TZ)"
    echo "host: $(hostname)"
    echo "kernel: $(uname -r)"
    echo "cpu: $(lscpu | sed -n 's/^Model name: *//p')"
    echo "cpus: $(nproc), governor $(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
    echo "load average at start: $load"
    echo "server cpus: $SERVER_CPUS, client cpus: $CLIENT_CPUS"
    for k in rmem_default rmem_max wmem_default wmem_max; do echo "net.core.$k: $(cat /proc/sys/net/core/$k)"; done
    echo "perf stat cycles: $([ $PERF_OK = 1 ] && echo yes || echo "no, kernel.perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid)")"
    echo "rawayan: $RAWAYAN_COMMIT $(image_id "$RAWAYAN_IMAGE") features: ${RAWAYAN_FEATURES:-none}"
    echo "quinn: $QUINN_COMMIT $(image_id "$QUINN_IMAGE")"
    echo "msquic: $MSQUIC_COMMIT $(image_id "$MSQUIC_IMAGE")"
    echo "quic-go/perf: $QUICGO_PERF_COMMIT $(image_id "$QUICGO_IMAGE")"
    echo "quiche: $QUICHE_IMAGE"
    echo "ngtcp2: $NGTCP2_IMAGE"
    echo "settings: REPS=$REPS BULK_BYTES=$BULK_BYTES CPU_RATE=$CPU_RATE CPU_SECS=$CPU_SECS HS_CONNS=$HS_CONNS"
    echo "  MEM_CONNS=$MEM_CONNS C10K_CONNS=$C10K_CONNS C10K_REQUESTS=$C10K_REQUESTS RPS_CONNS=$RPS_CONNS"
    echo "  RPS_PARALLEL=$RPS_PARALLEL QUICK=${QUICK:-0} FORCE=${FORCE:-0}"
} >"$OUT/meta.txt"

# quiche and ngtcp2 ship no perf-protocol tool, so they serve files over HTTP/0.9;
# rawayan-hq is the rawayan server asked the same way, to show what the protocol costs.
hq_peer() { [ "$1" = quiche ] || [ "$1" = ngtcp2 ] || [ "$1" = rawayan-hq ]; }
www() { [ -e "$BENCH_HOME/www/$1" ] || truncate -s "$1" "$BENCH_HOME/www/$1"; }

start_server() { # peer
    local run=(docker run -d --name rawayan-bench-server --network host --cpuset-cpus "$SERVER_CPUS"
        --user "$ME" --ulimit nofile=65536:65536
        -v "$BENCH_HOME/certs:/certs:ro" -v "$BENCH_HOME/www:/www:ro")
    case $1 in
        rawayan | rawayan-hq) "${run[@]}" "$RAWAYAN_IMAGE" server "127.0.0.1:$PORT" ;;
        quinn) "${run[@]}" "$QUINN_IMAGE" server --listen "127.0.0.1:$PORT" ;;
        msquic) "${run[@]}" "$MSQUIC_IMAGE" "-port:$PORT" ;;
        quicgo) "${run[@]}" "$QUICGO_IMAGE" server "--address=127.0.0.1:$PORT" ;;
        quiche) "${run[@]}" -e RUST_LOG=off --entrypoint /quiche/quiche-server "$QUICHE_IMAGE" \
            --listen "127.0.0.1:$PORT" --root /www --cert /certs/cert.pem --key /certs/priv.key --no-retry ;;
        # As a non-root user the ngtcp2 server fails every handshake (ERR_CRYPTO); it writes no files.
        ngtcp2) "${run[@]}" --user 0:0 --entrypoint /usr/local/bin/wsslhqserver "$NGTCP2_IMAGE" \
            -q -d /www 127.0.0.1 "$PORT" /certs/priv.key /certs/cert.pem ;;
        *) die "unknown peer $1" ;;
    esac >/dev/null
    for _ in $(seq 50); do
        port_bound && break
        sleep 0.2
    done
    port_bound || { stop_server "$1-failed"; return 1; }
    SERVER_PID="$(docker inspect -f '{{.State.Pid}}' rawayan-bench-server)"
}

stop_server() { # log name
    docker logs rawayan-bench-server >"$OUT/raw/$1.server.log" 2>&1 || true
    docker rm -f rawayan-bench-server >/dev/null 2>&1 || true
}

client() { # json-file client-option...
    local out=$1
    shift
    docker run --rm --name rawayan-bench-client --network host --cpuset-cpus "$CLIENT_CPUS" --user "$ME" \
        "$RAWAYAN_IMAGE" client "127.0.0.1:$PORT" "$@" >"$out"
}

# A server that died reads as 0 rather than stopping the whole run.
cpu_ticks() { { sed 's/.*) //' "/proc/$1/stat" 2>/dev/null || true; } | awk '{ t = $12 + $13 } END { print t + 0 }'; }
rss_bytes() { { cat "/proc/$1/status" 2>/dev/null || true; } | awk '/^VmRSS:/ { r = $2 * 1024 } END { print r + 0 }'; }

# Server CPU over a window: "cpu_ns cycles", cycles empty without perf.
cpu_window() { # pid secs
    local t0 t1 cycles=""
    t0="$(cpu_ticks "$1")"
    if [ $PERF_OK = 1 ]; then
        cycles="$(perf stat -x, -e cycles -p "$1" -- sleep "$2" 2>&1 >/dev/null | awk -F, '$3 ~ /^cycles/ { print $1 }')"
    else
        sleep "$2"
    fi
    t1="$(cpu_ticks "$1")"
    # A server that died mid-window reads 0: report nothing rather than a negative time.
    if [ "$t1" -le 0 ] || [ "$t1" -lt "$t0" ]; then
        echo ""
        return
    fi
    echo "$(((t1 - t0) * 1000000000 / CLK_TCK)) $cycles"
}

put() { echo "$DIM,$PEER,$1,$REP,$2,$3" >>"$CSV"; }
# A run with failed requests or handshakes records only run_failed, so it stays out of the medians.
record() { # dir json metric...
    local dir=$1 json=$2 ok
    shift 2
    ok="$(jq -r '((.request_errors // 0) + (.handshake_errors // 0)) == 0' "$json" 2>/dev/null || true)"
    if [ "$ok" != true ]; then
        put "$dir" run_failed 1
        return 1
    fi
    for m in "$@"; do put "$dir" "$m" "$(jq -r ".$m // empty" "$json" 2>/dev/null)"; done
}
div() {
    awk -v a="$1" -v b="$2" 'BEGIN { n = "^[0-9]+([.][0-9]+)?$"; if (a ~ n && b ~ n && b > 0) printf "%.4f", a / b }'
}

dim_bulk() { # peer hq-options
    local j="$OUT/raw/$TAG.down.json"
    www "$BULK_BYTES"
    client "$j" --download "$BULK_BYTES" "$@" && record down "$j" mbit_per_s request_errors
    hq_peer "$PEER" && return
    j="$OUT/raw/$TAG.up.json"
    client "$j" --upload "$BULK_BYTES" && record up "$j" mbit_per_s request_errors
}

dim_cpu() {
    local bytes=$((CPU_RATE * 125000 * CPU_SECS)) window_bytes=$((CPU_RATE * 125000 * CPU_WINDOW))
    local dir j pid cpu cycles
    www "$bytes"
    for dir in down up; do
        [ $dir = up ] && hq_peer "$PEER" && continue
        j="$OUT/raw/$TAG.$dir.json"
        if [ $dir = down ]; then
            client "$j" --download "$bytes" --rate "$CPU_RATE" "$@" &
        else
            client "$j" --upload "$bytes" --rate "$CPU_RATE" &
        fi
        pid=$!
        sleep "$CPU_LEAD"
        read -r cpu cycles <<<"$(cpu_window "$SERVER_PID" "$CPU_WINDOW")"
        wait $pid || { put $dir run_failed 1; continue; }
        record $dir "$j" mbit_per_s request_errors || continue
        put $dir server_cpu_ns_per_byte "$(div "$cpu" "$window_bytes")"
        put $dir server_cycles_per_byte "$(div "$cycles" "$window_bytes")"
    done
}

dim_hs() {
    local j="$OUT/raw/$TAG.json" pid cpu cycles
    client "$j" --conns "$HS_CONNS" --requests 0 --duration "$HS_SECS" "$@" &
    pid=$!
    sleep 1
    read -r cpu cycles <<<"$(cpu_window "$SERVER_PID" $((HS_SECS - 2)))"
    wait $pid || { put - run_failed 1; return 1; }
    record - "$j" handshakes_per_s handshake_us_p50 handshake_us_p99 handshake_errors || return 1
    local n
    n="$(jq -r ".handshakes_per_s * $((HS_SECS - 2))" "$j")"
    put - server_cpu_us_per_handshake "$(div "${cpu:+$((cpu / 1000))}" "$n")"
}

dim_mem() {
    local j="$OUT/raw/$TAG.json" pid before after
    www 1
    before="$(rss_bytes "$SERVER_PID")"
    client "$j" --conns "$MEM_CONNS" --requests 1 --download 1 --ramp "$MEM_RAMP" --hold "$MEM_HOLD" "$@" &
    pid=$!
    sleep $((1 + MEM_RAMP + MEM_HOLD / 2))
    after="$(rss_bytes "$SERVER_PID")"
    wait $pid || { put - run_failed 1; return 1; }
    record - "$j" handshakes handshake_errors request_errors || return 1
    put - server_rss_idle_bytes "$before"
    put - server_bytes_per_conn "$(div "$((after - before))" "$(jq -r '.handshakes' "$j")")"
}

dim_c10k() {
    local j="$OUT/raw/$TAG.json" pid cpu cycles rss
    www 1024
    client "$j" --conns "$C10K_CONNS" --requests "$C10K_REQUESTS" --interval 1000 --download 1024 \
        --ramp "$C10K_RAMP" "$@" &
    pid=$!
    sleep $((1 + C10K_RAMP))
    read -r cpu cycles <<<"$(cpu_window "$SERVER_PID" "$C10K_WINDOW")"
    rss="$(rss_bytes "$SERVER_PID")"
    wait $pid || { put - run_failed 1; return 1; }
    record - "$j" handshakes handshake_errors requests request_errors requests_per_s request_us_p50 \
        request_us_p99 || return 1
    put - server_rss_bytes "$rss"
    put - server_cpu_cores "$(div "$cpu" "$((C10K_WINDOW * 1000000000))")"
}

dim_ttfb() {
    local j="$OUT/raw/$TAG.json"
    www 1
    client "$j" --requests 1 --download 1 --duration "$TTFB_SECS" "$@" &&
        record - "$j" ttfb_us_p50 ttfb_us_p99 handshake_us_p50 request_errors
}

dim_rps() {
    local j="$OUT/raw/$TAG.json"
    www 1024
    client "$j" --conns "$RPS_CONNS" --parallel "$RPS_PARALLEL" --requests 1000000000 --download 1024 \
        --duration "$RPS_SECS" "$@" &&
        record - "$j" requests_per_s request_us_p50 request_us_p99 request_errors
}

# Each peer's own client against its own server. Output formats differ, so this keeps raw logs.
dim_own() {
    local image cmd=()
    case $PEER in
        quinn) image=$QUINN_IMAGE cmd=(client "127.0.0.1:$PORT" --bi-requests 1 --upload-size 0
            --download-size "$BULK_BYTES" --duration "$OWN_SECS") ;;
        msquic) image=$MSQUIC_IMAGE cmd=(-target:127.0.0.1 "-port:$PORT" -exec:maxtput -conns:1 -streams:1
            "-download:${OWN_SECS}s") ;;
        quicgo) image=$QUICGO_IMAGE cmd=(throughput "--address=127.0.0.1:$PORT" "--download-bytes=$BULK_BYTES") ;;
        *) return 0 ;;
    esac
    timeout $((OWN_SECS + 60)) docker run --rm --name rawayan-bench-client --network host \
        --cpuset-cpus "$CLIENT_CPUS" --user "$ME" "$image" "${cmd[@]}" >"$OUT/raw/$TAG.log" 2>&1 || true
    docker rm -f rawayan-bench-client >/dev/null 2>&1 || true
    if [ "$PEER" = quicgo ]; then
        timeout $((HS_SECS + 60)) docker run --rm --name rawayan-bench-client --network host \
            --cpuset-cpus "$CLIENT_CPUS" --user "$ME" "$image" handshake "--address=127.0.0.1:$PORT" \
            "--concurrency=$HS_CONNS" "--duration=${HS_SECS}s" >"$OUT/raw/$TAG.hs.log" 2>&1 || true
        docker rm -f rawayan-bench-client >/dev/null 2>&1 || true
    fi
}

# Rounds outermost and peers innermost, so slow drift on the host spreads over every peer.
for REP in $(seq "$REPS"); do
    for DIM in "${DIMS[@]}"; do
        declare -F "dim_$DIM" >/dev/null || die "unknown dimension $DIM"
        for PEER in "${PEER_LIST[@]}"; do
            TAG="$DIM.$PEER.$REP"
            hq=()
            hq_peer "$PEER" && hq=(--hq 1)
            say "round $REP/$REPS: $DIM, $PEER"
            start_server "$PEER" || { put - server_start_failed 1; continue; }
            "dim_$DIM" "${hq[@]}" || say "$TAG failed; see $OUT/raw"
            stop_server "$TAG"
        done
    done
done

"$REPO/bench/summarize.sh" "$OUT"
