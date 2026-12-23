#!/usr/bin/env bash
# run-quic.sh <bin dir> [runs]
# The NAT matrix with real QUIC: rawayan-relay on the public host, p2p-chat in all 15 pairs.
# <bin dir> holds a static rawayan-relay and examples/p2p-chat (the lab image is musl), built with
#   RUSTFLAGS='-C target-feature=+crt-static' cargo build --release --target x86_64-unknown-linux-gnu \
#     -p rawayan-relay --bin rawayan-relay -p rawayan-p2p --example p2p-chat
# and the <bin dir> is then target/x86_64-unknown-linux-gnu/release.
# Each set runs `runs` times (default 3): batch with side a listening, batch with side b
# listening, and fallback with side a listening. Results go to out/quic-summary.tsv.
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 1 ] || { echo "usage: run-quic.sh <bin dir> [runs]" >&2; exit 2; }
runs=${2:-3}
pub_ip=198.51.100.10
mkdir -p "$lab/bin"
cp "$1/rawayan-relay" "$1/examples/p2p-chat" "$lab/bin/"

"$lab/up.sh"
trap '"$lab/down.sh"' EXIT

# Drops the client side's UDP, except to and from the public host, when quic.py asks.
# nat-types.sh flushes a gateway before each pair; the open-* hosts are flushed before each run.
blocker() {
  while :; do
    for f in "$lab/out/$1"/*/block; do
      [ -e "$f" ] || continue
      read -r side nat <"$f"
      # A failed iptables must not end the loop under set -e; quic.py reports block-failed.
      to=blocked
      if [ "$nat" = none ]; then
        docker exec rawayan-natlab-open-$side sh -c "iptables -I INPUT -p udp ! -s $pub_ip -j DROP &&
          iptables -I OUTPUT -p udp ! -d $pub_ip -j DROP" || to=block-failed
      else
        docker exec rawayan-natlab-gw-$side \
          iptables -I FORWARD -p udp ! -s $pub_ip ! -d $pub_ip -j DROP || to=block-failed
      fi
      mv "$f" "${f%block}$to"
    done
    sleep 0.05
  done
}

summary=$lab/out/quic-summary.tsv
printf 'run\tpair\tclient\tserver\n' >"$summary"
one() { # mode server-role run-index
  local run=quic-$1-$2-$3 bpid=
  for side in a b; do docker exec rawayan-natlab-open-$side iptables -F; done
  if [ "$1" = fallback ]; then
    blocker "$run" &
    bpid=$!
  fi
  RUN=$run TIMEOUT=60 "$lab/run.sh" \
    -p "/lab/bin/rawayan-relay --key /lab/out/$run/relay.key --listen $pub_ip:443" \
    "python3 /lab/quic.py $1 $2" || true
  # The blocker may already be gone; that must not abort the matrix.
  [ -z "$bpid" ] || kill "$bpid" 2>/dev/null || true
  local client=a
  [ "$2" = a ] && client=b
  for d in "$lab/out/$run"/*/; do
    pair=$(basename "$d")
    printf '%s\t%s\t%s\t%s\n' "$run" "$pair" \
      "$(grep -h '^result ' "$d$client.log" | tail -1 | cut -c8-)" \
      "$(grep -h '^result ' "$d$2.log" | tail -1 | cut -c8-)" >>"$summary"
  done
}
for r in $(seq "$runs"); do
  one batch a "$r"
  one batch b "$r"
  one fallback a "$r"
done
echo "results in $summary"
