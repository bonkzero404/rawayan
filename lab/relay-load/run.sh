#!/usr/bin/env bash
# run.sh [load flags...]: the relay load test (SPEC §15) on a Linux host.
# BIN is the directory with release builds of rawayan-relay and load; output goes to $WORK/out/<time>/.
set -euo pipefail
bin=${BIN:?set BIN to the directory holding the rawayan-relay and load release binaries}
work=${WORK:-$HOME/rawayan-relay-load}
# The PID keeps a parallel run from colliding with this one's containers and binaries.
net=rawayan-relay-load-$$
relay=rawayan-relay-load-$$-relay
gen=rawayan-relay-load-$$-gen
image=ubuntu:24.04
user=$(id -u):$(id -g)

cleanup() {
  docker rm -f $relay $gen >/dev/null 2>&1 || true
  docker network rm $net >/dev/null 2>&1 || true
}
trap cleanup EXIT

run=$(date +%Y%m%d-%H%M%S)-$$
out=$work/out/$run
mkdir -p "$out"
cp "$bin/rawayan-relay" "$bin/load" "$out/"
docker network create --internal $net >/dev/null

# Every session comes from the generator's one address, so the per-address and
# per-/24 caps are raised to the global ones; the 64 global TLS slots stay.
docker run -d --name $relay --network $net -u "$user" \
  --cpus=2 --memory=2g --memory-swap=2g --ulimit nofile=70000:70000 \
  -v "$work:/work" $image \
  /work/out/$run/rawayan-relay --key "/work/out/$run/relay.key" --listen 0.0.0.0:4443 \
  --metrics 0.0.0.0:9100 --metrics-public \
  --conns-per-addr 20000 --pre-auth-per-addr 1024 --tls-handshakes-per-addr 64 \
  --sig-checks-per-prefix 100000 >/dev/null

id=
for _ in $(seq 50); do
  id=$(docker logs $relay 2>&1 | sed -n 's/^rawayan-relay: relay \([a-z0-9]*\)@.*/\1/p')
  [ -n "$id" ] && break
  sleep 0.2
done
[ -n "$id" ] || { docker logs $relay; echo "run.sh: the relay did not start" >&2; exit 1; }
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $relay)

set +e
docker run --name $gen --network $net -u "$user" --cpus=4 --ulimit nofile=70000:70000 \
  --sysctl net.ipv4.ip_local_port_range="1024 65000" \
  -v "$work:/work:ro" $image \
  /work/out/$run/load --relay "$id@$ip:4443" --metrics "$ip:9100" "$@" 2>&1 | tee "$out/load.log"
load_exit=${PIPESTATUS[0]}
set -e

# An OOM kill stops the relay, so its cgroup files can no longer be read: keep Docker's view too.
state=$(docker inspect -f '{{.State.Status}} {{.State.OOMKilled}} {{.State.ExitCode}}' $relay 2>&1 || true)
docker logs $relay >"$out/relay.log" 2>&1 || true
cg=$out/cgroup.txt
{
  echo "== docker state (status oom_killed exit_code)"
  echo "$state"
  for f in memory.peak memory.events cpu.stat; do
    echo "== $f"
    docker exec $relay cat /sys/fs/cgroup/$f 2>&1 || true
  done
} >"$cg"
cat "$cg"
peak=$(sed -n '/== memory.peak/{n;/^[0-9][0-9]*$/p;}' "$cg")
oom=$(awk '$1 == "oom_kill" {print $2}' "$cg")
limit=$((18 * 1024 * 1024 * 1024 / 10))
result=PASS
[ "$load_exit" -eq 0 ] || result=FAIL
[ "$state" = "running false 0" ] || result=FAIL
[ "${oom:-1}" -eq 0 ] || result=FAIL
[ "${peak:-$limit}" -lt "$limit" ] || result=FAIL
echo "run.sh: $run load_exit=$load_exit relay=\"$state\" memory.peak=$peak ($((${peak:-0} / 1048576)) MiB) oom_kill=$oom result=$result"
[ $result = PASS ]
