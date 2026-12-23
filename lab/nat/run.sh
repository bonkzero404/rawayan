#!/usr/bin/env bash
# run.sh [-p '<public command>'] '<client command>'
# Runs the client command on both sides of each of the 15 NAT pairs, one pair at a time.
# Output goes to out/$RUN/<pair>/{a,b}.log and out/$RUN/summary.tsv.
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
public_cmd=
if [ "${1:-}" = -p ]; then
  public_cmd=$2
  shift 2
fi
[ $# -eq 1 ] || { echo "usage: run.sh [-p '<public command>'] '<client command>'" >&2; exit 2; }
cmd=$1
run=${RUN:-latest}
limit=${TIMEOUT:-30}
pub_ip=198.51.100.10
user=$(id -u):$(id -g)
types=(none full addr port sym)

docker inspect rawayan-natlab-pub >/dev/null 2>&1 || { echo "run.sh: lab is not up, run up.sh" >&2; exit 1; }
out=$lab/out/$run
rm -rf "$out"
mkdir -p "$out"

if [ -n "$public_cmd" ]; then
  docker exec -d -u "$user" -e PUBLIC_IP=$pub_ip rawayan-natlab-pub sh -c "$public_cmd > /lab/out/$run/public.log 2>&1"
  sleep 1
fi

client() { # side type -> container that runs the client
  if [ "$2" = none ]; then echo rawayan-natlab-open-$1; else echo rawayan-natlab-host-$1; fi
}
start() { # side container nat peer-side peer-nat; uses $pair
  timeout "$limit" docker exec -u "$user" -e ROLE=$1 -e PEER_ROLE=$4 -e NAT=$3 -e PEER_NAT=$5 \
    -e PAIR=$pair -e PAIR_DIR=/lab/out/$run/$pair -e PUBLIC_IP=$pub_ip \
    "$2" sh -c "$cmd" >"$out/$pair/$1.log" 2>&1
}

pass=0
printf 'pair\ta\tb\texit_a\texit_b\tresult\n' >"$out/summary.tsv"
for i in 0 1 2 3 4; do
  for j in $(seq $i 4); do
    ta=${types[$i]} tb=${types[$j]} pair=${types[$i]}-${types[$j]}
    docker exec rawayan-natlab-gw-a sh /lab/nat-types.sh "$ta" 10.97.1.10
    docker exec rawayan-natlab-gw-b sh /lab/nat-types.sh "$tb" 10.97.2.10
    mkdir -p "$out/$pair"
    ca=$(client a "$ta") cb=$(client b "$tb")
    start a "$ca" "$ta" b "$tb" &
    pa=$!
    start b "$cb" "$tb" a "$ta" &
    pb=$!
    ea=0 eb=0
    wait $pa || ea=$?
    wait $pb || eb=$?
    # A timed-out docker exec leaves its process running; kill everything the invoking user owns.
    for c in "$ca" "$cb"; do docker exec -u "$user" "$c" kill -9 -1 2>/dev/null || true; done
    result=fail
    if [ $ea -eq 0 ] && [ $eb -eq 0 ]; then
      result=pass
      pass=$((pass + 1))
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$pair" "$ta" "$tb" $ea $eb $result >>"$out/summary.tsv"
    printf '%-10s %s (a=%s b=%s)\n' "$pair" $result $ea $eb
  done
done

[ -z "$public_cmd" ] || docker exec -u "$user" rawayan-natlab-pub kill -9 -1 2>/dev/null || true
echo "$pass of 15 pairs passed; logs in $out"
