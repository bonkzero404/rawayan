#!/usr/bin/env bash
# Build the image and start the lab: one WAN, two LANs, a gateway and two hosts per side.
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
img=rawayan-natlab:lab
"$lab/down.sh"
docker build -q -t $img "$lab" >/dev/null
mkdir -p "$lab/out"

docker network create --internal --subnet 198.51.100.0/24 rawayan-natlab-wan >/dev/null
docker network create --internal --subnet 10.97.1.0/24 rawayan-natlab-lan-a >/dev/null
docker network create --internal --subnet 10.97.2.0/24 rawayan-natlab-lan-b >/dev/null

run() { # name network ip docker-run-args...
  local name=$1 net=$2 ip=$3
  shift 3
  docker run -d --init --name "$name" --network "$net" --ip "$ip" -v "$lab:/lab" "$@" $img tail -f /dev/null >/dev/null
}
# The relay may listen on 443 and 53 as the invoking user.
run rawayan-natlab-pub rawayan-natlab-wan 198.51.100.10 --sysctl net.ipv4.ip_unprivileged_port_start=0
for side in a b; do
  n=1
  [ $side = b ] && n=2
  run rawayan-natlab-gw-$side rawayan-natlab-lan-$side 10.97.$n.2 --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1
  docker network connect --ip 198.51.100.$((n + 1)) rawayan-natlab-wan rawayan-natlab-gw-$side
  run rawayan-natlab-host-$side rawayan-natlab-lan-$side 10.97.$n.10 --cap-add NET_ADMIN
  docker exec rawayan-natlab-host-$side ip route replace default via 10.97.$n.2
  # Type none: the client runs here, straight on the WAN. NET_ADMIN lets run-quic.sh block its UDP.
  run rawayan-natlab-open-$side rawayan-natlab-wan 198.51.100.$((n + 20)) --cap-add NET_ADMIN
done
echo "lab up: public host 198.51.100.10"
