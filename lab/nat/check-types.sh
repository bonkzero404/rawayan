#!/usr/bin/env bash
# check-types.sh: show each gateway type's mapping and filtering on side a. The lab must be up.
# host-a maps one socket toward both reflector ports, then two senders it never contacted try
# to reach that mapping: pub from a fresh port (same address) and open-b (another address).
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
user=$(id -u):$(id -g)
mkdir -p "$lab/out/check"
map=/lab/out/check/map
docker exec -d -u "$user" rawayan-natlab-pub python3 /lab/reflect.py
sleep 0.5
send='
import socket, sys
h, p = open(sys.argv[1]).read().split(":")
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(3):
    s.sendto(sys.argv[2].encode(), (h, int(p)))
'
listen='
import os, select, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 0))
m = None
while m is None:
    s.sendto(b"?", ("198.51.100.10", 3478))
    if select.select([s], [], [], 0.2)[0]:
        m = s.recvfrom(64)[0].decode()
s.sendto(b"?", ("198.51.100.10", 3479))
open(sys.argv[1] + ".tmp", "w").write(m)
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
got = set()
while select.select([s], [], [], 1.5)[0]:
    got.add(s.recvfrom(64)[0].decode())
m2 = [x for x in got if ":" in x]
reached = " ".join(sorted(got - set(m2))) or "nobody"
print(f"mapped {m} and {m2[0] if m2 else None}, reached by: {reached}")
'
for t in full addr port sym; do
  docker exec rawayan-natlab-gw-a sh /lab/nat-types.sh $t 10.97.1.10
  rm -f "$lab/out/check/map"
  docker exec -u "$user" rawayan-natlab-host-a python3 -c "$listen" $map >"$lab/out/check/$t" &
  until [ -f "$lab/out/check/map" ]; do sleep 0.05; done
  sleep 0.2
  docker exec -u "$user" rawayan-natlab-pub python3 -c "$send" $map same-address
  docker exec -u "$user" rawayan-natlab-open-b python3 -c "$send" $map other-address
  wait
  printf '%-5s %s\n' $t "$(cat "$lab/out/check/$t")"
done
docker exec -u "$user" rawayan-natlab-pub kill -9 -1 2>/dev/null || true
