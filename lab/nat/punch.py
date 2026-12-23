#!/usr/bin/env python3
"""Plain UDP hole punch for one side of a lab pair, run by run.sh with reflect.py on the public host.

Learns its mapping from the reflector, swaps it with the peer through $PAIR_DIR, then sends to
the peer's mapping from the same socket. Exit 0 once both sides have heard each other.
"""
import os
import select
import socket
import sys
import time

PUNCH_SECONDS = 5.0
MAX_TARGETS = 8

pub = os.environ["PUBLIC_IP"]
role, peer = os.environ["ROLE"], os.environ["PEER_ROLE"]
pair_dir = os.environ["PAIR_DIR"]

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("0.0.0.0", 0))


def ask(port):
    for _ in range(25):
        s.sendto(b"?", (pub, port))
        if select.select([s], [], [], 0.2)[0]:
            data, src = s.recvfrom(64)
            if src == (pub, port):
                return data.decode()
    sys.exit(f"no answer from reflector {pub}:{port}")


m1, m2 = ask(3478), ask(3479)
# Two different mapped ports mean an endpoint-dependent (symmetric) mapping.
print(f"local {s.getsockname()[1]} mapped {m1} {m2}")
tmp = f"{pair_dir}/{role}.addr.tmp"
with open(tmp, "w") as f:
    f.write(m1)
os.rename(tmp, f"{pair_dir}/{role}.addr")

peer_file = f"{pair_dir}/{peer}.addr"
deadline = time.monotonic() + 10
while not os.path.exists(peer_file):
    if time.monotonic() > deadline:
        sys.exit("peer never published its mapping")
    time.sleep(0.02)
host, port = open(peer_file).read().strip().split(":")
targets = [(host, int(port))]
print(f"peer {host}:{port}")

t0 = time.monotonic()
heard = None
acked = False
while time.monotonic() - t0 < PUNCH_SECONDS and not acked:
    for t in targets:
        s.sendto(b"ack" if heard else b"punch", t)
    while select.select([s], [], [], 0.05)[0]:
        data, src = s.recvfrom(64)
        if src[0] == pub:
            continue
        # A peer-reflexive source: the peer's NAT mapped it differently toward us.
        if src not in targets and len(targets) < MAX_TARGETS:
            targets.append(src)
        heard = src
        acked = acked or data == b"ack"
ms = (time.monotonic() - t0) * 1000
# The peer may still be waiting for our ack.
for _ in range(10):
    for t in targets:
        s.sendto(b"ack", t)
    time.sleep(0.03)

if acked:
    print(f"direct via {heard[0]}:{heard[1]} after {ms:.0f} ms")
    sys.exit(0)
print(f"no direct path after {ms:.0f} ms, heard={heard}")
sys.exit(1)
