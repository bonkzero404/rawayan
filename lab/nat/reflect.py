#!/usr/bin/env python3
"""Plain UDP reflector for punch.py: answers every datagram on 3478 and 3479 with "ip:port" of its source."""
import select
import socket

socks = []
for port in (3478, 3479):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    socks.append(s)
while True:
    for s in select.select(socks, [], [])[0]:
        _, src = s.recvfrom(64)
        s.sendto(f"{src[0]}:{src[1]}".encode(), src)
