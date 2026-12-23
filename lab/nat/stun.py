#!/usr/bin/env python3
"""Plain STUN server for the lab: answers each Binding request with its source address in an XOR-MAPPED-ADDRESS."""
import socket
import struct

MAGIC = 0x2112A442
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 3478))
while True:
    data, src = sock.recvfrom(512)
    if len(data) < 20 or data[:2] != b"\x00\x01" or struct.unpack("!I", data[4:8])[0] != MAGIC:
        continue
    ip = struct.unpack("!I", socket.inet_aton(src[0]))[0] ^ MAGIC
    value = struct.pack("!BBH", 0, 1, src[1] ^ (MAGIC >> 16)) + struct.pack("!I", ip)
    attr = struct.pack("!HH", 0x0020, len(value)) + value
    try:
        sock.sendto(struct.pack("!HHI", 0x0101, len(attr), MAGIC) + data[8:20] + attr, src)
    except OSError:
        continue
