# Security policy

rawayan has had no external security audit, so do not rely on it to protect production traffic yet.

## Reporting a vulnerability

Email bonkzero404@gmail.com with `rawayan security` in the subject. Do not open a public issue for a suspected vulnerability.

Please include:

- the commit or version you tested;
- what an attacker needs: an on-path position, a spoofed address, a completed handshake, or nothing at all;
- what they get: a panic, memory or CPU growth, a bypassed check, or exposed data;
- a reproducer if you have one: a failing test, a fuzz input or a packet capture.

## What counts

Any of these in the shipped crates (`rawayan-proto`, `rawayan`, `rawayan-p2p`, `rawayan-relay` and `rawayan-pipe`) is a security bug:

- a panic or abort that network input can trigger;
- memory or work that a peer can grow past the limits in [docs/SPEC.md](docs/SPEC.md);
- a server sending more than three times what it received before address validation;
- a failure to authenticate, decrypt or discard packets as RFC 9000, 9001 and 9002 require;
- a secret compared in variable time, or leaked into logs or qlog traces;
- a dial that succeeds although the peer proved a key other than the dialed NodeId;
- a peer reaching a handler although the allowlist refused it when it connected;
- a relay able to read stream data, datagram payloads or any other encrypted content of the packets after the Initial ones;
- a relay session granted for a NodeId whose key the client did not prove, or a relayed datagram stamped with a NodeId other than its sender's;
- a peer that makes an endpoint probe or dial an address the candidate filter refuses, by a candidate or a discovery record (SPEC §12.7 and §12.8);
- a relay, reflector, DNS server or P2P endpoint that sends more toward a third party than the limits in SPEC §14.4 allow;
- a forged discovery record accepted, or one older than a record the resolver still has cached.

A gap the code marks `Known limit:` is already known. Report it if the effect is worse than its comment says.

A relay sees metadata, the contents of Initial packets included, and can drop, delay or reorder traffic. That is by design; [SPEC §12.10](docs/SPEC.md#1210-what-a-relay-can-see) lists what it sees.

`interop/`, `bench/`, `fuzz/` and `lab/` are test tooling and do not ship, and `crates/rawayan-relay/src/bin/load.rs` is the load generator for `lab/`. Bugs in any of them are ordinary issues.

## Supported versions

Only the latest commit on `main` gets fixes. No release has been published yet.
