#!/usr/bin/env bash
# e2e.sh <bin dir> [pair...]
# End to end in the NAT lab: p2p-chat, file-send, and ssh through rawayan-pipe to an
# sshd that runs inside host-a (never the Docker host's own sshd). Default pairs: port-port, sym-sym.
# <bin dir> holds static rawayan-relay, rawayan-pipe, examples/p2p-chat and examples/file-send,
# built as in run-quic.sh with `-p rawayan-pipe --bin rawayan-pipe --example file-send` added.
# Side a listens on host-a, side b dials from host-b. Results go to out/e2e/summary.tsv.
# Type multi (a gateway whose source address depends on the destination) is allowed on either side.
# With E2E_STUN=1 (exactly 1) a STUN server runs on open-a and every client names it with --stun.
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
[ $# -ge 1 ] || { echo "usage: e2e.sh <bin dir> [pair...]" >&2; exit 2; }
bin=$1
shift
pairs=("$@")
[ ${#pairs[@]} -gt 0 ] || pairs=(port-port sym-sym)
for p in "${pairs[@]}"; do
  # Both sides run behind their gateway, so type none (a client on open-*) is not covered here.
  [[ $p =~ ^(full|addr|port|sym|multi)-(full|addr|port|sym|multi)$ ]] || { echo "e2e.sh: $p: want <type>-<type> from full, addr, port, sym, multi" >&2; exit 2; }
done
pub_ip=198.51.100.10
user=$(id -u):$(id -g)
mkdir -p "$lab/bin"
cp "$bin/rawayan-relay" "$bin/rawayan-pipe" "$bin/examples/p2p-chat" "$bin/examples/file-send" "$lab/bin/"

"$lab/up.sh"
trap '"$lab/down.sh"' EXIT
a=rawayan-natlab-host-a b=rawayan-natlab-host-b
# open-a is a WAN host that is neither the relay nor a gateway, so a multi gateway shows it another address.
stun=
if [ "${E2E_STUN:-0}" = 1 ]; then
  stun="--stun 198.51.100.21:3478"
  docker exec -d -u "$user" rawayan-natlab-open-a python3 /lab/stun.py
  # A dead STUN server would make every pair look like a rawayan failure, so wait until it answers.
  up=
  for _ in $(seq 30); do
    if docker exec rawayan-natlab-open-a python3 -c 'import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(0.3); s.sendto(bytes.fromhex("000100002112a442") + bytes(12), ("127.0.0.1", 3478)); assert len(s.recvfrom(512)[0]) >= 20' 2>/dev/null; then
      up=1
      break
    fi
    sleep 0.3
  done
  [ -n "$up" ] || { echo "e2e.sh: stun.py on open-a did not answer" >&2; exit 1; }
fi
out=$lab/out/e2e
rm -rf "$out"
mkdir -p "$out"
summary=$out/summary.tsv
printf 'pair\tchat\tfile\tssh\trefused\n' >"$summary"

as_user() { docker exec -u "$user" "$@"; }
# The NodeId a key file holds; the listen exits at the timeout once it has printed it.
node_id() { # container key
  as_user "$1" timeout 2 /lab/bin/p2p-chat listen --key "$2" --allow-any 2>&1 |
    sed -n 's/^node id \([^ ]*\) on udp.*/\1/p' || true
}
wait_log() { # file pattern
  for _ in $(seq 100); do
    grep -q "$2" "$1" 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}
# Anchored, so pkill does not match the shell that runs it. The relay keeps running per pair.
stop_all() {
  for c in $a $b; do docker exec "$c" sh -c "pkill -9 -f '^/lab/bin/'; pkill -9 -x sshd" 2>/dev/null || true; done
  sleep 1
}

for pair in "${pairs[@]}"; do
  d=$out/$pair dl=/lab/out/e2e/$pair
  mkdir -p "$d"
  docker exec rawayan-natlab-gw-a sh /lab/nat-types.sh "${pair%-*}" 10.97.1.10
  docker exec rawayan-natlab-gw-b sh /lab/nat-types.sh "${pair#*-}" 10.97.2.10
  docker exec -d -u "$user" rawayan-natlab-pub sh -c \
    "/lab/bin/rawayan-relay --key $dl/relay.key --listen $pub_ip:443 > $dl/relay.log 2>&1"
  wait_log "$d/relay.log" 'rawayan-relay: relay '
  relay=$(sed -n 's/^rawayan-relay: relay \([^ ]*\)$/\1/p' "$d/relay.log")
  a_id=$(node_id $a "$dl/a.key")
  b_id=$(node_id $b "$dl/b.key")

  # p2p-chat: 20 lines echoed, waiting up to 10 s for a direct path.
  docker exec -d -u "$user" $a sh -c "/lab/bin/p2p-chat listen --key $dl/a.key --relay $relay $stun --allow $b_id > /dev/null 2> $dl/chat-a.log"
  wait_log "$d/chat-a.log" 'node id '
  as_user $b /lab/bin/p2p-chat connect "$a_id" --key "$dl/b.key" --relay "$relay" $stun --batch 20 --wait 10 \
    >"$d/chat-b.out" 2>"$d/chat-b.log" || true
  chat=$(sed -n 's/^batch //p' "$d/chat-b.out")
  [ -n "$chat" ] || chat=failed
  stop_all

  # file-send: 4 MiB of random bytes, compared by hash.
  docker exec -d -u "$user" $a sh -c "mkdir -p /tmp/recv && /lab/bin/file-send recv --key $dl/a.key --relay $relay $stun --allow $b_id --dir /tmp/recv > /dev/null 2> $dl/file-a.log"
  wait_log "$d/file-a.log" 'node id '
  as_user $b sh -c "head -c 4194304 /dev/urandom > /tmp/blob && sha256sum /tmp/blob" | cut -d' ' -f1 >"$d/file.sent"
  file=failed
  if as_user $b /lab/bin/file-send send "$a_id" /tmp/blob --key "$dl/b.key" --relay "$relay" $stun \
    >"$d/file-b.out" 2>"$d/file-b.log"; then
    got=$(as_user $a sha256sum /tmp/recv/blob | cut -d' ' -f1)
    path=$(sed -n 's/^path to [^ ]*: \([a-z]*\) .*/\1/p' "$d/file-b.log" | tail -1)
    if [ "$got" = "$(cat "$d/file.sent")" ]; then file="intact path=$path"; else file="corrupt path=$path"; fi
  fi
  docker exec $a rm -rf /tmp/recv
  docker exec $b rm -f /tmp/blob
  stop_all

  # ssh through rawayan-pipe. sshd and the ssh client run as root inside their containers,
  # since OpenSSH needs a passwd entry and the invoking user has none there; their files stay in /tmp.
  docker exec $a sh -c 'ssh-keygen -A >/dev/null && mkdir -p -m 700 /root/.ssh'
  docker exec $b sh -c 'rm -f /tmp/id && ssh-keygen -q -t ed25519 -N "" -f /tmp/id'
  docker exec $b cat /tmp/id.pub | docker exec -i $a sh -c 'cat > /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys'
  docker exec $a sh -c 'rm -f /tmp/sshd.log'
  docker exec $a /usr/sbin/sshd -E /tmp/sshd.log -o LogLevel=VERBOSE -o ListenAddress=127.0.0.1 -o Port=2222 \
    -o PasswordAuthentication=no -o PermitRootLogin=prohibit-password
  docker exec -d -u "$user" $a sh -c "/lab/bin/rawayan-pipe listen-tcp --key $dl/a.key --host 127.0.0.1:2222 --relay $relay $stun --allow $b_id 2> $dl/pipe-a.log"
  wait_log "$d/pipe-a.log" 'rawayan-pipe: node '
  docker exec $b sh -c "cp $dl/b.key /tmp/b.key && chmod 600 /tmp/b.key"
  proxy="/lab/bin/rawayan-pipe connect $a_id --key /tmp/b.key --relay $relay $stun"
  ssh_opts=(-i /tmp/id -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o "ProxyCommand=$proxy")
  sent=$(docker exec $b sh -c 'head -c 1048576 /dev/urandom > /tmp/blob && sha256sum /tmp/blob' | cut -d' ' -f1)
  ssh=failed
  if got=$(docker exec $b sh -c "ssh ${ssh_opts[*]@Q} root@host-a 'hostname; sha256sum' < /tmp/blob" 2>"$d/ssh-b.log"); then
    want_host=$(docker exec $a hostname)
    [ "$got" = "$want_host"$'\n'"$sent  -" ] && ssh="login host=$want_host 1MiB-intact" || ssh="wrong-output"
  fi
  printf '%s\n' "$got" >"$d/ssh-b.out"
  # A NodeId outside --allow must not get through: the dial hangs until the timeout kills it, prints
  # nothing, reports no dial error, and sshd logs no new connection. Any other exit is a failure.
  # busybox timeout exits 143 (SIGTERM), coreutils 124; rawayan-pipe itself exits only 0, 1 or 2.
  docker exec $b sh -c "head -c 32 /dev/urandom > /tmp/other.key && chmod 600 /tmp/other.key"
  conns_before=$(docker exec $a grep -c 'Connection from' /tmp/sshd.log || true)
  code=0
  docker exec $b sh -c "echo | timeout 20 /lab/bin/rawayan-pipe connect $a_id --key /tmp/other.key --relay $relay" \
    >"$d/other.out" 2>"$d/other.log" || code=$?
  conns_after=$(docker exec $a grep -c 'Connection from' /tmp/sshd.log || true)
  docker exec $a cat /tmp/sshd.log >"$d/sshd.log" || true
  # conns_before >= 1 shows the log records the listed ssh login, so an unchanged count means something.
  if { [ $code -eq 124 ] || [ $code -eq 143 ]; } && [ ! -s "$d/other.out" ] && ! grep -q 'dial' "$d/other.log" &&
    [ "${conns_before:-0}" -ge 1 ] && [ "$conns_after" = "$conns_before" ]; then
    refused="refused timeout sshd-conns=$conns_after"
  else
    refused="NOT-REFUSED exit=$code out=$(wc -c <"$d/other.out")B sshd-conns=$conns_before->$conns_after"
  fi
  docker exec $b rm -f /tmp/id /tmp/id.pub /tmp/b.key /tmp/other.key /tmp/blob
  stop_all

  docker exec rawayan-natlab-pub sh -c "pkill -9 -f '^/lab/bin/'" || true
  printf '%s\t%s\t%s\t%s\t%s\n' "$pair" "$chat" "$file" "$ssh" "$refused" | tee -a "$summary"
done
echo "results in $summary"
