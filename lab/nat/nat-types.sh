#!/bin/sh
# nat-types.sh <none|full|addr|port|sym|multi> <lan host ip>
# Runs inside a gateway container (run.sh calls it through docker exec) and replaces its rules.
set -eu
type=$1 host=$2
# Only the primary address: type multi adds a secondary one, which is removed below.
wan_ip=$(ip -o -4 addr show | awk '$4 ~ /^198\.51\.100\./ && $0 !~ /secondary/ { sub(/\/.*/, "", $4); print $4; exit }')
wan=$(ip -o -4 addr show | awk '$4 ~ /^198\.51\.100\./ && $0 !~ /secondary/ { print $2; exit }')
lan=$(ip -o -4 addr show | awk '$4 ~ /^10\.97\./ { print $2 }')
[ -n "$wan" ] && [ -n "$lan" ] || { echo "nat-types.sh: no WAN or LAN interface" >&2; exit 1; }

# A secondary WAN address that type multi added for the previous pair.
for old in $(ip -o -4 addr show dev "$wan" | awk '/secondary/ { print $4 }'); do
  ip addr del "$old" dev "$wan"
done

iptables -t nat -F
iptables -F
iptables -P FORWARD ACCEPT
# Mappings from the previous pair must not leak into this one.
conntrack -F >/dev/null 2>&1 || true
# Without this, an early peer packet to the gateway creates a conntrack entry that
# takes the port the outbound mapping wants, and port-restricted pairs fail falsely.
iptables -A INPUT -i "$wan" -j DROP

case $type in
none) ;; # this side's client runs on rawayan-natlab-open-*, the gateway stays idle
full)
  iptables -t nat -A PREROUTING -i "$wan" -p udp -j DNAT --to-destination "$host"
  iptables -t nat -A POSTROUTING -o "$wan" -j SNAT --to-source "$wan_ip"
  ;;
addr)
  iptables -t nat -A PREROUTING -i "$wan" -p udp -j DNAT --to-destination "$host"
  iptables -t nat -A POSTROUTING -o "$wan" -j SNAT --to-source "$wan_ip"
  iptables -A FORWARD -i "$lan" -p udp -m recent --name out --rdest --set
  iptables -A FORWARD -i "$wan" -p udp -m recent --name out --rsource --rcheck -j ACCEPT
  iptables -A FORWARD -i "$wan" -p udp -j DROP
  ;;
port) iptables -t nat -A POSTROUTING -o "$wan" -j MASQUERADE ;;
multi)
  # Port-restricted like `port`, but the source address depends on the destination: the public host
  # sees the gateway's own address, every other host a second one. A home ISP that picks the
  # external IP per destination behaves this way.
  alt=198.51.100.$((${wan_ip##*.} + 100))
  ip addr add "$alt/24" dev "$wan"
  iptables -t nat -A POSTROUTING -o "$wan" -d 198.51.100.10 -j SNAT --to-source "$wan_ip"
  iptables -t nat -A POSTROUTING -o "$wan" -j SNAT --to-source "$alt"
  ;;
sym) iptables -t nat -A POSTROUTING -o "$wan" -j MASQUERADE --random-fully ;;
*)
  echo "nat-types.sh: unknown type $type" >&2
  exit 2
  ;;
esac
