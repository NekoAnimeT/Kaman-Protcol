#!/usr/bin/env bash
# Kaman NAT / forwarding rules. Usage: nat.sh up|down
set -u
SUBNET="${KAMAN_SUBNET:-10.77.0.0/24}"
IFACE="$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')"
[ -n "$IFACE" ] || IFACE="eth0"
command -v iptables >/dev/null 2>&1 || { echo "iptables not found, skipping NAT" >&2; exit 0; }

# -t <table> must come before -C/-A/-D, so handle it separately.
add() {
  if [ "${1:-}" = "-t" ]; then
    local table="$2"; shift 2
    iptables -t "$table" -C "$@" 2>/dev/null || iptables -t "$table" -A "$@"
  else
    iptables -C "$@" 2>/dev/null || iptables -A "$@"
  fi
}
del() {
  if [ "${1:-}" = "-t" ]; then
    local table="$2"; shift 2
    iptables -t "$table" -D "$@" 2>/dev/null || true
  else
    iptables -D "$@" 2>/dev/null || true
  fi
}

case "${1:-up}" in
  up)
    sysctl -w net.ipv4.ip_forward=1 >/dev/null
    add -t nat POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE
    add FORWARD -i kaman0 -j ACCEPT
    add FORWARD -o kaman0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    add -t mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ;;
  down)
    del -t nat POSTROUTING -s "$SUBNET" -o "$IFACE" -j MASQUERADE
    del FORWARD -i kaman0 -j ACCEPT
    del FORWARD -o kaman0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    del -t mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
    ;;
  *) echo "usage: nat.sh up|down" >&2; exit 2 ;;
esac
