#!/usr/bin/env bash
# Set up an isolated dual-netns veth lab (192.0.2.0/30, RFC 5737 TEST-NET-1) for NetChronos.
# Requires root privileges (`sudo bash scripts/lab/setup_veth_lab.sh`). NEVER auto-runs on physical NICs.
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "ERROR: root privileges required for ip netns / veth / ethtool setup." >&2
  echo "Run manually as:" >&2
  echo "  sudo bash scripts/lab/setup_veth_lab.sh" >&2
  exit 1
fi

ip netns delete nc_gen 2>/dev/null || true
ip netns delete nc_srv 2>/dev/null || true
ip link delete nc_veth_g 2>/dev/null || true

ip netns add nc_gen
ip netns add nc_srv

ip link add nc_veth_g type veth peer name nc_veth_s
ip link set nc_veth_g netns nc_gen
ip link set nc_veth_s netns nc_srv

ip netns exec nc_gen ip link set lo up
ip netns exec nc_gen ip addr add 192.0.2.1/30 dev nc_veth_g
ip netns exec nc_gen ip link set nc_veth_g up

ip netns exec nc_srv ip link set lo up
ip netns exec nc_srv ip addr add 192.0.2.2/30 dev nc_veth_s
ip netns exec nc_srv ip link set nc_veth_s up

# Mandatory default-route check: neither namespace may have a default route.
for ns in nc_gen nc_srv; do
  if [ -n "$(ip netns exec "$ns" ip route show default)" ]; then
    echo "SAFETY ABORT: unexpected default route in netns $ns" >&2
    ip netns delete nc_gen 2>/dev/null || true
    ip netns delete nc_srv 2>/dev/null || true
    exit 1
  fi
done

# Disable offloads on both virtual ends so captured frames match wire segments (no TSO/GRO superframes).
if command -v ethtool >/dev/null 2>&1; then
  ip netns exec nc_gen ethtool -K nc_veth_g tso off gso off gro off tx off rx off >/dev/null 2>&1 || true
  ip netns exec nc_srv ethtool -K nc_veth_s tso off gso off gro off tx off rx off >/dev/null 2>&1 || true
else
  echo "WARN: ethtool not installed; TSO/GSO/GRO offload toggle skipped" >&2
fi

# Probe netem availability cleanly; fall back to scripts/lab/lab_proxy.py if kernel lacks sch_netem.
NETEM_OK=0
modprobe sch_netem 2>/dev/null || true
if ip netns exec nc_srv tc qdisc replace dev nc_veth_s root netem delay 5ms 2ms loss 1% 2>/dev/null; then
  NETEM_OK=1
  echo "NETEM_AVAILABLE=1 (configured delay 5ms+-2ms, loss 1% on nc_srv/nc_veth_s)"
else
  NETEM_OK=0
  echo "NETEM_AVAILABLE=0 (use python3 scripts/lab/lab_proxy.py for deterministic delay/RST simulation)"
fi

echo "Veth lab ready: nc_gen(192.0.2.1/30, nc_veth_g) <-> nc_srv(192.0.2.2/30, nc_veth_s), netem=$NETEM_OK"

