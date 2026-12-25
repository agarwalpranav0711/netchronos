#!/usr/bin/env bash
# Tear down the isolated NetChronos veth lab namespaces.
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "Run manually as: sudo bash scripts/lab/teardown_veth_lab.sh" >&2
  exit 1
fi

ip netns delete nc_gen 2>/dev/null || true
ip netns delete nc_srv 2>/dev/null || true
ip link delete nc_veth_g 2>/dev/null || true
echo "NetChronos veth lab torn down."

