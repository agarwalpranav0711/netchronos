#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/testdata/golden"
mkdir -p "${OUT_DIR}"

for pcap in "${ROOT_DIR}"/testdata/synth_*.pcap; do
  base="$(basename "${pcap}" .pcap)"
  out="${OUT_DIR}/${base}.tsv"
  tshark -r "${pcap}" -n \
    -o ip.defragment:FALSE \
    -o tcp.desegment_tcp_streams:FALSE \
    -o tcp.relative_sequence_numbers:FALSE \
    -T fields -E header=y -E separator=/t -E quote=n -E occurrence=f \
    -e frame.number -e frame.len -e frame.cap_len -e vlan.id -e ip.src -e ip.dst \
    -e ip.ttl -e ip.proto -e ip.frag_offset -e tcp.srcport -e tcp.dstport \
    -e tcp.seq_raw -e tcp.ack_raw -e tcp.flags -e tcp.window_size_value \
    -e udp.srcport -e udp.dstport -e dns.qry.name -e dns.flags.rcode > "${out}"
  echo "wrote ${out}"
done

