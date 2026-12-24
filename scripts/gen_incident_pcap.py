#!/usr/bin/env python3
"""Deterministic synthetic incident `.pcap` generator for NetChronos Day 6+ demos.

Pure Python `struct.pack` (no scapy, no root, no network sockets).
Uses RFC 5737 TEST-NET addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
and locally administered MACs (`02:00:00:xx:xx:xx`).

Timeline (60 s starting at 2025-12-24T00:00:00Z):
  - s = 0..59:   ~1,200 pps calm TCP/UDP/DNS background with deterministic jitter
  - s = 20:      10 ms microburst at +250..260 ms (5,000 packets -> 500,000 peak_1ms_pps)
  - s = 35..44:  10 s multi-source SYN burst (+1,200 SYN/s, ACK=0)
  - s = 50..52:  3 s RST burst (+600 RST/s)
"""

from __future__ import annotations

import argparse
import json
import os
import random
import socket
import struct
from pathlib import Path

BASE_TS_SEC = 1_766_534_400  # 2025-12-24T00:00:00Z (microseconds fit well inside 2^53)
DURATION_SECS = 60
SNAPLEN = 240
SEED = 20261224

MAC_CLIENTS = [
    bytes.fromhex("020000000101"),
    bytes.fromhex("020000000102"),
    bytes.fromhex("020000000103"),
]
MAC_SERVER = bytes.fromhex("020000000201")


def ip_u32(dotted: str) -> int:
    return struct.unpack("!I", socket.inet_aton(dotted))[0]


def ipv4_checksum(hdr: bytes) -> int:
    total = 0
    for i in range(0, len(hdr), 2):
        total += (hdr[i] << 8) | hdr[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_header(total_len: int, ident: int, proto: int, src_ip: int, dst_ip: int, ttl: int = 64) -> bytes:
    pre = struct.pack(
        "!BBHHHBBHII",
        0x45,        # version=4, ihl=5
        0,           # DSCP/ECN
        total_len,
        ident & 0xFFFF,
        0x4000,      # DF
        ttl,
        proto,
        0,           # checksum placeholder
        src_ip,
        dst_ip,
    )
    csum = ipv4_checksum(pre)
    return pre[:10] + struct.pack("!H", csum) + pre[12:]


def build_tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: int,
    dst_ip: int,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload_len: int,
    ident: int,
) -> tuple[bytes, int]:
    ip_total = 20 + 20 + payload_len
    wire_len = 14 + ip_total
    eth = struct.pack("!6s6sH", dst_mac, src_mac, 0x0800)
    ip = build_ipv4_header(ip_total, ident, 6, src_ip, dst_ip)
    tcp = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,        # data offset = 5 (20 bytes)
        flags,
        window,
        0x1234,      # placeholder checksum
        0,
    )
    cap_payload_len = max(0, min(payload_len, SNAPLEN - 54))
    raw = eth + ip + tcp + (b"\x41" * cap_payload_len)
    return raw[:SNAPLEN], wire_len


# Minimal valid DNS query for example.com (ID=0x1337, RD=1, QDCOUNT=1)
DNS_QUERY_PAYLOAD = (
    struct.pack("!HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0)
    + b"\x07example\x03com\x00"
    + struct.pack("!HH", 1, 1)
)


def build_udp_dns_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: int,
    dst_ip: int,
    src_port: int,
    dst_port: int,
    ident: int,
) -> tuple[bytes, int]:
    udp_len = 8 + len(DNS_QUERY_PAYLOAD)
    ip_total = 20 + udp_len
    wire_len = 14 + ip_total
    eth = struct.pack("!6s6sH", dst_mac, src_mac, 0x0800)
    ip = build_ipv4_header(ip_total, ident, 17, src_ip, dst_ip)
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    raw = eth + ip + udp + DNS_QUERY_PAYLOAD
    return raw[:SNAPLEN], wire_len


def generate(out_path: Path, summary_path: Path | None) -> None:
    rng = random.Random(SEED)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    servers = [ip_u32("192.0.2.10"), ip_u32("192.0.2.20")]
    dns_server = ip_u32("192.0.2.53")
    clients = [ip_u32(f"198.51.100.{i}") for i in range(10, 60)]
    flooders = [ip_u32(f"198.51.100.{i}") for i in range(1, 255)] + [
        ip_u32(f"203.0.113.{i}") for i in range(1, 255)
    ]

    ident = 1
    total_packets = 0
    total_bytes = 0
    per_second_truth = []

    with out_path.open("wb") as f:
        # 24B classic LE microsecond global header
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, SNAPLEN, 1))

        for sec_offset in range(DURATION_SECS):
            ts_sec = BASE_TS_SEC + sec_offset
            events: list[tuple[int, bytes, int, int, int]] = []
            # tuple: (ts_usec, cap_bytes, wire_len, is_syn_only, is_rst)

            # 1) Calm background (~1,200 pps): jittered timestamps
            bg_count = 1200 + rng.randint(-60, 60)
            for i in range(bg_count):
                ts_usec = rng.randint(0, 999_999)
                ident += 1
                c_ip = clients[i % len(clients)]
                c_mac = MAC_CLIENTS[i % len(MAC_CLIENTS)]
                s_ip = servers[i % len(servers)]
                sport = 40000 + (i % 1000)

                r = rng.random()
                if r < 0.005:
                    # ~6 background normal SYNs per second
                    raw, wire_len = build_tcp_frame(
                        c_mac, MAC_SERVER, c_ip, s_ip, sport, 443,
                        1000 + ident, 0, 0x02, 65535, 0, ident,
                    )
                    events.append((ts_usec, raw, wire_len, 1, 0))
                elif r < 0.06:
                    # UDP DNS query
                    raw, wire_len = build_udp_dns_frame(
                        c_mac, MAC_SERVER, c_ip, dns_server, sport, 53, ident,
                    )
                    events.append((ts_usec, raw, wire_len, 0, 0))
                elif r < 0.11:
                    # Snaplen-truncated wire packet (wire_len=1014, cap=240) to exercise wire payload_len
                    raw, wire_len = build_tcp_frame(
                        MAC_SERVER, c_mac, s_ip, c_ip, 443, sport,
                        50000 + ident, 1000 + i, 0x18, 65535, 960, ident,
                    )
                    events.append((ts_usec, raw, wire_len, 0, 0))
                else:
                    # Normal ACK / PSH+ACK
                    plen = 0 if (i % 3 == 0) else rng.choice((48, 96, 140))
                    flags = 0x10 if plen == 0 else 0x18
                    raw, wire_len = build_tcp_frame(
                        c_mac, MAC_SERVER, c_ip, s_ip, sport, 443,
                        20000 + ident, 80000 + i, flags, 64240, plen, ident,
                    )
                    events.append((ts_usec, raw, wire_len, 0, 0))

            # 2) Planted microburst at s=20 (+250..260 ms): 5,000 packets across 10 ms (500/ms)
            if sec_offset == 20:
                for ms_idx in range(10):
                    base_us = (250 + ms_idx) * 1000
                    for j in range(500):
                        ident += 1
                        ts_usec = base_us + (j * 2)
                        c_ip = clients[j % len(clients)]
                        c_mac = MAC_CLIENTS[j % len(MAC_CLIENTS)]
                        raw, wire_len = build_tcp_frame(
                            c_mac, MAC_SERVER, c_ip, servers[0], 51000 + (j % 128), 8080,
                            900000 + ident, 100000 + j, 0x18, 65535, 128, ident,
                        )
                        events.append((ts_usec, raw, wire_len, 0, 0))

            # 3) Planted SYN burst at s=35..44 (10 s): +1,200 SYN/s from many sources
            if 35 <= sec_offset <= 44:
                for j in range(1200):
                    ident += 1
                    ts_usec = rng.randint(0, 999_999)
                    f_ip = flooders[(sec_offset * 1200 + j) % len(flooders)]
                    c_mac = MAC_CLIENTS[j % len(MAC_CLIENTS)]
                    raw, wire_len = build_tcp_frame(
                        c_mac, MAC_SERVER, f_ip, servers[0], 10000 + (j % 40000), 80,
                        ident * 17, 0, 0x02, 64240, 0, ident,
                    )
                    events.append((ts_usec, raw, wire_len, 1, 0))

            # 4) Planted RST burst at s=50..52 (3 s): +600 RST/s
            if 50 <= sec_offset <= 52:
                for j in range(600):
                    ident += 1
                    ts_usec = rng.randint(0, 999_999)
                    f_ip = flooders[j % 120]
                    c_mac = MAC_CLIENTS[j % len(MAC_CLIENTS)]
                    flags = 0x04 if (j % 2 == 0) else 0x14  # RST or RST+ACK
                    raw, wire_len = build_tcp_frame(
                        MAC_SERVER, c_mac, servers[1], f_ip, 8080, 30000 + (j % 2000),
                        400000 + ident, 1 + j, flags, 0, 0, ident,
                    )
                    events.append((ts_usec, raw, wire_len, 0, 1))

            # Sort monotonically by microsecond within this second
            events.sort(key=lambda item: item[0])

            ms_counts = [0] * 1000
            sec_bytes = 0
            sec_syn = 0
            sec_rst = 0
            for ts_usec, raw, wire_len, is_syn, is_rst in events:
                f.write(struct.pack("<IIII", ts_sec, ts_usec, len(raw), wire_len))
                f.write(raw)
                ms_counts[ts_usec // 1000] += 1
                sec_bytes += wire_len
                sec_syn += is_syn
                sec_rst += is_rst

            sec_packets = len(events)
            max_1ms = max(ms_counts) if events else 0
            peak_1ms_pps = max_1ms * 1000
            total_packets += sec_packets
            total_bytes += sec_bytes
            per_second_truth.append(
                {
                    "ts_sec": ts_sec,
                    "ts_us": ts_sec * 1_000_000,
                    "offset_s": sec_offset,
                    "packets": sec_packets,
                    "bytes": sec_bytes,
                    "syn": sec_syn,
                    "rst": sec_rst,
                    "max_1ms_count": max_1ms,
                    "peak_1ms_pps": peak_1ms_pps,
                }
            )

    file_size = out_path.stat().st_size
    summary = {
        "pcap_path": str(out_path),
        "file_bytes": file_size,
        "seed": SEED,
        "base_ts_sec": BASE_TS_SEC,
        "duration_secs": DURATION_SECS,
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "buckets": per_second_truth,
    }
    if summary_path is not None:
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(
        f"Generated {out_path} ({file_size / (1024 * 1024):.2f} MiB): "
        f"{total_packets} packets, {total_bytes} wire bytes across {len(per_second_truth)} buckets"
    )
    print("Key timeline seconds (ground truth):")
    for row in per_second_truth:
        s = row["offset_s"]
        if s in (0, 19, 20, 21, 34, 35, 44, 49, 50, 52, 59):
            print(
                f"  t=+{s:02d}s: pkts={row['packets']:5d}  bytes={row['bytes']:8d}  "
                f"syn={row['syn']:4d}  rst={row['rst']:4d}  peak_1ms_pps={row['peak_1ms_pps']:7d}"
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate NetChronos synthetic incident demo .pcap")
    parser.add_argument(
        "--out",
        default="benchdata/incident_demo.pcap",
        help="Output pcap path (default: benchdata/incident_demo.pcap)",
    )
    parser.add_argument(
        "--summary-json",
        default="benchdata/incident_demo.truth.json",
        help="Ground-truth JSON path (default: benchdata/incident_demo.truth.json)",
    )
    args = parser.parse_args()
    generate(Path(args.out), Path(args.summary_json) if args.summary_json else None)


if __name__ == "__main__":
    main()

