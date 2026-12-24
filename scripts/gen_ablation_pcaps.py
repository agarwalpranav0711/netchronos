#!/usr/bin/env python3
"""Generate deterministic `.pcap` datasets for 4-stage `.nchr` compression ablation:
  1. benchdata/ablation_bulk_tcp.pcap (100,000 pkts bulk TCP transfer + periodic ACKs)
  2. benchdata/ablation_syn_flood.pcap (100,000 pkts randomized-source SYN flood)
"""

from __future__ import annotations

import random
import socket
import struct
from pathlib import Path

BASE_TS_SEC = 1_766_534_400
MAC_CLI = bytes.fromhex("020000000101")
MAC_SRV = bytes.fromhex("020000000201")


def ip_u32(dotted: str) -> int:
    return struct.unpack("!I", socket.inet_aton(dotted))[0]


def csum16(data: bytes) -> int:
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_tcp_hdr(
    smac: bytes,
    dmac: bytes,
    sip: int,
    dip: int,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    win: int,
    payload_len: int,
    ident: int,
    snaplen: int = 240,
) -> tuple[bytes, int]:
    ip_total = 40 + payload_len
    wire_len = 14 + ip_total
    ip_pre = struct.pack("!BBHHHBBHII", 0x45, 0, ip_total, ident & 0xFFFF, 0x4000, 64, 6, 0, sip, dip)
    ip = ip_pre[:10] + struct.pack("!H", csum16(ip_pre)) + ip_pre[12:]
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, win, 0x1234, 0)
    eth = struct.pack("!6s6sH", dmac, smac, 0x0800)
    cap_payload = max(0, min(payload_len, snaplen - 54))
    return (eth + ip + tcp + (b"\x42" * cap_payload))[:snaplen], wire_len


def gen_bulk_tcp(out_path: Path, count: int = 100_000) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    cip = ip_u32("198.51.100.42")
    sip = ip_u32("192.0.2.10")
    seq_c = 1_000_000
    seq_s = 5_000_000
    ts_us = BASE_TS_SEC * 1_000_000
    with out_path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 240, 1))
        for i in range(count):
            ts_us += 120 if (i % 3 != 2) else 450
            if i % 3 == 2:
                raw, wl = build_tcp_hdr(MAC_SRV, MAC_CLI, sip, cip, 443, 52000, seq_s, seq_c, 0x10, 65535, 0, i)
            else:
                raw, wl = build_tcp_hdr(MAC_CLI, MAC_SRV, cip, sip, 52000, 443, seq_c, seq_s, 0x18, 64240, 1400, i)
                seq_c = (seq_c + 1400) & 0xFFFFFFFF
            f.write(struct.pack("<IIII", ts_us // 1_000_000, ts_us % 1_000_000, len(raw), wl))
            f.write(raw)
    print(f"Wrote {out_path} ({count} pkts, {out_path.stat().st_size / (1024*1024):.2f} MiB)")


def gen_syn_flood(out_path: Path, count: int = 100_000) -> None:
    rng = random.Random(20261224)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    dip = ip_u32("192.0.2.80")
    ts_us = BASE_TS_SEC * 1_000_000
    with out_path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 240, 1))
        for i in range(count):
            ts_us += 50 + (i % 30)
            # Random source IPs inside RFC 2544 benchmark range 198.18.0.0/15
            sip = 0xC612_0000 | rng.randint(1, 0x0001_FFFE)
            sport = rng.randint(1024, 65534)
            isn = rng.getrandbits(32)
            raw, wl = build_tcp_hdr(MAC_CLI, MAC_SRV, sip, dip, sport, 80, isn, 0, 0x02, 64240, 0, i)
            f.write(struct.pack("<IIII", ts_us // 1_000_000, ts_us % 1_000_000, len(raw), wl))
            f.write(raw)
    print(f"Wrote {out_path} ({count} pkts, {out_path.stat().st_size / (1024*1024):.2f} MiB)")


if __name__ == "__main__":
    gen_bulk_tcp(Path("benchdata/ablation_bulk_tcp.pcap"))
    gen_syn_flood(Path("benchdata/ablation_syn_flood.pcap"))

