#!/usr/bin/env python3
"""Deterministic 2.1M-packet multi-block .pcap generator (RFC 5737 IPs) into benchdata/."""

import os
import struct
import sys

def build_eth_ipv4_tcp_template() -> bytes:
    # 14B Ethernet + 20B IPv4 + 20B TCP + 10B payload = 64B wire packet
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        50,
        1,
        0x4000,
        64,
        6,
        0,
        bytes([198, 51, 100, 10]),
        bytes([203, 0, 113, 20]),
    )
    tcp = struct.pack("!HHIIBBHHH", 40001, 443, 1000, 1, 0x50, 0x10, 64240, 0, 0)
    return eth + ip + tcp + (b"A" * 10)

def main() -> int:
    out_path = sys.argv[1] if len(sys.argv) > 1 else "benchdata/scale_2m.pcap"
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    total = 2_100_000  # ~33 blocks at 65,536 rows/block
    pkt = build_eth_ipv4_tcp_template()
    plen = len(pkt)

    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 240, 1)
    base_sec = 1_766_534_400
    chunk = bytearray()
    with open(out_path, "wb") as f:
        f.write(ghdr)
        for i in range(total):
            sec = base_sec + (i // 50_000)
            usec = (i % 50_000) * 20
            chunk.extend(struct.pack("<IIII", sec, usec, plen, plen))
            chunk.extend(pkt)
            if len(chunk) >= 4 * 1024 * 1024:
                f.write(chunk)
                chunk.clear()
        if chunk:
            f.write(chunk)

    sz = os.path.getsize(out_path)
    print(f"Wrote {total} packets ({sz / (1024*1024):.2f} MiB) to {out_path}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

