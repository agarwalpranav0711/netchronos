#!/usr/bin/env python3
"""Generate deterministic RFC 5737 `.pcap` fixture exercising TCP analysis classifications:
handshake+iRTT, data+ACK, DupACKs, FastRetransmit, OutOfOrder, SpuriousRetransmit,
timeout Retransmit, and KeepAlive + KeepAliveAck.
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path

SRC_MAC = bytes.fromhex("020000000101")
DST_MAC = bytes.fromhex("020000000201")
CLI_IP = struct.unpack("!I", socket.inet_aton("198.51.100.10"))[0]
SRV_IP = struct.unpack("!I", socket.inet_aton("192.0.2.10"))[0]
CLI_PORT = 51000
SRV_PORT = 443
BASE_SEC = 1_766_534_400


def csum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_tcp(
    dir_c2s: bool,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    window: int = 64240,
    ident: int = 1,
) -> bytes:
    sip, dip = (CLI_IP, SRV_IP) if dir_c2s else (SRV_IP, CLI_IP)
    sport, dport = (CLI_PORT, SRV_PORT) if dir_c2s else (SRV_PORT, CLI_PORT)
    smac, dmac = (SRC_MAC, DST_MAC) if dir_c2s else (DST_MAC, SRC_MAC)

    tcp_len = 20 + len(payload)
    ip_total = 20 + tcp_len

    ip_pre = struct.pack(
        "!BBHHHBBHII",
        0x45,
        0,
        ip_total,
        ident & 0xFFFF,
        0x4000,
        64,
        6,
        0,
        sip,
        dip,
    )
    ip = ip_pre[:10] + struct.pack("!H", csum16(ip_pre)) + ip_pre[12:]

    tcp_pre = (
        struct.pack(
            "!HHIIBBHHH",
            sport,
            dport,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            0x50,
            flags,
            window,
            0,
            0,
        )
        + payload
    )
    pseudo = struct.pack("!IIBBH", sip, dip, 0, 6, tcp_len)
    tcp_csum = csum16(pseudo + tcp_pre)
    tcp = tcp_pre[:16] + struct.pack("!H", tcp_csum) + tcp_pre[18:]
    eth = struct.pack("!6s6sH", dmac, smac, 0x0800)
    return eth + ip + tcp


def main() -> None:
    out_path = Path("testdata/synth_tcp_analysis.pcap")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Sequence designed cleanly for tshark & NetChronos comparison
    # ISN_c = 1000, ISN_s = 5000
    events: list[tuple[int, bool, int, int, int, bytes, int]] = [
        # (offset_us, dir_c2s, seq, ack, flags, payload, window)
        (0, True, 1000, 0, 0x02, b"", 64240),                 # 1. SYN
        (10_000, False, 5000, 1001, 0x12, b"", 65535),         # 2. SYN|ACK (d1 = 10ms)
        (12_000, True, 1001, 5001, 0x10, b"", 64240),          # 3. ACK (iRTT = 12ms)
        (20_000, True, 1001, 5001, 0x18, b"A" * 100, 64240),   # 4. Data [1001..1101)
        (35_000, False, 5001, 1101, 0x10, b"", 65535),         # 5. ACK 1101
        (40_000, True, 1101, 5001, 0x18, b"B" * 100, 64240),   # 6. Data [1101..1201) -> lost before server, but seen at tap
        (41_000, True, 1201, 5001, 0x18, b"C" * 100, 64240),   # 7. Data [1201..1301)
        (52_000, False, 5001, 1101, 0x10, b"", 65535),         # 8. DupACK #1 (ack=1101)
        (53_000, False, 5001, 1101, 0x10, b"", 65535),         # 9. DupACK #2 (ack=1101)
        (56_000, True, 1101, 5001, 0x18, b"B" * 100, 64240),   # 10. Fast Retransmit [1101..1201) (<20ms after dupack)
        (70_000, False, 5001, 1301, 0x10, b"", 65535),         # 11. Cumulative ACK 1301
        (90_000, True, 1201, 5001, 0x18, b"C" * 100, 64240),   # 12. Spurious Retransmit [1201..1301) (<= ack 1301)
        (100_000, True, 1401, 5001, 0x18, b"E" * 100, 64240),  # 13. Arrives out of order [1401..1501)
        (102_000, True, 1301, 5001, 0x18, b"D" * 100, 64240),  # 14. Out-of-Order [1301..1401) (+2ms < 12ms iRTT)
        (120_000, False, 5001, 1501, 0x10, b"", 65535),        # 15. ACK 1501
        (130_000, True, 1501, 5001, 0x18, b"F" * 100, 64240),  # 16. Data [1501..1601)
        (380_000, True, 1501, 5001, 0x18, b"F" * 100, 64240),  # 17. Timeout Retransmit [1501..1601) (+250ms)
        (395_000, False, 5001, 1601, 0x10, b"", 65535),        # 18. ACK 1601
        (2_000_000, True, 1600, 5001, 0x10, b"\x00", 64240),   # 19. 1-byte TCP KeepAlive (seq=1600)
        (2_012_000, False, 5001, 1601, 0x10, b"", 65535),      # 20. KeepAlive ACK
    ]

    with out_path.open("wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 240, 1))
        for idx, (off_us, dir_c2s, seq, ack, flags, payload, win) in enumerate(events, 1):
            ts_sec = BASE_SEC + (off_us // 1_000_000)
            ts_usec = off_us % 1_000_000
            raw = build_tcp(dir_c2s, seq, ack, flags, payload, win, ident=idx)
            f.write(struct.pack("<IIII", ts_sec, ts_usec, len(raw), len(raw)))
            f.write(raw)

    print(f"Wrote {out_path} ({len(events)} packets, {out_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()

