#!/usr/bin/env python3
"""Deterministic RFC 5737 scenario suite generator S1..S9 (`D14` false-positive & recall verification)."""

import json
import os
import struct
import sys

ETH_TEMPLATE = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"

def ip_bytes(a: int, b: int, c: int, d: int) -> bytes:
    return bytes([a, b, c, d])

def make_tcp(ts_us: int, src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload_len: int = 0) -> tuple[int, bytes]:
    ip_tot = 40 + payload_len
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_tot, 1, 0x4000, 64, 6, 0, src_ip, dst_ip)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 0x50, flags, 64240, 0, 0)
    frame = ETH_TEMPLATE + ip + tcp + (b"\x41" * payload_len)
    return ts_us, frame

def write_pcap(path: str, pkts: list[tuple[int, bytes]]) -> None:
    pkts.sort(key=lambda x: x[0])
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 240, 1)
    chunk = bytearray(ghdr)
    for ts_us, frame in pkts:
        sec, usec = divmod(ts_us, 1_000_000)
        # Enforce 240B snaplen with real orig_len preserved cleanly
        cap = frame[:240]
        chunk.extend(struct.pack("<IIII", sec, usec, len(cap), len(frame)))
        chunk.extend(cap)
    with open(path, "wb") as f:
        f.write(chunk)

def add_handshake(pkts: list, t0: int, cli: bytes, srv: bytes, sport: int, dport: int, syn_seq: int = 1000) -> int:
    pkts.append(make_tcp(t0, cli, srv, sport, dport, syn_seq, 0, 0x02))
    pkts.append(make_tcp(t0 + 500, srv, cli, dport, sport, 5000, syn_seq + 1, 0x12))
    pkts.append(make_tcp(t0 + 1000, cli, srv, sport, dport, syn_seq + 1, 5001, 0x10))
    return t0 + 1500

def emit_s1_benign(out_dir: str) -> None:
    """S1 (120 s): rsync bulk, browser fan-out, periodic health checks, NAT gateway, Happy Eyeballs -> 0 Warn+."""
    pkts = []
    base = 1_766_600_000_000_000
    srv = ip_bytes(192, 0, 2, 10)
    nat_ip = ip_bytes(198, 51, 100, 99)
    rsync_seq = 10_000
    add_handshake(pkts, base, ip_bytes(198, 51, 100, 1), srv, 33000, 873, rsync_seq - 1)
    port_seq = 40000

    for s in range(120):
        t_s = base + s * 1_000_000
        # 1) Uniform paced rsync bulk transfer (~1.4 MB/s = 1000 pkts/s paced 1000us apart; ~1% occasional retx)
        for j in range(150):
            ts = t_s + j * 6_500
            pkts.append(make_tcp(ts, srv, ip_bytes(198, 51, 100, 1), 873, 33000, rsync_seq, 10001, 0x18, 1200))
            if j % 5 == 0:
                pkts.append(make_tcp(ts + 400, ip_bytes(198, 51, 100, 1), srv, 33000, 873, 10001, rsync_seq + 1200, 0x10))
            rsync_seq += 1200
        if s % 10 == 3:
            # Tiny 1% single retransmission in calm rsync (well below 5% & 32KB)
            pkts.append(make_tcp(t_s + 500_000, srv, ip_bytes(198, 51, 100, 1), 873, 33000, rsync_seq - 1200, 10001, 0x18, 1200))

        # 2) Browser fan-out + NAT (completed handshakes, 12 conns/sec)
        for k in range(12):
            port_seq = 40000 + ((s * 12 + k) % 20000)
            t_k = add_handshake(pkts, t_s + k * 50_000, nat_ip, srv, port_seq, 443, 2000)
            pkts.append(make_tcp(t_k + 500, nat_ip, srv, port_seq, 443, 2001, 5001, 0x18, 120))

        # 3) Periodic health-check probes (SYN-SYNACK-ACK-RST every 2s, 3 probes)
        if s % 2 == 0:
            for p in range(3):
                hp = 55000 + p
                t_h = add_handshake(pkts, t_s + p * 10_000, ip_bytes(198, 51, 100, 2), srv, hp, 8080, 100)
                pkts.append(make_tcp(t_h + 200, ip_bytes(198, 51, 100, 2), srv, hp, 8080, 101, 5001, 0x04))

        # 4) Happy-Eyeballs RSTs after SYN-ACK (< 10/s)
        for e in range(4):
            ep = 56000 + (s * 4 + e) % 1000
            pkts.append(make_tcp(t_s + 800_000 + e * 5_000, ip_bytes(198, 51, 100, 3), srv, ep, 443, 500, 0, 0x02))
            pkts.append(make_tcp(t_s + 800_400 + e * 5_000, srv, ip_bytes(198, 51, 100, 3), 443, ep, 7000, 501, 0x12))
            pkts.append(make_tcp(t_s + 800_800 + e * 5_000, ip_bytes(198, 51, 100, 3), srv, ep, 443, 501, 7001, 0x04))

    write_pcap(os.path.join(out_dir, "s1_benign.pcap"), pkts)

def emit_s2_syn_flood(out_dir: str) -> None:
    """S2 (30 s): calm 0..10s, spoofed SYN flood t=10..18s (uncompleted) -> 1 SynFlood incident."""
    pkts = []
    base = 1_766_601_000_000_000
    srv = ip_bytes(192, 0, 2, 10)
    for s in range(30):
        t_s = base + s * 1_000_000
        for c in range(15):
            add_handshake(pkts, t_s + c * 40_000, ip_bytes(198, 51, 100, 10 + (c % 5)), srv, 30000 + c + s * 15, 443)
        if 10 <= s < 18:
            for a in range(300):
                att = ip_bytes(203, 0, 113, 1 + (a % 250))
                pkts.append(make_tcp(t_s + a * 3_000, att, srv, 20000 + (a % 10000), 443, 9000 + a, 0, 0x02))
    write_pcap(os.path.join(out_dir, "s2_syn_flood.pcap"), pkts)

def emit_s3_rst_storm(out_dir: str) -> None:
    """S3 (25 s): calm 0..10s, RST storm t=10..15s -> 1 RstStorm incident."""
    pkts = []
    base = 1_766_602_000_000_000
    srv = ip_bytes(192, 0, 2, 10)
    for s in range(25):
        t_s = base + s * 1_000_000
        for c in range(40):
            pkts.append(make_tcp(t_s + c * 20_000, ip_bytes(198, 51, 100, 20), srv, 41000, 443, 1000 + s * 4000 + c * 100, 1, 0x10, 100))
        if 10 <= s < 15:
            for r in range(80):
                pkts.append(make_tcp(t_s + r * 10_000, srv, ip_bytes(198, 51, 100, 20), 443, 41000 + (r % 20), 5000 + r, 1001, 0x14))
    write_pcap(os.path.join(out_dir, "s3_rst_storm.pcap"), pkts)

def emit_s4_retx_spike(out_dir: str) -> None:
    """S4 (25 s): calm bulk 0..10s, loss spike t=10..15s -> 1 RetransmitSpike incident."""
    pkts = []
    base = 1_766_603_000_000_000
    cli = ip_bytes(198, 51, 100, 30)
    srv = ip_bytes(192, 0, 2, 20)
    add_handshake(pkts, base, cli, srv, 42000, 443, 999)
    seq = 1000
    for s in range(25):
        t_s = base + s * 1_000_000
        for j in range(100):
            ts = t_s + j * 9_000
            pkts.append(make_tcp(ts, cli, srv, 42000, 443, seq, 5001, 0x18, 1200))
            if 10 <= s < 15 and j % 5 == 0:
                # True retransmission of seq after 100ms (> 50ms OOO window -> classified RETX, 20% retx bytes)
                pkts.append(make_tcp(ts + 120_000, cli, srv, 42000, 443, seq, 5001, 0x18, 1200))
            seq += 1200
    write_pcap(os.path.join(out_dir, "s4_retx_spike.pcap"), pkts)

def emit_s5_microburst(out_dir: str) -> None:
    """S5 (20 s): calm paced traffic, massive 10ms microburst at t=10s -> Microburst incident."""
    pkts = []
    base = 1_766_604_000_000_000
    cli = ip_bytes(198, 51, 100, 40)
    srv = ip_bytes(192, 0, 2, 30)
    seq = 1000
    for s in range(20):
        t_s = base + s * 1_000_000
        for j in range(50):
            pkts.append(make_tcp(t_s + j * 20_000, cli, srv, 43000, 443, seq, 1, 0x18, 200))
            seq += 200
        if s == 10:
            # 600 packets of 1200B inside 5 ms -> 720 KB inside 10ms bin (>= 256KB & >> 8x mean)
            for b in range(600):
                pkts.append(make_tcp(t_s + 500_000 + b * 8, cli, srv, 43000, 443, seq, 1, 0x18, 1200))
                seq += 1200
    write_pcap(os.path.join(out_dir, "s5_microburst.pcap"), pkts)

def emit_s6_paused_flood(out_dir: str) -> None:
    """S6 (30 s): SYN flood at t=8..11s, 1.5s pause (t=12s calm), resume t=13..17s -> ONE merged SynFlood."""
    pkts = []
    base = 1_766_605_000_000_000
    srv = ip_bytes(192, 0, 2, 10)
    for s in range(30):
        t_s = base + s * 1_000_000
        for c in range(15):
            add_handshake(pkts, t_s + c * 40_000, ip_bytes(198, 51, 100, 11), srv, 31000 + c + s * 15, 443)
        if s in (8, 9, 10, 11, 13, 14, 15, 16):
            start_off = 500_000 if s == 13 else 0  # ensures gap around s=12 is ~1.5s (< 4s cooldown)
            count = 150 if s in (11, 13) else 300
            for a in range(count):
                att = ip_bytes(203, 0, 113, 10 + (a % 200))
                pkts.append(make_tcp(t_s + start_off + a * 2_000, att, srv, 21000 + (a % 9000), 443, 8000 + a, 0, 0x02))
    write_pcap(os.path.join(out_dir, "s6_paused_flood.pcap"), pkts)

def emit_s7_oneway_benign(out_dir: str) -> None:
    """S7 (25 s): unidirectional client->server only (0 SYN-ACKs seen) -> 0 SynFlood, flagged UnidirectionalDegraded."""
    pkts = []
    base = 1_766_606_000_000_000
    srv = ip_bytes(192, 0, 2, 50)
    cli = ip_bytes(198, 51, 100, 77)
    for s in range(25):
        t_s = base + s * 1_000_000
        for c in range(25):
            sp = 45000 + ((s * 25 + c) % 10000)
            pkts.append(make_tcp(t_s + c * 30_000, cli, srv, sp, 443, 1000, 0, 0x02))
            pkts.append(make_tcp(t_s + c * 30_000 + 2_000, cli, srv, sp, 443, 1001, 500, 0x18, 300))
            pkts.append(make_tcp(t_s + c * 30_000 + 8_000, cli, srv, sp, 443, 1301, 900, 0x11))  # FIN+ACK
    write_pcap(os.path.join(out_dir, "s7_oneway_benign.pcap"), pkts)

def emit_s9_short_warmup_flood(out_dir: str) -> None:
    """S9 (3 s): immediate heavy flood with no calm preamble -> detected via WarmupFloor."""
    pkts = []
    base = 1_766_607_000_000_000
    srv = ip_bytes(192, 0, 2, 60)
    for s in range(3):
        t_s = base + s * 1_000_000
        for a in range(550):
            att = ip_bytes(203, 0, 113, 1 + (a % 250))
            pkts.append(make_tcp(t_s + a * 1_500, att, srv, 22000 + (a % 15000), 443, 4000 + a, 0, 0x02))
    write_pcap(os.path.join(out_dir, "s9_short_warmup_flood.pcap"), pkts)

def main() -> int:
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "benchdata/scenarios"
    os.makedirs(out_dir, exist_ok=True)
    emit_s1_benign(out_dir)
    emit_s2_syn_flood(out_dir)
    emit_s3_rst_storm(out_dir)
    emit_s4_retx_spike(out_dir)
    emit_s5_microburst(out_dir)
    emit_s6_paused_flood(out_dir)
    emit_s7_oneway_benign(out_dir)
    emit_s9_short_warmup_flood(out_dir)
    print(f"Generated S1..S7, S9 scenario pcaps in {out_dir}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

