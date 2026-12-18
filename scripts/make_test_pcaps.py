#!/usr/bin/env python3
"""Deterministic synthetic .pcap fixture generator for NetChronos tests.

Uses ONLY RFC 5737 documentation IPv4 ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and pure stdlib struct.pack. Zero root or scapy required.
"""

from pathlib import Path
import struct

DST_MAC = bytes.fromhex("001122334455")
SRC_MAC = bytes.fromhex("66778899aabb")

IP_CLIENT = bytes([192, 0, 2, 10])     # RFC 5737 TEST-NET-1
IP_SERVER = bytes([198, 51, 100, 20])  # RFC 5737 TEST-NET-2
IP_DNS = bytes([203, 0, 113, 53])      # RFC 5737 TEST-NET-3


def ip_checksum(hdr: bytes) -> int:
    if len(hdr) % 2:
        hdr += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(hdr) // 2), hdr))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4(src: bytes, dst: bytes, proto: int, payload: bytes, *,
               flags_frag: int = 0x4000, ttl: int = 64, ident: int = 1) -> bytes:
    total_len = 20 + len(payload)
    hdr_no_sum = struct.pack("!BBHHHBBH4s4s",
                             0x45, 0, total_len, ident, flags_frag, ttl, proto, 0, src, dst)
    ck = ip_checksum(hdr_no_sum)
    hdr = struct.pack("!BBHHHBBH4s4s",
                      0x45, 0, total_len, ident, flags_frag, ttl, proto, ck, src, dst)
    return hdr + payload


def build_tcp(sport: int, dport: int, seq: int, ack: int, flags: int,
              payload: bytes = b"", window: int = 64240) -> bytes:
    return struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags, window, 0, 0) + payload


def build_udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def eth(ethertype: int, payload: bytes) -> bytes:
    return DST_MAC + SRC_MAC + struct.pack("!H", ethertype) + payload


def write_pcap(path: Path, records: list[tuple[int, int, int, bytes]],
               *, dlt: int = 1, big_endian: bool = False, nano: bool = False) -> None:
    endian = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = bytearray(struct.pack(f"{endian}IHHiIII", magic, 2, 4, 0, 0, 240, dlt))
    for ts_sec, ts_subsec, wire_len, data in records:
        out += struct.pack(f"{endian}IIII", ts_sec, ts_subsec, len(data), wire_len)
        out += data
    path.write_bytes(out)


def main() -> None:
    out_dir = Path(__file__).resolve().parent.parent / "testdata"
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Mixed valid, ignored, truncated, padded, fragmented, and malformed packets
    tcp_syn = eth(0x0800, build_ipv4(IP_CLIENT, IP_SERVER, 6, build_tcp(51000, 443, 100, 0, 0x02)))
    tcp_synack = eth(0x0800, build_ipv4(IP_SERVER, IP_CLIENT, 6, build_tcp(443, 51000, 500, 101, 0x12)))
    tcp_ack_padded = eth(0x0800, build_ipv4(IP_CLIENT, IP_SERVER, 6, build_tcp(51000, 443, 101, 501, 0x10))) + b"\x00" * 6

    # VLAN 100 + UDP port 53
    dns_stub = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00\x00\x01\x00\x01"
    vlan_udp = DST_MAC + SRC_MAC + struct.pack("!HHH", 0x8100, 100, 0x0800) + build_ipv4(
        IP_CLIENT, IP_DNS, 17, build_udp(52000, 53, dns_stub)
    )

    # Snaplen-truncated 1514B TCP data segment (captured 128B)
    big_tcp_wire = eth(0x0800, build_ipv4(IP_CLIENT, IP_SERVER, 6, build_tcp(51000, 443, 101, 501, 0x18, b"A" * 1460)))
    trunc_tcp = big_tcp_wire[:128]

    # Non-first IPv4 fragment (frag offset = 8 bytes -> field 1)
    frag_nonfirst = eth(0x0800, build_ipv4(IP_CLIENT, IP_SERVER, 17, b"\xde\xad\xbe\xef" * 4, flags_frag=0x0001))

    # Ignored ARP + IPv6
    arp = eth(0x0806, b"\x00" * 28)
    ipv6 = eth(0x86DD, bytes([0x60, 0, 0, 0, 0, 0, 59, 64]) + b"\x00" * 32)

    # Malformed: IPv4 total_len = 10 (< 20)
    bad_ip = bytearray(tcp_syn)
    bad_ip[16:18] = struct.pack("!H", 10)

    # Truncated mid-IPv4 header (cap_len = 20, wire_len = 54)
    trunc_ip = tcp_syn[:20]

    mixed_records = [
        (1_700_000_000, 1_000, len(tcp_syn), tcp_syn),
        (1_700_000_000, 2_000, len(tcp_synack), tcp_synack),
        (1_700_000_000, 3_000, len(tcp_ack_padded), tcp_ack_padded),
        (1_700_000_000, 4_000, len(vlan_udp), vlan_udp),
        (1_700_000_000, 5_000, len(big_tcp_wire), trunc_tcp),
        (1_700_000_000, 6_000, len(frag_nonfirst), frag_nonfirst),
        (1_700_000_000, 7_000, len(arp), arp),
        (1_700_000_000, 8_000, len(ipv6), ipv6),
        (1_700_000_000, 9_000, len(bad_ip), bytes(bad_ip)),
        (1_700_000_000, 10_000, len(tcp_syn), trunc_ip),
    ]
    write_pcap(out_dir / "synth_mixed.pcap", mixed_records, dlt=1, big_endian=False, nano=False)

    # 2. Big-endian nanosecond capture with LINUX_SLL2 (DLT=276, 20 bytes)
    sll2_hdr = struct.pack("!H2xIHBB8x", 0x0800, 1, 1, 0, 0)
    sll2_tcp = sll2_hdr + build_ipv4(IP_CLIENT, IP_SERVER, 6, build_tcp(44444, 80, 1, 0, 0x02))
    sll2_udp = sll2_hdr + build_ipv4(IP_CLIENT, IP_DNS, 17, build_udp(53000, 53, dns_stub))
    write_pcap(
        out_dir / "synth_sll2_be_nano.pcap",
        [
            (1_700_000_001, 123_456_000, len(sll2_tcp), sll2_tcp),
            (1_700_000_001, 234_567_000, len(sll2_udp), sll2_udp),
        ],
        dlt=276,
        big_endian=True,
        nano=True,
    )


if __name__ == "__main__":
    main()
