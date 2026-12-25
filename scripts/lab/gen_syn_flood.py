#!/usr/bin/env python3
"""
Controlled synthetic SYN-burst generator for the isolated NetChronos veth/loopback lab.
Enforces strict target IP allowlist, virtual-interface checks, no-default-route checks,
and bounded PPS / duration caps (`research/D20` §I.3). REFUSES to run outside safe lab targets.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import random
import socket
import struct
import sys
import time
from typing import Callable

ALLOWED_TARGET_NETS = (
    ipaddress.IPv4Network("127.0.0.0/8"),      # Loopback
    ipaddress.IPv4Network("192.0.2.0/24"),     # RFC 5737 TEST-NET-1
    ipaddress.IPv4Network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),   # RFC 5737 TEST-NET-3
    ipaddress.IPv4Network("198.18.0.0/15"),    # RFC 2544 benchmark net
)
SPOOF_LAB_NET = ipaddress.IPv4Network("192.0.2.0/24")

MAX_SAFE_PPS = 50_000
MAX_SAFE_DURATION_S = 60


class SafetyViolation(ValueError):
    """Raised when any network-safety interlock rejects the requested configuration."""


def validate_target_ip(target: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.IPv4Address(target)
    except ipaddress.AddressValueError as exc:
        raise SafetyViolation(f"invalid IPv4 target {target!r}: {exc}") from exc
    if not any(ip in net for net in ALLOWED_TARGET_NETS):
        raise SafetyViolation(
            f"target IP {ip} is outside allowed lab networks (127/8, RFC 5737, 198.18/15)"
        )
    return ip


def validate_source_ip(src: str | None, spoof_cidr: str | None, target_ip: ipaddress.IPv4Address) -> None:
    if src is not None:
        try:
            sip = ipaddress.IPv4Address(src)
        except ipaddress.AddressValueError as exc:
            raise SafetyViolation(f"invalid IPv4 source {src!r}: {exc}") from exc
        if not any(sip in net for net in ALLOWED_TARGET_NETS):
            raise SafetyViolation(f"source IP {sip} is outside allowed lab networks")
    if spoof_cidr is not None:
        try:
            net = ipaddress.IPv4Network(spoof_cidr, strict=False)
        except ValueError as exc:
            raise SafetyViolation(f"invalid spoof subnet {spoof_cidr!r}: {exc}") from exc
        if not net.subnet_of(SPOOF_LAB_NET) or target_ip not in SPOOF_LAB_NET:
            raise SafetyViolation(
                f"spoofing is strictly restricted to {SPOOF_LAB_NET} inside the isolated veth lab"
            )


def _sysfs_has_hardware_device(iface: str) -> bool:
    return (
        os.path.exists(f"/sys/class/net/{iface}/device")
        or os.path.exists(f"/sys/class/net/{iface}/wireless")
    )


def _proc_has_default_route() -> bool:
    route_path = "/proc/net/route"
    if not os.path.exists(route_path):
        return False
    with open(route_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh.read().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "00000000":
                return True
    return False


def validate_interface(
    iface: str,
    *,
    has_hw_device_fn: Callable[[str], bool] = _sysfs_has_hardware_device,
    has_default_route_fn: Callable[[], bool] = _proc_has_default_route,
) -> None:
    if not (iface == "lo" or iface.startswith("veth") or iface.startswith("nc_veth")):
        raise SafetyViolation(
            f"interface {iface!r} blocked: only 'lo', 'veth*', or 'nc_veth*' permitted"
        )
    if has_hw_device_fn(iface):
        raise SafetyViolation(
            f"interface {iface!r} blocked: hardware/wireless backing detected in sysfs"
        )
    if iface != "lo" and has_default_route_fn():
        raise SafetyViolation(
            f"interface {iface!r} blocked: current netns has a default route; run inside isolated netns"
        )


def validate_net_safety(
    *,
    target: str,
    iface: str,
    pps: int,
    duration_s: float,
    src: str | None = None,
    spoof_cidr: str | None = None,
    has_hw_device_fn: Callable[[str], bool] = _sysfs_has_hardware_device,
    has_default_route_fn: Callable[[], bool] = _proc_has_default_route,
) -> ipaddress.IPv4Address:
    target_ip = validate_target_ip(target)
    validate_interface(
        iface,
        has_hw_device_fn=has_hw_device_fn,
        has_default_route_fn=has_default_route_fn,
    )
    validate_source_ip(src, spoof_cidr, target_ip)
    if not (1 <= pps <= MAX_SAFE_PPS):
        raise SafetyViolation(f"pps {pps} outside safe cap 1..={MAX_SAFE_PPS}")
    if not (0.1 <= duration_s <= MAX_SAFE_DURATION_S):
        raise SafetyViolation(f"duration {duration_s}s outside safe cap 0.1..={MAX_SAFE_DURATION_S}s")
    if spoof_cidr is not None and iface == "lo":
        raise SafetyViolation("source spoofing refused on host 'lo'; require isolated veth netns")
    return target_ip


def csum16(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_syn(src_ip: int, dst_ip: int, sport: int, dport: int, seq: int) -> bytes:
    ip_hdr = struct.pack(
        "!BBHHHBBHII",
        0x45, 0, 40, seq & 0xFFFF, 0x4000, 64, 6, 0, src_ip, dst_ip,
    )
    ip_sum = csum16(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", ip_sum) + ip_hdr[12:]

    tcp_no_sum = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, 0x02, 64240, 0, 0)
    pseudo = struct.pack("!IIBBH", src_ip, dst_ip, 0, 6, len(tcp_no_sum))
    tcp_sum = csum16(pseudo + tcp_no_sum)
    tcp_hdr = tcp_no_sum[:16] + struct.pack("!H", tcp_sum) + tcp_no_sum[18:]
    return ip_hdr + tcp_hdr


def main() -> int:
    ap = argparse.ArgumentParser(description="Safe isolated-lab SYN burst generator")
    ap.add_argument("--iface", required=True, help="Only lo / veth* / nc_veth*")
    ap.add_argument("--target", required=True, help="Only 127.0.0.0/8, RFC 5737, 198.18.0.0/15")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--pps", type=int, default=1000)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--src", default=None, help="Defaults to 127.0.0.1 or 192.0.2.1")
    ap.add_argument("--spoof-cidr", default=None, help="Optional subset of 192.0.2.0/24 inside netns")
    ap.add_argument("--dry-run", action="store_true", help="Verify interlocks + build sample frames without sending")
    args = ap.parse_args()

    try:
        target_ip = validate_net_safety(
            target=args.target,
            iface=args.iface,
            pps=args.pps,
            duration_s=args.duration,
            src=args.src,
            spoof_cidr=args.spoof_cidr,
        )
    except SafetyViolation as exc:
        print(f"SAFETY REFUSAL: {exc}", file=sys.stderr)
        return 2

    src_default = "127.0.0.1" if target_ip in ipaddress.IPv4Network("127.0.0.0/8") else "192.0.2.1"
    src_ip_obj = ipaddress.IPv4Address(args.src or src_default)
    rng = random.Random(20261225)
    spoof_ips: list[int] | None = None
    if args.spoof_cidr:
        net = ipaddress.IPv4Network(args.spoof_cidr, strict=False)
        spoof_ips = [int(h) for h in list(net.hosts())[:254]] or [int(src_ip_obj)]

    if args.dry_run:
        sample = build_ipv4_syn(int(src_ip_obj), int(target_ip), 40000, args.port, 1000)
        print(
            f"DRY_RUN_OK iface={args.iface} target={target_ip}:{args.port} pps={args.pps} "
            f"duration={args.duration}s frame_len={len(sample)}"
        )
        return 0

    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    dst_int = int(target_ip)
    sent = 0
    t_start = time.monotonic()
    t_end = t_start + args.duration
    interval = 1.0 / args.pps

    try:
        while True:
            now = time.monotonic()
            if now >= t_end:
                break
            src_int = rng.choice(spoof_ips) if spoof_ips else int(src_ip_obj)
            pkt = build_ipv4_syn(src_int, dst_int, 10000 + (sent % 50000), args.port, 1000 + sent)
            raw.sendto(pkt, (str(target_ip), 0))
            sent += 1
            next_due = t_start + sent * interval
            sleep_s = next_due - time.monotonic()
            if sleep_s > 0.001:
                time.sleep(sleep_s)
    finally:
        raw.close()

    print(f"SENT {sent} SYN frames to {target_ip}:{args.port} on {args.iface}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

