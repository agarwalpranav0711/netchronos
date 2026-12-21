#!/usr/bin/env python3
"""Extract seed inputs for cargo-fuzz targets from testdata/synth_*.pcap."""

from pathlib import Path
import struct


def iter_pcap_records(pcap_path: Path):
    data = pcap_path.read_bytes()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        return
    dlt = struct.unpack(f"{endian}I", data[20:24])[0]
    pos = 24
    while pos + 16 <= len(data):
        _, _, incl_len, orig_len = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        pkt = data[pos : pos + incl_len]
        pos += incl_len
        yield dlt, orig_len, pkt


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    c_pkt = root / "fuzz" / "corpus" / "fuzz_parse_packet"
    c_dns = root / "fuzz" / "corpus" / "fuzz_parse_dns"
    c_diff = root / "fuzz" / "corpus" / "fuzz_diff_etherparse"
    for d in (c_pkt, c_dns, c_diff):
        d.mkdir(parents=True, exist_ok=True)

    dlt_to_sel = {1: 0, 113: 1, 276: 2, 0: 3, 101: 4}
    idx = 0
    for pcap in sorted((root / "testdata").glob("synth_*.pcap")):
        for dlt, orig_len, pkt in iter_pcap_records(pcap):
            sel = dlt_to_sel.get(dlt, 0)
            (c_pkt / f"seed_{idx:03d}.bin").write_bytes(
                struct.pack("<IB", orig_len, sel) + pkt
            )
            if dlt == 1:
                (c_diff / f"seed_{idx:03d}.bin").write_bytes(pkt)
            idx += 1

    # Seed DNS target with valid + pointer-loop DNS messages
    valid_dns = (
        b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00"
        b"\x03www\x07example\x03com\x00\x00\x01\x00\x01"
        b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\x5d\xb8\xd8\x22"
    )
    self_loop_dns = b"\xde\xad\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\xc0\x0c"
    (c_dns / "seed_valid.bin").write_bytes(struct.pack("<H", len(valid_dns)) + valid_dns)
    (c_dns / "seed_loop.bin").write_bytes(struct.pack("<H", len(self_loop_dns)) + self_loop_dns)
    print(f"seeded {idx} packet inputs and 2 DNS inputs")


if __name__ == "__main__":
    main()

