# NetChronos Benchmarks & Ablations

All numbers below are **directly measured** using the exact commands listed. Never extrapolate across unmeasured workloads.

---

## 1. Test Environment

- **Machine:** ASUS Vivobook `K3605VC`, Intel Core `i5-13420H` (4P+4E / 12T), 16 GB RAM
- **Primary OS / FS:** Windows 11 + WSL2 `Ubuntu-22.04` on `D:\wsl` (`/dev/sdd`, native `ext4`)
- **Toolchain:** `rustc 1.97.1`, `--release` (`lto = "thin"` per `ADR-ENV-04`)
- **Note on Throughput Denominator:** Encode/decode MB/s below divide `parsed_packets * size_of::<PacketMeta>()` (`48 B/pkt`) by elapsed encode+write+seal or full-segment decode wall time inside WSL2 `ext4`. File-backed reads/writes run against guest page cache + WSL2 `ext4` (not uncached NVMe hardware benchmarks).

---

## 2. 4-Stage `.nchr` v1 Storage & Compression Ablation (Week 2 Day 10)

### Reproduce Commands
```bash
cd ~/work/netchronos
python3 scripts/gen_incident_pcap.py
python3 scripts/gen_ablation_pcaps.py
cargo run --release --quiet -p nc-app -- bench-ablation \
  benchdata/incident_demo.pcap \
  benchdata/ablation_bulk_tcp.pcap \
  benchdata/ablation_syn_flood.pcap
```

### Measured Results (`--release`, WSL2 `Ubuntu-22.04` `ext4`)

Raw `PacketMeta` in memory is **48.00 B/pkt**; the full 18-column row stored in `.nchr` v1 (`PacketMeta` fields minus `vlan_id`/`ip_flags` + `flow_id: u32` + `derived_flags: u8`) is **50 B/pkt** uncompressed (`Raw`).

| Dataset | Stage | B/pkt | Total Bytes | Blocks | Encode MB/s (ms) | Decode MB/s (ms) |
|---|---|---:|---:|---:|---:|---:|
| **`incident_demo.pcap`** *(90,924 pkts mixed + burst + flood + RST)* | Raw `PacketMeta` struct | 48.00 | 4,364,352 | — | — | — |
| | Uncompressed `v0`-eq (`Raw`) | 50.01 | 4,547,480 | 2 | 149.8 MB/s (27.8 ms) | 707.1 MB/s (5.9 ms) |
| | `v1` encodings only (`DoD128`/`Dict`/`Bitpack`/`RLE`) | 23.03 | 2,093,584 | 2 | 172.4 MB/s (24.1 ms) | 774.2 MB/s (5.4 ms) |
| | **`v1 + lz4_flex`** (selective >= 2%) | **17.88** | **1,625,472** | 2 | **192.0 MB/s (21.7 ms)** | **857.3 MB/s (4.9 ms)** |
| **`ablation_bulk_tcp.pcap`** *(100,000 pkts single bulk flow + ACKs)* | Raw `PacketMeta` struct | 48.00 | 4,800,000 | — | — | — |
| | Uncompressed `v0`-eq (`Raw`) | 50.01 | 5,001,256 | 2 | 170.9 MB/s (26.8 ms) | 1,652.7 MB/s (2.8 ms) |
| | `v1` encodings only | 13.43 | 1,343,224 | 2 | 202.7 MB/s (22.6 ms) | 1,267.8 MB/s (3.6 ms) |
| | **`v1 + lz4_flex`** | **4.74** | **473,928** | 2 | **335.4 MB/s (13.6 ms)** | **1,290.8 MB/s (3.5 ms)** |
| **`ablation_syn_flood.pcap`** *(100,000 pkts randomized src IP/port/ISN)* | Raw `PacketMeta` struct | 48.00 | 4,800,000 | — | — | — |
| | Uncompressed `v0`-eq (`Raw`) | 50.01 | 5,001,256 | 2 | 204.0 MB/s (22.4 ms) | 1,413.8 MB/s (3.2 ms) |
| | `v1` encodings only | 15.01 | 1,501,480 | 2 | 279.7 MB/s (16.4 ms) | 2,350.5 MB/s (1.9 ms) |
| | **`v1 + lz4_flex`** | **14.02** | **1,401,920** | 2 | **290.3 MB/s (15.8 ms)** | **2,494.7 MB/s (1.8 ms)** |

### Honest Takeaways & Limitations
1. **Why `syn_flood` floors at ~14.02 B/pkt:** 100k unique spoofed `src_ip` (4 B), `src_port` (2 B), random `ISN seq` (4 B), and `flow_id` (4 B) carry ~14 bytes/packet of incompressible entropy. The 4,096-entry dictionary aborts cleanly at key `4097` to `Raw`, and the 4 KiB `lz4_flex` probe skips those incompressible columns cleanly without wasting CPU (`290.3 MB/s` encode).
2. **Why `bulk_tcp` drops from 13.43 to 4.74 B/pkt with LZ4:** Constant-step `seq` sequences bypass block dictionaries (`Raw u32`) but exhibit exact 4-byte stride repetition that `lz4_flex` collapses strongly.
