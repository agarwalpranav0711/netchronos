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

---

## 3. Week-2 Query, API, Server RSS & UI Frame Baselines (Days 11–14)

*(Quick unpinned `--release` timing runs on `i5-13420H` WSL2 `ext4`; full Criterion + core-pinned open-loop `veth` benchmarks arrive in Week 3.)*

### Query & Ingest Latency (`benchdata/incident_demo.pcap`, `90,924` pkts / `2` blocks / `1.625 MiB`)
- **Command (`bench-queries`):** `cargo run --release --quiet -p nc-app -- bench-queries benchdata/incident_demo.pcap`
  - **End-to-end replay ingest (`.pcap -> nc-ring -> nc-parse -> flow -> .nchr + .nagg + .nflw`):** **`151.4 ms`** (`~600.6k pkts/s` unpinned offline wall rate)
  - **`/buckets` rollup slice + `NCB1` encode (4k window):** `1 ms` = **`0.098 ms`** (`p95=0.129 ms`), `10 ms` = **`0.009 ms`**, `1 s` = **`0.000 ms`**
  - **`/packets` (`limit=2000`) `SegmentReader` scan + `NCP1` encode:**
    - **LRU-Cold / Host+Guest OS-Warm** (`reader.clear_cache()`, note WSL2 double-cache caveat — cannot flush Windows NT standby cache without `sudo`/VM restart): **`3.549 ms`** (`retransmit=true`, 1 block = **`3.551 ms`**)
    - **LRU-Warm (`128 MiB` userspace column cache):** **`0.172 ms`**
- **End-to-end HTTP over `127.0.0.1:7420` (`target/release/netchronos serve` + Python `urllib`, 15 trials):**
  - `GET /api/v1/buckets?res=1000` (`1 ms`): median **`0.701 ms`** (`min=0.608 ms`)
  - `GET /api/v1/buckets?res=10000` (`10 ms`): median **`0.682 ms`** (`min=0.611 ms`)
  - `GET /api/v1/buckets?res=1000000` (`1 s`): median **`0.529 ms`** (`min=0.421 ms`)
  - `GET /api/v1/packets?limit=2000` (warm): median **`0.921 ms`**
  - **Server Peak RSS (`/usr/bin/time -v` across ingest + HTTP + 32-req stress + CDP test):** **`36,796 KiB` (~35.9 MiB)**

### Interactive UI Draw Time (`Canvas2D`, Headless Chromium `1280x820`, `dpr=1.5`)
- **Command:** `node scripts/ui_smoke_test.mjs http://127.0.0.1:7420 9222 artifacts/day14_interactive_ui.png` (`200` frames inside real `requestAnimationFrame` with `makeSyntheticBuckets(4000)`)
- **Measured `4,000`-bucket frame draw:** **`median = 0.50 ms`**, **`p99 = 1.20 ms`**, **`max = 2.90 ms`** (`0` console errors)
- **Week-3 Re-verification (`day17_incidents_ui.png`, incident markers + explanation panel enabled):** **`median = 0.60 ms`**, **`p99 = 1.10 ms`**, **`max = 1.30 ms`**, `incCount = 3`, `consoleErrors = 0`.

---

## 4. Week-3 Criterion Microbenches & Post-Warmup Steady-State Alloc Proof (Day 20)

All runs execute inside WSL2 `Ubuntu-22.04` on `i5-13420H` (`rustc 1.97.1`, `--bench` / `--release` with `lto = "thin"`, **unpinned threads**, **microsecond-resolution software timestamps**). We do not claim line-rate hardware capture.

### Hot-Path Steady-State Allocation Proof (`dhat`)
- **Command:** `cargo test -p nc-engine --features dhat-heap --test hot_path_zero_alloc -- --nocapture`
- **Scope:** Strictly **post-warmup steady state** — after 32 warmup packets populate 16 active flows, executes **10,000 mixed packets** through `nc_ring::Producer::try_write_with -> Consumer::try_pop -> nc_parse::parse_packet_full -> FlowTable::process -> DetectEngine::push_packet`. (Initial flow-table insertion and writer-side flush/checkpoint allocations occur outside this post-warmup path.)
- **Measured Delta:** **`delta_blocks = 0, delta_bytes = 0`** (`0` heap allocations per packet in post-warmup steady state).

### Criterion `0.8` Microbenches (`5 s` warmup, `10 s` measurement, `100` samples)
- **Command:** `cargo bench -p nc-engine --bench hot_path`

| Benchmark | Batch / Unit | Median [CI] | Throughput | What Limits This Number |
|---|---|---|---|---|
| `nc_parse/parse_10k_mixed` | `10,000` Eth/IPv4/(TCP+UDP) frames | **`170.15 µs`** `[169.43..170.91]` | **`58.771 Melem/s`** (~`17.0 ns/pkt`) | Branch prediction & unaligned header loads across mixed TCP/UDP; single-core scalar slice cursors |
| `nc_flow/flow_update_4k_mixed` | `4,096` warm-flow packets | **`84.082 µs`** `[83.707..84.452]` | **`48.714 Melem/s`** (~`20.5 ns/pkt`) | L1 cache residency & `ahash` lookup across 1,000 active flows |
| `nc_codec/ts_dod_encode_decode_65k` | `65,536` timestamps (round-trip) | **`311.92 µs`** `[311.01..312.90]` | **`210.10 Melem/s`** | Scalar ZigZag/LEB128 branch predictor on delta bit-widths |
| `spsc_2thread_65k_slots/nc_ring_cached_4096` | `65,536` `256 B` `PacketSlot`s (`drain_batch(64)` + `try_write_with`) | **`656.43 µs`** `[636.87..676.02]` | **`99.838 Melem/s`** | `256 B` memcpy per slot + WSL2 unpinned P/E-core scheduling jitter |
| `spsc_2thread_65k_slots/rtrb_0_4_1_baseline_4096` | `65,536` `256 B` `PacketSlot`s (single `push`/`pop` dev baseline) | **`2.5646 ms`** `[2.5043..2.6210]` | **`25.555 Melem/s`** | Per-element `pop()` atomic/index checks vs `nc-ring`'s `drain_batch(64)` cursor amortization |
| `nc_store/block_encode_write_seal_65k` | `65,536` rows -> `.nchr` file + seal | **`10.256 ms`** `[10.056..10.461]` | **`6.3900 Melem/s`** | Dict build + 3-stage `crc32c` + `lz4_flex` + OS write/flush to `ext4` page cache |
| `nc_store/block_read_decode_65k` | `65,536` rows read + verify CRC (`LRU-cold`) | **`971.70 µs`** `[968.55..974.66]` | **`67.444 Melem/s`** | Decompression + 3-stage `crc32c` verification + output `Vec` fills |

---

## 5. End-to-End Macrobench (`bench-ingest`, 5 Runs) & Query Latency (Day 20)

- **Caveats:** Unpinned WSL2 vCPUs (`i5-13420H` hybrid P+E cores, AC thermal/turbo behavior), reading `.pcap` and writing `.nchr`/`.nagg`/`.nflw`/`.ninc` on WSL2 `ext4` virtual disk (`host-warm` page cache). `RssAnon`/`RssFile` measured from `/proc/self/smaps_rollup`.

### `bench-ingest` (`cargo build --release --bin netchronos && ./target/release/netchronos bench-ingest <pcap> --runs 5`)

| Dataset | Parsed Pkts | `.nchr` B/pkt | Elapsed Median (Min..Max) | Throughput | `smaps_rollup` (`RssAnon` / `RssFile`) | Limiting Factor |
|---|---:|---:|---:|---:|---:|---|
| `benchdata/incident_demo.pcap` | 90,924 | `17.88` | **`93.17 ms`** (`79.03..101.91`) | **`975,935 pps`** (`126.78 MB/s`) | `21,900 KiB` / `2,276 KiB` | Small capture dominated by flow/writer thread startup & `.nflw`/`.nagg` flush |
| `benchdata/scale_2m.pcap` | 2,100,000 | `0.02` | **`242.33 ms`** (`230.00..278.59`) | **`8,665,837 pps`** (`693.27 MB/s`) | `22,956 KiB` / `2,120 KiB` | Uniform single-flow block constants (`0.02 B/pkt` compressed); bounded by `.pcap` decode & SPSC slot copy |
| `benchdata/ablation_bulk_tcp.pcap` | 100,000 | `4.74` | **`50.72 ms`** (`47.24..52.30`) | **`1,971,429 pps`** (`382.46 MB/s`) | `26,212 KiB` / `2,292 KiB` | Flow tracking + `lz4_flex` over monotonic `seq` strides |
| `benchdata/ablation_syn_flood.pcap` | 100,000 | `14.02` | **`115.82 ms`** (`111.72..146.99`) | **`863,438 pps`** (`60.44 MB/s`) | `19,628 KiB` / `2,120 KiB` | `100,000` cold `FlowTable` heap allocations + 100k random-key `.nflw` serialization |

### Multi-Block Query Latency (`scale_2m.pcap`, `2.1M` pkts / `33` blocks, `./target/release/netchronos bench-queries benchdata/scale_2m.pcap`)

| Query | Cache State | Measured Median | What Limits This Number |
|---|---|---:|---|
| `/buckets` rollup (`res = 1 ms`) | In-memory `.nagg` pyramid | **`0.096 ms`** (`p95 = 0.158 ms`) | `NCB1` column copy & `align8` padding |
| `/buckets` rollup (`res = 10 ms`) | In-memory `.nagg` pyramid | **`0.007 ms`** (`p95 = 0.017 ms`) | Tiny vector scan |
| `/buckets` rollup (`res = 1 s`) | In-memory `.nagg` pyramid | **`0.000 ms`** (`p95 = 0.001 ms`) | ~60 buckets fit in L1 cache |
| `/packets` (`limit = 2000`) | **LRU-cold / Guest-warm (Host-warm)** | **`0.940 ms`** | Single-block selective column decode + `crc32c` |
| `/packets` (`limit = 2000`) | **LRU-warm** | **`0.166 ms`** | Cached column slice lookup + `NCP1` encode |
| `/packets` (`filter = retransmit=true`, 1 blk) | **LRU-cold** | **`0.820 ms`** | `DerivedFlags` block-summary skip + predicate scan |
| `/packets` (`2,100,000` full scan, 33 blk) | **LRU-cold / Guest-warm (Host-warm)** | **`140.081 ms`** | Full 33-block columnar decode + `NCP1` buffer serialization |
| `bench-flows-500k` (`FlowIndex` build + 5s top-50) | `500,000` synthetic flows | **`0.378 ms`** (`p95 = 0.564 ms`; full 500k = `6.710 ms`) | Prefix-max binary skip & `top-50` bounded min-heap |



