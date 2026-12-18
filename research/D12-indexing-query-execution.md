# D12 — Indexing & Query Execution for NetChronos

- **Domain:** 12 — Indexing, Pruning, Vectorized Evaluation & Query Cost Model
- **Priority:** P1 (Build-time reference)
- **Date:** 2026-12-14
- **Target Hardware / OS:** Intel Core i5-13420H (4 P-cores + 4 E-cores / 12 threads, 12 MiB L3, AVX2, dual-channel RAM), 16 GiB RAM, WSL2 Ubuntu-22.04 (`D:\wsl`), Windows 11
- **Upstream Dependency (D10 Storage Direction):** PAX `.nchr` blocks (65,536 rows / ~2 MiB uncompressed), positional I/O (`read_at` / `pread`) + 128 MiB userspace LRU block cache (replacing `mmap`), per-column CRC32C, live `.nchr.idx` sidecar + `max_ts_prefix` for NTP skew safety
- **Primary Source Anchors:** `about.md` Sections 12, 13, 15

---

## A. Problem Statement, Access Patterns & Workload Envelope

NetChronos must reconcile two fundamentally asymmetric query workloads over 5M–50M+ recorded packet headers (and 24-hour continuous flight-recorder traces) on a laptop-class single binary without an external database cluster:

1. **Timeline Aggregation Path (`GET /api/buckets?from&to&res`):**
   - Zoomed-out scrubbing across minutes or hours reads pre-aggregated 1 ms / 10 ms / 100 ms / 1 s / 10 s buckets (`about.md` §13).
   - Work is $O(\text{screen\_pixels})$ (~500–2,000 buckets), completely decoupled from raw packet count, and runs entirely from compact bucket arrays in RAM or sequential bucket files.
2. **Selective Raw Packet & Flow Path (`GET /api/packets?from&to&filter&limit`, `GET /api/flows?from&to&top`):**
   - Zoomed-in inspection or incident drill-down queries raw `.nchr` blocks across a time window $[t_0, t_1]$ with optional predicates (`ip=`, `src_ip=`, `dst_ip=`, `port=`, `proto=`, `flags=`, `retransmit=true`, CIDR prefixes).
   - At 65,536 packets per PAX block (`2^16` rows, ~2.3 MiB logical / ~0.5–1.0 MiB compressed):
     - **5M packets** = **77 blocks** (~40–80 MiB compressed on disk).
     - **50M packets** = **763 blocks** (~400–800 MiB compressed on disk).
     - **24 hours @ 5,000–50,000 pps** = **432M–4.32B packets** (**6,592–65,918 blocks**, ~3.5–45 GiB compressed).

### Target Latency Envelope & Physical Limits

| Query Class | Scope | Target Latency (Warm / Cold) | Hard Constraint |
|---|---|---|---|
| **10 ms Time Window (no filter)** | 1–2 blocks (100–10,000 packets) | `< 2 ms` warm / `< 15 ms` cold | Must never read unrelated blocks or decode unused columns |
| **10 ms–1 s Window + Filter** (`ip=`, `port=`, `flags=`) | 1–16 blocks | `< 10 ms` warm / `< 50 ms` cold | Sub-block timestamp pruning + dictionary-ID pushdown + late materialization |
| **Multi-Hour Needle-in-a-Haystack** (`ip=1.2.3.4` over 24 h) | 763–65,918 blocks | `< 50 ms` (50M pkts) / `< 250 ms` (24h @ 5k pps) | Requires per-block Bloom filter (SBBF) or block-ID Roaring index; **impossible** in `< 50 ms` with time-only index |
| **Unindexed Cross-24h CIDR / Range Scan** (`ip=10.0.0.0/8` or no IP filter) | 1,000+ blocks | Seconds (I/O & decompress bound) | Explicitly bounded by NVMe bandwidth + scan budget; rate-limited / paginated |

The core design goal of Domain 12 is eliminating wasted I/O, decompression, and memory copies across three layers: **block pruning** (don't read blocks that can't match), **column/mini-block pruning** (don't decompress or decode non-matching columns or 1,024-row slices), and **late materialization** (only assemble output rows for surviving row IDs up to `LIMIT`).

---

## B. Index Structures Deep Dive & Comparison

### 1. Sparse Time Index vs. Dense Row Index

- **Dense Row Index (B-Tree / Hash per packet):** Indexing `(ts_us -> block_id, row_idx)` or `(ip -> row_id)` for 50M–500M packets creates 1.2–12 GiB of index state, random heap allocations, and write amplification that violates `about.md` §7 (single writer thread, no hot-path blocking on a 16 GiB laptop).
- **Sparse Block Index (`.nchr.idx` + sealed footer):** Stores **one fixed-size entry per 65,536-row block** (~128–192 bytes per block in `.nchr.idx`, plus variable-length filter payloads referenced by offset).
  - At 50M packets (763 blocks), the fixed sparse header array is **~110–150 KiB** — fits completely inside CPU L2/L3 cache (12 MiB L3 on i5-13420H).
  - Even at 1B packets (15,259 blocks), the fixed sparse header array is **~2.3–3.0 MiB** — still comfortably resident in RAM.

### 2. Zone Maps (Min/Max per Block) — Why IPs & Ports Fail

A zone map records `[min, max]` per block for a column:
- **Timestamps (`ts_min`, `ts_max`):** Effective because capture timestamps are strongly correlated with insertion order.
- **Monotonic/bounded metrics (`wire_len_max`, `payload_len_max`):** Mildly useful for rare outlier predicates (e.g., `wire_len > 1500` jumbo frames), useless for common values (`wire_len >= 64`).
- **Why IP Zone Maps (`src_ip_min`/`src_ip_max`) Fail Completely:**
  - Network traffic is unsorted by IP; a single 65,536-packet block typically mixes RFC1918 private space (`10.0.0.0/8`, `192.168.0.0/16`), public CDN/DNS endpoints (`1.1.1.1`, `8.8.8.8`, `142.250.x.x`), and multicast/broadcast (`224.0.0.251`, `239.255.255.250`, `255.255.255.255`).
  - One packet to `1.1.1.1` and one mDNS packet to `224.0.0.251` widen `[src_ip_min, src_ip_max]` / `[dst_ip_min, dst_ip_max]` to `[16843009, 3758096635]`. Any arbitrary query like `ip=172.217.16.46` falls inside `[min, max]` for **~99–100% of blocks**, yielding **zero pruning**.
  - **Only exception:** If offline compaction re-sorted blocks by `(src_ip, ts)` or CIDR prefix. NetChronos is a time-first flight recorder (`about.md` §5, §13); sorting by IP destroys time locality and kills time-window queries.
- **Why Port Zone Maps Fail:** A block with DNS (`53`), HTTPS (`443`), and one high ephemeral source/destination port (`61234`) spans `[53, 61234]`, covering virtually every server and ephemeral port.

### 3. Skip Lists vs. Data-Skipping Summary Indexes

- **Classic Pointer Skip Lists:** Probabilistic multi-level linked lists are designed for mutable ordered key-value maps with concurrent lock-free inserts. Inside immutable or append-only `.nchr` blocks, pointer chasing destroys spatial locality and L1 cache prefetching; a sorted contiguous array of `BlockIndexEntry` structs uses binary search with 10x better cache efficiency and 0 heap overhead.
- **ClickHouse-Style Data-Skipping Indexes:** Metadata attached to each block (or granule group) evaluated *before* reading column bytes:
  - **`minmax`:** For time (`ts_min`, `ts_max`).
  - **`bitmask` (`u8`/`u64`):** Exact membership for bounded domains (8 TCP flags, IP protocol summary, derived boolean flags `is_retransmit | is_syn | is_rst`). Zero false positives, 1 byte each.
  - **`set(N)`:** Stores up to `N` exact unique values if `NDV <= N`, else marks `overflow` (no skip). Useful for `dst_port` on server captures where a block hits only 10–30 distinct server ports, but degrades to `overflow` during port scans.
  - **`bloom_filter` / Split-Block Bloom Filter:** Handles unbounded/high-cardinality equality filters (`src_ip`, `dst_ip`, `src_port`, `dst_port`).

### 4. Binary Search Over Blocks with NTP Skew Safety (`max_ts_prefix`)

Because capture relies on OS software timestamps (`libpcap`, `about.md` §8), NTP step corrections, VM/WSL2 clock drift adjustments, multi-NIC merging, or out-of-order pcap replay can violate strict inter-block monotonicity:
- Block $i$ may have `ts_max` > Block $i+1$'s `ts_max`, or Block $i+1$ may have `ts_min` < Block $i$'s `ts_max`.
- **Why naive binary search fails:** Searching for the first block with `ts_max >= t0` assumes `block[i].ts_max` is monotonically non-decreasing; scanning until `ts_min > t1` assumes `block[i].ts_min` is monotonically non-decreasing. If Block 50 jumps forward briefly (`[1000, 1050]`) and Block 51 steps back (`[995, 1020]`), a naive binary search for `[996, 998]` can skip Block 51 or terminate early before reaching it!

**Correct Monotonic Envelope Algorithm (`max_ts_prefix` + `min_ts_suffix`):**
For block array $B[0..N)$:
1. Precompute / maintain incrementally in `.nchr.idx` (O(1) append):
   $$\text{max\_ts\_prefix}[i] = \max_{0 \le j \le i} B[j].\text{ts\_max}$$
   This sequence is **mathematically guaranteed monotonically non-decreasing**.
2. Maintain or compute in O(1) suffix / backward bound:
   $$\text{min\_ts\_suffix}[i] = \min_{i \le j < N} B[j].\text{ts\_min}$$
   (In memory for 763–15,259 blocks, scanning backward from `hi` or maintaining `min_ts_suffix` on load takes `< 5 µs`; alternatively, track global `max_skew_back_us` seen during ingestion so `B[i].ts_min - max_skew_back_us > t1` is also a safe early-stop bound!)
3. **Query `[t0, t1]`:**
   - `lo = partition_point(|b| b.max_ts_prefix < t0)` — **Proof:** for all $j < \text{lo}$, $B[j].\text{ts\_max} \le \text{max\_ts\_prefix}[j] < t_0$, so NO block before `lo` can contain any packet $\ge t_0$.
   - `hi = partition_point(|b| b.min_ts_suffix <= t1)` — **Proof:** for all $j \ge \text{hi}$, $B[j].\text{ts\_min} \ge \text{min\_ts\_suffix}[j] > t_1$, so NO block at or after `hi` can contain any packet $\le t_1$.
   - Loop `i` in `lo..hi`, skipping any individual block inside the skew band where `B[i].ts_max < t0 || B[i].ts_min > t1`.
- **Result:** Zero false negatives under arbitrary NTP jumps, $O(\log N)$ bounds, and only blocks overlapping the actual skew width $W_{\text{skew}}$ are inspected inside `[lo, hi)`.

### 5. Per-Block Bloom Filters & Split-Block Bloom Filters (SBBF)

Traditional Bloom filters scatter $k$ bit probes across the entire bit array, causing up to $k$ separate L1/L2/RAM cache-line misses per key lookup.

**Split-Block Bloom Filter (SBBF)** (Putze et al. 2009; Apache Parquet spec; Rust `sbbf-rs` v0.2.8):
- Partitions the filter into **256-bit (32-byte) blocks**, each divided into **8 contiguous 32-bit lanes**.
- Uses a 64-bit hash $h(x)$ (e.g., `xxh3` / `ahash`):
  - Upper bits select **exactly one 32-byte block** (`block_idx = ((h >> 32) * num_blocks) >> 32`).
  - Lower 32 bits `h_low` are multiplied by 8 fixed odd 32-bit salt constants `SALT[0..8]` and shifted right by 27 (`>> 27`) to select **one bit per 32-bit lane** (`k = 8`).
- **Hardware synergy on i5-13420H:** One 32-byte block fits in half a 64-byte cache line (zero extra cache misses!) and evaluates all 8 lanes simultaneously in a single 256-bit **AVX2** register (`_mm256_mullo_epi32`, `_mm256_srli_epi32`, `_mm256_sllv_epi32`, `_mm256_and_si256` / `_mm256_testc_si256`).

**Sizing & False Positive Rate ($\epsilon$) in a 65,536-Row `.nchr` Block:**
Because $k=8$ is fixed per block, Parquet-style SBBFs achieve:
- **~10.5 bits / NDV (~1.32 B/NDV)** $\rightarrow$ $\epsilon \approx 1\%$ (practical optimal band: $\sim 0.4\%$ to $19\%$).
- **~14–15 bits / NDV (~1.85 B/NDV)** $\rightarrow$ $\epsilon \approx 0.1\%$.

| Traffic Regime (per 65,536-row block) | Typical Distinct IPs (`src+dst` NDV) | Dynamic SBBF Size (~10.5 b/NDV, 32B aligned) | Effective FPR | Pruning Power across 1,000 Blocks |
|---|---|---|---|---|
| **Normal LAN / Server** | 50 – 500 | 128 B – 672 B | ~1% | Skips ~99% of blocks for absent IPs |
| **Busy Edge / Multi-Tenant** | 2,000 – 8,000 | 2.6 KiB – 10.5 KiB | ~1% | Skips ~99% of blocks |
| **Port Scan / SYN Flood (Spoofed)** | 65,536 | Cap at **16 KiB** (or **64 KiB**) | If 16 KiB: ~86% (**disable/bypass**); if 64 KiB: ~3% | Must detect high fill (>60% bits set) and mark `Unsuitable/SkipFilter` |

**Critical SBBF Design Rules for NetChronos:**
1. **Dynamic per-block SBBF sizing (at block flush):** Track exact `ndv` of unique IPs during block build (using the block's IP dictionary!). Size `num_sbbf_blocks = ceil(ndv * 10.5 / 256).max(1)`. If `ndv > 12_288` (would require >16 KiB at 1% FPR), either cap at 64 KiB (if memory allows) or **omit the SBBF (`sbbf_len = 0`)** for that flood block so queries fall back cleanly instead of wasting CPU on a saturated all-1s bitmask!
2. **Unified `ip_sbbf` vs. Separate `src_ip_sbbf` + `dst_ip_sbbf`:**
   - `about.md` §15 queries `ip=1.2.3.4` (either source OR destination).
   - If using one unified `ip_sbbf` containing both `src_ip` and `dst_ip` (tagged or untagged), `ip=1.2.3.4` performs **1 probe** (~1% FPR). If separate `src_ip_sbbf` and `dst_ip_sbbf` exist, `ip=1.2.3.4` probes both ($\epsilon_{\text{OR}} \approx 2\%$), while `src_ip=1.2.3.4` gets full 1% precision. Even better: store **separate `src_ip_sbbf` and `dst_ip_sbbf` only when distinct counts diverge**, OR tag keys (`0x00 || ip` for src, `0x01 || ip` for dst, plus `0x02 || ip` for any-IP) inside a single SBBF (~1.5x entries, **1 probe** for `src_ip=`, `dst_ip=`, or `ip=`)! Wait — checking `src_ip=X` vs `dst_ip=X` vs `ip=X` in a single domain-separated SBBF costs `2 * ndv_ips` hashes at build time (~100 µs for 1,000 IPs) and halves metadata overhead vs. two separate filter headers.
3. **Ports (`src_port`, `dst_port`):**
   - Domain is strictly `u16` (only 65,536 possible values = **8,192 bytes** for an exact uncompressed bitset!).
   - **Rule:** If `port_ndv <= 1,500`, store a small SBBF ($\le 2\text{ KiB}$) or sorted `u16` array (if `port_ndv <= 256`, $\le 512$ B with **0% FPR**!). If `port_ndv > 1,500`, emit an **8 KiB exact `[u64; 1024]` port bitmap** (0% FPR, supports `port=8000..9000` range pruning!).
4. **Hard Limit of Bloom Filters — CIDR & Ranges:**
   - An IP SBBF on full `u32` addresses **cannot** prune `ip=10.0.0.0/8` or `ip=192.168.1.0/24` (unless you also insert `/24` and `/16` masked prefixes into the SBBF — adding `+2 * ndv` inserts per IP allows `/16` and `/24` CIDR prefix pruning via 1 probe!). Arbitrary `/13` or `/27` masks still require expanding to `/16` or `/24` probes or scanning.

### 6. Bitmap Indexes & Roaring Bitmaps (`roaring` Crate)

In 2026, the pure-Rust **`roaring`** crate (`v0.12.0` / `v0.11.3`) partitions 32-bit integers (`RoaringBitmap`) into 16-bit chunks (`65,536` values per chunk!) choosing automatically between:
- **Array container:** sorted `Vec<u16>` when cardinality $\le 4,096$ ($\le 8\text{ KiB}$).
- **Bitmap container:** `[u64; 1024]` (`8 KiB`) when cardinality $> 4,096$.
- **Run container:** `(start, length)` RLE pairs for contiguous runs.
It leverages **`fearless_simd`** runtime CPU detection (AVX2 on i5-13420H when `std` is enabled), `next_many()` batch decoding, and `from_sorted_iter` $O(\log N + k)$ bulk construction.

**Where Roaring Bitmaps Fit vs. Where They Don't in NetChronos:**

| Usage | Verdict | Why |
|---|---|---|
| **Row-level inverted index (`ip -> RoaringBitmap<row_id>`) per block** | **Reject on hot path** | 10,000 unique IPs $\times$ minimal Rust `RoaringBitmap` heap wrapper (~64–100 B/bitmap) = ~1 MB heap churn per block on writer thread. |
| **Block-level Segment Posting Index (`ip -> RoaringBitmap<block_id>`)** | **Recommend for v1.5 / Sealed Segments** | 50M packets = only **763 block IDs**! A distinct IP appearing in 5 blocks uses a **10-byte** Array container (`5 * u16`) inside 1 shared chunk. Zero false positives across 24 hours; built asynchronously on segment seal so the writer thread never stalls. |
| **Intra-block Selection Vectors (`RowSelection`)** | **Use raw `[u64; 16]` (1,024-row mini-blocks) or `Vec<u16>`** | Inside a single 65,536-row block (`u16` row IDs), 64 fixed mini-blocks of `[u64; 16]` (128 bytes each, zero heap allocation, stack/scratch-reusable) beat `RoaringBitmap` indirection inside tight AVX2 filter loops. Convert surviving row IDs to `RoaringBitmap` only if intersecting across heterogeneous predicates at block level. |
| **Segment-level `port` existence bitmap (65k domain)** | **Use raw 8 KiB `[u64; 1024]` or `RoaringBitmap` (`u32` port)** | `RoaringBitmap` of ports in a block (single chunk!) automatically stores Array (for 20 ports = 40 bytes!) or Bitmap (8 KiB for 10k ports) or Run (for sequential port scan = 4 bytes!). **Ideal for port-set block pruning!** |

Wait — notice how cleanly `RoaringBitmap` (single 16-bit chunk!) solves the `port` existence index per block:
- 20 distinct ports $\rightarrow$ **~48 bytes** serialized (`Array` container, **0% FPR**).
- Sequential port scan `1..1024` $\rightarrow$ **~12 bytes** serialized (`Run` container, **0% FPR**).
- Chaotic random port flood (20,000 ports) $\rightarrow$ **8 KiB** (`Bitmap` container, **0% FPR**).
All with exact containment, fast `contains(port as u32)` and range intersection (`range_cardinality(p0..=p1) > 0` for port ranges)!

### 7. Secondary Indexes vs. Fast Columnar Scan (Summary Comparison)

| Index Mechanism | Granularity | Build Cost (Writer) | Storage Overhead (50M pkts) | FPR | Supports Ranges / CIDR? | Best For |
|---|---|---|---|---|---|---|
| **Sparse Time + `max_ts_prefix`** | Block (65k rows) | ~0 ns (O(1)) | ~110 KiB total | 0% (for time) | Yes (`[t0, t1]`) | Mandatory primary time pruning |
| **Block Header Bitmaps** (`flag`, `proto`, `derived`) | Block | ~1 ns/pkt (OR bit) | ~2.3 KiB total (3 B/blk) | 0% | Exact flags/protos | `flags=RST`, `proto=UDP`, `retransmit=true` |
| **Block SBBF (`src_ip`, `dst_ip`)** | Block | ~10–15 ns/unique IP | ~0.5–8 MiB | ~1% | Only if `/24`, `/16` tagged | High-cardinality point lookups (`ip=1.2.3.4`) |
| **Block Port `RoaringBitmap` (or Array/Bitmap)** | Block | ~5 ns/unique port | ~50 KiB – 6 MiB | 0% | Yes (`port` ranges!) | `port=443`, `port=8000..9000` |
| **1,024-Row Sub-block Sync Points** | Mini-block (1,024 rows) | Negligible (every 1k rows) | ~1.5 MiB total | 0% | Yes (`ts` binary search) | Skipping non-matching parts of a matched block |
| **Segment Block-ID Inverted `RoaringBitmap`** | Segment (sealed) | Background seal (~20–50 ms/seg) | ~5–30 MiB (cold) | 0% | Point `ip=`; CIDR via prefix tree | 24h needle-in-a-haystack (`<10 ms`) |
| **Fast Columnar Scan (AVX2 + Dict IDs)** | Row / Mini-block | None | 0 | 0% | Arbitrary predicates | High selectivity (>2–5%) or CIDR/unindexed filters |

**Selectivity Crossover Rule:** Scanning an already-decompressed `u16` dictionary-code column of 65,536 packets with AVX2 takes **~2–4 µs**. If a secondary index requires random disk seeks to locate individual rows inside a block, a columnar scan wins whenever selectivity $\ge 1\text{–}3\%$ within an already-selected block. Secondary/skipping structures only pay off at **block/segment granularity** (avoiding reading/decompressing whole 500 KiB–2 MiB blocks).

---

## C. Challenges to `about.md` Sections 12, 13 & 15

Direct code-architecture audit of `about.md` reveals **five structural gaps** that must be corrected during implementation:

| Ref in `about.md` | What `about.md` Specifies | Why It Breaks / Fails in Practice | D12 Correction |
|---|---|---|---|
| **§13 Sparse Time Index** | `"Binary-search the block list for the first block with ts_max >= t0. Scan blocks until ts_min > t1."` | Assumes monotonic `ts_max` and `ts_min`. Real `libpcap` software timestamps suffer NTP step corrections, multi-NIC clock offsets, or merged pcaps. One backward timestamp step causes binary search to miss blocks or abort early on `ts_min > t1`. | Store `max_ts_prefix` (monotonically non-decreasing) and `min_ts_suffix` (or track `max_skew_us`); binary-search monotonic envelopes `[lo, hi)` and test exact `[ts_min, ts_max]` overlap inside `[lo, hi)`. |
| **§13 & §15 Block Filter Pruning** | `"apply during the block scan (use block-level flag_summary and min/max to skip blocks)"` for `ip=1.2.3.4 port=443 proto=tcp flags=SYN,RST retransmit=true`. | 1. `flag_summary` only skips blocks with zero `RST`s; **zero** blocks are skipped for `ip=1.2.3.4`, `port=443`, `proto=tcp` (unless non-TCP), or `retransmit=true`!<br>2. IP/port `min/max` spans `[1.1.1.1 .. 239.x]` and `[53 .. 65535]`, pruning ~0% of 1,000 blocks.<br>3. §12 block header lacks `proto_summary` and `derived_summary` bitmasks (`retransmit`, `syn`, `rst`). | Add `proto_summary u8`, `derived_summary u8` to block header + per-block `ip_sbbf` (SBBF) + per-block `port` Roaring/small-set filter in `.nchr.idx` / block header. |
| **§12 Column Encodings vs. Random/Partial Access** | `timestamp`: delta-of-delta + zigzag + varint; `wire_len` / `payload_len`: varint; `flag` / `proto`: RLE; `src_ip`/`dst_ip`: dict + indices. | Pure varint across 65,536 rows forces sequential linear decode of up to 65k rows even to reach the last 100 packets of a 10 ms window, and breaks `O(1)` late materialization of `wire_len`/`payload_len`. | Partition every 65,536-row block into **64 mini-blocks of 1,024 rows**. Store a compact 64-entry mini-block timestamp sync table (`(ts_min, ts_max, ts_byte_off, prev_ts, prev_delta)`), and store varint/RLE columns with mini-block offsets (or fixed bit-packed `Frame-of-Reference` per 1,024 rows) so only matching mini-blocks decode. |
| **§12 Segment Reading (`mmap`)** | `"mmap the segment (via memmap2) or use positional reads."` | `mmap` risks `SIGBUS` on truncated/rotated segments, stalls threads unpredictably on major page faults (cannot bound/prioritize I/O or prefetch cleanly), and conflicts with WSL2 memory accounting. | Enforce D10 decision: positional **`read_at` (`pread`)** + **128 MiB userspace LRU column cache** + `posix_fadvise` / explicit async read-ahead. |
| **§15 `GET /api/packets?from&to&filter&limit`** | Single `from&to&filter&limit` endpoint without cursor or work bounds. | A query spanning 24 hours with a rare filter or large `limit` can scan gigabytes synchronously on an `axum` worker, causing request timeouts or OOM if materialized eagerly. | Push `limit` down into block loop (early exit), return `(rows, next_cursor: Option<(block_id, row_idx)>, blocks_scanned, truncated_by_budget)`, and enforce per-query scan byte/block budgets + cancellation tokens. |

---

## D. Vectorized Filter Evaluation, Block Pruning & Late Materialization

NetChronos executes queries as a **4-stage pushdown pipeline** designed around L1/L2 cache residency and zero unnecessary column decompression.

```
Query: from=t0, to=t1, ip=1.2.3.4, port=443, proto=tcp, flags=RST, limit=500
  │
  ▼ [Stage 0-1: In-Memory Segment & .nchr.idx Block Pruning — 0 Disk Column Reads]
  ├─ Segment range check: seg.max_ts_prefix >= t0 && seg.min_ts_suffix <= t1
  ├─ Block monotonic binary search: [lo, hi) via max_ts_prefix / min_ts_suffix
  ├─ Exact block time overlap: ts_max >= t0 && ts_min <= t1
  ├─ Header bitmasks: (proto_summary & TCP) != 0 && (flag_summary & RST) == RST
  ├─ Port index check: port_filter.contains(443)   [0% FPR via Roaring/small-set]
  └─ IP SBBF check: ip_sbbf.contains(ANY, 1.2.3.4) [~1% FPR, 1 cache-line AVX2 probe]
        │  (e.g., 763 blocks -> 2 surviving blocks!)
        ▼
  ▼ [Stage 2: Mini-Block Time Pruning & Dictionary Fast-Fail — Read Predicate Columns Only]
  ├─ Read `ts` sync table (64 entries, ~1.5 KiB) -> narrow to 1,024-row mini-blocks overlapping [t0, t1]
  ├─ Read `src_ip` / `dst_ip` DICTIONARY headers FIRST (~1–4 KiB each):
  │    └─ If 1.2.3.4 NOT in src_ip_dict AND NOT in dst_ip_dict -> DROP ENTIRE BLOCK (0% FPR!)
  │       Otherwise resolve exact u16 code: target_src_id = Some(42), target_dst_id = None
  ├─ Read `src_port` / `dst_port` dictionary (if dict-encoded) -> resolve port 443 -> code `7`
  └─ Only now read compressed `ts`, `proto`, `tcp_flags`, `ip_codes`, `port_codes` for surviving mini-blocks
        │
        ▼
  ▼ [Stage 3: Vectorized Filter Pipeline on 1,024-Row Batches (Bitmask Selection Vector)]
  ├─ Mask M: [u64; 16] (128 bytes = 1,024 bits in L1 registers/cache) initialized to !0
  ├─ 3a. Evaluate `ts` in [t0, t1] -> refine M (skip mini-block immediately if M == 0)
  ├─ 3b. Evaluate `proto == TCP` && `(tcp_flags & RST) == RST` (RLE runs -> bitwise AND onto M)
  ├─ 3c. Evaluate `src_ip_code == 42 || dst_ip_code == ...` (AVX2 `_mm256_cmpeq_epi16` on u16!)
  └─ 3d. Evaluate `src_port_code == 7 || dst_port_code == 7` (AVX2 `_mm256_cmpeq_epi16`)
        │  (e.g., 65,536 rows -> 19 matching row IDs! Stop early once count >= limit)
        ▼
  ▼ [Stage 4: Late Materialization — Read/Decode Payload Columns ONLY for Surviving Rows]
  └─ For ONLY the 19 surviving `(mini_block_idx, row_offset)` pairs:
       ├─ Fixed-width columns (`seq`, `ack`): decompress/slice only matching mini-blocks, index `col[row]`
       ├─ Varint columns (`wire_len`, `payload_len`): decode ONLY the surviving mini-blocks (e.g. 1 of 64)
       ├─ Derived flags (`is_retransmit`, `is_syn`, `is_rst`): read single bit from bitmap
       └─ Map `src_ip_code` / `dst_ip_code` back through cached block dictionaries -> emit response structs
```

### Why Dictionary Predicate Pushdown Is a Force Multiplier

In `about.md` §12, `src_ip`, `dst_ip`, `src_port`, and `dst_port` use **per-block dictionaries + indices** (`u16` index since max block rows = 65,536). That yields two massive query-execution speedups:
1. **Dictionary-Header Zero-Scan Pruning:** Even if an SBBF has a 1% false positive, checking the block's IP dictionary (~200–2,000 sorted `u32`s = 800 B–8 KiB) takes $< 1\text{ µs}$ via binary search (`O(log NDV)`). If `1.2.3.4` is absent from the dictionary, the engine **never reads or decompresses the 65,536-element `ip_codes` column at all**!
2. **16-Wide AVX2 `u16` Comparison:** Instead of comparing 32-bit IPs (`8` lanes per AVX2 register) or hashing rows, dictionary IDs are `u16` (`16` lanes per 256-bit AVX2 register!). Scanning 1,024 `u16` values takes **64 AVX2 vector instructions** (~20–30 ns on a 4.6 GHz P-core).

### Selection Vector Representation (1,024-Row Batch)

- Use a fixed stack buffer `struct Mask1024([u64; 16]);` (128 bytes = 2 cache lines).
- **Dense evaluation (when active bit count / 1024 > ~15%):** Run branchless SIMD comparisons over the contiguous `u16`/`u32` column slice and bitwise-AND into `Mask1024`.
- **Sparse extraction (when active bit count $\le$ ~15% or at projection):** Extract active indices via `word.trailing_zeros()` + `word &= word - 1` (`blsr` on x86-64 BMI1) into a reusable `Vec<u16>` (`active_rows`), then perform scattered indexed reads for late materialization.
- **Why 1,024 rows (not 65,536):** A single 1,024-row decoded batch of `u32`s is `4 KiB` (and `u16`s is `2 KiB`). Keeping 3–4 columns + `Mask1024` inside `16–20 KiB` keeps the working set 100% inside the **48 KiB L1d cache** of Raptor Lake P-cores (32 KiB L1d on E-cores), eliminating L2/L3 thrashing during multi-predicate pipelines.

---

## E. Live-Tail Querying & Writer-Reader Isolation

In live capture mode (`about.md` §7, §15), the writer thread holds two types of unwritten/recent data:
1. **Flushed blocks in the active (unsealed) segment file**, whose metadata lives in the `.nchr.idx` append-only sidecar (D10), because the segment footer isn't written until rotation (256 MiB / 10 min).
2. **The currently accumulating in-memory `BlockBuilder` (< 65,536 packets, up to ~0.1–2 seconds of traffic).**

**Zero-Stall Concurrency Design:**
- **Immutable Sealed Segments:** Once rotated and sealed, segments are immutable; readers query via `pread` with zero locks.
- **Active Segment `.nchr.idx` Snapshot:** Writer appends a fixed-size `IdxEntry` + CRC32C (plus variable filter slice) to `.nchr.idx` *after* flushing and `fdatasync`/writing the `.nchr` block. The writer publishes the new valid `block_count` and updated `max_ts_prefix` via an `ArcSwap` (or `RwLock` held for nanoseconds just to clone an `Arc` slice / read `AtomicU64` committed offset). Readers only read up to `committed_blocks` and validate per-column CRC32C, so **a reader can never observe a torn block write**.
- **In-Memory Active Block (if `t1` reaches "now"):** Rather than forcing the writer thread to serialize on query locks, either:
  - Keep `flush_interval_ms` bounded (e.g., flush partial block every **250 ms–500 ms** when live UI tails `WS /ws/live` — wait: partial blocks slightly reduce compression if traffic is low; check trade-off: 1,000 packets/sec $\rightarrow$ 250–500 packets/block is too fragmented if flushed blindly!), **OR**
  - Let the writer publish a lightweight read-only snapshot ring / double-buffered staging slot only when queried, or serve live `< 1 s` UI updates from the **pre-aggregated 1 ms buckets** (`about.md` §13) and allow raw `/api/packets` up to the last flushed block (plus optional bounded partial flush on explicit user inspect). Note: on moderate traffic (< 10k pps), flushing a partial block at most once per 1–2 s creates ~50–100 blocks/min, acceptable only if compacted on segment rotation; better to **keep 1–2 s flush cap only for active tail, or copy active builder's ~64 KiB–2 MiB buffers on demand with a try-lock / epoch copy without blocking capture's SPSC ring**.

---

## F. Query Cost Model & I/O Arithmetic (i5-13420H / 16 GiB RAM)

### Analytical Latency Equation

For a query hitting $B_{\text{cand}}$ blocks in the time window, of which $B_{\text{pass}}$ survive header/SBBF/port pruning and $B_{\text{read}}$ survive dictionary-header checks, returning $R_{\text{out}}$ packets:

$$T_{\text{query}} = T_{\text{index}} + B_{\text{pass}} \cdot \left(T_{\text{io}}(\text{dict+hdr}) + T_{\text{dict\_probe}}\right) + B_{\text{read}} \cdot \sum_{c \in C_{\text{pred}}} \left(T_{\text{io}}(c) + T_{\text{crc}}(c) + T_{\text{decomp}}(c) + T_{\text{eval}}(c)\right) + R_{\text{mat\_mb}} \cdot T_{\text{late\_mat}}$$

### Grounded Hardware Constants (Intel Core i5-13420H, 16 GiB RAM, WSL2 `ext4.vhdx` on NVMe)

- **CPU:** 4 P-cores (8 threads, max 4.60 GHz) + 4 E-cores (4 threads, max 3.40 GHz); 12 MiB shared L3; AVX2; ~51–83 GB/s dual-channel RAM bandwidth.
- **Hardware CRC32C (`crc32c` crate using SSE4.2 `_mm_crc32_u64`):** ~15–25 GB/s/core (~20–35 µs per 512 KiB block).
- **Decompression per core (verified 2026 benchmarks):**
  - **LZ4 (`lz4_flex` / `lz4`):** ~3.5–4.0 GB/s/core (~130 µs per 512 KiB compressed block; ~15 µs per 60 KiB column).
  - **Zstd (`zstd`):** ~1.0–1.5 GB/s/core (~350–500 µs per 512 KiB block; ~45 µs per 60 KiB column).
- **Vectorized Filter Evaluation (1,024-row batch):** ~30–100 ns/batch (~2–6 µs per 65,536-row block for `u16` dict / `u8` RLE comparisons).
- **I/O Latency (`read_at` / `pread`):**
  - **128 MiB Userspace LRU Cache Hit:** ~0.1–0.5 µs (zero syscall, zero decompression if storing decoded/validated columns or raw column bytes!).
  - **OS Page Cache Warm (`pread` syscall + `memcpy`):** ~3–15 µs for a 64 KiB column chunk (~80–150 µs for a 1 MiB block).
  - **Cold NVMe Read (native `ext4.vhdx`):** ~80–250 µs random 64 KiB seek latency, ~2–5 GB/s sequential queue-depth $\ge 4$.
  - **Cold `DrvFS` (`/mnt/d/`) Penalty:** 3x–10x higher syscall/metadata latency due to 9p translation + Windows Defender / NTFS locks — **avoid storing `.nchr` segments on `/mnt/d/` during WSL2 runs**.

### Predicted Query Latencies Across Scale (5M vs. 50M vs. 24h)

*(Assumes LZ4 column compression, 65,536 rows/block, ~800 KiB total compressed block / ~60–120 KiB per predicate column, 4 P-cores via `rayon` for multi-block scans; cold figures assume `ext4.vhdx` NVMe with true cold reads.)*

| Scenario | Blocks in `[t0, t1]` | Blocks Surviving Pruning | Data Read from Storage | Warm (LRU / OS Cache) | Cold (NVMe `ext4`) |
|---|---|---|---|---|---|
| **10 ms window, unfiltered** (5M or 50M pkts) | 1–2 | 1–2 (1–2 mini-blocks) | ~150–300 KiB | **< 0.5 ms** | **1–3 ms** |
| **10 ms window + `ip=X port=443 flags=RST`** | 1–2 | 0–1 | ~20–120 KiB | **< 0.3 ms** | **0.5–2 ms** |
| **10 s window + `ip=X port=443`** (100k pps = 1M pkts) | 16 | 1–2 | ~250 KiB | **~0.8 ms** | **2–5 ms** |
| **50M pkts (`763` blocks) needle `ip=1.2.3.4` (NO SBBF!)** | 763 | **763** (all dicts/cols read!) | ~120–250 MiB (IP cols) | **~35–90 ms** | **150–400 ms** *(FAILS <50 ms!)* |
| **50M pkts (`763` blocks) needle `ip=1.2.3.4` (WITH SBBF)** | 763 | ~8 (1% FPR $\rightarrow$ 0–1 after dict) | ~150 KiB (.idx) + ~32 KiB (8 dicts) | **< 1 ms** | **3–8 ms** *(PASSES <10 ms!)* |
| **24h @ 10k pps (`13,184` blocks) needle `ip=X` (SBBF only)** | 13,184 | ~132 (1% FPR) | ~3–6 MiB (.idx) + ~500 KiB dicts | **~4–12 ms** | **25–65 ms** |
| **24h @ 10k pps (`13,184` blocks) needle `ip=X` (Segment Block Roaring)** | 13,184 | **Exact hits (e.g. 2)** | ~50 KiB (Roaring postings) | **< 0.5 ms** | **1–4 ms** |
| **24h @ 10k pps unindexed CIDR `ip=10.0.0.0/8` (if no `/8` or `/16` prefix index)** | 13,184 | 13,184 | ~2–4 GiB (IP cols) | **~400–900 ms** (4 threads) | **2–6 s** (I/O bound) |

**Key Takeaway:** Without per-block SBBF, even a 50M-packet needle query reads 120–250 MiB of IP columns and blows past the 50 ms cold budget. Adding SBBF + dictionary-header pruning cuts that by **~100x** (to 3–8 ms cold). Extending to 24h at 10k–50k pps pushes SBBF scanning to ~25–250 ms cold, where an optional sealed-segment Roaring block-ID index restores `< 5 ms` lookup.

---

## G. Cold vs. Warm OS Page Cache, Read-Ahead & WSL2 Pitfalls

### 1. Why `read_at` + 128 MiB Userspace LRU Beats `mmap` + `MADV_SEQUENTIAL`
D10 correctly moved from `mmap` to positional I/O (`std::os::unix::fs::FileExt::read_at` / `pread`) + a 128 MiB userspace block/column LRU cache:
- `mmap` hides disk stalls behind transparent page faults (`MADV_SEQUENTIAL` only tweaks kernel VM readahead heuristics; a single unexpected cold fault inside an `axum` async handler blocks the Tokio worker thread!).
- `read_at` gives explicit control over **when** I/O happens, **exact byte ranges** per column chunk (we only read the `src_ip` dictionary `4 KiB` rather than touching a 2 MiB block!), and **CRC32C verification** immediately upon read before inserting into the 128 MiB decoded/validated cache.

### 2. Read-Ahead & Parallel Prefetch Strategy (`posix_fadvise` vs. App Prefetch)
Since `MADV_SEQUENTIAL` applies only to `mmap`ed VMAs, NetChronos replaces it with two explicit mechanisms:
1. **Kernel Hints via `rustix::fs::fadvise` (Linux / WSL2):**
   - When a query matches a contiguous span of $> 4$ blocks (`[lo, hi)`), issue `fadvise(fd, start_off, window_bytes, Advice::WillNeed)` in **bounded 2–8 MiB sliding windows** ahead of reads, or `Advice::Sequential` on full-segment scans.
   - **Caution:** Never issue `Advice::WillNeed` across an entire multi-gigabyte segment at once — it floods the NVMe queue and evicts hot LRU/OS pages. And on **WSL2**, `Advice::DontNeed` is often ignored or slow to shrink `vmmemWSL` memory until guest pressure rises; rely on the bounded 128 MiB userspace LRU rather than trying to force OS page eviction via `DontNeed`.
2. **Application-Level Overlapping Prefetch / Multi-Core Scan (`spawn_blocking` / `rayon`):**
   - For multi-block scans (`B_pass >= 4`), split block decoding across a bounded **4-thread worker pool** (pinned/sized to the 4 P-cores on i5-13420H, leaving E-cores/headroom for capture & OS!). Parallel `pread` calls naturally drive NVMe **queue depth $\ge 4$**, achieving 2–5x higher cold NVMe throughput than single-threaded synchronous `pread` without needing `io_uring` complexity in v1.
   - **Rule:** Never run synchronous `read_at` directly on Tokio's async network reactor threads (`axum`); dispatch query scans onto a dedicated `rayon` / `spawn_blocking` query pool.

### 3. Cold vs. Warm Page Cache & The WSL2 "Double Cache" Trap
On Windows 11 + WSL2 (`D:\wsl`):
1. **Native `ext4` (`ext4.vhdx`) vs. `DrvFS` (`/mnt/d/`):** Benchmarks and deployments MUST keep `.nchr` files inside WSL2 native `ext4` (e.g., `~/netchronos-data`), never on `/mnt/d/`, where DrvFS 9p translation adds massive latency and erratic double-caching.
2. **The Double-Cache Trap in WSL2 Benchmarks:**
   - Reading `.nchr` files inside WSL2 caches pages in **two** places: (a) the WSL2 Linux kernel page cache, AND (b) the **Windows host NTFS file cache / Standby List** backing `ext4.vhdx`!
   - Running `echo 3 | sudo tee /proc/sys/vm/drop_caches` inside Ubuntu **only clears (a) the Linux guest cache**. Subsequent "cold" benchmark reads inside WSL2 still hit **Windows host RAM (~10–20 GB/s memory speed)** instead of physical NVMe (~3 GB/s, ~100 µs seek)!
   - **Honest Benchmarking Requirement:** Separate results explicitly into:
     - **Userspace Cache Warm** (128 MiB LRU hit),
     - **OS Page Cache Warm** (LRU cleared, Linux page cache hot),
     - **Guest-Dropped (WSL2 Host-Warm)** (`drop_caches = 3` only), and
     - **True Cold** (Linux `drop_caches = 3` + Windows host Standby List cleared via `EmptyStandbyList` / reboot, or measured on bare-metal Linux).

---

## H. Recommended NetChronos Index & Query Architecture

### Recommended Concrete Design (v1 Core + v1.5 Scale-Out)

1. **Updated `.nchr` Block Header & Column Layout (extends D10 / `about.md` §12):**
   - Add `proto_summary: u8` (bits for TCP/UDP/ICMP/DNS/Other) and `derived_summary: u8` (`HAS_RETRANSMIT | HAS_SYN | HAS_RST | HAS_FRAG`) to the block header (`3 bytes` total summary bitmasks with `flag_summary`).
   - Divide each 65,536-row block into **64 mini-blocks of 1,024 rows**:
     - Store a `TsSyncTable` (64 entries $\times$ 24 B = **1,536 bytes/block**): `(ts_min_mb: u64, ts_max_mb: u64, byte_off: u32, prev_ts: u32_delta_or_u64, prev_delta: i32)` — allows $O(\log 64)$ binary search to jump directly to the exact 1,024-row mini-blocks overlapping `[t0, t1]`!
     - Encode variable-length columns (`wire_len`, `payload_len`, `proto`, `tcp_flags`) with a 64-entry `u32` mini-block offset table (**256 bytes/column/block**), or bitpack `wire_len`/`payload_len` inside each 1,024-row mini-block (`Frame-of-Reference`), so late materialization decodes at most `1/64`th of a block per matching row cluster!
     - Keep `src_ip` and `dst_ip` as sorted/hash-built **per-block dictionaries** + `u16` index vectors (`65,536 * 2 B = 128 KiB` uncompressed, LZ4 compresses highly repetitive flows to ~10–30 KiB!). Split dictionary bytes from index bytes by storing `dict_byte_len: u32` at the front of the IP column chunk so readers can `read_at` ONLY the `1–8 KiB` dictionary before deciding whether to read the indices!

2. **Live `.nchr.idx` Sidecar Entry Layout (v1):**
   - Fixed record (**80 bytes/block**, cache-line friendly):
     ```rust
     #[repr(C)]
     pub struct BlockIdxEntry {
         pub block_offset: u64,      // byte offset in .nchr segment
         pub block_len: u32,         // total compressed block bytes
         pub row_count: u32,         // <= 65_536
         pub ts_min: u64,
         pub ts_max: u64,
         pub max_ts_prefix: u64,     // monotonic non-decreasing prefix max (NTP skew safe)
         pub flag_summary: u8,       // TCP flags OR'd across block
         pub proto_summary: u8,      // protocol bitmask
         pub derived_summary: u8,    // bit 0: has_retx, bit 1: has_syn, bit 2: has_rst
         pub filter_flags: u8,       // bit 0: has_ip_sbbf, bit 1: has_port_roaring, bit 2: sbbf_saturated
         pub filter_offset: u32,     // offset in .nchr.flt (filter payload sidecar) or segment footer
         pub ip_sbbf_len: u32,       // bytes (multiple of 32), 0 if saturated/omitted
         pub port_flt_len: u32,      // serialized RoaringBitmap bytes for src+dst ports
         pub reserved: [u8; 20],     // future fields / alignment to 80 B
         pub entry_crc32c: u32,      // CRC32C over preceding 76 bytes
     }
     ```
   - **Why separate `.nchr.flt` (or inline sidecar buffer) for variable-length SBBF/Port filters:** Keeps `BlockIdxEntry` fixed-size (`O(1)` indexing, binary search stays purely inside an `80 B * N` contiguous array in L2/L3 cache!). When an entry passes time + bitmask checks, only then read the `ip_sbbf` (~500 B–16 KiB) / `port_roaring` (~50 B–8 KiB) bytes from memory or `.nchr.flt` (on 50M packets, the entire `.nchr.flt` is only ~2–10 MiB and stays pinned in RAM!).
   - **IP SBBF Tagging:** Insert domain-prefixed keys into `ip_sbbf`:
     - `0x01 || src_ip` (for `src_ip=`)
     - `0x02 || dst_ip` (for `dst_ip=`)
     - `0x00 || ip` (for `ip=` matching either direction in **1 probe**)
     - *(Optional v1.5)* `0x10 || (ip & 0xFFFF_0000)` (`/16` prefix) and `0x18 || (ip & 0xFFFF_FF00)` (`/24` prefix) so `/16` and `/24` CIDR queries also prune blocks!

3. **v1.5 Segment-Level Roaring Block-ID Index (for 24h+ Retention):**
   - When a 256 MiB segment seals (background task off the capture/writer hot path), emit a segment-level `ip -> RoaringBitmap<u32>` (storing local `block_idx` `0..~500`!).
   - Cost: ~1–3 MiB per 256 MiB segment (<1% overhead), built in ~20–40 ms asynchronously after rotation, gives **0% FPR exact block pruning** over billions of packets.

### Explicit Scope & Limitations (Honest Documentation for README)

NetChronos's header-only, time-ordered index **cannot** accelerate:
- **Arbitrary unaligned CIDR masks (`/13`, `/21`, `/29`) across 24 hours** (unless expanded to `/24` or `/16` probes if prefix-indexed; `/8` probes degenerate to scanning).
- **Exact `seq`, `ack`, `wire_len`, or `payload_len` needle searches across 24 hours** (no Bloom filter on sequence numbers or packet sizes — intentional to keep index <2% of data size).
- **Substring / regex DNS QNAME searches across 24 hours** (v1 DNS metadata is inspected inside time windows, not full-text inverted).
- **True zero-drop 10–100 Gbps wire-rate indexing** (single writer thread + SBBF build targets ~200k–1M pps depending on flow diversity; beyond that requires multi-shard capture).

---

## I. Honest Query Benchmarking Methodology

Following `about.md` §4 & §21 (never invent numbers; report exact hardware, methodology, and worst cases):

1. **Two Benchmark Layers:**
   - **Criterion Microbenchmarks (`benches/query_bench.rs`):**
     - `sbbf_probe_avx2` vs scalar (1,000 probes, hit/miss).
     - `eval_u16_dict_1024_batch` (AVX2 vs scalar across selectivity 0.1%, 1%, 10%, 50%).
     - `late_mat_vs_eager` (decode `ts+proto+ip+port` + materialize 10 rows vs eager-decode all 12 columns of 65,536 rows).
     - `binary_search_skewed_blocks` (`max_ts_prefix` over 1,000 and 15,000 blocks with 5% NTP backward jumps).
   - **End-to-End CLI Harness (`netchronos bench --dataset ...`):**
     - Measures wall-clock query latency (`p50`, `p95`, `p99`, `max`), blocks pruned (`total` vs `time_pass` vs `flt_pass` vs `dict_pass` vs `rows_out`), bytes read via `pread`, and bytes decompressed.
2. **Dataset Matrix (Never Benchmark Only Synthetic Uniform Data):**
   - **D1 (`real-5m` / `real-50m`):** Replayed real capture (Wireshark/Netresec + local `tcpdump`), realistic bursty inter-arrival and ~200–2,000 IPs/block.
   - **D2 (`syn-flood-adv`):** Adversarial 65,536 unique spoofed `src_ip`s/block (forces SBBF saturation fallback).
   - **D3 (`ntp-skew`):** 5% injected backward clock steps (`-50 ms` to `-5 s`) across block boundaries.
3. **Cache State Protocol (Strict Labeling):**
   - Report **4 distinct rows**: `LRU-Warm` (128 MiB cache hit), `OS-PageCache-Warm` (LRU reset per iter), `WSL2-Guest-Cold` (`drop_caches=3` inside WSL2), and `Host+Guest-Cold` (Windows Standby List cleared + `drop_caches=3`, or bare-metal Linux). Never label `WSL2-Guest-Cold` as "Cold NVMe".

---

## J. Crate & Ecosystem Evaluation (2026 Verified)

| Crate / Version (2026) | Role in NetChronos | Key Features / Notes | Build vs. Buy Recommendation |
|---|---|---|---|
| **`roaring` (`0.12.0` / `0.11.3`)** | Per-block port existence bitmaps; v1.5 segment-level `ip -> block_id` index | Pure Rust, `fearless_simd` runtime AVX2 detection (`std`), `next_many()`, `from_sorted_iter`, `RoaringBitmap` (`u32`). | **Use `roaring`** (pure Rust avoids C-toolchain friction of `croaring` across WSL2/CI while keeping runtime SIMD). |
| **`sbbf-rs` (`0.2.8`)** (or `sbbf-rs-safe`) | Per-block IP (and sparse port) Split-Block Bloom Filter | Official Parquet SBBF spec (256-bit / 8x32-bit lanes), runtime AVX2/NEON detection, `no_std`, deterministic byte layout. | **Use `sbbf-rs` OR hand-roll ~120 LoC** with runtime `is_x86_feature_detected!("avx2")` if maximizing "built yourself" portfolio value (`about.md` §3). Note: verify `sbbf-rs` aligns with Apache Parquet spec for easy testing! |
| **`fastbloom` (`0.17.0`)** | General blocked Bloom filter | L1-cache friendly blocked filter, `AtomicBloomFilter`. | Skip for on-disk `.nchr.flt` (lacks Parquet-standard deterministic 256-bit cross-platform lane spec of SBBF). |
| **`rustix`** | `fadvise` (`Sequential`, `WillNeed`), `pread` | Safe zero-overhead syscall wrappers around Linux kernel APIs. | **Use `rustix`** (or `std::os::unix::fs::FileExt::read_at` for `pread` + `rustix::fs::fadvise` for read-ahead hints). |
| **`crc32c`** | Per-column & `.nchr.idx` hardware checksums | Uses x86 SSE4.2 `_mm_crc32_u64` at runtime (~20 GB/s). | **Use `crc32c`** (matching D10). |
| **`lz4_flex`** / **`zstd`** | Block/column compression | LZ4 ~3.5–4.0 GB/s decode; Zstd ~1.0–1.5 GB/s decode (higher ratio). | **Default to LZ4 (`lz4_flex`)** for hot low-latency segments; optional Zstd for cold archival segments. |
| **`rayon`** | Multi-block parallel scan across 4 P-cores | Work-stealing thread pool (`ThreadPoolBuilder::new().num_threads(4)`). | **Use bounded `rayon` pool** isolated from Tokio & capture/writer threads. |

---

## K. Implementation Roadmap & Integration (`nc-store` / `nc-server`)

1. **Phase 1 — Foundation (`nc-store`):**
   - Implement `BlockIdxEntry` with `max_ts_prefix`, `proto_summary`, `derived_summary`, `flag_summary`, and `entry_crc32c`.
   - Implement skew-safe `query_block_range(entries, t0, t1) -> Range<usize>` using `max_ts_prefix` + `min_ts_suffix`.
   - Partition block columns into 1,024-row mini-blocks with `TsSyncTable` (64 entries) and split IP dictionary headers (`dict_byte_len` prefix).
2. **Phase 2 — Pruning & Vectorized Engine (`nc-store`):**
   - Integrate SBBF (`sbbf-rs` or custom 256-bit AVX2 SBBF) dynamically sized from block IP dictionary `ndv`, with saturation bypass (`>12,288` NDV or `>65%` bit density).
   - Integrate per-block `RoaringBitmap` for `src_port`/`dst_port`.
   - Implement 4-stage pipeline (`Mask1024`, dictionary-ID pushdown, late materialization of `seq`/`ack`/`wire_len`/`payload_len`).
3. **Phase 3 — Cache, Read-Ahead & Server Integration (`nc-store` + `nc-server`):**
   - Wire `read_at` + 128 MiB column/dict LRU cache + `rustix::fs::fadvise` sliding prefetch + bounded 4-thread `rayon` scan pool.
   - Update `GET /api/packets` to support `limit`, cursor pagination, scan budgets, and cancellation.
4. **Phase 4 (v1.5) — Segment-Level Inverted Block-ID Index:**
   - Async background worker on segment rotation builds `ip -> RoaringBitmap<u32>` block postings.

---

## 5.1 Verify — Invariants & Test Oracle Matrix

1. **Golden Brute-Force Equivalence (`proptest`, extends `about.md` §20):**
   - Generate random streams of 1–200,000 synthetic `PacketMeta` records including: out-of-order NTP backward jumps (`-1 ms` to `-10 s`), duplicate timestamps, fragmented IPv4, IPv4 edge cases (`0.0.0.0`, `255.255.255.255`), empty blocks, partial tail blocks, and random filter combinations (`ip`, `src_ip`, `dst_ip`, `port`, `proto`, `flags`, `retransmit`, `limit`).
   - **Invariant:** `indexed_late_materialized_query(segments, q) == brute_force_linear_scan(all_packets, q)` **bit-for-bit** (exact same packet sequence and count).
2. **Bloom Filter Zero-False-Negative Invariant:**
   - For every block written, assert every `(tag, ip)` in the block's `src_ip`/`dst_ip` columns returns `true` from `ip_sbbf.contains(...)` whenever `sbbf_saturated == false`.
3. **Skew Envelope Bound Proof Test:**
   - Assert for any generated block sequence with arbitrary backward/forward timestamp permutations, every block `b` where `b.ts_max >= t0 && b.ts_min <= t1` lies strictly inside `[lo, hi)` returned by `max_ts_prefix` / `min_ts_suffix`.
4. **Late Materialization / Partial Decode Equivalence:**
   - Verify decoding only surviving 1,024-row mini-blocks for `wire_len`/`payload_len` and slicing `seq`/`ack` yields identical field values to full-block decompression.
5. **Torn Live Index & Corruption Tests:**
   - Truncate `.nchr.idx` mid-entry or flip 1 bit in a column chunk -> reader must drop uncommitted trailing entry (or return explicit `CorruptionError` on `entry_crc32c` / column `crc32c`), never panic or emit silent garbage.

---

## 5.2 Red-Team — Adversarial Attack & Failure Mode Analysis

| Attack / Failure Vector | Mechanism | Impact Without Defense | Mitigation |
|---|---|---|---|
| **1. Spoofed SYN Flood / SBBF Saturation** | Attacker sends 65,536 packets/block with unique random `src_ip`s. | Fixed 1 KiB SBBF hits ~100% 1-bits (100% FPR); dynamic SBBF swells to >85 KiB/block; query still hashes/probes useless saturated filters. | Cap dynamic IP SBBF at **16 KiB** (`<= 12,288` NDV at ~1% FPR). Above threshold or >65% fill density, set `filter_flags::SBBF_SATURATED`, omit SBBF (`0 bytes`), and log anomaly. |
| **2. NTP Step / Reverse Clock Skew** | Clock jumps backward `-30 s` between block $k$ and block $k+1$ (or dual-interface merge skew). | `about.md` §13 binary search drops valid blocks or halts early on `ts_min > t1`; naive `LIMIT 500` returns out-of-order timestamps depending on block boundaries. | `max_ts_prefix` / `min_ts_suffix` guarantees zero missed blocks; when `has_skew` flag is set on `[lo, hi)`, collect matching blocks and sort output only within `[lo, hi)` or emit explicitly ordered by `(block_id, row_idx)` / timestamp. |
| **3. Query Amplification / OOM DoS (`GET /api/packets`)** | Client requests 24h window (`from=0&to=now`) with `limit=10_000_000` or degenerate match across 50M rows. | Query threads allocate gigabytes of result buffers, starving the 16 GiB host and pushing WSL2 `vmmem` into OOM kill. | Hard-cap `limit <= 10_000` per request (cursor-paginated), enforce `max_blocks_scanned_per_call` / `max_bytes_decompressed` (e.g., 256 MiB) + query deadline (`500 ms`–`2 s`), returning partial results + `next_cursor`. |
| **4. WSL2 "Fake Cold" Benchmark Bias** | Running `drop_caches=3` in Ubuntu WSL2 only drops Linux guest page cache; Windows host RAM still caches `ext4.vhdx`. | Reported "cold NVMe" query times (e.g., 8 ms) are actually measuring host-RAM copies, failing badly on true cold disk (~150 ms) in production/demos. | Explicitly clear Windows Standby List for true cold runs or mark WSL2 guest-only clears as `Guest-Cold / Host-Warm` in `docs/benchmarks.md`. |
| **5. Live-Tail Writer-Reader Contention** | Slow UI scrub holds lock on active segment index while writer tries to flush blocks from SPSC ring. | Consumer falls behind, SPSC ring overflows, live packet drops spike (`about.md` §7 violation). | Immutable sealed segments + lock-free `ArcSwap` snapshot of committed `.nchr.idx` length + separate `rayon` thread pool so query execution **never** holds a writer lock across I/O. |

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-D12-01: Skew-Safe Monotonic Envelope Index (`max_ts_prefix` + `min_ts_suffix`)
- **Decision:** Replace `about.md` §13's naive `ts_max >= t0` / `ts_min > t1` binary search with monotonic `max_ts_prefix` and `min_ts_suffix` envelopes in `.nchr.idx`.
- **Rejected:** Re-sorting packets across blocks globally (breaks streaming append-only durability) or assuming strict `libpcap` monotonicity (false under NTP steps).
- **Consequences:** Zero false negatives under arbitrary clock skew at +8 bytes/block overhead.

### ADR-D12-02: Per-Block Dynamic Split-Block Bloom Filter (`ip_sbbf`) + `roaring` Port Bitmap
- **Decision:** Add a domain-tagged dynamic SBBF (256-bit blocks, 8 lanes, ~10.5 bits/NDV, capped at 16 KiB with saturation bypass) for IPs and a `roaring::RoaringBitmap` for `u16` ports in `.nchr.flt`, alongside `proto_summary` and `derived_summary` bitmasks in the block header.
- **Rejected:** IP/port zone maps (near-0% pruning on mixed traffic) and per-row inverted `RoaringBitmap`s on the live writer thread (excessive heap/write amplification).
- **Consequences:** Needle-in-a-haystack queries across 50M packets drop from ~150–400 ms cold scan to **3–8 ms cold**, with <1–2% index overhead on normal traffic.

### ADR-D12-03: Dictionary-Header Fast-Fail + 1,024-Row Mini-Block Late Materialization
- **Decision:** Subdivide each 65,536-row block into 64 mini-blocks of 1,024 rows (`TsSyncTable` + mini-block column offsets), store split IP dictionary headers (`dict_byte_len`), evaluate predicates using stack `[u64; 16]` selection masks over `u16` dictionary codes via AVX2, and decode `seq`/`ack`/`wire_len`/`payload_len` only for surviving mini-blocks/rows up to `LIMIT`.
- **Rejected:** Full-block eager column decompression (wastes ~80–99% of CPU/RAM on narrow 10 ms windows or selective filters).
- **Consequences:** 10 ms time-window queries touch 1–2 mini-blocks (`< 0.5 ms` warm, `1–3 ms` cold) and eliminate false-positive SBBF reads before touching IP index arrays.

### ADR-D12-04: Positional I/O (`read_at`) + 128 MiB LRU + Bounded `rayon` Pool + Sliding `fadvise`
- **Decision:** Execute all block/column reads via `read_at` backed by the D10 128 MiB userspace LRU cache, dispatch multi-block scans to a dedicated 4-thread `rayon` pool (aligned with i5-13420H P-cores), and issue sliding 2–8 MiB `rustix::fs::fadvise(WillNeed)` hints on contiguous multi-block scans.
- **Rejected:** `mmap` + `MADV_SEQUENTIAL` (SIGBUS hazards, unpredictable async-reactor page faults, WSL2 memory accounting friction) and single-threaded synchronous `pread` (under-utilizes NVMe queue depth).
- **Consequences:** Bounded memory footprint, Tokio reactor isolation, and 2–5x cold NVMe scan throughput on multi-block queries.

### ADR-D12-05: Deferred Segment-Level `RoaringBitmap<block_id>` Inverted Index (v1.5)
- **Decision:** Keep v1's writer thread free of global inverted indexes; add an async post-rotation builder in v1.5 that writes `ip -> RoaringBitmap<u32>` (local `block_id`) per sealed 256 MiB segment.
- **Rejected:** Global RocksDB/LevelDB secondary index (heavy dependency, compaction write amplification) or querying 24h+ traces with SBBF alone (1% FPR still touches hundreds of blocks at >100M packets).
- **Consequences:** Preserves simple v1 shipping schedule while providing an exact 0%-FPR upgrade path for multi-hour traces.
