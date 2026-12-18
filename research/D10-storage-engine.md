# Domain 10: Columnar Storage Engine Research & `.nchr` Specification

**Project:** NetChronos (`crates/nc-store`)  
**Priority:** P0 (Core Engine — Week 2 Milestone, Days 9–14)  
**Date:** 2026-12-14  
**Status:** Pre-Build Architecture Dossier & Format Specification  
**Target Environment (Verified):** Intel Core i5-13420H (Raptor Lake: 4 P-cores + 4 E-cores, 8 cores / 12 threads; `SSE4.2`, `AVX2`, `VPCLMULQDQ`), 16 GB RAM, Windows 11 + WSL2 Ubuntu-22.04.  
**Reference Baseline:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (especially Sections 7, 10, 12, 13, 19–21).

---

## Executive Summary

NetChronos is an append-only, time-ordered, header-only network flight recorder that must sustain high-throughput sequential packet ingestion while supporting low-latency time-window scrubbing, filtered scans, and bounded disk usage (`ring-on-disk`). Studying nine foundational storage engines and systems papers reveals a clear architectural convergence—and exposes five critical reliability and performance flaws in the initial sketch in `about.md` Section 12:

1. **Block layout (`PAX` over pure `DSM` or `NSM`):** The optimal format for NetChronos is **PAX (Partition Attributes Across)** inside self-contained segment files—conceptually identical to Parquet Row Groups and ClickHouse Compact Parts—avoiding both row-store cache waste and multi-file descriptor explosion.
2. **No `mmap` in the query or storage engine:** Following Crotty, Leis & Pavlo (CIDR 2022), `mmap` (`memmap2`) introduces `unsafe` UB/truncation `SIGBUS` crashes, TLB shootdowns across the i5-13420H's 12 hardware threads, silent kernel eviction, and synchronous page-fault stalls on `tokio`/`axum` worker threads. NetChronos should use **explicit positional `pread` (`FileExt::read_at` on Linux/WSL2, `positioned_io::RandomAccessFile` / dedicated handles on Windows)** paired with a bounded user-space block/index cache.
3. **Dual-bounded flushing + live incremental index:** `about.md` flushes only at 65,536 packets and seals the footer only when a 256 MB / 10-minute segment finishes. Under normal traffic (e.g., 100 pps), a single block takes >10 minutes to fill, causing multi-minute live-query blindness and slow crash scans. We introduce dual bounds (`<= 65,536 rows` OR `<= 2 MiB uncompressed`) plus a 56-byte/block append-only `.nchr.idx` sidecar while `Active`, paired with in-memory serving of the open block.
4. **Two-stage `CRC32C` protection + per-column checksums:** `about.md`'s block header leaves `packet_count` and `column_offsets` unchecksummed (creating an OOM-allocation bomb on bit flips) and uses a single body CRC (forcing full-block reads even when projecting 2 columns). The `.nchr` v1 format uses hardware-accelerated **Castagnoli `CRC32C` (`crc32c` crate)** separately on the 64-byte block preamble, column directory, and each individual column chunk.
5. **WSL2 DrvFS (`/mnt/d`) vs `ext4` trap:** Developing in `d:\WebDev PROJECTS\NETChronos` via `/mnt/d/` routes every `fsync`, `stat`, and `pread` across WSL2's 9P Plan 9 bridge to Windows NTFS (`10–100×` slowdown). All live `.nchr` data and Criterion disk benchmarks must reside on native WSL2 `ext4`.

---

## Section A: Primary Literature & Reference Architectures

Every design choice in `crates/nc-store` maps directly to proven production storage engines and database systems literature:

| System / Paper | Key Architectural Mechanism | Direct Lesson for NetChronos |
|---|---|---|
| **Fabian Reinartz ("Writing a TSDB from Scratch", `fabxc.org/tsdb/`) & Prometheus v2 TSDB** | Separates mutable Head (backed by 128 MB WAL segments in 32 KB `CRC32C`-framed pages + `512 MB` `chunks_head/` files) from immutable 2-hour ULID blocks (`meta.json`, `index`, `chunks/`, `tombstones`). | **Immutable sealed time-windowed segments** make retention trivial (directory/file `unlink`, zero row tombstones or compaction) and isolate live ingestion from historical reads. |
| **Gorilla (Pelkonen et al., VLDB 2015)** | Delta-of-delta (`DoD`) timestamps bit-packed (`0` = 1 bit; `[-63,64]` = 7b; `[-255,256]` = 9b; `[-2047,2048]` = 12b; else 32b) + XOR float compression → `~1.37 B/sample` across regular monitoring scrapes. | `DoD` collapses monotonically spaced packet bursts, **but** bit-packing is slower to decode and assumes rare negative jumps; NetChronos deals with integers and microsecond network bursts where byte-aligned `Zigzag + LEB128` (or SIMD bitpacking + LZ4) is simpler and branch-friendlier. |
| **InfluxDB TSM (`.tsm`)** | SSTable-like immutable file: 5B Header (`0x16D116D1`, `0x01`) → CRC32-checked column-grouped Data Blocks (DoD + `Simple8b`/RLE) → sorted Series+Field Index → 8B EOF Footer (`index_offset`). | Cleanest single-file read path (`Header → Blocks → Index → Footer offset at EOF`): reading the last 8–32 bytes locates the entire sparse index in **two reads**. |
| **ClickHouse MergeTree** | Immutable sorted Parts split into **Granules** (`8,192` rows default, adaptive `~10 MB` uncompressed). `primary.idx` stores 1 key per granule in RAM; `.mrk2`/`.mrk3` maps `(compressed_offset, uncompressed_offset, rows)` into `.bin` files. | **Sparse primary indexing** keeps index size tiny (`<0.1%` of data) and completely resident in RAM, while granule/block min-max summaries skip 99% of irrelevant blocks before decompression. |
| **Apache Parquet & Arrow** | **Parquet:** `PAR1` header/footer, Row Groups (128 MB–1 GB) → Column Chunks → Pages (`~1 MB`), Thrift `FileMetadata` + min/max stats at EOF. **Arrow:** standardized RAM buffers + zero-copy Arrow IPC / Feather v2. | Separate **storage-at-rest** (Parquet-style encoded/compressed chunks with per-chunk stats) from **wire/RAM layout** (`about.md` Section 15 binary `Float32Array`/`Uint32Array` frames for the browser, analogous to Arrow). |
| **Apache Kafka Log Segments** | Partition split into base-offset segments: `.log` (`RecordBatch` v2 with `CRC32C` over attributes..records), `.index` (sparse offset index every `index.interval.bytes` = 4096 B), `.timeindex` (timestamp→offset). | Demonstrates **segment rotation by size/time** + **paired sparse index files** written incrementally alongside the active `.log` rather than waiting until segment seal. |
| **LSM-Trees (O'Neil et al., 1996; Bigtable / LevelDB / RocksDB)** | Buffer random writes in an in-memory `C_0` Memtable (+ WAL), flush sequentially to immutable sorted SSTables (`C_1..C_k`), and run background **compaction** to merge overlapping key ranges and purge tombstones. | **Why NetChronos skips LSM compaction:** Packets are immutable facts keyed by capture time, never updated or point-deleted. Without updates/deletes, LSM write amplification (`10–30×` compaction I/O) buys nothing—simple time-ordered segment rotation + whole-file TTL deletion gives `1×` write amplification. |
| **CMU 15-445 (Pavlo) & Abadi et al. (2013 *FnT Databases*)** | Contrasts **NSM** (row-oriented slotted pages) vs **DSM** (Copeland & Khoshafian 1985 pure column files) vs **PAX** (Ailamaki et al., VLDB 2001). Surveys compression, **late materialization**, and **vectorized block iteration**. | PAX inside each block gives DSM's cache locality and typed compression while keeping all attributes of a time window co-located in one file without cross-file tuple stitching. |
| **Crotty, Leis & Pavlo (CIDR 2022), *"Are You Sure You Want to Use MMAP in Your DBMS?"*** | Demonstrates why OS `mmap` fails as a storage buffer pool: uncontrolled kernel writeback, synchronous page faults blocking execution, `SIGBUS`/`SIGSEGV` crashes on I/O errors, TLB shootdown contention, and inability to saturate NVMe concurrency. | Directly drives NetChronos away from `memmap2` toward **explicit positional `pread`** (`FileExt::read_at` / `RandomAccessFile`) and a tiny explicit user-space cache. |

---

## Section B: Storage Layout Trade-Offs (NSM vs DSM vs PAX)

### 1. Structural Comparison for Network Packet Metadata

Let a packet metadata record (`PacketMeta` in `about.md` Section 10) occupy ~36–40 bytes in memory. On the `i5-13420H` (64-byte L1/L2 cache lines), consider a typical timeline/filter query: *"Find all TCP RST packets from IP `10.0.0.5` between `t0` and `t1`."*

```text
NSM (Row-Oriented / PCAP-like):
  [ts0, ip0, port0, flags0, seq0, ack0, ... | ts1, ip1, port1, flags1, seq1, ack1, ...]
  -> Reading 1 column (flags, 1B) loads 40B of cold seq/ack/ports per row = 97.5% cache-line waste.

Pure DSM (12 Separate Files per Segment, ClickHouse Wide-Part style):
  seg_01.ts.bin, seg_01.src_ip.bin, seg_01.flags.bin, ... (12+ files + 12+ marks per segment)
  -> 100 segments = 2,400+ files (inode & FD churn, tricky atomic rotation/deletion).

PAX (Partition Attributes Across — NetChronos Block Layout):
  Segment File (.nchr):
    [Block 0 (<=64K rows): [ts col] [src_ip col] [dst_ip col] ... [derived_flags col]]
    [Block 1 (<=64K rows): [ts col] [src_ip col] [dst_ip col] ... [derived_flags col]]
```

| Dimension | NSM (Row-Store) | Pure DSM (File-per-Column) | PAX / Hybrid Block (Recommended) |
|---|---|---|---|
| **Cache-line utilization (2-col scan)** | ~15–25% (`ts` + `flags` = 9B out of 40B struct) | **100%** (contiguous `flags[]`, `ts[]`) | **100%** within each block's column chunk |
| **Compression ratio** | Poor (heterogeneous adjacent bytes: `u64` next to `u8`) | Highest (global column continuity) | **Nearly identical to DSM** (64K homogeneous values per chunk) |
| **Selective I/O (Projection Pushdown)** | Must read 100% of row bytes | Reads only queried `.bin` files | **Reads only queried column chunks** inside matching blocks |
| **File-descriptor & inode count** | 1 file/segment | `12–20` files/segment (FD exhaustion risk) | **1 data file/segment** (+ optional 1 `.idx` while active) |
| **Tuple reconstruction (`GET /api/packets`)** | Zero-cost (already contiguous) | Cross-file `pread` coordination | **Local in-RAM slice indexing** (`col_a[i], col_b[i]` inside one block) |
| **Atomic segment rotation & retention** | Single `unlink()` | Must clean up 12+ files atomically | **Single `unlink()`** removes all columns of a time window |

### 2. Late Materialization & Vectorized Execution in `nc-store`

Following Abadi et al. (2013), `nc-store` should never reconstruct full `PacketMeta` structs while filtering:
1. **Block pruning:** Check `BlockIndexEntry.{ts_min, ts_max, tcp_flag_summary, proto_summary}` (zero disk I/O if cached in segment index).
2. **Column-by-column predicate evaluation (Late Materialization):**
   - For `ip=1.2.3.4 proto=tcp flags=SYN`, read and decode **only** `ts_us`, `proto`, `tcp_flags` first (tiny RLE/bitmask columns—often `<2 KB` for 65,536 packets!).
   - Build a matching row-index list `matching_rows: Vec<u16>` (or `u64` bitset `[u64; 1024]` = 8 KB in L1 cache for 65,536 rows!).
   - If `matching_rows` is empty, **stop immediately**—never read `src_ip`, `dst_ip`, `seq`, `ack`, or `wire_len`!
   - Otherwise, decode `src_ip`/`dst_ip`, narrow `matching_rows`, and materialize `PacketMeta` **only** for surviving row indices up to `limit`.

---

## Section C: Block Sizing, Column Schema & Compression

### 1. Re-Checking `about.md`'s Struct Size & Memory Math

`about.md` Section 12 states `"Raw struct: ~32 bytes"`, whereas Section 10's actual `PacketMeta` (`lines 382–394`) has:
`ts_us (8)` + `wire_len (4)` + `src_ip (4)` + `dst_ip (4)` + `src_port (2)` + `dst_port (2)` + `proto (1)` + `tcp_flags (1)` + `seq (4)` + `ack (4)` + `payload_len (2)` = **36 bytes of fields**, which Rust pads to **40 bytes** (`align_of::<u64>() == 8`).

At `N = 65,536` packets (`u16::MAX + 1`):
- **Uncompressed column buffers in writer RAM:** `65,536 × 36 B = 2.36 MiB` (still fits comfortably inside the i5-13420H's shared L3 cache!).
- **Typical compressed block size on disk:** ~`250 KB – 900 KB` (depending on flow entropy / LZ4), keeping `pread` syscalls large enough to amortize syscall overhead (`>64 KB`) while staying small enough to decode a 10 ms window in `<1–2 ms`.

### 2. Why Fixed 64K-Row Blocks Alone Fail (Dual-Bounded Flushing)

Purely counting to `65,536` packets breaks in two opposite regimes:
- **Low-rate live capture (e.g., 50 pps idle workstation/lab traffic):** `65,536 / 50 = 1,310 seconds` (**21.8 minutes**) before a single block is flushed to disk! If the browser timeline scrubs to "30 seconds ago" or the process crashes after 15 minutes, **0 blocks exist on disk**!
- **Variable-length extension columns (DNS QNAME):** A DNS flood with 65,536 unique 200-byte QNAMEs adds `13.1 MiB` on top of the base columns.

**Recommended Policy — Dual-Bounded Flushing + Live Open-Block Snapshot:**
Flush and seal the current block whenever **any** condition triggers:
1. `rows == 65_536` (hard row cap so per-block row indices fit in `u16` and selection bitsets are 8 KB), OR
2. `uncompressed_bytes >= 2 * 1024 * 1024` (**2 MiB** byte cap — protects against DNS QNAME spikes), OR
3. `elapsed_since_first_pkt >= 5_000 ms` **and** `rows >= 1` (time cap during live capture, tunable; during offline `pcap` replay, disable the wall-clock trigger so replay produces maximally compact 64K-row blocks!).

*Trade-off check:* What if live traffic is 10 pps and we flush every 5 seconds? `50 packets/block` hurts compression (`~48 B` index entry + `64 B` preamble per 50 packets = `~2.2 B/pkt` metadata overhead) and bloats block count (`720 blocks/hr`).  
**Better hybrid solution:** Keep the open block **queryable in memory** via an epoch/immutable snapshot (`ArcSwap<OpenBlockSnapshot>` published every `250 ms` or on `1,024` packets), and set the **disk flush time trigger to `30 s`** (or `>= 4,096` packets) while also advancing `buckets_1ms` live! That bounds crash loss to `<= 30 s` of raw packets while keeping normal blocks large enough (`>= 4K` packets under moderate load) for high compression and tiny index overhead.

### 3. Column Schema Gaps in `about.md` Section 12 & Recommended Column Table

`about.md` Section 10 parses **Ethernet/VLAN** (`vlan_id`), **IPv4 fragments & TTL** (`ttl`, `frag_flags_offset`), and **basic DNS** (`tx_id`, `dns_flags` QR/RCODE, first `qname`), and Section 13's pre-aggregated buckets explicitly track **`dns_errors`** (`line 542`). Yet Section 12's 12-column block layout drops all of them! Additionally, `PacketMeta` has no IPv6 path and no `flow_dir`.

To reconcile Sections 10, 12, and 13 cleanly without bloating non-DNS/non-VLAN packets, `.nchr` separates **12 Core Mandatory Columns** from **Optional Extension Columns** listed in each block's Column Chunk Directory (`0 bytes` written if not triggered in that block!):

| `col_id` | Name | Logical Type | Presence | Primary Encoding | Rationale & Edge Cases |
|---|---|---|---|---|---|
| `0` | `ts_us` | `u64` | Core | `DoD + Zigzag + LEB128` (+ optional LZ4) | Compute `dod = (t[i].wrapping_sub(t[i-1]) as i64).wrapping_sub(...)` or `i128` difference so out-of-order / NTP jumps **never panic**. |
| `1` | `src_ip` | `u32` (v1) | Core | `Dict(u16 id)` if unique ≤ 4096 else Raw `u32` | On a LAN/single-host capture, 95%+ packets share <200 IPs; 2-byte `u16` dict index (+ LZ4) cuts IP storage by `2–4×`. |
| `2` | `dst_ip` | `u32` (v1) | Core | `Dict(u16 id)` if unique ≤ 4096 else Raw `u32` | Same; on SYN floods with spoofed random `src_ip`, automatic fallback to Raw `u32` avoids building a 65K-entry dictionary for zero savings! |
| `3` | `src_port` | `u16` | Core | `RLE` or `Raw u16` (+ LZ4) | Ephemeral ports vary; server ports repeat (`443`, `53`). |
| `4` | `dst_port` | `u16` | Core | `Dict/RLE` or `Raw u16` (+ LZ4) | High repetition on server destinations. |
| `5` | `proto` | `u8` | Core | `RLE` (`(val: u8, run: u16/varint)`) | Usually `99%` TCP (`6`) and UDP (`17`); collapses 65K bytes to `<1 KB` before LZ4. |
| `6` | `tcp_flags` | `u8` | Core | `RLE` or `Raw u8` (+ LZ4) | Repeating `ACK` (`0x10`) / `PSH+ACK` (`0x18`) patterns compress strongly with LZ4. |
| `7` | `wire_len` | `u32` | Core | `Varint (LEB128)` | Most frames `<= 1514 B` (1–2 bytes in LEB128 vs 4B raw); jumbo frames handled natively. |
| `8` | `payload_len` | `u16` | Core | `Varint (LEB128)` | `0` for pure ACKs/SYNs (`1 B` vs `2 B`), `<= 1460` (`2 B`). |
| `9` | `seq` | `u32` | Core | `Raw u32` (with optional 4-stream **byte-shuffle** + LZ4/Zstd) | **Challenge to `about.md`:** Across 1,000 interleaved flows, consecutive `seq` values are uncorrelated random `u32`s (`~4 B/pkt` raw). Only per-flow delta or byte-splitting helps if needed; keep Raw `u32` (+ optional Zstd) in v1 and measure honestly! |
| `10` | `ack` | `u32` | Core | `Raw u32` (+ LZ4/Zstd) | Same as `seq`. |
| `11` | `derived_flags` | `u8` / packed bits | Core | `RLE` / `Bitpack` | Bits: `0: is_retransmit`, `1: is_syn`, `2: is_rst`, `3: is_fragment`, `4: is_nonfirst_frag`, `5: has_vlan`, `6: has_dns`, `7: dns_is_err`. |
| `12` | `ip_ttl_frag` | `u16` / `u32` | Opt (`ttl`+`frag_off`) | `RLE` / `Varint` | Emitted only if fragments exist or TTL audit enabled. |
| `13` | `vlan_id` | `u16` | Opt (if `has_vlan`) | `Sparse (row_idx: u16, vid: u16)` | Zero bytes on untagged traffic! |
| `14` | `dns_meta` | `(row_idx: u16, tx_id: u16, flags: u16, qname_off: u32, qname_len: u8)` + UTF-8 arena | Opt (if `has_dns`) | Sparse table + LZ4 | Lets `nc-store` answer DNS error / NXDOMAIN / QNAME queries directly without storing raw payloads! Cap `qname_len <= 255`. |

### 4. Encoding & Compression Pipeline: Byte-Aligned Varints + `lz4_flex` / `zstd`

- **Gorilla bit-packed DoD vs Zigzag LEB128:** Gorilla's bit-level encoding shines when samples are 1-bit `0` (`96%` regular 60 s cron scrapes). Network packet inter-arrival times at microsecond resolution fluctuate continuously (`14 us`, `83 us`, `1204 us`), so `DoD` rarely equals `0` exactly. Zigzag + LEB128 operates on whole bytes (no unaligned bit-stream masking on every packet), handles arbitrary `i64` jumps cleanly, and gives `1–3 B/timestamp` directly—then **`lz4_flex` (`0.14.2`)** or **`zstd` (`0.14.5`)** exploits remaining patterns across the byte stream.
- **Compression codec choice:** Make **`lz4_flex` (pure Rust, safe, `~2–4 GB/s` decompress on modern x86)** the default block compression codec (`compression_algo = 1`), with **`None` (`0`)** and **`zstd` (`2`, level 3)** selectable via CLI flag for the `about.md` Section 27 ablation study (`Raw struct -> Typed Column Encodings -> +LZ4 -> +Zstd`).

---

## Section D: Segment Rotation, Ring-on-Disk Retention, and Non-Monotonic Timestamps

### 1. Segment Lifecycle & Rotation Triggers

Each segment file is named monotonically with zero-padded 64-bit IDs (`seg_0000000001.nchr`, never reused):

```text
  [Create tmp/active] ──► [Append Blocks + .nchr.idx] ──► (size >= 256 MiB OR age >= 600 s)
                                                                 │
                                                                 ▼
  [Retention Unlink] ◄── [Sealed (Footer + Trailer + sync_all + remove .idx)]
```

- **Never reuse filenames:** Monotonic IDs avoid inode/cache aliasing and Windows delete-pending filename collision bugs.
- **Rotation invariants:** Rotate only on a **clean block boundary** (never split a block across two segment files). Every segment is a self-contained analytical file.

### 2. Ring-on-Disk Retention (`--max-disk-bytes`) & Open-Handle Race

When total bytes across all `.nchr` files exceed `max_disk_bytes`:
1. Never delete the currently `Active` segment (if a single segment exceeds cap, force rotate first if `>1` block, or enforce `max_disk_bytes >= 2 * segment_size`).
2. Delete the oldest `Sealed` segment (`seg_id` smallest):
   - **Linux / WSL2 (`ext4`):** `unlink()` removes the directory entry immediately while in-flight query threads holding open `File` descriptors safely finish reading existing blocks until `File` drops (kernel frees disk blocks only when FD refcount hits `0`).
   - **Windows (`NTFS`):** `std::fs::remove_file()` marks an open file **delete-pending** (requiring `FILE_SHARE_DELETE`, which Rust's `File::open` sets by default), blocking *new* `open()` calls on that path with `ERROR_ACCESS_DENIED` until readers close, and keeping disk space allocated until all handles drop. **Mitigation:** Maintain an in-memory `SegmentRegistry` (`Arc<RwLock<BTreeMap<u64, Arc<SegmentEntry>>>>`): queries acquire `Arc<SegmentEntry>` before starting, and the retention worker marks the segment `Evicting` (removing it from new query lookups first) before calling `remove_file()`, dropping the file descriptor cleanly once readers finish.

### 3. Challenging `about.md` Section 13: Non-Monotonic Timestamps (`ts_min` / `ts_max`)

`about.md` Section 13 writes:
> *"1. Binary-search the block list for the first block with `ts_max >= t0`. 2. Scan blocks until `ts_min > t1`."*

**Why this fails on real networks and replays:**
1. **`libpcap` uses `CLOCK_REALTIME` (wall-clock), not `CLOCK_MONOTONIC`:** An NTP step adjustment or VM clock drift correction on WSL2/Linux can step backward by milliseconds to seconds mid-capture!
2. **Multi-interface capture (`-i any` in `about.md` line 717) or merged pcaps:** Different NIC RX rings / kernel queues deliver packets slightly out of chronological order across block boundaries.
3. **Concrete Counterexample:**
   - Block 4: `ts_min = 1000, ts_max = 1500`
   - Block 5 (NTP step `-200`): `ts_min = 1300, ts_max = 1400`
   - Block 6: `ts_min = 1405, ts_max = 1600`
   - Query `[t0 = 1450, t1 = 1550]`: `ts_max` array is `[1500, 1400, 1600]` (**not sorted!**). Binary search looking at `ts_max >= 1450` can land on Block 6 (`1600`), skip Block 4, or stop early at Block 5 when `ts_min > 1550` fails!

**Fix (O(log B) Exactness Without Dropping Out-of-Order Blocks):**
Store two invariants in the Segment Footer:
1. `is_monotonic: u8` (`1` iff for all `i`, `block[i].ts_min >= block[i-1].ts_max` and internal block `ts_us` is non-decreasing).
2. **`max_ts_prefix: u64`** on every `BlockIndexEntry`, defined as `max_{j <= i} block[j].ts_max`.
   - `max_ts_prefix` is **mathematically guaranteed to be non-decreasing**, even with arbitrary backward clock jumps!
   - **Query algorithm:**
     - If `is_monotonic == 1`: standard binary search (`partition_point(|b| b.ts_max < t0)`), scan until `b.ts_min > t1`.
     - If `is_monotonic == 0`: binary search `max_ts_prefix` for first index where `max_ts_prefix >= t0` (no block before this can possibly overlap `[t0, t1]`), then scan forward checking `b.ts_max >= t0 && b.ts_min <= t1` up to the segment's end (or partition by segment-level `seg_ts_min`/`seg_ts_max`, since segments are typically 10–256 MB and hold ~200–1,000 blocks—scanning 1,000 48-byte in-RAM index structs takes `< 2 microseconds`!).

---

## Section E: `mmap` vs Positional I/O (`pread` / `seek_read`) Evaluation

`about.md` Section 12 leaves reading ambiguous: *"mmap the segment (via `memmap2`) or use positional reads."* Based on **Crotty, Leis & Pavlo (CIDR 2022)** and Rust/OS internals, **`mmap` is the wrong choice for NetChronos**.

### 1. Four Failure Modes from CIDR 2022 Applied to NetChronos

| Hazard (CIDR 2022) | Mechanism in Linux / Windows Kernel | Concrete Failure Mode in NetChronos |
|---|---|---|
| **1. `SIGBUS` & `memmap2` `unsafe` UB** | `Mmap::map` returns `&[u8]` backed by OS virtual pages. If the file shrinks/truncates or an underlying block I/O error occurs, reading the slice cannot return `Err`—the kernel raises **`SIGBUS` (or `SIGSEGV`)**, immediately killing the process. Concurrent external writes violate Rust aliasing/immutability invariants (**immediate Undefined Behavior**). | If the retention cleaner, a truncated crash file, or an active writer modifies a mapped segment while `axum` reads it, the entire `netchronos` daemon crashes with `SIGBUS` (exit 135) with no stack recovery! |
| **2. Synchronous Page Faults Blocking Async Threads** | Accessing an uncached `mmap` offset triggers a **synchronous major page fault** inside the kernel (`filemap_fault`), suspending the calling OS thread until NVMe I/O completes. | In `crates/nc-server` (`tokio` / `axum`), a synchronous page fault on an async worker thread stalls **every** concurrent WebSocket live stream and HTTP request scheduled on that Tokio worker! |
| **3. TLB Shootdowns Across Cores** | Mapping and unmapping rotated 256 MB segments (or kernel page reclamation unmapping PTEs) across threads running on the i5-13420H's 8 cores / 12 threads forces **Inter-Processor Interrupts (IPIs)** to flush remote CPU TLBs. | Multi-core query + live-ingest scaling collapses under frequent segment rotation/eviction, burning CPU cycles in kernel `mm` locks (`mmap_lock`) and TLB shootdowns. |
| **4. Silent Kernel Eviction & Page Cache Blindness** | Linux's global page-cache LRU / MGLRU has no semantic awareness of NetChronos blocks. It cannot prioritize hot sparse indexes or 1 ms aggregate buckets over cold raw packet scans. | A user scrubbing back 4 hours to inspect a 10 GB historical window streams cold `seq`/`ack` pages through the kernel page cache, evicting live `buckets_1ms` and active index pages. |

### 2. Cross-Platform Positional I/O Mechanics (`read_at` vs `seek_read`)

Using explicit positional reads solves all four hazards with **zero `unsafe`**, explicit `io::Result<T>` error handling, and clean `tokio::task::spawn_blocking` isolation:

- **Linux / WSL2 (`std::os::unix::fs::FileExt::read_at` → `pread64`):**
  - Takes `(&self, buf: &mut [u8], offset: u64)`.
  - **Does NOT read or mutate the file descriptor's internal cursor.** Multiple query threads can call `read_at` concurrently on a single shared `Arc<File>` safely with zero locks!
- **Windows (`std::os::windows::fs::FileExt::seek_read` → `NtReadFile` / `ReadFile` with `OVERLAPPED`):**
  - **CRITICAL PLATFORM PITFALL:** On Windows, even when passing an explicit byte offset inside `OVERLAPPED`, `ReadFile` on a synchronous file handle **mutates the handle's shared file position pointer** to `offset + bytes_read`! Concurrent `seek_read` calls on the same `File` handle can race cursor state if mixed with sequential `read`/`seek` or concurrent calls.
  - **Solution:** Either:
    1. Use **`positioned_io::RandomAccessFile`** (which explicitly solves Windows handle serialization/cursor safety—note `positioned-io` docs warn that calling `ReadAt` directly on raw `File` on Windows is very slow, whereas `RandomAccessFile` optimizes it), OR
    2. Use a small `#[cfg(unix)]` (`File::read_at` on shared `Arc<File>`) / `#[cfg(windows)]` (pool of read-only handles or `Mutex<File>` / per-query `File::open` on sealed segments) abstraction inside `nc-store` (`<40 lines` of pure safe Rust, zero extra dependencies!).

### 3. User-Space Read Cache Sizing

Instead of relying on OS `mmap` for block state, keep a small, explicit **LruBlockCache** (e.g., `128 MiB` default cap, `256` decoded or compressed blocks) keyed by `(segment_id, block_offset, col_id)`:
- Zero `SIGBUS`, zero `unsafe`, bounded RSS (`<= 128 MiB` out of 16 GB RAM), and trivial cache-hit metrics for `GET /api/status` and Criterion warm/cold benchmarks!

---

## Section F: Integrity Checksums (`CRC32C` vs `crc32fast`)

### 1. Mathematical & Hardware Comparison on Intel i5-13420H

| Property | `crc32c` (`0.6.9`) | `crc32fast` (`1.5.3`) |
|---|---|---|
| **Polynomial** | **Castagnoli** (`0x1EDC6F41` / reflected `0x82F63B78`) | **IEEE 802.3** (`0x04C11DB7` / reflected `0xEDB88320`) |
| **x86-64 Hardware Instruction** | Native **`SSE4.2` `crc32q`** (3-cycle latency, 1-cycle throughput; 3-way parallel stream interleaving) | **`PCLMULQDQ` / `VPCLMULQDQ`** polynomial folding (no native IEEE instruction in x86) |
| **Measured Throughput Class** | **~15–25+ GB/s** (single core on modern x86; multi-stream >30 GB/s) | **~7–10+ GB/s** (SSE4.2 + PCLMULQDQ folding) |
| **Industry Storage Adoption** | **ext4, Btrfs, RocksDB, LevelDB, Kafka v2, iSCSI, Prometheus WAL, S3 CRC32C** | PNG, ZIP, Gzip, Ethernet FCS |

**Decision:** Use **`crc32c` (`0.6.9`)** throughout `.nchr`. At `~15+ GB/s` on the i5-13420H, hashing a 500 KB block takes **~33 microseconds**—completely negligible compared to LZ4 compression (`~150–300 us`) and disk I/O.

### 2. Fixing `about.md`'s Unprotected Header Vulnerability

`about.md` Section 12 places `[crc32 of body]` inside the block header, protecting *only* the body. If a partial write or silent bit flip corrupts `packet_count`, `column_offsets`, or `body_len` inside the header:
- A corrupted `body_len = 0x7FFF_FFFF` causes `vec![0u8; body_len]` → **instant 2 GB OOM panic before the body CRC is ever checked**.
- A single-CRC body check forces reading **all 12+ columns** even when a query needs only `ts_us` and `tcp_flags`.

**`.nchr` Three-Layer CRC32C Design:**
1. **`preamble_crc32c` (4 B at end of 64B Block Preamble):** Covers bytes `[0..60]` of the preamble (`magic`, `body_padded_len`, `packet_count`, `col_count`, `ts_min`, `ts_max`, `dir_crc32c`). Validated **first** before allocating or seeking!
2. **`dir_crc32c` (4 B stored inside Preamble):** Covers the `col_count × 24`-byte Column Chunk Directory. Guarantees column offsets/lengths cannot be corrupted.
3. **`col_crc32c` (4 B inside every Column Chunk Directory Entry):** Covers each individual compressed column chunk! Allows selective column queries to read and cryptographically/integrity-verify **only** the requested columns, while full-block crash recovery validates every column chunk.

---

## Section G: Durability, `fsync` / `fdatasync` Semantics, and the WSL2 Storage Trap

### 1. `fsync` (`sync_all`) vs `fdatasync` (`sync_data`)

| Operation | Linux Syscall | Rust `std::fs::File` | Behavior & Cost |
|---|---|---|---|
| Data + non-essential metadata (atime/mtime, mode, extent tree) | `fsync(fd)` | `file.sync_all()` | Forces full inode + journal metadata commit + disk cache flush. Higher latency. |
| Data + **only retrieval-critical metadata** (file size changes) | `fdatasync(fd)` | `file.sync_data()` | Skips updating `mtime`/`ctime` journal writes when file size isn't changing or minimizes metadata commits. Significantly faster for sequential block appends. |

### 2. Directory `fsync` & Windows Platform Traps

On Linux filesystems (`ext4`, `xfs`), a file's data inode and its directory entry (`dentry` mapping filename → inode) are separate metadata structures:
1. Creating a new segment (`seg_00000001.nchr`) or executing `std::fs::rename(tmp_path, final_path)` updates the **parent directory**, NOT the file!
2. Calling `file.sync_all()` **does NOT persist the filename** in the parent directory. After a power cut, the file can vanish or show zero length despite `file.sync_all()` returning `Ok(())`!
3. **Rule:** On segment creation and after atomic metadata renames (`manifest.json` / segment seal), explicitly `fsync` the parent directory.
4. **Windows Gotcha (`Permission Denied` / OS Error 5):** Calling `File::open(dir_path)?.sync_all()?` works on Linux `ext4` (`O_RDONLY` is valid for `fsync`), **but crashes with `ERROR_ACCESS_DENIED` on Windows** for two reasons: (a) `CreateFileW` requires `FILE_FLAG_BACKUP_SEMANTICS` (`0x02000000`) to open a directory handle, and (b) `FlushFileBuffers` (underlying `sync_all`) requires write access on the handle! Use `#[cfg(unix)]` (`O_DIRECTORY`) vs `#[cfg(windows)]` (`custom_flags(0x02000000)` + `write(true)`—or note that on Windows NTFS, directory metadata flushes differently and `tempfile::NamedTempFile::persist` handles atomic swaps safely).
5. **Rust `Drop` Footgun:** `BufWriter<File>` and `File` swallow flush/close errors inside `Drop`. Always call `writer.flush()?.get_ref().sync_data()?` explicitly and propagate `Result`!

### 3. NetChronos Durability Policy (Flight Recorder Trade-Off)

A network flight recorder must **never stall the capture ring buffer** waiting for per-packet disk syncs. Instead, use tiered durability:
- **Per-packet:** Write into in-memory `BlockBuilder` column `Vec`s (0 syscalls).
- **Per-block flush:** Write Block (`Preamble + Directory + Chunks`) via `BufWriter::write_all()`, `flush()` to kernel page cache, append 56B entry to `.nchr.idx` + `flush()`. Call `file.sync_data()` every `N` blocks (configurable: `--sync-mode=block` for strict, `--sync-mode=periodic` every `1–5 s` default so NVMe write-combining keeps ingest sustained >1M pps while bounding data loss to <=5s).
- **Per-segment seal:** Write Footer + Trailer → `file.sync_all()` → `sync_dir(data_dir)` → `remove_file(.nchr.idx)`.

### 4. Critical Environment Warning: WSL2 `/mnt/d/` (9P DrvFS) vs Native `ext4`

The workspace lives at `d:\WebDev PROJECTS\NETChronos` (`/mnt/d/WebDev PROJECTS/NETChronos` inside WSL2 Ubuntu-22.04):
- Inside WSL2, `/mnt/c` and `/mnt/d` run over the **9P (Plan 9) network filesystem protocol** marshaling every syscall (`open`, `stat`, `pread`, `fsync`) over a virtual socket to Windows NTFS.
- `fsync`, metadata ops, and `mmap` over `/mnt/d` suffer **`10–100×` latency penalties** compared to WSL2's native virtual block device (`ext4.vhdx`).
- **Rule for benchmarking and live capture:** Keep source code anywhere (e.g. `~/netchronos` or `/mnt/d/...`), **but ALWAYS place `.nchr` capture output directories and `cargo bench` I/O scratch paths on native WSL2 `ext4` (e.g. `/var/lib/netchronos` or `~/nc-bench-data/`)**—never on `/mnt/d/`!

---

## Section H: Systematic Critique of `about.md` Section 12

| # | Claim / Design in `about.md` | Flaw / Failure Mode | Concrete Resolution in `.nchr` v1 |
|---|---|---|---|
| **1** | *"The footer is written when a segment is sealed. On crash, recover by scanning blocks."* (`line 516`) | (a) During a 256 MB / 10 min segment, hours of low-rate traffic remain unindexed if queries need disk reads; (b) scanning 256 MB on startup just to rebuild block offsets delays server readiness by seconds. | Write an incremental **56 B/block `.nchr.idx` sidecar** while `Active` + serve the single open block from an `ArcSwap` in-memory snapshot. On crash, load `.nchr.idx` in microseconds and only forward-scan the unindexed tail. Delete `.nchr.idx` upon sealing Footer + Trailer. |
| **2** | *"Binary-search the block list for the first block with `ts_max >= t0`. Scan blocks until `ts_min > t1`."* (`lines 532–534`) | Breaks silently whenever `ts_min`/`ts_max` are non-monotonic across blocks (NTP backward clock step on `CLOCK_REALTIME`, `-i any` multi-queue skew, unsorted replay pcaps). | Store `is_monotonic: u8` in Footer + **`max_ts_prefix: u64`** per `BlockIndexEntry` (monotonically non-decreasing). Binary-search `max_ts_prefix >= t0` for exact O(log B) skipping even with out-of-order timestamps. |
| **3** | Fixed 12-column layout (`lines 475–486`) vs DNS/VLAN/Fragments (`lines 360–365`, `542`) | Section 10 parses VLAN (`0x8100`), IPv4 fragments/TTL, and DNS (`tx_id`, `QR/RCODE`, `qname`), and Section 13 buckets count `dns_errors`, yet Section 12 drops all three! Also `PacketMeta` is 36–40 bytes, not "~32 bytes". | Add **Column Chunk Directory** (`col_id: u16`) so core columns (`0..11`) are always present and extension columns (`12: ip_ttl_frag`, `13: vlan_id`, `14: dns_meta`) occupy **0 bytes** when a block contains no VLAN/fragment/DNS packets. |
| **4** | `crc32 of body` stored inside `[block header]` (`line 474`) | Header fields (`packet_count`, `column_offsets`) are unprotected: a 1-bit flip causes OOM allocation or panic before body CRC runs; single body CRC prevents selective 2-column reads from verifying integrity without reading all 12+ columns. | **3-level `CRC32C`:** `preamble_crc32c` (protects 64B header including `body_padded_len` and `dir_crc32c`), `dir_crc32c` (protects directory), and `col_crc32c` per column chunk! |
| **5** | *"mmap the segment (via `memmap2`) or use positional reads."* (`line 522`) | `memmap2` is `unsafe`, risks `SIGBUS` crashes on truncated/corrupted files, blocks async Tokio threads on major page faults, causes TLB shootdowns, and triggers Windows delete-pending lock errors. | Mandated **positional `pread`** (`FileExt::read_at` / Windows safe wrapper) + bounded user-space `LruBlockCache`. Zero `unsafe` in `nc-store`! |
| **6** | `seq: delta vs previous in same flow (stretch) or raw u32` (`line 483`) | Across thousands of concurrent flows, raw `seq` and `ack` appear uniformly random (`~8 B/pkt` combined), capping whole-packet compression far higher than `1.4 B/pkt`. | Keep raw `u32` (+ LZ4/Zstd) in v1 as an honest baseline, benchmark it separately in `docs/benchmarks.md`, and optionally test 4-lane byte-shuffling (`bswap` / byte-transposed planes) + Zstd if `seq`/`ack` dominate size. |

---

## Section I: Recommended Byte-Level `.nchr` Format Specification (v1)

**Global Rules:**
- **Endianness:** All multi-byte integers are **little-endian**.
- **Alignment:** File Header (`64 B`), Block Preambles (`64 B`), Column Chunk Payloads, and Footer are **8-byte aligned** (zero-padded `0..7` bytes where needed).
- **Hard Allocation Guardrails:** Readers must enforce `col_count <= 64`, `packet_count <= 65_536`, and `body_padded_len <= 16 * 1024 * 1024` (16 MiB) *after* verifying `preamble_crc32c`.

```text
+=============================================================================+
| 1. FILE HEADER (64 bytes fixed, offset 0x00, 8-byte aligned)                |
+-----------------------------------------------------------------------------+
| 0x00..0x04  magic            [u8; 4]   "NCHR" (4E 43 48 52)                 |
| 0x04..0x06  format_version   u16       1                                    |
| 0x06..0x08  header_size      u16       64                                   |
| 0x08..0x10  segment_id       u64       Monotonic unique segment ID          |
| 0x10..0x18  created_unix_us  u64       Wall-clock creation time             |
| 0x18..0x1C  file_flags       u32       Capability/extension flags           |
| 0x1C..0x1E  schema_version   u16       1                                    |
| 0x1E..0x20  max_block_log2   u16       16 (65,536 max rows/block)           |
| 0x20..0x3C  reserved         [u8; 28]  Must be 0                            |
| 0x3C..0x40  header_crc32c    u32       CRC32C(bytes 0x00..0x3C)             |
+=============================================================================+
| 2. BLOCK STREAM (Block 0 .. Block K-1; each starts at 8-byte aligned offset)|
+-----------------------------------------------------------------------------+
|   [Block Preamble: 64 bytes fixed]                                          |
|   0x00..0x04  magic                 u32   0x4B4C424E ("NBLK" LE)            |
|   0x04..0x08  body_padded_len       u32   Total bytes after preamble (8B al)|
|   0x08..0x0C  packet_count          u32   1..=65536                         |
|   0x0C..0x0E  col_count             u16   Number of directory entries       |
|   0x0E..0x0F  compression_algo      u8    0=None, 1=LZ4, 2=Zstd             |
|   0x0F..0x10  block_flags           u8    b0:TS_MONO b1:RETX b2:FRAG b3:DNS |
|   0x10..0x18  ts_min                u64   Min timestamp in block (us)       |
|   0x18..0x20  ts_max                u64   Max timestamp in block (us)       |
|   0x20..0x22  tcp_flag_summary      u16   Bitwise OR TCP & derived flags    |
|   0x22..0x24  proto_summary         u16   Protocol presence bitmap          |
|   0x24..0x28  uncompressed_body_len u32   Sum of uncompressed column sizes  |
|   0x28..0x38  reserved              [u8; 16] Must be 0                      |
|   0x38..0x3C  dir_crc32c            u32   CRC32C(Column Chunk Directory)    |
|   0x3C..0x40  preamble_crc32c       u32   CRC32C(bytes 0x00..0x3C)          |
|                                                                             |
|   [Column Chunk Directory: col_count * 24 bytes]                            |
|   For each column entry (24 bytes):                                         |
|   0x00..0x02  col_id                u16   Logical column identifier         |
|   0x02..0x03  encoding              u8    0=Raw 1=DoD 2=Varint 3=RLE 4=Dict |
|   0x03..0x04  codec                 u8    0=None, 1=LZ4, 2=Zstd             |
|   0x04..0x08  offset_in_block       u32   Byte offset from Block Preamble   |
|   0x08..0x0C  compressed_len        u32   Exact payload byte length         |
|   0x0C..0x10  uncompressed_len      u32   Decoded byte length               |
|   0x10..0x14  col_crc32c            u32   CRC32C(chunk payload bytes)       |
|   0x14..0x18  reserved              u32   0 (or dict_entry_count)           |
|                                                                             |
|   [Column Payloads (8-byte aligned each) + 0..7B trailing alignment pad]    |
+=============================================================================+
| 3. SEGMENT FOOTER (written at seal time, 8-byte aligned footer_offset)      |
+-----------------------------------------------------------------------------+
|   [Footer Header: 48 bytes]                                                 |
|   0x00..0x04  magic          u32     0x544F4F46 ("FOOT" LE)                 |
|   0x04..0x08  block_count    u32     K                                      |
|   0x08..0x10  total_packets  u64     Sum of packet_count across K blocks    |
|   0x10..0x18  seg_ts_min     u64     Global min timestamp                   |
|   0x18..0x20  seg_ts_max     u64     Global max timestamp                   |
|   0x20..0x21  is_monotonic   u8      1 if strictly non-decreasing, else 0   |
|   0x21..0x24  reserved       [u8; 3] 0                                      |
|   0x24..0x28  entry_size     u32     48                                     |
|   0x28..0x30  reserved2      u64     0                                      |
|                                                                             |
|   [Sparse Block Index Entries: block_count * 48 bytes]                      |
|   0x00..0x08  block_offset      u64   Absolute file offset of Block i       |
|   0x08..0x0C  block_total_bytes u32   64 + body_padded_len                  |
|   0x0C..0x10  packet_count      u32   Rows in Block i                       |
|   0x10..0x18  ts_min            u64   Min timestamp of Block i              |
|   0x18..0x20  ts_max            u64   Max timestamp of Block i              |
|   0x20..0x28  max_ts_prefix     u64   max_{j <= i} Block[j].ts_max          |
|   0x28..0x2A  tcp_flag_summary  u16   Bitmap from Preamble                  |
|   0x2A..0x2C  proto_summary     u16   Bitmap from Preamble                  |
|   0x2C..0x2D  block_flags       u8    Flags from Preamble                   |
|   0x2D..0x30  reserved          [u8; 3] 0                                   |
|                                                                             |
|   [Footer Integrity Tail: 8 bytes]                                          |
|   footer_crc32c  u32   CRC32C(Footer Header + all BlockIndexEntries)        |
|   pad_zero       u32   0 (keeps footer_len 8-byte aligned)                  |
+=============================================================================+
| 4. SEGMENT TRAILER (32 bytes fixed at EOF)                                  |
+-----------------------------------------------------------------------------+
| 0x00..0x08  footer_offset   u64      File offset of Footer Header           |
| 0x08..0x10  footer_len      u64      48 + K*48 + 8                          |
| 0x10..0x14  block_count     u32      K                                      |
| 0x14..0x18  trailer_flags   u32      0                                      |
| 0x18..0x1C  trailer_crc32c  u32      CRC32C(bytes 0x00..0x18)               |
| 0x1C..0x20  magic           [u8; 4]  "NHCE" (4E 48 43 45)                   |
+=============================================================================+
```

### Crash Recovery & Segment Opening Algorithm

1. **Validate File Header:** `pread` `[0..64]`. Assert `len >= 64`, `magic == b"NCHR"`, `format_version == 1`, and `header_crc32c` matches. (If `<64` bytes or header CRC fails: unusable empty/partial startup segment → quarantine or unlink.)
2. **Fast Open (Sealed Segment):** If `file_len >= 64 + 32`, `pread` last 32 bytes (`[file_len - 32 .. file_len]`). If `magic == b"NHCE"`, `trailer_crc32c` passes, and `footer_offset + footer_len == file_len - 32`, `pread` the Footer and verify `footer_crc32c`. **Done in 3 small reads!**
3. **Crash Recovery Scan (Unsealed or Truncated Segment):**
   - Check if sidecar `<seg_id>.nchr.idx` exists; read valid 56-byte entries (`magic == 0x5844494E` + `entry_crc32c` matches, verifying `block_offset` falls inside `file_len`), jumping `scan_offset` directly to `last_entry.block_offset + last_entry.block_total_bytes` (default `64` if no sidecar).
   - Loop while `scan_offset + 64 <= file_len`:
     - `pread` 64-byte Preamble. Check `magic == 0x4B4C424E` and `preamble_crc32c`.
     - Check bounds: `col_count <= 64`, `packet_count <= 65_536`, `body_padded_len <= 16 MiB`, and `scan_offset + 64 + body_padded_len <= file_len`.
     - `pread` Directory (`col_count * 24` bytes) and check `dir_crc32c`.
     - Verify every column chunk's `col_crc32c` (ensuring zero silent payload corruption survived a torn write!).
     - If any check fails: **stop recovery loop immediately** (all bytes from `scan_offset` onward are torn/uncommitted tail).
     - Append validated `BlockIndexEntry` (computing `max_ts_prefix`), advance `scan_offset += 64 + body_padded_len`.
   - **Repair & Seal:** Truncate `.nchr` (`file.set_len(scan_offset)`), write canonical Footer + Trailer starting at `scan_offset`, call `file.sync_all()`, `sync_dir()`, and delete `.nchr.idx`.

---

## Section J: Crate Stack, Hardware Budget (`i5-13420H`), and Pre-Aggregate Integration

### 1. Recommended `crates/nc-store/Cargo.toml` Dependencies

| Crate | Verified Version | Purpose | Notes |
|---|---|---|---|
| `crc32c` | `0.6.9` | Hardware-accelerated Castagnoli CRC32C | Uses `SSE4.2` `crc32q` (3-stream interleaved) on x86_64; safe software fallback. |
| `lz4_flex` | `0.14.2` | Pure-Rust block compression | Zero C-toolchain build risk on Windows/WSL2; fast decompression for scrubbed queries. |
| `zstd` | `0.14.5` | High-ratio compression (ablation / cold tier) | Optional feature or CLI flag; compare against `lz4_flex` in Criterion. |
| `positioned-io` *(or std `FileExt`)* | `0.3.x` | Cross-platform positional reads | On Unix-only/WSL2, `std::os::unix::fs::FileExt::read_at` needs **0 crates**. On Windows, use `positioned_io::RandomAccessFile` or a small handle-pool wrapper (never raw `seek_read` unsynchronized across threads). |
| `tempfile` | `3.x` | Atomic catalog/manifest replacement | Handles platform-specific `FILE_FLAG_BACKUP_SEMANTICS` / directory sync edge cases safely. |

### 2. Memory Budget on 16 GB RAM (`i5-13420H`)

| Subsystem | Bounded Memory Footprint | Notes |
|---|---|---|
| SPSC Capture Ring (`nc-ring`) | `12 MiB` | `65,536 slots × 192 B` |
| Active `BlockBuilder` + Encode Scratch | `~6 MiB` | `2.4 MiB` column vectors + `3.6 MiB` scratch encode/compress buffers (reused—zero per-block heap churn!) |
| Open-Block Live Snapshot | `~3 MiB` | `Arc` swapped only every `250 ms` / `1,024` packets |
| Segment Sparse Indexes (10 GB @ 256 MB/seg) | `~2 MiB` | `40 segments × ~500 blocks × 48 B ≈ 1 MiB` total! |
| `LruBlockCache` (Query Reader) | `128 MiB` (configurable cap) | Holds decoded/compressed column chunks |
| Pre-Aggregated Buckets (`1 ms`–`10 s`) | `~10–50 MiB` active | Separate `.ncag` append-only fixed-stride bucket file for O(1) zoomed-out timeline rendering |
| **Total Steady-State Engine RSS** | **~160–210 MiB** | **< 1.5%** of 16 GB system RAM |

---

## Section K: Implementation & Benchmarking Roadmap (Week 2 Days 9–14)

1. **Day 9 (`nc-store/src/format.rs`, `crc.rs`, `io.rs`):** Implement little-endian encode/decode for File Header, Block Preamble, Column Directory, Footer, and Trailer; implement cross-platform `PositionalReader` (`read_at` / Windows safe wrapper) and `sync_dir`.
2. **Day 10 (`nc-store/src/codec.rs`):** Implement `dod_zigzag_varint`, `rle`, `dict_u16`, `varint_u32`, and `lz4_flex` column codecs + unit round-trip and `proptest` property tests (including negative/wrapping timestamps).
3. **Day 11 (`nc-store/src/writer.rs`, `recovery.rs`):** Implement `BlockBuilder` (buffer reuse, dual flush triggers), `.nchr.idx` sidecar, segment rotation, retention sweeper, and `recover_segment` (all 3 spikes below must pass!).
4. **Day 12 (`nc-store/src/reader.rs`, `query.rs`):** Implement `max_ts_prefix` binary search, block pruning via `tcp_flag_summary`/`proto_summary`, column-selective `pread` + `col_crc32c` verification, late-materialized filtering, and compare vs brute-force scan on random datasets.
5. **Day 13 (`nc-store/src/aggregates.rs`):** Persist `1 ms` fixed-stride pre-aggregate records alongside segments and verify fine-to-coarse merge invariants (`sum(1ms) == 10ms == 1s`).
6. **Day 14 (`benches/storage.rs`):** Run Criterion benchmarks on **native WSL2 `ext4`** at 1M and 5M packets:
   - Encoding throughput (packets/sec) & Bytes/packet ablation (`Raw 36–40B` → `Column Encoded` → `+LZ4` → `+Zstd`).
   - Selective 2-column 10 ms window query latency (warm cache vs cold page cache via `sync && echo 3 | sudo tee /proc/sys/vm/drop_caches`).

---

## Section 5.1: Verification Plan & Concrete Rust Spikes

Every single property below is verified via deterministic Rust tests before moving to Week 3 (`nc-server`):

### Spike 1: Block Write/Read Round-Trip + Non-Monotonic / Overflow `DoD` Test

```rust
#[cfg(test)]
mod spike_roundtrip {
    // Verifies: (1) File header + block write/read round-trip,
    // (2) Out-of-order timestamps & huge gaps never panic in DoD encoding,
    // (3) Column projection reads ONLY requested columns and verifies col_crc32c.
    pub fn encode_ts_dod(ts: &[u64], out: &mut Vec<u8>) {
        if ts.is_empty() { return; }
        out.extend_from_slice(&ts[0].to_le_bytes());
        if ts.len() == 1 { return; }
        let d1 = (ts[1] as i128 - ts[0] as i128) as i64; // wrapping-safe for huge steps
        write_zigzag_varint(d1, out);
        let mut prev_delta = d1 as i128;
        for w in ts.windows(2).skip(1) {
            let cur_delta = w[1] as i128 - w[0] as i128;
            let dod = cur_delta - prev_delta;
            // Clamp/encode in i128 zigzag if extreme NTP step exceeds i64
            write_zigzag_varint_i128(dod, out);
            prev_delta = cur_delta;
        }
    }

    #[test]
    fn non_monotonic_ntp_step_roundtrips_without_panic() {
        let ts = vec![
            1_700_000_000_000_000u64,
            1_700_000_000_000_050,
            1_699_999_995_000_000, // 5-second backward NTP step!
            1_699_999_995_000_010,
            u64::MAX - 5,          // extreme wrap edge
        ];
        let mut buf = Vec::new();
        encode_ts_dod(&ts, &mut buf);
        let decoded = decode_ts_dod(&buf, ts.len()).unwrap();
        assert_eq!(ts, decoded);
    }
}
```

### Spike 2: Single-Bit Flip -> `CRC32C` Catch (Both Payload & Preamble OOM Guard)

```rust
#[cfg(test)]
mod spike_crc_corruption {
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn bit_flip_in_payload_and_preamble_caught_before_oom() {
        // 1. Write valid 1-block segment to tempdir/test.nchr
        // ... write_sample_segment(&path, 1024_packets) ...

        // Test A: Flip 1 bit in a column chunk payload (after offset 64 + 64 + dir_len)
        // Assert: SegmentReader::read_block(0) returns Err(StoreError::ColumnCrcMismatch { col_id, expected, actual })

        // Test B: Corrupt `body_padded_len` at preamble offset (file_offset + 4) to 0x7FFF_FFFF (2 GiB OOM trap!)
        let mut f = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        let preamble_off = 64u64; // first block after 64B file header
        f.seek(SeekFrom::Start(preamble_off + 4)).unwrap();
        f.write_all(&0x7FFF_FFFFu32.to_le_bytes()).unwrap();
        f.sync_all().unwrap();

        // Assert: Reader checks `preamble_crc32c` FIRST and returns Err(StoreError::PreambleCrcMismatch)
        // WITHOUT attempting a 2 GiB allocation!
    }
}
```

### Spike 3: Truncated Unsealed Segment -> Crash Recovery Salvage

```rust
#[cfg(test)]
mod spike_crash_recovery {
    #[test]
    fn truncated_fifth_block_recovers_first_four_and_seals() {
        // 1. Write 5 blocks to active segment (NO footer, NO trailer written).
        //    Suppose each block ends at offsets: [B0_end, B1_end, B2_end, B3_end, B4_end].
        // 2. Simulate crash mid-write of block 5: truncate file to (B3_end + 40 bytes)
        //    (partially written preamble) AND test a second case truncating mid-payload (B3_end + 128 bytes).
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        file.set_len(b3_end + 128).unwrap();
        file.sync_all().unwrap();

        // 3. Run `recover_and_seal_segment(&path)`.
        let report = recover_and_seal_segment(&path).unwrap();
        assert_eq!(report.recovered_blocks, 4);
        assert_eq!(report.truncated_tail_bytes, 128);

        // 4. Re-open with normal fast-open `SegmentReader::open(&path)` (uses Trailer + Footer).
        let reader = SegmentReader::open(&path).unwrap();
        assert_eq!(reader.block_count(), 4);
        // Verify all packets in blocks 0..4 decode bit-for-bit identical to original input!
    }
}
```

### Verification Matrix (Check-Off Before Merging Week 2)

| Check | Target | Tool / Method | Pass Criterion |
|---|---|---|---|
| Encoding & DoD edge cases | `codec.rs` | `proptest` (10,000 random sequences incl. backward jumps) | Exact bit-for-bit round-trip; zero panics |
| OOM & bit-flip resilience | `format.rs`, `reader.rs` | Spike 2 (flip bits across every byte offset `0..file_len`) | 100% detected via `CRC32C`, zero panics or OOMs |
| Torn write / crash recovery | `recovery.rs` | Spike 3 (truncate at header, preamble, dir, payload, footer) | Recovers exact prefix of valid blocks + seals clean trailer |
| Non-monotonic index accuracy | `query.rs` | Randomized out-of-order blocks vs brute-force scan | Indexed query returns **100% identical packet set** |
| Positional I/O concurrency | `io.rs` | 8 reader threads hammering shared `SegmentReader` | Zero cursor races, zero `SIGBUS`, zero `unsafe` |
| Compression & latency | `benches/storage.rs` | Criterion on native WSL2 `ext4` (1M & 5M pkts) | Warm + cold cache numbers recorded with `reproduce` cmd |

---

## Section 5.2: Red-Team Analysis (Adversarial Failure Modes)

| # | Attack / Failure Scenario | Severity | How It Breaks Naive Engines | Defense in `.nchr` v1 |
|---|---|---|---|---|
| **1** | **Corrupt Header OOM Bomb** (`body_padded_len = 0xFFFFFFFF`) | Critical | Reader calls `Vec::with_capacity(len)` before validating header CRC → kernel OOM-kills server. | `preamble_crc32c` validates bytes `[0..60]` **before** reading length, plus hard cap `MAX_BLOCK_BODY_BYTES = 16 MiB`. |
| **2** | **DNS QNAME Flood Memory Exhaustion** | High | Adversary floods 65K packets with 255-byte random QNAMEs (`16.7 MB` DNS strings in one block). | Dual block cap (`uncompressed_bytes >= 2 MiB` triggers early flush) + strict `qname_len <= 255` bound in parser & encoder. |
| **3** | **Low-Traffic Blindness / Tiny-Block Thrashing** | Medium | Wait for 64K rows → 20 min blind spot; flush every 1s → 50-pkt blocks destroy compression & bloat index. | Serve open block live from RAM (`ArcSwap` every 250 ms) + flush to disk at `30 s` or `>= 4K` packets + `1 ms` buckets updated live. |
| **4** | **Retention Sweeper vs Active Query Race** | High | Sweeper deletes `seg_0001.nchr` while UI query scans it; Windows refuses filename reuse / returns `ACCESS_DENIED`. | Never reuse segment IDs (`seg_00000001..`); queries hold `Arc<SegmentEntry>` before opening; Windows `FileExt` uses `FILE_SHARE_DELETE`. |
| **5** | **Silent Error Swallowing in `Drop`** | High | `BufWriter<File>` drops on rotation without `.flush()`/`.sync_data()`, silently ignoring ENOSPC / disk errors! | Explicit `flush()?` + `sync_data()?` / `sync_all()?` before `drop()`, propagating error counters & alerting UI health bar. |
| **6** | **WSL2 `/mnt/d/` 9P Benchmark Distortion** | Medium | Running benchmarks inside `/mnt/d/WebDev PROJECTS/NETChronos` measures 9P IPC overhead instead of NVMe/ext4 throughput. | Enforce `--data-dir` on native WSL2 `ext4` (`~/nc-data`) in CLI/bench docs; log filesystem type (`statfs` `f_type`) in benchmark output! |
| **7** | **Signed Overflow in `DoD` Subtraction** | Medium | `t_i - t_{i-1}` overflows `i64` in debug builds if malformed pcap has huge jump (`u64::MAX` → `0`), panicking writer thread! | Perform intermediate subtraction in **`i128`** (guaranteed lossless for all `u64` pairs) or explicit two's-complement wrapping. |

---

## Section 5.3: Architecture Decision Records (ADRs)

### ADR-D10-01: PAX Block Layout Inside Single Segment Files
- **Context:** Need columnar compression and column-selective reads without ClickHouse Wide-Part multi-file churn (`12+` files per segment) or NSM cache-line waste.
- **Decision:** Store each segment in a single `.nchr` file composed of sequential **PAX blocks** (`<= 65,536` packets or `<= 2 MiB` uncompressed), each containing a contiguous Column Chunk Directory and per-column encoded chunks.
- **Consequences:** Single-file atomic segment deletion/rotation, 100% cache locality per column scan, and local zero-seek row materialization inside blocks. Reversible within `crates/nc-store` (`format_version = 1`).

### ADR-D10-02: Explicit Positional I/O (`pread` / Safe Random-Access) Over `mmap`
- **Context:** `about.md` suggests `memmap2` or positional reads; Crotty et al. (CIDR 2022) and Rust `memmap2` invariants show `mmap` exposes `SIGBUS` crashes, `unsafe` aliasing UB on concurrent/truncated files, TLB shootdowns, and synchronous page faults stalling async `tokio` threads.
- **Decision:** Use **positional `pread`** (`std::os::unix::fs::FileExt::read_at` on Linux/WSL2; `positioned_io::RandomAccessFile` or dedicated handles on Windows) executed via `spawn_blocking`, backed by a bounded `128 MiB` user-space `LruBlockCache`. **Zero `memmap2`, zero `unsafe`** in `nc-store`.
- **Consequences:** Slightly higher explicit buffer-allocation discipline (reusing thread-local scratch `Vec<u8>`) in exchange for deterministic memory bounds, full error propagation (`io::Result`), and async reactor safety.

### ADR-D10-03: Dual-Bounded Block Flushing + Incremental `.nchr.idx` + Open-Block Live Snapshot
- **Context:** Sealing the segment footer only at 256 MB / 10 min leaves live/crashed segments unindexed; flushing only at 65,536 packets creates >20-minute latency at low traffic rates.
- **Decision:** Flush blocks at `rows == 65_536` OR `uncompressed_bytes >= 2 MiB` OR `age >= 30 s` (live mode only); maintain an append-only `56 B/block` `.nchr.idx` sidecar while `Active` (deleted on clean seal) and expose the open in-memory block via an `ArcSwap` snapshot.
- **Consequences:** Bounded crash recovery (`<= 1` open block scan), sub-second live raw-packet visibility, and minimal disk overhead (`<0.02%`).

### ADR-D10-04: Three-Stage Castagnoli `CRC32C` (`crc32c` 0.6.9)
- **Context:** `about.md`'s block header leaves `packet_count` and offsets unchecksummed and uses one body CRC (preventing verified selective column reads).
- **Decision:** Standardize on Castagnoli **`CRC32C`** (`crc32c` crate, SSE4.2 hardware accelerated) covering **(1)** the 64B Block Preamble (`preamble_crc32c`), **(2)** the Column Directory (`dir_crc32c`), and **(3)** each individual Column Chunk (`col_crc32c`).
- **Consequences:** Prevents OOM bombs from corrupt lengths and allows selective 2-column queries to read and verify only the queried chunks at `~15+ GB/s`.

### ADR-D10-05: Tiered `fdatasync` / `fsync` + Directory Sync + Native WSL2 `ext4`
- **Context:** Per-packet `fsync` collapses ingest throughput; missing directory `fsync` loses newly sealed/renamed files on crash; WSL2 `/mnt/d` (9P) is 10–100× slower than `ext4`.
- **Decision:** Flush `BufWriter` per block, call `sync_data()` (`fdatasync`) on configurable block/periodic cadence (`1–5 s` default), call `sync_all()` (`fsync`) + parent-directory sync on segment seal, and enforce native WSL2 `ext4` paths for live storage and Criterion benchmarks.
- **Consequences:** Captures sustain high packet rates without stalling the SPSC ring consumer while keeping crash-window bounds explicit and documented.

### ADR-D10-06: Byte-Aligned Typed Encodings + `lz4_flex` Default (with `zstd` Ablation)
- **Context:** Network inter-arrival deltas fluctuate at microsecond scale (making Gorilla 1-bit `0` DoD hits rare), while `seq`/`ack` across interleaved flows have high entropy.
- **Decision:** Encode `ts_us` with `i128`-safe `DoD + Zigzag + LEB128`, IPs/ports with `Dict(u16)` / `RLE`, lengths with `LEB128`, and apply `lz4_flex 0.14.2` per chunk (`compression_algo = 1`), keeping `None` and `zstd 0.14.5` selectable for Criterion compression ablation.
- **Consequences:** Simple, fast, zero-C-dependency implementation matching Week 2 schedule while measuring honest bytes/packet across all three stages.

### ADR-D10-07: `max_ts_prefix`-Augmented Sparse Index for Out-of-Order Timestamps
- **Context:** `CLOCK_REALTIME` NTP backward jumps or multi-interface capture break naive `ts_max >= t0` / `ts_min > t1` binary search assumptions.
- **Decision:** Track `is_monotonic: u8` in the Segment Footer and store `max_ts_prefix: u64` in every 48-byte `BlockIndexEntry`, using `max_ts_prefix` binary search whenever `is_monotonic == 0`.
- **Consequences:** Exact query correctness across clock jumps and multi-NIC captures at a cost of 8 bytes per block (`<0.004%` of block size).

---

## Primary References

1. Andrew Crotty, Viktor Leis, Andrew Pavlo. *"Are You Sure You Want to Use MMAP in Your Database Management System?"* **CIDR 2022**.
2. Fabian Reinartz. *"Writing a Time Series Database from Scratch"* ([fabxc.org/tsdb/](https://fabxc.org/tsdb/)) & Prometheus TSDB On-Disk Format (`prometheus.io` / WAL 128 MB segments, 32 KB pages, 2-hour ULID blocks).
3. Tuomas Pelkonen et al. *"Gorilla: A Fast, Scalable, In-Memory Time Series Database."* **VLDB 2015**.
4. InfluxData. *InfluxDB TSM (Time-Structured Merge Tree) File Format Specification*.
5. ClickHouse Documentation. *MergeTree Family Storage Architecture (`primary.idx`, `.mrk2`/`.mrk3`, adaptive granules, `.bin`)*.
6. Apache Software Foundation. *Apache Parquet File Format Specification (`PAR1`, Row Groups, Column Chunks, Pages)* & *Apache Arrow Columnar / IPC Specification*.
7. Apache Kafka Documentation. *Log Segment & Record Batch v2 On-Disk Binary Format (`.log`, `.index`, `.timeindex`, `CRC32C`)*.
8. Patrick O'Neil, Edward Cheng, Dieter Gawlick, Elizabeth O'Neil. *"The Log-Structured Merge-Tree (LSM-Tree)."* **Acta Informatica**, 1996.
9. Anastassia Ailamaki, David J. DeWitt, Mark D. Hill, Marietta Skounakis. *"Weaving Relations for Cache Performance" (PAX).* **VLDB 2001**; CMU 15-445/645 Storage Lecture Notes.
10. Daniel J. Abadi, Peter A. Boncz, Stavros Harizopoulos, Stratos Idreos, Samuel Madden. *"The Design and Implementation of Modern Column-Oriented Database Systems."* **Foundations and Trends in Databases**, 2013.
11. Rust Crate & Platform Docs: `memmap2` (`0.9.12`), `crc32c` (`0.6.9`), `crc32fast` (`1.5.3`), `lz4_flex` (`0.14.2`), `zstd` (`0.14.5`), `positioned-io`, `std::os::unix::fs::FileExt::read_at`, `std::os::windows::fs::FileExt::seek_read`.
