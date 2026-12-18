# D11 — Compression & Column Encodings for Packet Headers

- **Domain:** D11 — Storage Compression & Columnar Encodings
- **Priority:** P0 (Core Storage Engine Architecture)
- **Date:** 2026-12-14
- **Builder Profile & Target Hardware:** 2nd-year B.Tech CS; Rust engine targeting Intel Core i5-13420H (4 P-cores / 4 E-cores, 12 threads, **AVX2 / SSSE3 / SSE4.2**, **no AVX-512**, 1.25 MiB L2 per P-core, 12 MiB shared L3), 16 GB RAM.
- **Primary Reference Audited:** [`about.md`](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) (Sections 10, 12, 21, 25).

> **Honesty Note:** All throughput baselines from third-party papers/crates are explicitly cited as literature baselines. All NetChronos bytes-per-packet (`B/pkt`) figures below are **analytical information-theoretic and bit-width estimates** across three workload models—not fabricated measurements. Real numbers must be filled in only after executing the Section J Criterion ablation harness on fixed `.pcap` fixtures.

---

## Section A — Problem Framing, Workload Profiles & Information-Theoretic Limits

NetChronos is a header-only packet flight recorder (`snaplen = 128`). Storing parsed packet headers row-by-row as structs wastes cache lines, disk bandwidth, and I/O because adjacent columns share wildly different statistical properties: `proto` and `ip_frag` barely change, `ts_us` grows monotonically with jitter, while TCP `seq` numbers are cryptographically pseudo-random per flow.

### A.1 True Raw Baseline Size (`PacketMeta` Discrepancy)

Before measuring compression, the uncompressed denominator must be exact. [`about.md` Section 12](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L509) lists `Raw struct | ~32` bytes/packet, while [`about.md` Section 10](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L381-L395) defines an 11-field `PacketMeta` whose packed field sum is already **36 bytes** (and **40 bytes** in memory under 8-byte `u64` struct alignment):

| Column | Type (Serialized Raw) | Bytes | In `about.md` `PacketMeta`? |
|---|---|---:|---|
| `ts_us` | `u64` | 8 | Yes |
| `src_ip` | `u32` | 4 | Yes |
| `dst_ip` | `u32` | 4 | Yes |
| `src_port` | `u16` | 2 | Yes |
| `dst_port` | `u16` | 2 | Yes |
| `proto` | `u8` | 1 | Yes |
| `tcp_flags` | `u8` | 1 | Yes |
| `wire_len` | `u32` | 4 | Yes |
| `cap_len` | `u16` | 2 | **Missing** (used in Sec 8, omitted in Sec 10 & 12) |
| `seq` | `u32` | 4 | Yes |
| `ack` | `u32` | 4 | Yes |
| `payload_len` | `u16` | 2 | Yes |
| `ip_frag` + `ttl` | `u16` + `u8` | 3 | **Missing** (parsed in Sec 10, omitted in `PacketMeta` & Sec 12) |
| `derived_flags` | `u8` | 1 | **Missing** in `PacketMeta` (present in Sec 11 & 12) |
| **Total (11-field `about.md`)** | — | **36 B packed / 40 B padded** | — |
| **Total (Complete 14-column)** | — | **42 B packed / 48 B padded** | — |

Benchmark tables must always state both the **packed serialized record baseline (42.0 B/pkt)** and the **in-memory struct baseline (48.0 B/pkt)** rather than `~32 B`.

### A.2 The Three Canonical Workload Regimes

Compression ratios are meaningless without specifying traffic entropy. NetChronos must evaluate every encoding against three contrasting regimes per **65,536-packet block**:

1. **(a) Normal Mixed Web/LAN Traffic:** Concurrent browser HTTPS/TLS, QUIC/UDP, DNS, SSH, and background ACKs (~2k–15k pps; ~250 unique IPs, ~600–1,000 unique ephemeral ports, ~400–1,500 flows, packet trains interspersed with idle gaps and software timestamp jitter).
2. **(b) High-Rate Single-Flow Bulk Transfer:** `iperf3` / SCP / large TLS download (100k–500k pps; 1 bidirectional flow, ~66% forward full-MTU 1514 B data segments, ~34% reverse 66 B pure ACKs).
3. **(c) Random-Source SYN Flood (Worst-Case High Entropy):** Spoofed `/0` `src_ip` (65,536 distinct random IPs), random `src_port`, random RFC 6528-like `seq`, randomized/botnet `ttl`, constant victim `dst_ip:dst_port`, `proto=6`, `tcp_flags=0x02`, `ack=0`, `payload_len=0`, `wire_len=54–60` (200k–1M pps).

### A.3 Shannon Entropy Floor

By Shannon's source coding theorem, a lossless encoder cannot compress a sequence below $N \cdot H(X)$ bits where $H(X) = -\sum p(x)\log_2 p(x)$. If a block of 65,536 flood packets contains uniform random 32-bit `src_ip`, 16-bit `src_port`, and 32-bit `seq`, those three fields carry $32 + 16 + 32 = 80$ bits ($10.0\text{ B/pkt}$) of irreducible entropy. Any scheme that tries to dictionary-encode or LZ-compress incompressible columns can only **expand** storage and waste CPU.

---

## Section B — Primitive Integer & Sequence Encodings Compared

### B.1 Zigzag Encoding

Unsigned variable-length integers encode small non-negative integers in 1 byte, but two's-complement negative numbers (like `-1 = 0xFFFF_FFFF_FFFF_FFFF`) have all upper bits set and explode to 10 bytes. **Zigzag** maps signed integers to unsigned integers in alternating order (`0 -> 0, -1 -> 1, 1 -> 2, -2 -> 3, ...`):

$$\text{zigzag}_{64}(n) = \text{u64}((n \ll 1) \oplus (n \gg 63))$$
$$\text{zigzag}_{128}(n) = \text{u128}((n \ll 1) \oplus (n \gg 127))$$

Decoding reverses the mapping branchlessly:

$$\text{unzigzag}(z) = (z \gg 1) \oplus -(z \mathbin{\&} 1)$$

- **Critical Boundary Trap:** Because positive integers double (`n -> 2n`), a 7-bit payload (`0..=127`) holds signed values only in **`[-64, +63]`**, *not* `[-127, +127]` or `< 128`! Signed `+64` maps to `128`, spilling into 2 LEB128 bytes.

### B.2 LEB128 / Varint (Unsigned & Zigzag-Signed)

LEB128 splits an unsigned integer into 7-bit little-endian groups; the MSB (`0x80`) is a continuation bit (`1` = more bytes follow, `0` = final byte).
- **Sizes (`u64`):** `0..=127` → 1 B; `128..=16,383` → 2 B; `16,384..=2,097,151` → 3 B; up to **10 bytes** for `u64` (since $\lceil 64/7 \rceil = 10$), and **10 bytes** for `u128` whenever $|n| \le 2^{62}-1$ (only `> 2^62` reaches 11–19 bytes).
- **Strengths:** Simple, zero block-size dependency, byte-aligned.
- **Weaknesses:**
  1. **Branch misprediction penalty:** Decoding each integer requires testing `byte & 0x80` up to 10 times; when input lengths vary unpredictably (like mixed-traffic timestamps), CPU branch predictors mispredict heavily, capping scalar decoding around ~300–600M ints/sec vs 4+ billion ints/sec for SIMD codecs.
  2. **1-byte floor:** Even `0` takes 8 bits (`1.00 B/pkt`).

### B.3 Delta and Delta-of-Delta (DoD): Gorilla Bit-Buckets vs. Prometheus TSDB vs. Zigzag LEB128

For nearly periodic timestamps, first differences $d_i = t_i - t_{i-1}$ hover around a spacing $\Delta$, so second differences (delta-of-delta) $\text{dod}_i = d_i - d_{i-1}$ cluster tightly near `0`. Crucially, the **wire representation of $\text{dod}_i$ differs drastically** across systems:

| Feature | Facebook Gorilla (VLDB 2015) | Prometheus TSDB (`tsdb/chunkenc/xor.go`) | `about.md` Zigzag + LEB128 |
|---|---|---|---|
| **Timestamp Unit** | Seconds (`uint64`) | Milliseconds (`int64`) | Microseconds (`u64`) |
| **Base `t0` & `d1`** | Block header `t_{-1}` aligned to 2-hr window; `t0 - t_{-1}` in **14 bits** | `t0` via `PutVarint`; `d1 = t1 - t0` via **`PutUvarint`** (byte-aligned unsigned LEB128) | `t0` raw `u64` (8 B); `d1` via Zigzag + LEB128 |
| **Bucket 0 (`dod == 0`)** | Prefix `0` (**1 bit total**) | Prefix `0` (**1 bit total**) | `0x00` (**8 bits total**) |
| **Bucket 1** | `10` + 7 bits (`[-63, 64]`, **9 bits**) | `10` + 14 bits (`[-8191, 8192]`, **16 bits**) | `[-64, +63]` → **8 bits** (1 B) |
| **Bucket 2** | `110` + 9 bits (`[-255, 256]`, **12 bits**) | `110` + 17 bits (`[-65535, 65536]`, **20 bits**) | `[-8192, +8191]` → **16 bits** (2 B) |
| **Bucket 3** | `1110` + 12 bits (`[-2047, 2048]`, **16 bits**) | `1110` + 20 bits (`[-524287, 524288]`, **24 bits**) | `[-1048576, +1048575]` → **24 bits** (3 B) |
| **Fallback Bucket** | `1111` + 32 bits (**36 bits**) | `1111` + 64 bits (**68 bits**) | 4–10 bytes LEB128 (max **80 bits**) |
| **Minimum Floor** | **0.125 B/pkt** (`dod == 0`) | **0.125 B/pkt** (`dod == 0`) | **1.00 B/pkt** |
| **Bit Alignment** | Unaligned bitstream (`bstream`) | Mixed (`PutUvarint` + unaligned `bstream`) | Byte-aligned |

**Packet-capture reality check:** Gorilla was tuned for 60-second metric scrapes (`dod == 0` 96% of the time). At **microsecond packet resolution**, kernel software timestamp jitter (±1–50 µs) and heavy-tailed inter-burst gaps mean `dod == 0` occurs far less often (~5–20% in mixed web traffic during NAPI batches, ~40–60% in bulk pacing/floods). Notice how Prometheus widened Bucket 1 from 7 bits (`±64` units) to 14 bits (`±8 ms`) specifically because finer time resolutions overflow 7 bits constantly. At microsecond resolution, `±8 ms` fits in **2 bytes** under both Prometheus (`16 bits`) and Zigzag+LEB128 (`16 bits`), while `[-64, +63] µs` takes **8 bits** in Zigzag+LEB128 vs **9 bits** in Gorilla (`10` + 7b)! Gorilla only beats Zigzag+LEB128 when `dod == 0` exceeds ~20% of packets.

### B.4 Run-Length Encoding (RLE)

RLE encodes contiguous runs of identical values as `(run_len, value)` pairs (or hybrid bit-packed/RLE runs as in Parquet).
- **Wins massively:** Low-churn monotonic or constant columns (`dst_ip`/`dst_port` in a SYN flood, `ip_frag = 0x4000`, `derived_flags = 0` in clean traffic, `proto` when all TCP).
- **Fails catastrophically (Expansion Trap!):** Whenever two or more flows alternate packet-by-packet (`A, B, A, B, A, B`), average run length drops to `1.0–1.5`. Naive `(run_len: u16, val: u8)` emits **3 bytes per packet** on a `1 B` `proto` or `tcp_flags` column—a **3× size expansion**! RLE must therefore be **guarded by a run-ratio check** (`encoded_bytes < raw_bytes`) or replaced with Dictionary + Bit-packing.

### B.5 Dictionary Encoding (Block-Local vs. Segment-Local)

Dictionary encoding replaces $N$ values from a set of $K$ unique symbols with integer codes in `[0, K)` stored in $\lceil \log_2 K \rceil$ bits (or `u8`/`u16` if byte-aligned).

| Dimension | Block-Local Dictionary (65,536 pkts/block) | Segment-Local Dictionary (e.g., 256 MB / ~10M pkts) |
|---|---|---|
| **Crash Recovery & Random Access** | **Self-contained:** Seek to 1 block, read only that block. Survives unsealed segment crashes via CRC scan. | **Coupled:** Must seek/decode segment footer or incremental dictionary table before decoding any block. |
| **Code Width** | Tight: `K <= 256` → **8 bits** (or 2–8 bits packed); worst case `K <= 65,536` → **16 bits**. | Wider: segment-wide IPs grow across minutes → often **16–24 bits** per index. |
| **Dictionary Overhead** | Small: `K=250` IPv4s = 1 KB / 65,536 pkts = **0.015 B/pkt**. | Amortized near `0 B/pkt`, but requires large hash map alive across entire segment (OOM risk under SYN flood!). |
| **Cardinality Explosion Behavior** | Bounded to `<= 65,536` entries in L2/L3 cache; easy per-block abort & `Raw` fallback! | Unbounded memory growth across 10-minute segment under spoofed-IP flood unless evicted/split. |

**Verdict:** Block-local dictionaries with bit-packed indices (`ceil(log2(K))` bits) and an explicit **early cardinality abort** strictly beat segment-local dictionaries for NetChronos's fixed-width numeric columns.

### B.6 Bit-Packing, Frame-of-Reference (FOR), and Patched FOR (PFOR / PFOR-Delta)

- **Bit-packing:** Packs $N$ integers tightly at uniform width $b = \lceil \log_2(\max + 1) \rceil$ bits with zero byte padding (e.g., `cap_len <= 128` fits in 8 bits; `wire_len <= 1514` fits in 11 bits = `1.375 B/pkt`).
- **Frame-of-Reference (FOR):** Stores block base $m = \min(X)$, subtracts $m$ from every element ($x_i - m$), and bit-packs offsets using $\lceil \log_2(\max - m + 1) \rceil$ bits. Example: ephemeral Linux ports `[32768..60999]` shift to `[0..28231]`, saving 1 bit/pkt (`15 bits` vs `16 bits`).
- **Outlier Vulnerability & PFOR:** A single outlier (e.g., 1 GSO loopback packet with `wire_len = 32,768` among 65,535 packets `<= 1514`) forces uniform FOR from `11 bits` up to `16 bits` (`+32 KB`). **PFOR** picks bit-width $b$ covering e.g. 95–99% of values (say 11 bits) and stores exceptions `(index, full_value)` in a separate patch array. **PFOR-Delta** first takes deltas (for sorted inputs like timestamps) and applies PFOR to the deltas.

---

## Section C — Gorilla XOR & Why It Works for Floats vs. Fails for Integers

### C.1 How Gorilla XOR Works (and Chimp Comparison)

Gorilla's value codec computes $x_i = v_i \oplus v_{i-1}$ on 64-bit IEEE 754 floats:
- If $x_i == 0$: write `0` (**1 bit**).
- Else let $l$ = leading zero count (clamped to 5 bits, `0..31`) and $m$ = length of meaningful bits (`64 - l - trailing_zeros`, stored in 6 bits):
  - If current meaningful bits fall inside the *previous* $[l_{\text{prev}}, l_{\text{prev}} + m_{\text{prev}}]$ window: write `10` + meaningful bits.
  - Otherwise: write `11` + `l` (5 bits) + `m` (6 bits) + meaningful bits (**13 bits control overhead**).
*(VLDB 2022's **Chimp / Chimp128** improves on Gorilla by compressing `l` into 3 bits using empirical skew and looking back across the last 128 values to maximize trailing zeros—cutting float size by ~50% over Gorilla.)*

### C.2 Why XOR Helps Floating-Point RTT — and Fails on Integer Headers

An IEEE 754 `f64` packs `[1b sign | 11b exponent | 52b mantissa]`. When a flow's smoothed RTT drifts slightly (`14.23 ms` → `14.31 ms`), sign and exponent stay identical and high mantissa bits match, yielding `>= 15–25` leading zeros in $v_i \oplus v_{i-1}$.

Applying Gorilla XOR to **integer packet columns** fails for three mathematical reasons:
1. **Binary Carry Propagation (Bit Avalanche):** Incrementing an integer timestamp or sequence number from `63` (`0b0011_1111`) to `64` (`0b0100_0000`) flips **7 consecutive low bits** (`XOR = 0b0111_1111`, 0 trailing zeros). Incrementing `0x00FF_FFFF` to `0x0100_0000` flips **25 bits**! Integer proximity is **arithmetic** (`+1`), not **radix-aligned**; subtraction (`64 - 63 = 1`) completely eliminates carry flips.
2. **13-Bit Control Overhead Penalty:** Whenever a carry shifts the XOR's highest changed bit leftward, Gorilla's `10` window fails and it pays `11` + 5b + 6b = **13 bits of metadata** *before* writing payload bits—making 1-byte deltas cost 2–3 bytes.
3. **Interleaved IPv4 Failure:** Even if `/24` subnet IPs (`192.168.1.10 ^ 192.168.1.42`) yield 24 leading zeros when contiguous, alternating traffic (`192.168.1.x` ↔ `10.0.0.y`) drops leading zeros to `0–1`, forcing raw 64/32-bit + header bloat. Block-local dictionary + bit-packing avoids all per-element leading/trailing metadata.

*Note on NetChronos:* NetChronos's `PacketMeta` contains **no floating-point fields** (RTT is tracked in flow summaries and bucket quantiles as integer microseconds or histograms). Thus Gorilla XOR is **excluded** from v1 block encodings.

---

## Section D — SIMD Integer Codecs & Mapping to Intel i5-13420H

### D.1 Daniel Lemire's Vectorized Codecs & Rust Crates

| Codec / Paper | Mechanism | Rust Crate (crates.io) | Literature Decode Speed | Fit for NetChronos |
|---|---|---|---|---|
| **Stream VByte** (Lemire, Kurz, Rupp, IPL 2017) | Separates **control stream** (2 bits/int = `1..4` bytes, 4 ints/control byte) from tightly packed **data stream**. Decodes 4 `u32`s in parallel with zero branches using SSSE3 **`pshufb`** shuffle masks indexed by the control byte. | [`svb`](https://crates.io/crates/svb) `0.3.1` (pure Rust; `simd-auto` runtime AVX2/SSSE3/NEON on stable Rust) | **>4 billion `u32`/sec** (often faster than `memcpy`) | **High** for `u32`/`u64` deltas (`ts_us` clamped `u32` chunks, `wire_len` with GSO) when byte-oriented streaming matters. |
| **SIMD-BP128** (Lemire & Boytsov, SPE 2012) | Vertical bit-packing in 128-int (`SSE3`) or 256-int (`AVX2`) blocks using `b = max_bits(block)`, eliminating inter-lane shuffles; supports fused `compress_sorted` delta integration. | [`bitpacking`](https://crates.io/crates/bitpacking) `0.9.3` (Paul Masurel / Tantivy; `BitPacker4x` SSE3, `BitPacker8x` AVX2, runtime CPU dispatch) | **>4 billion `u32`/sec** (memory-bandwidth bound) | **Highest** for bit-packing dictionary indices (`src_ip`, `dst_ip`, `ports`, `ttl`, `flags`) and uniform bounded integers (`wire_len`, `payload_len`). |
| **SIMD-FastPFOR** (Lemire & Boytsov, SPE 2012) | 128/256-int blocks with PFOR exception bitmaps + separate SIMD-BP128-packed exception buffers per bit-width. | [`fastpfor`](https://crates.io/crates/fastpfor) `0.9.1` (pure Rust + AVX2 kernels, `#![deny(unsafe_code)]` outside SIMD intrinsics) | **Billions `u32`/sec** (slightly below BP128 due to patching) | **Medium** (great if GSO frames cause frequent `wire_len > 2048` outliers, though simple fallback is easier in v1). |

### D.2 Hardware Alignment: Intel Core i5-13420H

- **SIMD Capabilities:** Supports **SSSE3, SSE4.1, SSE4.2, AVX2, FMA3** — **AVX-512 is fused off** on Raptor Lake-H. Never depend on AVX-512 crates or `-C target-feature=+avx512f`. Use `bitpacking::BitPacker8x` (AVX2, 256 `u32`s) or `BitPacker4x` (SSE3, 128 `u32`s) and `svb` with `simd-auto`.
- **Cache Geometry vs. 65,536-Packet Block Size:**
  - `65,536 * 4 B` (`u32` column) = **256 KiB**; `65,536 * 8 B` (`ts_us`) = **512 KiB**; `65,536 * 2 B` (`u16` column) = **128 KiB**.
  - **Every single column fits completely inside one P-core's 1.25 MiB L2 cache**, and the entire uncompressed 14-column block (~2.75 MiB) fits inside the **12 MiB shared L3 cache**!
  - **Warning on Hybrid Scheduling:** Windows/Linux may schedule the writer thread onto an E-core (3.4 GHz, shared 2 MiB L2 for 4 cores) instead of a P-core (4.6 GHz, 1.25 MiB dedicated L2). Pinning or logging P-core vs E-core variance in Criterion benchmarks is critical (see Red-Team 5.2).

---

## Section E — General-Purpose Block Compressors (`lz4_flex` vs. `zstd`)

| Metric | `lz4_flex` (`0.14.x`) | `zstd` (`0.14.x`, `libzstd` FFI) — Level 1 | `zstd` (`0.14.x`) — Level 3 (Default) |
|---|---|---|---|
| **Implementation** | Pure Rust (`safe-encode`/`safe-decode` by default; `no_std` capable) | C FFI bindings (`zstd-sys` bundling `libzstd`) | C FFI bindings (`zstd-sys`) |
| **Encode Throughput** | ~300–1,270 MiB/s (safe), up to ~1,600 MiB/s (unchecked) on structured data | ~450–550 MB/s | ~150–250 MB/s |
| **Decode Throughput** | **~2,300–4,540 MiB/s** (safe), up to ~5,900 MiB/s (unchecked) | ~1,300–1,600 MB/s | ~1,300–1,600 MB/s |
| **Generic Ratio (higher = smaller)** | ~2.1–2.4× | ~2.8–2.9× | **~3.0–3.2×** |
| **Entropy / Bit-matching** | LZ77 byte matches only (no Huffman/FSE) | LZ77 + FSE (Finite State Entropy) + Huffman | Stronger match finder + FSE + Huffman |

**Crucial Columnar Interaction:**
1. **Bit-packed columns (`BitPacker8x`) look almost uniformly white to LZ4/Zstd** because bit-packing packs values across byte boundaries and already strips leading zero bytes. Running LZ4/Zstd on already bit-packed indices yields `< 5%` further gain while adding decompression cost.
2. **Where LZ4/Zstd shines:** Over **byte-aligned** or **partially compressible** columns (`ts_us` varints, `ack` with constant forward segments + varying reverse ACKs, raw `seq` upper constant bytes in bulk transfer, un-packed `wire_len` / `payload_len`).
3. **Where LZ4/Zstd hurts:** Over **high-entropy raw columns** (`seq` in mixed traffic, spoofed `src_ip`/`src_port` in SYN flood). Every compressor must check `if compressed.len() >= input.len() * 98 / 100 { store_uncompressed() }` per column (selective bypass!).
4. **Compute budget at capture rates:** At 250k pps (~10.5 MB/s raw 42 B/pkt, or ~4.8 MB/s after column encodings), `lz4_flex` encode consumes < 2% of a single core; even `zstd` Level 1 consumes ~2–3% of a core! At 1M pps (42 MB/s raw), `zstd` Level 3 (~200 MB/s) starts consuming ~20% of the single writer core alongside parsing and flow-table updates, whereas `lz4_flex` uses ~4–8% and decodes ~3× faster during interactive timeline scrubbing.

---

## Section F — Challenging `about.md` Sections 10 & 12 (Technical Audit)

1. **Bug 1 (`ts_us` `u64` Underflow Panic & `i64` Overflow):**
   [`about.md` Section 12](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L495-L501) specifies `d1 = t1 - t0` and `dod_i = (t_i - t_{i-1}) - (t_{i-1} - t_{i-2})` using `u64` timestamps and 64-bit zigzag `(n << 1) ^ (n >> 63)`:
   - *Failure 1 (Underflow):* Software kernel timestamps (`CLOCK_REALTIME`) step backward on NTP slews/steps, VM host drift, or multi-interface pcap merges (`tcpdump -i any`). In Rust debug builds, `t_i - t_{i-1}` on `u64` **panics** (`attempt to subtract with overflow`); in release builds it silently wraps to $\sim 1.84 \times 10^{19}$, exploding the varint to 10 bytes and corrupting subsequent values if not careful.
   - *Failure 2 (`i64` Overflow):* If a synthetic/corrupt pcap has a large jump (`t0 = 0`, `t1 = 10^19 > i64::MAX`, `t2 = 10^19`), `d1` overflows `i64` and `dod_2 = -10^19` underflows `i64::MIN`, causing silent lossy truncation.
   - *Fix:* Perform all differences in **`i128`**: `d_i = (t_i as i128) - (t_{i-1} as i128)` (bounded within $\pm(2^{64}-1)$), `dod_i = d_i - d_{i-1}` (bounded within $\pm(2^{65}-2)$), and apply `zigzag_128` → `u128` LEB128. Normal microsecond `dod` values still encode in the exact same 1–3 bytes, while extreme `0`↔`u64::MAX` reversals remain **100% lossless and panic-free**.
2. **Bug 2 (Zigzag 1-Byte Range Error):**
   [`about.md` line 501](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L501) says *"Varint (LEB128) then uses 1 byte for values below 128."* False for signed zigzagged values: zigzag encodes `+64` as `128`, so 1-byte LEB128 holds only **`[-64, +63]`**.
3. **Bug 3 (`src_ip`/`dst_ip` Dictionary Explosion & Nonsensical `"or delta"`):**
   [`about.md` line 476](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L476) recommends `dictionary + indices, or delta`.
   - Under `scripts/gen_syn_flood.py`, 65,536 spoofed `src_ip`s create a 65,536-entry dictionary (`256 KiB`) plus 16-bit indices (`128 KiB`) = **6.00 B/pkt (50% larger than raw `u32`!)** plus massive hash-table insertion overhead that starves the writer thread and causes ring-buffer drops right when an incident starts!
   - `"or delta"` fails whenever bidirectional/multi-flow packets interleave (`A -> B`, `B -> A`, `C -> D`), producing huge ±32-bit deltas.
   - *Fix:* Block-local dictionary with **early cardinality abort** (`distinct > 4096` within block or `> 2048` in first 8,192 rows) falling back immediately to `Raw u32` (or byte-split/LZ4).
4. **Bug 4 (`proto` & `tcp_flags` Unconditionally RLE):**
   [`about.md` lines 480–481](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L480-L481) specify RLE for both. When TCP/UDP or DATA-ACK/ACK alternate every packet, run lengths average `1–1.5`, expanding `1 B` raw columns to `2–3 B/pkt`. *Fix:* Adaptive selection (`Constant` → `Dict+Bitpack` → `Rle` → `Raw`), where `Dict+Bitpack` achieves `0.25–0.38 B/pkt` regardless of interleaving!
5. **Bug 5 (`wire_len` & `payload_len` Naive Varint):**
   [`about.md` lines 482, 485](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L482-L485) specify `varint`. MTU-sized packets (`1448`, `1514 >= 128`) take **2 bytes** in LEB128 (zero savings over `u16`!) and GSO frames (`>= 16384`) take **3 bytes** (worse than `u16`!). *Fix:* `Constant` (SYN flood = `0 B/pkt`), `Dict+Bitpack` (if clustered <= 512 lengths), or `Bitpack` (11-bit when max <= 2047) / `PFOR`.
6. **Bug 6 (`seq` Per-Flow Delta Breaks Independent Column Decoding):**
   [`about.md` line 483](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L483) proposes `delta vs previous in same flow (stretch)`. Decoding a flow-coupled `seq` stream forces the query engine to read and hash `(src_ip, dst_ip, src_port, dst_port, proto)` for every row even for queries that only touch `seq`, breaking columnar projection independence unless a per-block `flow_id` column is explicitly stored.
7. **Bug 7 (`ack` Unconditionally Raw `u32`):**
   [`about.md` line 484](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L484) forfeits easy wins: `ack` is constant `0` in SYN floods (`0 B/pkt`) and heavily repeated across forward data trains in bulk flows.
8. **Bug 8 (Missing Columns, Size Metric, and Durability Details):**
   - `cap_len`, `ip_frag`, and `ttl` are parsed in Section 10 / captured in Section 8, yet missing from `PacketMeta` and Section 12's block diagram.
   - Block flush only triggers on 65,536 packets: at low capture rates (100 pps), a block sits unflushed in RAM for >10 minutes. Must also flush on **elapsed time (e.g., 2 seconds)** or explicit shutdown.
   - `column_offsets[ncols]` needs `ncols + 1` offsets (or explicit `compressed_len`) so each column slice has a verified length independent of block trailer layout, plus `crc32` coverage over both header metadata and compressed column bodies.

---

## Section G — Per-Column Encoding Spec & Cardinality-Explosion Fallbacks (All 14 Columns)

Every column independently records a 1-byte `EncodingTag` inside its block-column header (`[tag: u8][meta...][payload...]`). Any block where `packet_count` has `distinct == 1` collapses that column to `Constant` (`tag + 1 value`, **`~0.00 B/pkt`**).

| # | Column | Raw Type | Primary Encoding (v1) | Cardinality / Outlier Fallback Trigger | Fallback Encoding | Column-Independent Decode? |
|---:|---|---|---|---|---|---|
| 1 | `ts_us` | `u64` | **`DodZigzagVarint128`** (`t0: u64`, `d1` & `dod` in `i128` → `u128` LEB128); test **`GorillaDod`** in ablation | None needed (`i128` handles all `u64` jumps & negative clock steps losslessly) | `Raw` only if encoded len >= `8 * N` | **Yes** |
| 2 | `src_ip` | `u32` | **`DictBitpack`**: block-local `u32` dict + `BitPacker8x` (`ceil(log2(K))` bits) | `K == 1` → `Constant`; `K > 4096` (or `dict_bytes + packed_bytes >= 3.5 * N`) | **`Raw u32`** (+ selective LZ4/Zstd) | **Yes** |
| 3 | `dst_ip` | `u32` | **`DictBitpack`** | `K == 1` → `Constant`; `K > 4096` (attack/scan against whole subnet) | **`Raw u32`** | **Yes** |
| 4 | `src_port` | `u16` | **`DictBitpack`** (`u16` dict + packed indices) | `K == 1` → `Constant`; `K > 2048` (random/spoofed source ports) | **`Raw u16`** (or 15-bit FOR if min >= 32768) | **Yes** |
| 5 | `dst_port` | `u16` | **`DictBitpack`** | `K == 1` → `Constant`; `K > 2048` (horizontal port scan) | **`Raw u16`** | **Yes** |
| 6 | `proto` | `u8` | **`DictBitpack`** (usually `K <= 4` → 2 bits/pkt) | `K == 1` → `Constant`; if `avg_run >= 4` → `Rle` beats Dict; if `K > 32` | **`Raw u8`** | **Yes** |
| 7 | `tcp_flags` | `u8` | **`DictBitpack`** (typically `K <= 8` → 3 bits/pkt) | `K == 1` → `Constant`; if `avg_run >= 4` → `Rle`; if `K > 32` | **`Raw u8`** | **Yes** |
| 8 | `wire_len` | `u32` | **`DictBitpack`** if `K <= 512`, else **`Bitpack`** (`ceil(log2(max))` bits, e.g., 11b for `<= 2047`) | `K == 1` → `Constant`; if `max > 65535` or `bit_width > 16` (rare GSO outlier) | **`StreamVByte` (`svb`)** or `PFOR` / `Raw u32` | **Yes** |
| 9 | `cap_len` | `u16` | **`Bitpack`** (`8 bits` when `snaplen = 128`) or **`DictBitpack`** when clustered | `K == 1` → `Constant`; if `max > 256` and `K > 256` | **`Raw u16`** | **Yes** |
| 10 | `seq` | `u32` | **`Constant`** / **`DictBitpack`** (only if `K <= 4096`, e.g., `seq=0` flood) | High entropy by default (`K > 4096` checked on first 8k rows) | **`Raw u32`** (+ optional Zstd for bulk top-byte savings) | **Yes** |
| 11 | `ack` | `u32` | **`Constant`** / **`DictBitpack`** (hits in SYN floods & low-flow captures) | `K > 4096` (mixed traffic or bidirectional delayed ACKs) | **`Raw u32`** (+ LZ4/Zstd compresses 66% repeating data-side ACK!) | **Yes** |
| 12 | `payload_len` | `u16` | **`DictBitpack`** if `K <= 512`, else **`Bitpack`** (11-bit for `<= 1500`) | `K == 1` → `Constant`; if `max > 4095` | **`StreamVByte`** or `Raw u16` | **Yes** |
| 13a | `ip_frag` | `u16` | **`Constant`** (99.9%+ `0x4000`) or **`Rle`** (`(run_u16, val_u16)`) | `runs > N / 8` (fragmentation attack) | **`DictBitpack`** or `Raw u16` | **Yes** |
| 13b | `ttl` | `u8` | **`DictBitpack`** (typically 5–30 distinct hop values → 3–5 bits/pkt) | `K == 1` → `Constant`; `K > 64` (randomized spoofed TTL) | **`Raw u8`** | **Yes** |
| 14 | `derived_flags` | `u8` | **`Rle`** (if sparse events, e.g., `avg_run >= 8`) or **`DictBitpack`** | `K == 1` → `Constant` (SYN flood or 0-anomaly clean block); `K > 16` | **`Bitpack`** (fixed 4b/5b) or `Raw u8` | **Yes** |

*Design Bonus (Fast Dictionary Guard):* To avoid allocating and hashing 65,536 entries during a SYN flood, maintain a bounded open-addressed table of max capacity **8,192** (`K_limit = 4,096`, load factor 0.5 → **48 KiB**, permanently resident inside L1/L2 cache!). The instant the 4,097th unique key arrives—usually within the first ~5,000 flood packets—immediately stop building the dictionary for that column and copy/emit `Raw`!

---

## Section H — Honest Bytes-Per-Packet Estimates Across 3 Traffic Regimes

All estimates assume a full block of $N = 65,536$ packets (amortized block header + CRC32 + column offsets $\approx 128\text{ B} = 0.002\text{ B/pkt}$).

| Column | Raw (B) | (a) Mixed Web/LAN — Specialized | (b) Bulk Single-Flow — Specialized | (c) Random-Source SYN Flood — Specialized |
|---|---:|---:|---:|---:|
| `ts_us` | 8.00 | **1.70** (DoD zigzag varint: 45% 1B, 45% 2B, 10% 3.2B) | **1.02** (DoD varint; *0.53 B if Gorilla*) | **1.00** (uniform fast flood pacing; *0.45 B if Gorilla*) |
| `src_ip` | 4.00 | **1.02** (Dict ~250 IPs + 8b index) | **0.13** (Dict 2 IPs + 1b) | **4.00** (**Fallback to Raw**; Dict aborted at 4096) |
| `dst_ip` | 4.00 | **1.02** (Dict ~250 IPs + 8b index) | **0.13** (Dict 2 IPs + 1b) | **0.00** (`Constant` victim IP) |
| `src_port` | 2.00 | **1.28** (Dict ~900 ports + 10b index) | **0.13** (Dict 2 ports + 1b) | **2.00** (**Fallback to Raw**; random ports) |
| `dst_port` | 2.00 | **1.28** (Dict ~900 ports + 10b index) | **0.13** (Dict 2 ports + 1b) | **0.00** (`Constant` victim port) |
| `proto` | 1.00 | **0.25** (Dict 4 protos + 2b) | **0.00** (`Constant` TCP) | **0.00** (`Constant` TCP) |
| `tcp_flags` | 1.00 | **0.38** (Dict ~8 combos + 3b) | **0.13** (Dict 2 combos + 1b) | **0.00** (`Constant` SYN `0x02`) |
| `wire_len` | 4.00 | **1.38** (11-bit Bitpack `<= 1514`) | **0.25** (Dict 3 sizes + 2b) | **0.00** (`Constant` 54/60 B) |
| `cap_len` | 2.00 | **0.88** (Dict ~70 lens + 7b) | **0.13** (Dict 2 lens + 1b) | **0.00** (`Constant` 54/60 B) |
| `seq` | 4.00 | **4.00** (**Fallback to Raw**; random ISNs) | **4.00** (**Fallback to Raw**; advances every data pkt) | **4.00** (**Fallback to Raw**; random ISNs) |
| `ack` | 4.00 | **4.00** (**Fallback to Raw**; >4k distinct ACKs) | **4.00** (**Fallback to Raw**; >4k rev ACKs) | **0.00** (`Constant` 0) |
| `payload_len` | 2.00 | **1.14** (Dict ~400 lens + 9b) | **0.13** (Dict 2 lens + 1b) | **0.00** (`Constant` 0) |
| `ip_frag` + `ttl` | 3.00 | **0.65** (`0.02` RLE frag + `0.63` Dict 5b TTL) | **0.13** (`0.00` Const frag + `0.13` Dict 1b TTL) | **1.00** (`0.00` Const frag + `1.00` Raw random TTL*) |
| `derived_flags` | 1.00 | **0.10** (RLE sparse anomaly flags) | **0.02** (RLE ~0.2% retx) | **0.00** (`Constant` `is_syn`) |
| **Stage 2 Total (Specialized)** | **42.00** *(48 padded)* | **19.08 B/pkt** *(2.20× vs 42B)* | **10.33 B/pkt** *(4.07× vs 42B)* | **12.00 B/pkt** *(3.50× vs 42B; 11.00 if TTL=64)* |

*\*If synthetic scapy flood leaves `ttl = 64` constant, Regime (c) drops by `1.00 B/pkt`.*

### Stage-by-Stage Pipeline Projection (Raw → Columnar → Specialized → +LZ4 → +Zstd)

| Pipeline Stage | (a) Mixed Web/LAN | (b) Bulk Single-Flow | (c) Random SYN Flood | Why It Changes Here |
|---|---:|---:|---:|---|
| **Stage 0: Raw `PacketMeta` (padded / packed)** | 48.0 / 42.0 B | 48.0 / 42.0 B | 48.0 / 42.0 B | Struct padding wastes 6 B/pkt before serialization. |
| **Stage 1: Raw Columnar (SoA)** | 42.0 B | 42.0 B | 42.0 B | Zero compression yet, removes alignment padding. |
| **Stage 2: Per-Column Specialized** | **19.1 B** | **10.3 B** | **12.0 B** | Constants/Dicts crush metadata; `seq`/`ack`/flood `src_ip` stay raw. |
| **Stage 3: Stage 2 + `lz4_flex` (selective)** | **~16.8 B** | **~6.0 B** | **~11.6 B** | LZ4 matches repeated forward `ack` (66% identical) + upper `seq` bytes in (b); little gain on (c). |
| **Stage 4: Stage 2 + `zstd` Lvl 1 / Lvl 3 (selective)** | **~15.5 / 14.9 B** | **~4.8 / 4.4 B** | **~11.5 / 11.4 B** | FSE/Huffman squeezes `ts_us` varints & skewed `ack` bytes; incompressible flood columns bypassed (`<= 0` gain). |

---

## Section I — Why High-Entropy Fields Resist Compression & Honest Benchmarking

1. **TCP `seq` & `ack` (RFC 1948 / RFC 6528 ISNs):** Modern OS kernels compute Initial Sequence Numbers via keyed SipHash over the 4-tuple plus a high-resolution timer. Every new flow's starting `seq` and `ack` carry 32 bits of cryptographic unpredictability. In mixed traffic with interleaved flows, adjacent rows belong to different flows, destroying cross-packet correlation.
2. **Random-Source Floods:** `src_ip` (`32 bits`) + `src_port` (`16 bits`) + `seq` (`32 bits`) + randomized `ttl` (`8 bits`) total **11.00 bytes/packet** of pure entropy. Any claim of compressing a real spoofed SYN flood to `2 B/pkt` is mathematically impossible unless those columns were discarded or the flood had fixed/few source IPs.
3. **Software Timestamp Jitter:** Kernel `libpcap` timestamps reflect OS interrupt coalescing, NAPI polling, and NTP slews rather than NIC hardware spacing. Jitter prevents `dod == 0` from dominating mixed traces.
4. **How to Present Honest Benchmark Tables (No Cherry-Picking):**
   - Never publish only a single compressed `B/pkt` number taken on an `iperf3` or `ping` trace.
   - Always report **three separate datasets** side by side: (1) real mixed capture (e.g. MAWI/Wireshark + laptop capture), (2) bulk single-flow transfer, and (3) synthetic random-source SYN flood.
   - Report **incompressible column breakdown** (% of final file size consumed by `seq` + `ack` + `src_ip`), **median and IQR** across 5+ runs, and **raw-bytes-per-second vs encoded-bytes-per-second** alongside `Reproduce:` CLI commands.

---

## Section J — Concrete Ablation Study Plan (5-Stage Pipeline)

Run inside `benches/storage_ablation.rs` using `criterion` (release profile with `opt-level = 3, lto = "fat"`) on fixed datasets of **1M packets** (~15 blocks + tail block) and **5M packets**, recording CPU governor state, core affinity, and memory RSS.

### J.1 Datasets (Fixed, Reproducible)
1. `mixed_lan_1m.pcap`: Real captured/public mixed HTTPS+QUIC+DNS trace (trimmed/looped or real 1M subset; state exact provenance).
2. `bulk_iperf_1m.pcap`: Local loopback / veth `iperf3` single-stream TCP transfer (1M packets).
3. `syn_flood_1m.pcap`: Seeded `scripts/gen_syn_flood.py` (`random.seed(42)`) with uniform random `src_ip`, `src_port`, `seq` (1M packets).

### J.2 Five-Stage Matrix & Exact Metrics
Measure each stage end-to-end across all 3 datasets:
- **S0 (Raw Row-Oriented):** Sequential write/read of `42 B` packed (or `48 B` padded) `PacketMeta` slices.
- **S1 (Raw Columnar):** SoA block serialization (`65,536` pkts/block, unencoded raw columns + CRC32).
- **S2 (Per-Column Specialized):** Adaptive block-local encodings from Section G (`DodZigzagVarint128` + `DictBitpack` + `Bitpack` + `Rle` + `Constant` + `Raw` fallback). Also benchmark **S2-Gorilla** (`GorillaDod` on `ts_us`) as a head-to-head micro-ablation!
- **S3 (S2 + `lz4_flex`):** Block/per-column `lz4_flex` compression (with incompressible bypass `out >= 0.98 * in`).
- **S4a / S4b (S2 + `zstd` Level 1 / Level 3):** `zstd::bulk::Compressor` per compressible column (same bypass rule).

**Recorded Columns per Stage × Dataset:**
1. **Bytes/Packet (`B/pkt`)** and **Compression Ratio** (`42.0 / B_pkt` and `48.0 / B_pkt`)
2. **Column/Block Encode Throughput (`MB/s` of raw input, and `Mpps`)** — isolated writer CPU budget
3. **Decode Throughput (`MB/s` and `Mpps`)** — both **full-block decode (14 cols)** and **projected 2-column scan (`ts_us` + `dst_ip`)**
4. **End-to-End Writer Thread `pps` Impact** — full replay pipeline (`nc-capture -> nc-ring -> nc-parse -> nc-flow -> nc-store`) measuring max sustained `pps` before ring drops > 0
5. **10 ms Time-Window Query Latency (ms)** — warm & cold page cache at 1M and 5M packets

---

## Section K — Concrete Wire Format & Reference Rust Primitives

### K.1 Column Framing Inside a Block

Fix [`about.md` Section 12](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L468-L474) by adding `schema_version`, extended skip-index summaries, `flush_reason`, and `N+1` column offsets so any column slice is independently length-bounded:

```
Block Header (fixed 128 bytes, all little-endian):
  magic: u32               ("NCBK", 4 B)
  version: u16             (1, 2 B)
  packet_count: u32        (1..=65536, 4 B)
  flags: u16               (bit 0: time-flushed vs full, 2 B)
  ts_min: u64              (8 B)
  ts_max: u64              (8 B)
  tcp_flag_summary: u8     (OR of all tcp_flags in block, 1 B)
  proto_summary: u8        (bit 0:TCP, 1:UDP, 2:ICMP, 3:DNS, 4:other, 1 B)
  derived_summary: u8      (OR of all derived_flags in block, 1 B)
  reserved: u8             (1 B; header prefix = 32 B)
  column_offsets: [u32; 16] // 15 physical column starts (incl. 13a ip_frag & 13b ttl) + end offset of col 14, relative to body start (64 B)
  header_padding: [u8; 28] // reserved/cache-line alignment to 128 B (28 B)
  header_and_body_crc32: u32 // CRC32 over header[0..124] || body (4 B)

Each Column Payload at body[offsets[c]..offsets[c+1]]:
  codec_tag: u8           // 0=Raw, 1=Constant, 2=Rle, 3=DictBitpack, 4=Bitpack, 5=DodZigzag128, 6=GorillaDod, 7=StreamVByte
  comp_tag: u8            // 0=None, 1=Lz4, 2=Zstd
  uncomp_bytes: u32       // present when comp_tag != 0 (for pre-allocated decompression)
  encoded_data: [u8]
```

### K.2 Panic-Free `i128` Delta-of-Delta Timestamp Codec (Fixing `about.md`)

```rust
#[inline]
pub fn zigzag_i128(n: i128) -> u128 {
    ((n << 1) ^ (n >> 127)) as u128
}

#[inline]
pub fn unzigzag_u128(z: u128) -> i128 {
    ((z >> 1) as i128) ^ -((z & 1) as i128)
}

pub fn encode_timestamps_dod(ts: &[u64], out: &mut Vec<u8>) {
    if ts.is_empty() { return; }
    out.extend_from_slice(&ts[0].to_le_bytes());
    if ts.len() == 1 { return; }

    let mut prev_delta = (ts[1] as i128) - (ts[0] as i128);
    write_u128_leb128(zigzag_i128(prev_delta), out);

    for i in 2..ts.len() {
        let delta = (ts[i] as i128) - (ts[i - 1] as i128);
        let dod = delta - prev_delta; // Fits in [-2^65+2, 2^65-2], zero overflow
        write_u128_leb128(zigzag_i128(dod), out);
        prev_delta = delta;
    }
}
```

### K.3 Bounded L2-Resident `DictOrRaw` Builder (`u32` Columns)

```rust
const MAX_DICT_ENTRIES: usize = 4096;

pub fn encode_u32_adaptive(vals: &[u32], out: &mut Vec<u8>) {
    if vals.is_empty() { return; }
    let first = vals[0];
    if vals.iter().all(|&v| v == first) {
        out.push(1); // Constant
        out.push(0); // comp=None
        out.extend_from_slice(&first.to_le_bytes());
        return;
    }

    // Open-addressed or small fixed-capacity map capped at MAX_DICT_ENTRIES
    let mut dict: Vec<u32> = Vec::with_capacity(256);
    let mut map = ahash::AHashMap::with_capacity(256); // Or reusable scratch table in BlockBuilder
    let mut indices: Vec<u16> = Vec::with_capacity(vals.len());

    for &v in vals {
        if let Some(&idx) = map.get(&v) {
            indices.push(idx);
        } else {
            if dict.len() >= MAX_DICT_ENTRIES {
                // Cardinality explosion! Early-abort to Raw u32
                out.push(0); // Raw
                out.push(0); // comp=None (apply LZ4/Zstd later if profitable)
                for &x in vals { out.extend_from_slice(&x.to_le_bytes()); }
                return;
            }
            let idx = dict.len() as u16;
            dict.push(v);
            map.insert(v, idx);
            indices.push(idx);
        }
    }

    let bits = (u16::BITS - (dict.len() as u16 - 1).leading_zeros()).max(1) as u8;
    // Emit codec=DictBitpack, dict_len, dict values, and bit-packed indices (via BitPacker8x / bit-writer)
    emit_dict_bitpack(out, &dict, &indices, bits);
}
```
*(In production `BlockBuilder`, reuse pre-allocated `dict` and `indices` scratch buffers across blocks to keep hot-path allocations zero.)*

---

## 5.1 Verify — Correctness, Edge-Case & Performance Verification Plan

1. **Property-Based Tests (`proptest`):**
   - `ts_us`: Feed arbitrary `Vec<u64>` including `[0, u64::MAX, 0, u64::MAX - 1, 500]` (reversals, NTP backward steps, extreme leaps) → assert `decode(encode(xs)) == xs` with zero panics in debug and release builds.
   - `u32`/`u16`/`u8` adaptive encoders: Fuzz/property-test block lengths `N in 1..=65536` across exact boundaries (`K = 1, 2, 16, 17, 256, 257, 4096, 4097, 65536`) ensuring `Constant`, `DictBitpack`, `Rle`, `Bitpack`, and `Raw` fallback all round-trip bit-exactly.
   - `lz4_flex` / `zstd` wrapper: Test incompressible bypass (`comp_tag == 0` when compressed size >= 98% input) and exact truncation/corruption rejection (flip every bit of `header_and_body_crc32` and payload → decoder must return `Err(CorruptBlock)`).
2. **Golden Differential Test:** Decode compressed blocks back into `PacketMeta` rows and compare field-by-field against original parsed output (`tshark -T fields` golden baseline from [`about.md` Section 20](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L790-L796)).
3. **Criterion Benchmark Verification:** Execute Section J's 5-stage ablation on fixed 1M-packet `.pcap` files; enforce CI/script sanity check that all measured `B/pkt` and throughput numbers are collected on release builds (`--release`) with hardware metadata logged.

---

## 5.2 Red-Team — Adversarial & Failure-Mode Critique

1. **Adversarial Threshold Gaming (`K = 4,096` Boundary Attack):**
   - *Failure Mode:* An attacker cycles through exactly `4,096` unique `src_ip`s across 65,536 packets (`dict = 16 KB` + `12-bit indices = 96 KB` = `112 KB`, still `< 256 KB` raw!).Wait—what about `src_port` (`u16`)? `4,096` unique `u16`s = `8 KB` dict + `96 KB` indices = `104 KB` vs `128 KB` raw! Wait: what if `K = 4,096` on `u16` AND `N = 5,000` (time-flushed partial block!)? Then `8 KB + 7.5 KB = 15.5 KB` vs `10 KB` raw — **55% expansion!**
   - *Mitigation:* Gate dictionary acceptance on **both** `dict.len() <= MAX_DICT_ENTRIES` **AND** `dict.len() * size_of::<T>() + ceil(N * bits / 8) < raw_bytes * 90 / 100` (check exact byte budget before writing!). For `N < 512`, skip dictionary/SIMD block-packing overhead if simpler encoding wins.
2. **Single Outlier Packet Blowing Up `wire_len` Bitpack:**
   - *Failure Mode:* One loopback GSO frame (`wire_len = 65,535`) or crafted packet forces `Bitpack` from 11 bits (`90 KB`) to 16 bits (`128 KB`), or even 32 bits (`256 KB`) if `wire_len > 65,535`.
   - *Mitigation:* Cap `Bitpack` at `bits <= 12` (`wire_len <= 4095`); if any value exceeds `4095`, fall back to `StreamVByte` (`svb`)—outliers take 3–4 bytes individually without bloating the other 65,535 rows!
3. **LZ4/Zstd CPU Starvation During Live SYN Flood:**
   - *Failure Mode:* Under a 400k pps SYN flood, `src_ip`/`src_port`/`seq` are high-entropy; running `zstd -3` synchronously in the writer thread stalls the writer below flood pps, overflowing the SPSC ring buffer and dropping packets.
   - *Mitigation:* Default live capture to **S2 + selective `lz4_flex`** (or S2 alone with `zstd` strictly opt-in/background compaction), skip `lz4_flex` on `Raw`-fallback high-entropy columns (`src_ip`/`src_port`/`seq` when dictionary aborted!), or sample-test compression on the first 4 KiB of a column before compressing the full 256 KiB!
4. **Partial-Block Time-Window Latency on Slow Links:**
   - *Failure Mode:* At 200 pps, 1 block of 65,536 packets spans ~327 seconds; querying a 10 ms window decodes timestamps for 65,536 packets.
   - *Mitigation:* Flush blocks on `packet_count == 65,536 OR elapsed >= 2s` AND optionally add a tiny 16-entry min-block skip table (`ts` offset every 4,096 packets = 64 bytes/block) if sub-millisecond cold seeks inside huge blocks are needed later.
5. **Intel i5-13420H Hybrid Core Benchmark Variance:**
   - *Failure Mode:* Benchmarks sporadically run on a 3.4 GHz Gracemont E-core instead of a 4.6 GHz Golden Cove P-core, skewing Criterion median/spread by ~30–40%.
   - *Mitigation:* Document core pinning (`taskset -c 0` on Linux/WSL2) in the benchmark reproduce command alongside unpinned numbers.

---

## 5.3 ADRs — Architecture Decision Records

### ADR-D11-01: Panic-Free `i128` Delta-of-Delta Timestamp Arithmetic + Zigzag-LEB128 Default (with Gorilla Bench Comparison)
- **Context:** [`about.md` Section 12](file:///d:/WebDev%20PROJECTS/NETChronos/about.md#L495-L501) uses `u64` subtraction and 64-bit zigzag for timestamps, which panics/wraps on NTP clock reversals and overflows `i64` on extreme jumps.
- **Decision:** Compute all timestamp deltas and second differences in **`i128`**, encode with `zigzag_i128` → `u128` LEB128 as the v1 baseline, and evaluate **`GorillaDod` (1-bit `dod==0`, widened ms/µs buckets)** in the Section J ablation before finalizing v1.1. Exclude Gorilla XOR (float-only benefit).
- **Consequences:** 100% panic-free and lossless across arbitrary `u64` inputs (verified by `proptest`); byte-aligned LEB128 pays a 1.0 B/pkt floor unless Gorilla's 1-bit `dod==0` wins decisively on real pcaps.

### ADR-D11-02: Block-Local Dictionaries with Early Cardinality Abort & Byte-Budget Guard
- **Context:** Unconditional dictionary encoding on `src_ip`/`src_port` expands data by 50–100% and exhausts L2/writer CPU during spoofed-IP SYN floods; segment-local dictionaries break crash recovery and single-block projection.
- **Decision:** Use **block-local** dictionaries capped at `MAX_DICT_ENTRIES = 4096` (`<= 48 KiB` hash map in L1/L2) using bit-packed indices (`BitPacker8x` / packed bit-stream), with an immediate early abort to `Raw` on entry `4097` **and** a post-check requiring encoded size `< 90%` of raw size.
- **Consequences:** Bounds worst-case flood memory and CPU cleanly; keeps every block independently decodable and crash-recoverable.

### ADR-D11-03: Uniform Adaptive Column Codecs (`Constant` / `DictBitpack` / `Bitpack` / `Rle` / `StreamVByte` / `Raw`)
- **Context:** Unconditional RLE on `proto`/`tcp_flags` expands alternating flows up to 3×; unconditional varint on `wire_len`/`payload_len` wastes 2 bytes on MTU packets; per-flow `seq` delta couples columns and breaks projection pruning; unconditional raw `ack` ignores 0-filled floods and repeated forward ACKs.
- **Decision:** Give every column a 1-byte `codec_tag` supporting `Constant` (0 B/pkt), `DictBitpack`, `Bitpack` (guarded by `StreamVByte` fallback via `svb` for `>12-bit` GSO outliers), `Rle` (only when `avg_run >= 4`), and `Raw`. Keep `seq` and `ack` independent (`Constant`/`DictBitpack`/`Raw` fallback) in v1—do **not** couple `seq` to flow state without an explicit `flow_id` column.
- **Consequences:** Eliminates all pathological expansion cases across mixed, bulk, and flood regimes while keeping every column independently seekable.

### ADR-D11-04: Hardware-Matched SIMD via `bitpacking` (`0.9.3`) & `svb` (`0.3.1`), No AVX-512
- **Context:** Target CPU is Intel Core i5-13420H (AVX2/SSSE3 supported, **AVX-512 absent**).
- **Decision:** Standardize SIMD bit-packing on `bitpacking` (`BitPacker8x` AVX2 / `BitPacker4x` SSE3 with runtime dispatch) and byte-oriented outlier varints on `svb` (`simd-auto`, stable Rust). Use `65,536`-packet blocks (256 KiB per `u32` column, L2-resident) with a **2-second max flush timer** for low-rate live capture.
- **Consequences:** Portable across stable Rust and x86/ARM without nightly toolchains or AVX-512 crashes, while exploiting L2 cache and AVX2 vector lanes.

### ADR-D11-05: Selective `lz4_flex` (`0.14.x`) Default on Live Path, `zstd` (`0.14.x`) Evaluated via Ablation
- **Context:** Full-block Zstd Level 3 (~150–250 MB/s) risks bottlenecking the single writer thread during high-pps floods with incompressible fields, whereas `lz4_flex` decodes at ~2–5 GB/s in pure safe Rust.
- **Decision:** Store per-column `comp_tag` (`None | Lz4 | Zstd`) and enforce an incompressible bypass (`encoded >= 98% raw` → store `None`), skipping general compression automatically on `Raw`-fallback high-entropy columns (`seq` / flood `src_ip`). Default live ingestion to S2 or `S2 + selective lz4_flex`, and promote `zstd` Level 1/3 only if Section J's ablation confirms acceptable `pps` headroom on i5-13420H.
- **Consequences:** Prevents ring-buffer drops on adversarial entropy while leaving disk-density upgrades cleanly measurable and pluggable.
