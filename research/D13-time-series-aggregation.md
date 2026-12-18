# Domain 13 — Time-Series Aggregation, Rollup Pyramids, and Streaming Sketches

> **Priority:** P1 (Build-time architecture reference)  
> **Date:** 2026-12-14  
> **Target Environment:** Intel Core i5-13420H, 16 GB RAM, Rust 1.97.1  
> **Scope:** Multi-resolution rollups (`1 ms` / `10 ms` / `100 ms` / `1 s` / `10 s`), algebraic mergeability, quantile/cardinality/top-K sketches, per-bucket disk & RAM budgets, visualization downsampling (`LTTB` vs `Min-Max`/`M4`), and challenges to `about.md` Sections 13 & 16.

---

## A. Multi-Resolution Rollup Paradigms

NetChronos serves two opposing access patterns: microsecond-level forensic rewind (`GET /api/packets`) and multi-hour interactive timeline scrubbing (`GET /api/buckets`). Scanning raw packet columns at 100k–1M pps over 1 hour (360M–3.6B packets) violates interactive 60 FPS scrubbing budgets (<16 ms render, <50 ms query). Pre-aggregated multi-resolution rollups make zoomed-out query latency $O(\text{pixels})$ rather than $O(\text{packets})$.

### Comparison of Rollup Architectures

| Dimension | **RRDtool Fixed-Ring (1999)** | **Gorilla (Pelkonen et al., VLDB 2015)** | **Prometheus TSDB + Recording Rules** | **NetChronos Rollup Pyramid (Recommended)** |
|---|---|---|---|---|
| **Storage Model** | Pre-allocated fixed-size circular file (RRAs) per metric | In-memory 2-hour chunks; delta-of-delta timestamps + XOR floats | Immutable 2-hour disk blocks + WAL + inverted index | Append-only **sparse columnar aggregate blocks** aligned to segments |
| **Downsampling / Consolidation** | Eagerly consolidates fixed steps (`1s -> 1m -> 1h`) via ring overwrite | **None built-in**; stores raw samples compressed (~1.37 B/sample) | None in local TSDB; done via **recording rules** or external compactor (Thanos/Mimir) | **Single-pass streaming** `1 ms` hot ring $\to$ hierarchical `Monoid` fold (`10 ms`..`10 s`) |
| **Idle / Quiet Time Cost** | **Constant & wasteful**: writes `NaN`/zeros for every slot in fixed ring | Tiny if no samples arrive (no silent heartbeat padding) | Zero if no samples scraped | **Zero disk cost for empty `1 ms` buckets** (sparse presence + delta-of-delta `ts_ms`) |
| **Arbitrary Window Fidelity** | Poor for bursts (`AVERAGE` consolidation destroys spikes) | High if uncompacted; fails query latency on billions of points | Recording rules must be pre-declared; non-additive quantiles break | **Lossless monoids + relative-error `DDSketch`** across all 5 tiers |
| **Retention Behavior** | Hard fixed ring per RRA | Fixed in-memory TTL (26 h in Facebook deployment) | Time/size block deletion | Coupled to segment rotation; `1 ms` tied to raw TTL, coarser tiers retained longer |

### Why RRDtool and Gorilla Alone Fail NetChronos
1. **RRDtool's dense ring trap:** A dense fixed ring at `1 ms` resolution requires $86,400,000\text{ slots/day}$. Pre-allocating `128 B/slot` burns **11.06 GB/day** even when the NIC is completely idle. Moreover, RRDtool's classic `AVERAGE` consolidation destroys sub-second microbursts.
2. **Gorilla's raw-only trap:** Gorilla compression (`delta-of-delta` timestamps + XOR floats) is ideal for NetChronos's *raw packet timestamp column* (`about.md` §12), not for timeline scrubbing over $10^8$–$10^9$ packets. Reading 1 hour of raw compressed packets just to draw 1,200 pixels hits memory-bandwidth limits.
3. **Prometheus recording-rule trap:** Evaluating separate PromQL queries periodically creates timing skew across rules and cannot fold arbitrary `p99` RTT scalars cleanly across tiers.

**Architectural Takeaway:** Keep raw packet columns Gorilla-inspired (`delta-of-delta` zigzag varint), and build a **sparse, epoch-aligned, monoid-foldable rollup pyramid** directly inside the writer thread.

---

## B. Time Alignment, Out-of-Order Watermarks & NTP Clock Jumps

### 1. Epoch-Aligned Bucket Boundaries
Every bucket width $W \in \{1, 10, 100, 1000, 10000\}\text{ ms}$ MUST be strictly epoch-aligned via integer floor division:
$$\text{bucket\_start\_ms}(t_{\text{us}}, W_{\text{ms}}) = \left\lfloor \frac{\lfloor t_{\text{us}} / 1000 \rfloor}{W_{\text{ms}}} \right\rfloor \times W_{\text{ms}}$$

Because $1 \mid 10 \mid 100 \mid 1000 \mid 10000$, every coarse bucket of width $W_{k+1}$ partitions **exact integer multiples** of $W_k$ (`10` children per parent). No fractional bucket splitting ever occurs during rollups (`1 ms` $\to$ `10 ms` $\to$ `100 ms` $\to$ `1 s` $\to$ `10 s`), guaranteeing that:
$$\bigoplus_{j=0}^{9} B_{W_k}(T + j \cdot W_k) = B_{W_{k+1}}(T)$$

### 2. Late & Out-of-Order Packets Across Buckets
Out-of-order timestamps occur routinely during:
- Multi-NIC / merged `.pcap` replay,
- Linux kernel RPS/RFS multi-queue packet delivery before `libpcap` polling,
- Virtual machine/WSL2 timer jitter between ring buffers.

**Anti-pattern:** Keeping only a single `current_1ms_bucket` and flushing to disk the instant `pkt_bucket != current_bucket`. A single packet delayed by 2 ms splits `bucket(T)` into multiple fragmented records, breaking monotonic timestamp invariants and binary search on the bucket index.

**Recommended Watermark Window Design:**
- Maintain an in-memory **active sliding ring of `W_grace = 2048` 1 ms buckets** (covers `2.048 s` of reordering grace; at 64 B/slot = **128 KiB**, resident in L2 cache).
- Track `max_ts_ms_seen` as the advancing **watermark**.
- A `1 ms` bucket at `ts_ms` is **sealed and emitted** to the columnar aggregate block builder only once `max_ts_ms_seen - ts_ms >= 1000` (a `1 s` grace window).
- **Late packets past the 1 s seal (`ts_ms <= sealed_watermark_ms`):**
  1. **Live capture:** Never silently corrupt sealed immutable blocks. Increment `late_out_of_order_packets` counter and either emit a tagged **late-delta bucket** into a sidecar stream (merged at query time via monoid commutativity) or clamp `agg_ts_ms = sealed_watermark_ms + 1` for timeline continuity while logging the raw timestamp in the packet column.
  2. **Offline `.pcap` replay:** If input pcaps can be arbitrarily unsorted across minutes, run a bounded external/windowed sort or emit monoidal delta blocks and compact on segment seal.

### 3. NTP Clock Jumps (`CLOCK_REALTIME` vs Monotonic Clocks)
By default, `libpcap` (`PCAP_TSTAMP_HOST`) stamps packets using host wall-clock time (`CLOCK_REALTIME`). NTP daemons (`chronyd`, `ntpd`, `systemd-timesyncd`) handle drift in two ways:
- **Slewing (`adjtimex`):** Smoothly adjusts tick frequency; timestamps stay monotonic.
- **Stepping:** Abruptly jumps `CLOCK_REALTIME` forward or **backward** (e.g., on boot sync, VM resume, or large drift correction).

#### Concrete Failure Modes of Unchecked NTP Backward Steps
1. **Unsigned `u64` Underflow in RTT Calculation (`about.md` §11):**
   If `SYN` arrives at `1700000005_000_000 us` and NTP steps `CLOCK_REALTIME` back 2 seconds before `SYN-ACK` arrives at `1700000003_012_000 us`, unsigned subtraction `syn_ack_ts - syn_ts` wraps to `u64::MAX - 1_987_999` ($\approx 1.84 \times 10^{19}\ \mu\text{s}$), poisoning `rtt_max`, `rtt_sum`, and quantile sketches permanently!
2. **Delta-of-Delta / Sealed Index Corruption (`about.md` §12):**
   If packet timestamps go backward by 5 seconds after `1 ms` buckets were sealed up to $T$, naive `t_i - t_{i-1}` in unsigned math overflows, and new buckets have `ts_ms < last_sealed_ts_ms`, breaking $O(\log B)$ binary search on block footers.

#### Mitigations for NetChronos
- **Capture-side Monotonic Pairing:** In the capture thread, pair every `pcap` wall-clock `ts_us` with a monotonic clock sample (`Instant::now()` or `CLOCK_MONOTONIC` on slot arrival if live; pcap delta check on replay). Compute **all RTTs** (`SYN -> SYN-ACK`, data $\to$ ACK) using **monotonic elapsed microseconds**, never raw `CLOCK_REALTIME` subtraction! (Fallback for `.pcap` replay: use `checked_sub` and discard negative RTT deltas while incrementing `clock_backward_jump_events`.)
- **Signed `i64` in Delta-of-Delta:** `about.md` §12 specifies zigzag varint for `d1` and `dod_i`; implement differences explicitly using `wrapping_sub` cast to `i64` (`(t_i as i64).wrapping_sub(t_{i-1} as i64)` or `i128` intermediate) so small backward jitter never wraps to $+2^{64}$.
- **Step Detection & Epoch Guard:** If live `pkt_ts_us + 50_000 < last_pkt_ts_us` (>50 ms backward jump), log a `ClockStepDetected` system incident marker, clamp `agg_ts_ms` to `sealed_watermark_ms + 1` until `CLOCK_REALTIME` catches up (or rotate segment so each segment maintains monotonic `[ts_min, ts_max]`). Note: `PCAP_TSTAMP_ADAPTER_UNSYNCED` gives NIC hardware monotonicity immune to host NTP steps, but lacks UTC alignment and hardware support on laptops/WSL2.

---

## C. Algebraic Merge-Ability (`Monoid` Theory vs Non-Mergeable Aggregates)

A streaming aggregate is safely foldable across `1 ms -> 10 ms -> 100 ms -> 1 s -> 10 s` (and across out-of-order late deltas or parallel shards) **if and only if** its state $S$ forms a **Commutative Monoid** $(S, \oplus, e)$:
- **Closure:** $a, b \in S \implies a \oplus b \in S$
- **Associativity:** $(a \oplus b) \oplus c = a \oplus (b \oplus c)$ (tree/pyramid folding equals linear scan)
- **Identity:** $a \oplus e = e \oplus a = a$ (empty buckets contribute zero)
- **Commutativity:** $a \oplus b = b \oplus a$ (order-independent under late arrivals)

| Metric / Field | Raw Scalar Form | Algebraic Status | Exact Mergeable Representation |
|---|---|---|---|
| **Packet / Flag / Byte Counts** | `u64` / `u32` | **Commutative Monoid** $(+, 0)$ | `a + b` |
| **Min / Max (`rtt_min`, `rtt_max`)** | `u32` | **Commutative Monoid** $(\min, +\infty)$, $(\max, 0)$ | `a.min(b)` / `a.max(b)` (use sentinel `u32::MAX` for empty min) |
| **Mean RTT** | `mean: f64` alone | **NOT Mergeable** (unweighted average of bucket means fails Simpson's paradox!) | **`(sum_us: u64, count: u32)`** $\to$ merge adds both; UI computes `sum / count` |
| **RTT Variance / Stddev** | `stddev: f64` alone | **NOT Mergeable** | **Chan's Parallel Variance Monoid** `(n, mean, M2)` (Chan, Golub, LeVeque 1979): merges via $\delta = \mu_B - \mu_A$, $M_{2,AB} = M_{2,A} + M_{2,B} + \delta^2 \frac{n_A n_B}{n_A + n_B}$ |
| **Median / `p99` RTT** | `p50: u32`, `p99: u32` | **NOT Mergeable** (neither `avg(p99)` nor `max(p99)` bounds global `p99`!) | **`DDSketch` or `HdrHistogram`** (fixed/aligned log-bucket counts $\to$ additive monoid) |
| **Distinct Source IPs** | `distinct_src: u32` | **NOT Mergeable** (summing counts across 1 ms buckets multi-counts persistent flows!) | **Exact IP `HashSet` or `HyperLogLog++` register array** ($\max$ per register is an idempotent commutative monoid!) |
| **Top-K Talkers** | `Vec<(Ip, u64)>` of size $K$ | **NOT Mergeable** (local rank $K+1$ can be global rank #1!) | Bounded-error **`Space-Saving` / `Misra-Gries`** (Agarwal et al. 2012/2013) or `Count-Min` + heap at `>= 1 s` |

---

## D. Quantile Sketches: `HdrHistogram` vs `t-digest` vs `DDSketch`

NetChronos must compute `p50`, `p95`, `p99`, and `p99.9` RTT across arbitrary user-selected windows `[from, to]`. Network latencies span 5+ orders of magnitude ($10\ \mu\text{s}$ LAN to $5\text{ s}$ WAN congestion/retransmit timeouts).

### Head-to-Head Comparison

| Criterion | **`HdrHistogram`** (Gil Tene) | **`t-digest`** (Dunning & Ertl) | **`DDSketch`** (Masson, Rim, Lee — PVLDB 2019) |
|---|---|---|---|
| **Verified Rust Crates** | `hdrhistogram = "7.6.0"` | `tdigest = "1.0.1"` | `sketches-ddsketch = "0.4.2"`, `ddsketchy`, `libdd-ddsketch`, `datasketches`, `sketch_oxide = "0.1.6"` |
| **Error Guarantee** | **Deterministic relative precision** $10^{-\text{sigfig}}$ on integer ticks within `[low, high]` | **Heuristic only** — NO worst-case theoretical bound (Cormode et al.) | **Proven worst-case relative error** $(1-\alpha)q \le \hat{q} \le (1+\alpha)q$ for all $q \in (0, 1)$ |
| **Mergeability** | **Exact Monoid** (`add()` sums aligned buckets; commutative & associative) | **Non-associative** (centroid merge order changes output; violates monoid invariance) | **Exact Monoid** (`merge()` sums aligned log-bins; commutative & associative) |
| **Adversarial / Tail Behavior** | Immune to ordering; breaks only if sample $> \text{high}$ (saturates or requires auto-resize) | **Fails under adversarial ordering** (Cormode et al.: sorted/skewed inputs cause unbounded extreme-tail error) | **Immune to ordering**; handles unbounded ranges via `CollapsingLowestDenseStore` |
| **RAM Footprint (Active Bucket)** | **Fixed & heavy**: `new_with_bounds(1, 60_000_000, 2)` = `2,560` slots (`20 KiB` w/ `u64`, `10 KiB` w/ `u32`); `sigfig=3` = `17,408` slots (`136 KiB` w/ `u64`, `68 KiB` w/ `u32`) | Moderate (~2–8 KiB for $\delta=100$) | **Compact & proportional to spread**: `[1 us, 60 s]` at $\alpha=0.01$ ($\gamma = \frac{1.01}{0.99} \approx 1.0202$) spans only **897 bins** ($\mathbf{3.5\text{ KiB}}$ max dense `u32`, or **<100 B** sparse!) |
| **Serialized Size (Empty / Sparse)** | V2 empty = **48 B**; typical sparse $\approx 80\text{–}300\text{ B}$ (V2 ZigZag + zero-RLE + deflate) | $\sim 500\text{–}2,000\text{ B}$ | **0 B** when empty (`rtt_count == 0`); **3–4 B per active bin** ($\sim 10\text{–}150\text{ B}$ sparse!) |
| **Insert Speed** | ~3–5 ns (`leading_zeros` + array increment, zero alloc) | ~50–150 ns (centroid insertion + periodic compress sort) | ~10–20 ns (`ln(x) / ln(gamma)` or integer log table + bin increment) |

### Why `t-digest` Is Rejected
In *"Theory meets Practice: A Worst Case Comparison of Relative Error Quantile Algorithms"* (Cormode, Mishra, Ross, Veselý), the authors prove that `t-digest` relies on greedy clustering of centroid means with heuristic scaling ($k(q,\delta)$) and lacks worst-case error guarantees. Under adversarial or bursty ordered streams (e.g., alternating low LAN ACKs and high WAN timeouts sorted by flow sweep or replay), centroid boundaries drift and produce **arbitrarily large relative errors at `p99.9`**. Furthermore, `t-digest` merging is **order-dependent**, meaning merging `10 ms` $\to$ `1 s` can diverge from scanning `1 ms` buckets directly, breaking `about.md` §20's aggregate equivalence property tests!

### Why `DDSketch` Wins Over `HdrHistogram` for Persistent Multi-Tier Buckets (With a Fast-Path Caveat)
- **`DDSketch` (`alpha = 0.01`, $\pm 1\%$ relative error)** needs at most $\lceil \ln(6 \times 10^7)/\ln(1.01/0.99) \rceil + 1 = \mathbf{897\text{ bins}}$ across the entire `1 us`–`60 s` RTT range—**2.85x fewer bins than `HdrHistogram(sigfig=2)`** (`2,560` slots) and **19.4x fewer bins than `HdrHistogram(sigfig=3)`** (`17,408` slots).
- Even better: because `HdrHistogram` uses fixed binary/V2 framing (48 B even when empty), `DDSketch` stored as sparse varint `(delta_bin_id, count)` pairs costs **0 bytes** when `rtt_count == 0` and ~**12–40 bytes** when 3–10 RTT samples occur in a bucket!
- **Hot-path performance optimization:** In `DDSketch`, computing `f64::ln()` on every RTT sample (~5–10 ns) can be replaced or avoided by using `HdrHistogram` **or** a precomputed integer log-bucket lookup / `fastapprox` / `sketches-ddsketch` with `CollapsingLowestDenseStore(max_bins=1024)` in the active `1 s`/`10 s` ring while storing **sparse bin-count pairs** on disk! Note: `hdrhistogram = "7.6.0"` (`Histogram<u32>` with `new_with_bounds(1, 60_000_000, 2)`) is an excellent alternative if the team prefers zero-floating-point integer bit-ops (`leading_zeros`) in the active hot ring, **provided** empty buckets are omitted (`0 B`) and V2-sparse serialization is only written when `rtt_count > 0`.

---

## E. Distinct-Count Sketches: `HyperLogLog++` & The `1 ms` Overhead Trap

### 1. Mathematical Mechanics
- **HyperLogLog (Flajolet et al., 2007):** Hashes elements uniformly into $m = 2^p$ substreams (registers storing $\rho = \text{leading\_zeros}(w) + 1$). Harmonic mean yields standard error:
  $$\sigma \approx \frac{1.04}{\sqrt{m}}$$
  - $p = 10$ ($m = 1,024$): $\sigma = 3.25\%$, dense 6-bit = **768 B** (`1,024 B` unpacked `u8`)
  - $p = 12$ ($m = 4,096$): $\sigma = 1.625\%$, dense 6-bit = **3,072 B** (`4,096 B` unpacked `u8`)
  - $p = 14$ ($m = 16,384$): $\sigma = 0.8125\%$, dense 6-bit = **12,288 B** (`16,384 B` unpacked `u8`)
- **HyperLogLog++ (Heule, Nunkesser, Hall, EDBT 2013):**
  1. **64-bit hash** eliminates 32-bit hash saturation above $\sim 10^9$.
  2. **Small-Cardinality Linear Counting:** For small cardinalities where many registers are zero ($V > 0$), raw HLL has severe upward bias. HLL++ switches to Linear Counting $\hat{n} = m \ln(m / V)$ below precision-specific empirical thresholds $\kappa_m$ (from Heule et al. Appendix: **$900$ for $p=10$, $3,100$ for $p=12$, $11,500$ for $p=14$**) and applies empirical bias correction above $\kappa_m$.
  3. **Sparse Representation:** Encodes only non-zero registers as 32-bit packed `(index_p', rho)` integers using extended precision $p' = 25$, transitioning to dense array only once sparse bytes exceed the dense threshold.
- **Verified Rust Crates:** `hyperloglockless = "0.5.0"` (lock-free, `no_std`, HLL++ bias correction), `hyperloglogplus = "0.4.1"`, `sketch_oxide = "0.1.6"` (also ships UltraLogLog), `streaming_algorithms = "0.3.3"`.

### 2. Why Sparse HLL++ Inside `1 ms` Buckets Is an Anti-Pattern
Let's test `about.md` §13's suggestion (`distinct_src (approx, optional HyperLogLog)` per bucket) against arithmetic:
- An IPv4 address (`src_ip: u32`) is **4 bytes** (`32 bits`).
- An HLL++ sparse entry (`p'=25` packed `(index, rho)`) is **also 4 bytes** (`u32`) — plus Vec/header framing and hash collision/estimation error!
- In normal traffic, a `1 ms` bucket sees $1\text{–}20$ distinct source IPs. Storing 10 sparse HLL++ integers costs **40 bytes** (plus framing), yet delivers an *approximate* count and discards IP identity! Storing the exact deduplicated `u32` IPs costs the **same 40 bytes** and is 100% exact!
- Meanwhile, during a distributed SYN flood (10,000 spoofed IPs/ms), dense HLL ($p=12$, 3 KiB) per `1 ms` bucket costs $3\text{ KiB} \times 1000/\text{s} = 3\text{ MB/s} = \mathbf{259\text{ GB/day}}$!

**NetChronos Solution — Adaptive Exact-to-HLL++ Hybrid (`>= 100 ms` Tiers Only):**
1. **Omit `distinct_src` from `1 ms` and `10 ms` on-disk buckets entirely.** (If an active `1 ms` incident detector needs SYN-flood cardinality over a sliding 1 s window, compute it directly in the writer thread's rolling 1 s window or Flow Table—zero per-1ms disk cost!)
2. For **`100 ms`, `1 s`, and `10 s`** buckets, use a **2-state `DistinctIpSet` monoid**:
   - **`Exact(SmallVec<[u32; 16]>)`** (sorted deduplicated `u32` IPv4s): for $k \le 64$ distinct IPs ($\le 256\text{ B}$), it is **100% exact**, smaller than sparse HLL++ overhead, and exposes exact IP lists!
   - **`HllDense(Box<[u8; 4096]>)`** (6-bit packed = `3,072 B` on disk, $p=12$, $\sigma = 1.625\%$): promotes automatically when cardinality exceeds `64` IPs (e.g., port scan / spoofed SYN flood).
   - **Merge rule (`Monoid`):**
     - `Exact + Exact`: sorted union; if `len > 64`, promote to `HllDense` by hashing each `u32` with `ahash`/`xxhash64`.
     - `Exact + HllDense`: insert exact IPs into `HllDense`.
     - `HllDense + HllDense`: SIMD elementwise `max` across 4,096 registers!

---

## F. Top-K / Heavy Hitters: `Count-Min` vs `Space-Saving` vs Flow Summaries

### 1. Algorithm Comparison

| Sketch | Mechanism | Space Complexity | Mergeable? | Key Retrieval? | Verified Rust Crates |
|---|---|---|---|---|---|
| **Count-Min Sketch** (Cormode & Muthukrishnan 2005) | $d \times w$ counter matrix ($w=\lceil e/\varepsilon \rceil$, $d=\lceil \ln(1/\delta)\rceil$) | $O(\frac{1}{\varepsilon} \ln \frac{1}{\delta})$ | **Yes (exact matrix `+`)** | **No** — does not store keys; must maintain separate min-heap or candidate list | `streaming_algorithms = "0.3.3"`, `sketch_oxide = "0.1.6"` |
| **Misra-Gries / Space-Saving** (Metwally et al. 2005; Berinde et al. 2010) | $k = \lceil 1/\varepsilon \rceil$ `(key, count, error)` slots; replaces min slot on miss | $O(k)$ | **Yes with bounded error** (Agarwal et al. 2012/2013 *"Mergeable Summaries"*) | **Yes** — keys stored inline | `sketch_oxide = "0.1.6"` |
| **HeavyKeeper** | $d \times w$ buckets with exponential decay + min-heap of size $K$ | $O(w \cdot d + K)$ | Partial (`.merge()` supported in crate, heuristic bounds) | **Yes** | `heavykeeper = "0.7.3"` |

### 2. Mathematical Proof: Why Exact Top-K Merging Across `1 ms -> 1 s` Fails
Suppose we retain an exact Top-$K$ list ($K=5$) per `1 ms` bucket and attempt to reconstruct `1 s` Top-$K$ ($1,000$ buckets) by summing only the retained lists:
- Let flow $E$ (the **true global elephant**) transmit **2 packets/ms** consistently across all $1,000$ milliseconds $\implies$ total $N_E = \mathbf{2,000\text{ packets}}$.
- In each `1 ms` bucket $t \in \{0..999\}$, let 5 transient bursts $B_{t,1}..B_{t,5}$ each send **3 packets** during millisecond $t$ only, and 0 packets otherwise $\implies$ each $B_{t,j}$ has global total $N_{B_{t,j}} = \mathbf{3\text{ packets}}$.
- In every single `1 ms` bucket, the local Top-5 are $\{B_{t,1}..B_{t,5}\}$ (`count = 3 > 2`), so **$E$ is pruned from every single `1 ms` Top-5 summary**!
- Merging the 1,000 local Top-5 summaries into the `1 s` bucket yields 5,000 transient keys of count 3 and **completely misses $E$ (count 2,000, 11.8% of total traffic — 667x larger than every reported "Top" IP!)**.

Even using Agarwal et al.'s formally mergeable **Space-Saving** ($k = 100$ slots $\times 16\text{ B} = 1.6\text{ KB}$) in every `1 ms` bucket explodes storage to **$1.6\text{ KB} \times 86.4\text{M} = 138.2\text{ GB/day}$**!

### 3. NetChronos Top-Talker Architecture
1. **Do NOT store Top-K or Count-Min sketches in `1 ms`, `10 ms`, or `100 ms` buckets.**
2. **At `1 s` and `10 s` tiers (86,400 and 8,640 buckets/day):** Optionally maintain a `Space-Saving` summary (`k = 64` `(ip_or_flow: u32, bytes: u64, error: u64)` entries; merged via Agarwal-Cormode-Huang-Phillips-Wei-Yi `Mergeable Summaries`: sum overlapping counts, take top-$k$ by upper bound, subtract $k+1$-th count as error floor!). Note: `64` entries in a `1 s` bucket captures any talker exceeding $\frac{1}{65} \approx 1.54\%$ of traffic with deterministic error bound $\le \Delta_{\text{error}}$, at $\le 1\text{ KB}$ compressed!
3. **Hybrid `GET /api/flows?from&to&top` execution:**
   - **Zoomed-in window ($\Delta t \le 10\text{ s}$ or $\le 4$ blocks):** Scan the columnar segment blocks `(src_ip, dst_ip, wire_len)` directly (exact Top-K in <5 ms; zero sketch disk cost!).
   - **Zoomed-out window ($\Delta t > 10\text{ s}$):** Fold the `1 s` / `10 s` `Space-Saving` summaries across `[from, to]` and return estimates with explicit `± error_bound` metadata to the UI!

---

## G. Tiered Per-Bucket Schema (`1 ms` / `10 ms` / `100 ms` / `1 s` / `10 s`)

Rather than a single bloated struct replicated across all 5 resolutions, NetChronos separates the **in-memory hot `1 ms` accumulator** from the **sparse columnar on-disk tier layout**.

### 1. In-Memory Active `1 ms` Ring Slot (Cache-Line Sized: 64 Bytes + Sidecar)
```rust
#[repr(C, align(64))]
pub struct HotBucket1Ms {
    pub ts_ms: u64,          // 8 B: epoch-aligned ms (0 = empty/uninitialized)
    pub bytes: u64,          // 8 B: total wire bytes
    pub rtt_sum_us: u64,     // 8 B: sum of valid RTT samples (for exact mean)
    pub packets: u32,        // 4 B
    pub syn: u32,            // 4 B
    pub syn_ack: u32,        // 4 B
    pub rst: u32,            // 4 B
    pub fin: u32,            // 4 B
    pub retransmits: u32,    // 4 B
    pub dns_errors: u32,     // 4 B
    pub drops: u32,          // 4 B: ring + kernel delta attributed to this ms
    pub rtt_min_us: u32,     // 4 B: u32::MAX if rtt_count == 0
    pub rtt_max_us: u32,     // 4 B: 0 if rtt_count == 0
    pub rtt_count: u32,      // 4 B
} // Total = 72 B (pad to 128 B or split rare u16 flags to fit 64 B!)
```
*Size optimization to fit strictly in 1 cache line (64 B):* Since `syn`, `syn_ack`, `rst`, `fin`, `retransmits`, `dns_errors`, `drops` within a single **1 ms** cannot exceed $2^{20}$ even at 10 Gbps (max ~14.8k packets/ms), storing `u32` for `packets` and `u16` (saturating) for `syn..drops` plus `u32` RTT fields shrinks `HotBucket1Ms` to **exact 64 bytes**!
- 2,048-slot ring = $2048 \times 64\text{ B} = \mathbf{128\text{ KiB}}$ in RAM.
- Individual RTT samples observed in active `1 ms` slots are pushed to a small shared ring `(ts_ms, rtt_us)` only when `rtt_count > 0`, folded directly into the `10 ms` / `100 ms` / `1 s` / `10 s` `DDSketch` accumulators as buckets seal!

### 2. Tiered On-Disk Feature Matrix & Columnar Encoding

| Column / Sketch | `1 ms` | `10 ms` | `100 ms` | `1 s` | `10 s` | Disk Encoding (in blocks of 4,096 non-empty buckets) |
|---|---|---|---|---|---|---|
| `bucket_ts_ms` | Yes | Yes | Yes | Yes | Yes | Delta-of-delta + ZigZag + LEB128 varint (skip empty gaps!) |
| `packets`, `bytes` | Yes | Yes | Yes | Yes | Yes | Varint (`u32` / `u64`) |
| `syn, syn_ack, rst, fin, retx, dns_err, drops` | Yes | Yes | Yes | Yes | Yes | `u8` non-zero presence bitmask + varints for non-zero fields only |
| `rtt_min_us`, `rtt_max_us`, `rtt_sum_us`, `rtt_count` | Yes | Yes | Yes | Yes | Yes | Omitted when `rtt_count == 0` (`1 B` flag/count = `0`) |
| `rtt_sketch` (`DDSketch`, $\alpha = 0.01$, `[1us, 60s]`) | **No** (scalar min/max/sum/count only; raw samples in segments if zoomed to 1 ms) | Sparse `(bin: i16, cnt: u32)` varints (omitted if `rtt_count == 0`) | Sparse / collapsed DDSketch bins | Sparse / dense DDSketch bins | Dense / sparse DDSketch bins ($\alpha=0.005$ optional) | `[bin_count: varint]` + delta-encoded `bin_id` + varint `count` |
| `distinct_src` (`Exact<=64` $\to$ `HLL++ p=12`) | **No** | **No** | Yes (exact $\le 64$ or HLL) | Yes | Yes | Tag byte (`0=empty`, `1=exact u32s`, `2=HLL++ 6-bit packed 3 KiB`) |
| `top_talkers` (`Space-Saving k=64` by bytes) | **No** | **No** | **No** | Yes | Yes | `[k: u8]` + `(ip: u32, bytes: varint, err: varint)` |

*Why omit `DDSketch` at `1 ms`?* Because `1 ms` is the finest zoom tier (~1–20 packets/ms, typically 0–2 RTT samples/ms). Storing raw `rtt_min/max/sum/count` takes 1 B when empty and ~12 B when populated, while `10 ms` and coarser tiers hold full mergeable `DDSketch` distributions! And if the user zooms into a `<1 s` range, `GET /api/packets` already reads raw packet/flow RTTs directly.

---

## H. 24-Hour Disk, RAM & CPU Budget Analysis

### 1. The `1 ms` Dense Storage Trap (`86,400,000` Buckets/Day)
Exact bucket counts over 24 hours (`86,400` seconds):
- `1 ms`: $86,400 \times 1,000 = \mathbf{86,400,000\text{ buckets/day}}$ ($3,600,000/\text{hr}$)
- `10 ms`: $\mathbf{8,640,000\text{ buckets/day}}$ ($360,000/\text{hr}$)
- `100 ms`: $\mathbf{864,000\text{ buckets/day}}$ ($36,000/\text{hr}$)
- `1 s`: $\mathbf{86,400\text{ buckets/day}}$ ($3,600/\text{hr}$)
- `10 s`: $\mathbf{8,640\text{ buckets/day}}$ ($360/\text{hr}$)

| Design Variant (24 Hours) | Bytes / `1 ms` Bucket | `1 ms` Total / Day (100% Active / Idle) | All 5 Tiers Combined / Day | Verdict |
|---|---|---|---|---|
| **Naive Dense Fixed Struct (from prompt warning)** | `128 B` fixed | **11.06 GB/day** (even at 0 traffic!) | **~12.2 GB/day** | **Unacceptable** — wastes SSD TBW & fills disk on quiet links |
| **Naive Dense + `HdrHistogram(20 KB)` + `HLL(3 KB)`** | `23,168 B` | **2.00 TB/day** | **~2.22 TB/day** | **Catastrophic** |
| **NetChronos Sparse Columnar Pyramid (10% active duty, realistic host)** | `~10 B` active (0 B idle) | **86.4 MB/day** (`3.6 MB/hr`) | **~165 MB/day** | **Ideal** |
| **NetChronos Sparse Columnar Pyramid (100% continuous flood)** | `~14 B` active avg | **1.21 GB/day** (`50.4 MB/hr`) | **~1.55 GB/day** | **Bounded & fast** |

### 2. Detailed 24-Hour Disk Breakdown (Realistic 100% Active vs 10% Bursty Load)

| Tier | Buckets/Day (100% Active) | Avg Encoded Bytes/Bucket | 24h Disk @ 100% Active | 24h Disk @ 10% Active |
|---|---|---|---|---|
| **`1 ms`** (sparse columnar) | `86,400,000` | `10–14 B` (`ts` dod 1–2 B, `pkts+bytes` 3–4 B, `mask+flags` 1–3 B, `rtt scalar` 1–5 B) | **0.86 – 1.21 GB** | **86 – 121 MB** |
| **`10 ms`** (+ sparse DDSketch) | `8,640,000` | `20–35 B` | **173 – 302 MB** | **17 – 30 MB** |
| **`100 ms`** (+ DDSketch + Exact/HLL) | `864,000` | `80–200 B` (typ. 5–20 exact IPs + 8–20 RTT bins) | **69 – 173 MB** | **10 – 25 MB** |
| **`1 s`** (+ DDSketch + HLL + SpaceSaving-64) | `86,400` | `600–1,500 B` | **52 – 130 MB** | **15 – 40 MB** |
| **`10 s`** (+ rich DDSketch + HLL + SS-64) | `8,640` | `1,500–3,000 B` | **13 – 26 MB** | **5 – 12 MB** |
| **Total Pyramid (24h)** | — | — | **1.17 – 1.84 GB/day** | **133 – 228 MB/day** |

*Retention Policy Note:* Even at 100% continuous packet arrival, `1 ms` accounts for ~65–74% of rollup disk space. Coupling **`1 ms` rollup TTL directly to raw segment retention** (while retaining `100 ms` / `1 s` / `10 s` for 7–30 days at ~130–330 MB/day max) keeps total telemetry compact on a 16 GB RAM laptop SSD.

### 3. RAM & CPU Budget on Intel Core i5-13420H (16 GB RAM)
- **Active Writer Rollup RAM:**
  - `1 ms` ring (`2,048` slots $\times$ `64 B`): **128 KiB**
  - `10 ms` ring (`256` slots $\times$ `~256 B` w/ DDSketch): **64 KiB**
  - `100 ms` (`32` slots), `1 s` (`4` slots), `10 s` (`2` slots) active accumulators w/ `DDSketch` (`3.6 KiB`) + `HLL++` (`3 KiB`) + `Space-Saving` (`1.5 KiB`): **~100 KiB**
  - Columnar aggregate block staging buffer (4,096 buckets): **<256 KiB**
  - **Total Writer Rollup RAM: <1 MiB** (fits inside L2/L3 cache alongside the Flow Table!).
- **Writer CPU Overhead:** Updating `HotBucket1Ms` is ~4–8 ns/packet (2–4 instructions + L1/L2 cache hit). Sealing & folding one `1 ms` bucket into `10 ms` happens at most `1,000/sec` (~100 ns per fold $\Rightarrow <0.01\%$ of 1 core!).

---

## I. Visualization Downsampling: `LTTB` vs `Min-Max` / `M4`

When the Canvas2D browser timeline (`about.md` §16) renders a 1-hour window on a `1,200 px` wide viewport, even querying the `1 s` tier yields `3,600` buckets (`3x` pixels); querying `100 ms` yields `36,000` points (`30x` pixels). If the server or client further downsamples to screen width $W_{\text{px}}$:

### 1. Exact Mathematical Proof: Why `LTTB` Drops Single-Bucket Spikes
**Largest-Triangle-Three-Buckets (Steinarsson, 2013)** partitions $N$ points into $M$ buckets and emits **strictly 1 point** $P_i \in B_i$ per bucket that maximizes the triangle area formed by:
- $A = (x_A, y_A)$: the **selected** point from previous bucket $B_{i-1}$,
- $P = (x, y) \in B_i$: candidate point in current bucket,
- $C = (\bar{x}_{i+1}, \bar{y}_{i+1})$: the **arithmetic mean** of all points in next bucket $B_{i+1}$.

Using the shoelace determinant, let $L_{AC}(x) = y_A + \frac{y_C - y_A}{x_C - x_A}(x - x_A)$ be the linear chord connecting $A$ to $C$. Because the horizontal span $(x_C - x_A) > 0$ is constant across all candidates $P \in B_i$:
$$\text{Area}(A, P, C) = \frac{1}{2} (x_C - x_A) \cdot \left| y_P - L_{AC}(x_P) \right|$$

Thus **LTTB ranks points solely by vertical distance $|y_P - L_{AC}(x_P)|$ from chord $AC$**, NOT by $|y_P|$! This causes **three deterministic spike-dropping failures** on network burst telemetry:

#### Failure Proof 1: Prior-Spike / Ramp Collinearity Shadowing (100% Peak Loss)
Suppose a dual-burst RST storm occurs:
- Bucket $B_{i-1}$ emitted a peak $A = (1, 1000)$ (`1000 RSTs/ms`).
- Bucket $B_{i+1}$ has returned to normal quiet baseline with mean $C = (9, 0)$.
- Bucket $B_i$ spans $x \in [3, 6]$ and contains a quiet baseline bucket $P_{\text{quiet}} = (3, 0)$ AND a massive **1 ms RST spike** $P_{\text{spike}} = (3.5, 700)$!
- Chord height across $B_i$: $L_{AC}(x) = 1000 - 125(x - 1)$.
  - At $P_{\text{quiet}}(3, 0)$: $L_{AC}(3) = 750 \implies |0 - 750| = 750 \implies \text{Area} = \frac{1}{2}(8)(750) = \mathbf{3000}$.
  - At $P_{\text{spike}}(3.5, 700)$: $L_{AC}(3.5) = 687.5 \implies |700 - 687.5| = 12.5 \implies \text{Area} = \frac{1}{2}(8)(12.5) = \mathbf{50}$.
- **Result:** LTTB selects $P_{\text{quiet}} = (3, 0)$ and **completely erases the 700-RST spike** because the preceding spike pulled chord $AC$ right through it! The exact same failure occurs on any rising step where traffic jumps from $0$ ($A$) to sustained $1000$ ($C$) across a $500$-unit spike at the bucket midpoint ($|500 - 500| = 0$!).

#### Failure Proof 2: One-Point-Per-Bucket Pigeonhole Collision
When $B_i$ contains both a deep drop ($y_{\min} = 0$, e.g., micro-outage) and a spike ($y_{\max} = 500$) while baseline is $A = (x_A, 400)$ and $C = (x_C, 400)$:
- $|y_{\min} - L_{AC}| = |0 - 400| = 400$, whereas $|y_{\max} - L_{AC}| = |500 - 400| = 100$.
- Because LTTB can emit **only 1 point per bucket**, it outputs $y = 0$ and **drops the 500-unit peak**.

#### Failure Proof 3: Next-Bucket Mean Cancellation
Because $C$ is the **mean** of $B_{i+1}$, a spike of $+1000$ paired with quiet zeros in $B_{i+1}$ pulls $\bar{y}_{i+1}$ toward baseline, biasing $L_{AC}$ and hiding real transitions in $B_i$.

### 2. Why `M4` and `Min-Max` / `Max-Preserving` Guarantee 100% Spike Visibility
- **M4 (Jugel et al., PVLDB 2014):** For each horizontal pixel column $c \in [0, W_{\text{px}})$, emit **4 tuples**: `(first, min, max, last)` of all buckets landing in column $c$.
  - **Theorem (Jugel et al. 2014):** Drawing polyline segments through `(first, min, max, last)` per pixel column produces the **exact same rasterized pixel image** as drawing all $N$ raw points! Every single `1 ms` microburst or RST spike is mathematically guaranteed to draw its full vertical bar.
- **Min-Max (2 points/pixel: `(min, max)`):** Preserves all extrema at half the wire payload of M4 (ideal when plotting filled min-max range bands or stacked bar/impulse histograms).
- **Max-Preserving (1 point/pixel: `max`):** For non-negative impulse/error overlays (`rst`, `retransmits`, `p99_rtt`, `drops`) plotted from baseline `0`, keeping `max(B_c)` preserves every spike with **1x data size**!
- **Note on `MinMaxLTTB` (Van Der Donckt et al., IEEE VIS 2023):** Pre-selecting Min-Max before LTTB avoids $O(N)$ triangle math bottlenecks, **but** if the final LTTB stage reduces down to 1 point per pixel column, Failure Proofs 1 & 2 still occur at the final step!

**Rule for NetChronos (`about.md` §16):** Use **M4** (or **Min-Max** band + **Max** peak trace) for traffic rate timelines (`packets/s`, `bytes/s`), **Max-preserving** for error/RTT-tail overlays (`rst`, `retransmits`, `p99_rtt`), and **never LTTB**.

---

## J. Wire Protocol & Query Execution (`GET /api/buckets`)

Matching `about.md` §15's zero-JSON binary wire format (`Float32Array` / `Uint32Array`):

1. **Resolution Selection:** Given query `[from_ms, to_ms]` and viewport pixel count `px` (passed as `?from&to&px=1200` alongside optional explicit `&res`):
   - Choose finest tier $W$ such that $\frac{\text{to\_ms} - \text{from\_ms}}{W} \le 4 \times \text{px}$ (at most ~4,800 buckets for a 1,200 px canvas).
   - If the finest matching tier (`10 s` on a 7-day zoom!) still exceeds `2 * px` buckets, run **server-side M4 / Min-Max reduction** directly over the decoded columnar bucket arrays before writing the WebSocket/HTTP binary response!
2. **Binary Wire Frame Layout (Little-Endian, Aligned):**
   - **Header (32 B):** `magic ("NCBK")`, `version u16`, `mode u16 (0=RawBuckets, 1=M4Reduced)`, `res_ms u32`, `count u32`, `from_ms u64`, `to_ms u64`.
   - **Columnar Typed Arrays:** `ts_ms: [u64; count]` (or `offset_ms: [f64/u32]`), `packets: [u32; count]`, `bytes: [u64; count]`, `syn: [u32; count]`, `rst: [u32; count]`, `retransmits: [u32; count]`, `rtt_p50_us: [u32; count]`, `rtt_p99_us: [u32; count]`, `distinct_src: [u32; count]`.
   - When `mode = M4Reduced`, `count = 4 * num_pixel_cols` (or `MinMax` = `2 * num_pixel_cols`), preserving exact zero-copy `Uint32Array` / `Float64Array` decoding in TypeScript.

---

## K. Challenges & Corrections to `about.md`

| `about.md` Reference | Original Claim / Gap | Challenge & Engineering Proof | Required Change |
|---|---|---|---|
| **§13 (line 540): Dense `1 ms` buckets** | *"Store aggregates at several resolutions, for example 1 ms, 10 ms, 100 ms, 1 s, 10 s"* (no sparse representation specified) | Naive dense `1 ms` storage across 24 h (`86.4M` buckets $\times$ 128 B) = **11.06 GB/day** even on idle links. | Store **only non-empty `1 ms` buckets** in sparse columnar blocks (`delta-of-delta` `ts_ms`, zero-suppressed fields $\approx 10\text{–}14\text{ B}$/active bucket) and couple `1 ms` TTL to raw segment TTL. |
| **§13 (line 542) & §27 (#5): HLL in every bucket** | Lists `distinct_src (approx, optional HyperLogLog)` at per-bucket level alongside `1 ms` | Dense HLL (`p=12`, 3 KiB) at `1 ms` burns **259 GB/day**. Even **HLL++ sparse mode** stores 4 B `u32` `(index, rho)` per IP — **more bytes than raw 4 B `u32` IPv4s** for `<64` IPs while losing exactness! | Remove `distinct_src` from `1 ms` and `10 ms` buckets. Use **Exact `SmallVec<[u32; 16]>` $\to$ `HLL++ (p=12)` promotion (`>64` IPs)** strictly at `100 ms / 1 s / 10 s`. |
| **§13 (line 546) & §15 (`GET /api/flows`)** | Claims coarse buckets derive from fine buckets (`counts add; histograms add`) while UI expects top talkers for any window | **Top-K is NOT mergeable** across `1 ms -> 1 s` (persistent rank-#11 flows vanish completely), and storing Space-Saving per `1 ms` costs **138 GB/day**. | Keep `Space-Saving (k=64)` only at `1 s` / `10 s` (with explicit error bounds) for wide windows; compute **exact Top-K** via columnar segment block scan for zoomed windows ($\le 10\text{ s}$). |
| **§13 (line 542): "RTT histogram or quantile sketch"** | Leaves sketch unspecified; silent on empty-bucket overhead and `t-digest` vs `DDSketch` vs `HdrHistogram` | Embedding `HdrHistogram` in every `1 ms` bucket wastes 48 B–136 KiB; `t-digest` fails under adversarial tail ordering and violates monoid associativity. | Use **`DDSketch` ($\alpha = 0.01$)** sparse bins starting at **`10 ms`** (`0 B` when `rtt_count == 0`); keep `1 ms` RTT to exact `(min, max, sum, count)`. |
| **§11, §12, §13, §16: Time & Visual Integrity** | Assumes monotonic arrival (`t_i - t_{i-1}`, `syn_ack_ts - syn_ts`); omits NTP step & chart downsampling rules | NTP backward steps underflow `u64` deltas/RTT and split sealed buckets; naive or LTTB chart decimation silently **drops 1 ms microbursts & RST spikes**. | Add `2,048 ms` active watermark ring, monotonic elapsed time for RTT, signed `i64` delta-of-delta, and mandate **M4 / Max-preserving** downsampling in Canvas2D (§16). |

---

## 5.1 Verification Matrix (Verify)

| Test / Benchmark ID | Target Invariant / Claim | Concrete Test Method | Pass Criterion |
|---|---|---|---|
| **V13-1: Pyramid Monoid Equivalence** | `fold(1 ms) == 10 ms == 100 ms == 1 s == 10 s` for counts, sums, min/max, `DDSketch`, `HLL++` | `proptest` generating 100k random packets with bursts, out-of-order jitter ($\le 900\text{ ms}$), and idle gaps | `packets`, `bytes`, flags, `rtt_min/max/sum/count` match brute-force scan **bit-for-bit**; `DDSketch` bin sums match across merge orders |
| **V13-2: Quantile Tail Accuracy** | `DDSketch` ($\alpha=0.01$) vs `t-digest` under adversarial bimodal/sorted latency streams | Inject sorted `10 us` LAN + `200 ms` WAN spikes + adversarial interleaved sequences | `DDSketch` `p50/p99/p99.9` stays within **$\le 1\%$ relative error**; document `t-digest` tail deviation |
| **V13-3: HLL++ Linear Counting & Promotion** | Exactness $\le 64$ IPs, smooth transition above `64`, $\le 3\%$ error at `100k` IPs | Sweep `1` to `100,000` distinct IPs (`1 ms -> 1 s` merge) | `Exact` mode has **0 error** for $\le 64$ IPs; `HLL++ (p=12)` mean relative error $\le 2\sigma \approx 3.25\%$ |
| **V13-4: Top-K Merge Failure & Recovery** | `Space-Saving` ($k=64$) retains persistent `>2%` flows missed by naive Top-5 merging | Replay adversarial stream (2 pkts/ms persistent $E$ + 3-pkt transient noise $B_t$) | Naive `1 ms` Top-K drops $E$ (**0% recall**); `1 s` `Space-Saving` + exact zoomed scan recovers $E$ with exact/bounded count |
| **V13-5: NTP Backward Jump & Reorder Resilience** | No `u64` underflow, no duplicate bucket timestamps, no corrupted RTTs | Inject `-5,000 ms` clock step mid-capture and out-of-order packets (`-500 ms`, `-2,500 ms`) | Zero panics; `bucket_ts_ms` strictly increasing in sealed blocks; `rtt_max_us <= 60_000_000`; `clock_backward_jump_events` incremented |
| **V13-6: M4 vs LTTB Spike Preservation** | M4 preserves 100% of single-ms spikes when downsampling `100k -> 1,000` pixels | Synthetic 1-ms `700 RST` microburst on ramp/dual-spike waveform | LTTB drops peak (`reported = 0`); **M4 & Max-preserving preserve exact peak `700`** |
| **V13-7: Disk & Throughput Criterion Bench** | `HotBucket1Ms` update latency & 24h compressed byte budget on i5-13420H | `cargo bench` replaying 10M-packet synthetic + real `.pcap` across idle/normal/flood profiles | Writer bucket update `<15 ns/pkt`; encoded `1 ms` bucket avg `<= 16 B` (normal), `<= 1.5 GB/day` worst-case |

---

## 5.2 Red-Team & Failure Mode Analysis (Red-Team)

1. **Attack: Spoofed 1M-IP Random-Source SYN Flood (`distinct_src` Memory Bomb)**
   - *Failure if unguarded:* An `Exact` IP set grows unboundedly (`1M * 4 B = 4 MB` per bucket!).
   - *Defense:* Hard promotion cap at **`64` IPs (`256 B`)** into fixed `HLLDense(4096)` (`3 KiB` 6-bit packed). Memory per `100 ms / 1 s / 10 s` accumulator is strictly bounded at **$\le 4\text{ KiB}$** regardless of attack IP cardinality.
2. **Attack: Wide-Range Outlier Poisoning in `DDSketch` (`1 us` to `10^12 us`)**
   - *Failure if unguarded:* An unbounded sparse/dense `DDSketch` receiving a single corrupted timestamp delta allocates thousands of out-of-range bins.
   - *Defense:* Clamp RTT samples to `[1 us, 60_000_000 us]` (60 s ceiling) **and** configure `DDSketch` with `CollapsingLowestDenseStore(max_bins = 1024)`, capping bin array memory at $\le 4\text{ KiB}$.
3. **Failure Mode: Sustained 100% Traffic Filling `1 ms` SSD Quota**
   - *Failure if unguarded:* Under continuous non-zero background chatter (e.g., 1 packet every ms from NTP/ARP/keepalive), all `86.4M` `1 ms` buckets/day become non-empty (~`1.2 GB/day`). Over 30 days, `1 ms` buckets alone consume `36 GB`.
   - *Defense:* Enforce separate **per-tier disk ring caps** (`1 ms` capped to e.g. last `2–6 hours` or `20%` of storage quota alongside raw packet segments, while `100 ms / 1 s / 10 s` retain full multi-day history).
4. **Failure Mode: NTP Backward Step During Live Capture**
   - *Failure if unguarded:* `CLOCK_REALTIME` jumps `-3 s` $\implies$ `syn_ack_ts - syn_ts` underflows `u64` to $1.84 \times 10^{19}$, AND new packets target already-sealed `1 ms` buckets.
   - *Defense:* Monotonic `Instant` pairing for all RTT calculations; signed `i64` in delta-of-delta encoding; sealed watermark guard prevents re-opening closed bucket blocks.
5. **Failure Mode: Silent Microburst Erasure in Browser UI (`LTTB` / Naive Sampling)**
   - *Failure if unguarded:* A 1-ms SYN/RST spike hidden inside a 2-second pixel column disappears when zoomed out, hiding the exact incident the user should scrub to!
   - *Defense:* Server-side M4 (`first, min, max, last`) / Max-preserving decimation ensures every pixel containing an anomaly visibly renders the full peak amplitude, matching incident flags on the timeline.

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-13.1: Sparse Columnar Rollups with `1 ms` Tier Coupled to Raw Segment TTL
- **Decision:** Store **only non-empty `1 ms` buckets** in columnar blocks of `4,096` buckets (`delta-of-delta` `ts_ms`, presence-bitmask flags, Zstd/varint compression), and bind `1 ms` retention to raw packet segment TTL while keeping `100 ms / 1 s / 10 s` long-term.
- **Alternatives Rejected:** Fixed RRDtool dense ring (`11.06 GB/day` at `128 B/bucket` even when idle); raw-only Gorilla scanning (breaks interactive scrub latency on `>10M` packets).
- **Consequences:** `~86–120 MB/day` realistic (`~1.2 GB/day` worst-case 100% flood) for `1 ms`, zero idle overhead, `<1 MiB` active writer RAM.

### ADR-13.2: `DDSketch` ($\alpha = 0.01$) at `>= 10 ms` Tiers; Exact Scalar RTT at `1 ms`
- **Decision:** Use **`DDSketch`** (`sketches-ddsketch = "0.4.2"` or custom 897-bin `[1 us, 60 s]` `CollapsingLowestDenseStore` + sparse `(bin, count)` disk varints) at `10 ms`, `100 ms`, `1 s`, and `10 s`. Keep `1 ms` limited to exact `(min, max, sum, count)`.
- **Alternatives Rejected:** `t-digest` (`tdigest = "1.0.1"`) due to non-associative merges and unbounded extreme-tail error under adversarial ordering (Cormode et al.); `HdrHistogram` (`hdrhistogram = "7.6.0"`) on disk at fine tiers due to 48 B empty header and larger slot table (`2,560`–`17,408` slots vs `897` bins).
- **Consequences:** Mathematically proven $\le 1\%$ relative error across all quantiles including `p99.9`, exact commutative monoid merges, `0 B` disk overhead when no RTT samples occur in a bucket.

### ADR-13.3: Adaptive `Exact <= 64 IPs` $\to$ `HLL++ (p=12)` Hybrid at `>= 100 ms` Tiers Only
- **Decision:** Omit `distinct_src` from `1 ms` and `10 ms` buckets on disk. At `100 ms`, `1 s`, and `10 s`, store exact sorted `u32` IPs up to `64` entries ($\le 256\text{ B}$), promoting seamlessly into `HyperLogLog++` ($p=12$, $m=4,096$, 6-bit packed `3 KiB` dense, Linear Counting threshold `3,100`, $\sigma = 1.625\%$).
- **Alternatives Rejected:** HLL or sparse HLL++ inside `1 ms` buckets (burns `259 GB/day` dense, or wastes `4 B/IP` sparse with worse accuracy than raw `u32` IPv4s).
- **Consequences:** Zero error on normal bursts ($\le 64$ IPs), strict $\le 3\text{ KiB}$ cap under 1M-IP spoofed SYN floods, full monoid mergeability across `100 ms -> 10 s`.

### ADR-13.4: Bounded-Error `Space-Saving (k=64)` at `>= 1 s` + Columnar Scan for Zoomed Top-K
- **Decision:** Omit Top-K sketches from `1 ms`, `10 ms`, and `100 ms` buckets. Maintain mergeable `Space-Saving` (`k=64`) at `1 s` and `10 s` for multi-hour queries (reporting explicit `± error`), and scan compressed columnar packet blocks directly for exact Top-K on windows `<= 10 s`.
- **Alternatives Rejected:** Per-`1 ms` Top-K merging (mathematically drops persistent sub-threshold elephant flows and costs `>138 GB/day`).
- **Consequences:** Exact Top-K on incident inspection windows, bounded-error multi-hour talkers at `<150 MB/day`.

### ADR-13.5: `2,048 ms` Active Watermark Ring & Monotonic RTT Measurement
- **Decision:** Buffer `1 ms` buckets in a `2,048`-slot cache-resident ring (`128 KiB`), sealing buckets only when `watermark - ts_ms >= 1000`. Compute all RTTs using monotonic `Instant` deltas (or checked deltas on `.pcap` replay), and clamp/flag `CLOCK_REALTIME` backward jumps.
- **Alternatives Rejected:** Single active `1 ms` bucket flushed on timestamp change; raw `CLOCK_REALTIME` subtraction for RTT (`u64` underflow on NTP step).
- **Consequences:** Immunity to sub-second kernel/multi-queue reordering and NTP backward steps; guaranteed monotonic sealed bucket index.

### ADR-13.6: Server-Side & Client-Side `M4` / `Max-Preserving` Timeline Downsampling (Reject `LTTB`)
- **Decision:** Downsample timeline metrics exceeding `2 * viewport_px` using **M4** (`first, min, max, last` per pixel column) for throughput (`packets/s`, `bytes/s`) and **Max-preserving** (`max`) for anomaly/tail metrics (`rst`, `retransmits`, `p99_rtt`). Explicitly forbid `LTTB`.
- **Alternatives Rejected:** `LTTB` and `MinMaxLTTB` (proven collinearity & 1-point pigeonhole failures drop isolated `1 ms` spikes completely).
- **Consequences:** Zero missed microbursts or RST storms at any zoom level (`10 ms` to `24 h`), pixel-exact Canvas2D rendering.
