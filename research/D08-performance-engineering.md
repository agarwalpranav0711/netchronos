# Domain 8: CPU, Memory & Performance Engineering

- **Priority:** P1 (Build-time reference)
- **Date:** 2026-12-14
- **Target Hardware:** ASUS Vivobook 16X (`K3605VC`), Intel Core i5-13420H (4P + 4E cores, 12 threads, 2.1 GHz base / up to 4.6 GHz P-core turbo), 16 GB DDR4-3200 (8 GB soldered + 8 GB SO-DIMM), PCIe 4.0 M.2 NVMe SSD, Wi-Fi 6E (no built-in RJ45 Ethernet)
- **OS & Toolchain:** Windows 11 + WSL2 Ubuntu 22.04 (`D:\wsl\ext4.vhdx`), Rust `1.97.1` (`rust-lld` default linker on Linux)
- **Scope Evaluated:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) Sections 7–12 and Section 21

---

## A. Hardware Reality Check: i5-13420H, Vivobook K3605VC & WSL2 Topology

Every nanosecond claim in NetChronos must be anchored to the actual silicon and virtualization stack it runs on—not generic server benchmarks.

### 1. Core & Memory Hierarchy (Intel Core i5-13420H + ASUS K3605VC)

| Resource | Specification | Latency / Bandwidth Reality | NetChronos Implication |
|---|---|---|---|
| **P-cores (4C / 8T)** | Golden/Raptor Cove class; 2.1 GHz base, up to 4.6 GHz max turbo | ~0.22–0.28 ns/cycle (turbo), ~0.48 ns/cycle (base); ~12-stage pipeline; 14–15 cycle branch mispredict | Pin **Capture** and **Writer** to two *distinct* physical P-cores (never SMT siblings). |
| **E-cores (4C / 4T)** | Gracemont; ~1.5 GHz base, up to 3.4 GHz max turbo | ~0.29–0.67 ns/cycle; ~20-stage pipeline; 20+ cycle branch mispredict | Pin **Axum query server** / background retention here; never run packet hot path on E-cores. |
| **L1 Data / Inst** | P-core: 48 KB L1D + 32 KB L1I; E-core: 32 KB L1D + 64 KB L1I | ~4–5 cycles (~1.0 ns) | Hot parser state, local ring indices, and 1 ms bucket counters must stay within 48 KB. |
| **L2 Cache** | P-core: **1.25 MB private**; E-core: **2 MB shared** per 4-core cluster | P-core ~14 cycles (~3.5–4.0 ns); E-core ~16–17 cycles (~5–6 ns) | A ~4,000-entry active flow table fits in private L2; >15k flows spills to shared L3. |
| **L3 Cache (LLC)** | **12 MB Intel Smart Cache** (shared across all 8 cores + ring bus) | ~34–40 cycles (~11–13 ns) | Ring buffer (`3 MiB`) + ~60k compact `Flow` entries (`3.8 MiB`) fit; >150k flows thrash L3. |
| **System RAM (K3605VC)** | **16 GB DDR4-3200** dual-channel (8 GB onboard + 8 GB SO-DIMM) | ~55–65 ns (~200–260 cycles); **51.2 GB/s** peak, **~35–42 GB/s** practical sustained | *Note:* i5-13420H IMC supports up to DDR5-5200 (76.8 GB/s), but K3605VC ships DDR4-3200. Shared with iGPU. |
| **Storage (K3605VC)** | M.2 NVMe PCIe 4.0 x4 SSD; WSL2 `ext4.vhdx` hosted on `D:\wsl` | Near-native sequential (~5–10% VHDX overhead) vs `/mnt/c` or `/mnt/d` 9P bottleneck | Always write segments inside native WSL2 `ext4` (`~/`), **never** over `/mnt/c` or `/mnt/d` (9P). |
| **Network Hardware** | Wi-Fi 6E 2x2 (no RJ45 port); WSL2 sees Hyper-V virtual NIC | Wi-Fi 6E practical max ~50k–150k pps; USB-C GbE dongle caps at 1.488M pps (64B) | WSL2 `eth0` lacks hardware promiscuous sniffing of host LAN; use `veth`/replay for benchmarks. |

### 2. NUMA vs. Hybrid Core Asymmetry

- **Single NUMA Node:** Because the i5-13420H is a single-socket mobile processor, `numactl --hardware` exposes **1 NUMA node (Node 0)**. NetChronos pays **0 ns** of cross-socket QPI/UPI remote-RAM penalty (unlike dual-socket Xeon/EPYC servers where remote DRAM adds 40–70 ns on top of local DRAM). Do not waste engineering time on NUMA-aware memory arenas (`libnuma`).
- **Core-Type & WSL2 Scheduling Asymmetry:** Instead of NUMA, the real trap on a 13th-gen laptop is **Intel Thread Director + Hyper-V vCPU scheduling**:
  1. Inside WSL2, Linux `taskset` binds a thread to a *virtual* CPU (`vCPU`), not a physical core. Windows 11's host scheduler can migrate `vmmemWSL` threads onto an E-core (3.4 GHz max, shared 2 MB L2, 20-cycle branch mispredict) or trigger thermal throttling down toward 2.1 GHz base under sustained load.
  2. Mitigate during benchmarks by setting Windows Power Mode to **Best Performance** and pinning `vmmemWSL` affinity to physical P-cores on the Windows host (before using `taskset` inside WSL2 to separate Capture and Writer onto non-sibling vCPUs).

---

## B. Cache Lines, Hardware Spatial Prefetching & False Sharing

### 1. The 64B Cache Line vs. 128B Intel Spatial Prefetcher Trap

While x86-64 cache coherence (MESI/MESIF) operates at **64-byte cache lines**, Intel Core architectures (including Raptor/Alder Lake) employ an **L2 Spatial Prefetcher (Adjacent Cache Line Prefetcher)** that fetches the paired neighbor 64B line to complete an aligned **128-byte block**.

**Direct Critique of `about.md` §9 (`Ring<T>`):**
`about.md` defines:
```rust
#[repr(align(64))]
struct Padded<T>(T);

pub struct Ring<T> {
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    head: Padded<AtomicUsize>, // producer writes
    tail: Padded<AtomicUsize>, // consumer writes
}
```
If `head` sits at offset `+0x40` and `tail` sits at offset `+0x80` (or `+0x00` and `+0x40`), they sit in **adjacent 64B lines of the same 128B spatial-prefetcher pair**. When the capture core modifies `head`, the writer core's spatial prefetcher pulls both lines, causing cross-core coherence invalidation (Read-For-Ownership, RFO stalls of ~30–60 ns across the L3 ring bus).

**Fixes for `nc-ring`:**
1. Align `head` and `tail` (and any `Padded<T>`) to **`#[repr(align(128))]`**, matching `crossbeam_utils::CachePadded` on `x86_64`.
2. **Cache the remote index locally:** Keep `cached_tail: usize` inside the `Producer` handle and `cached_head: usize` inside the `Consumer` handle (as optional in `about.md` §9, make it mandatory). Reload the atomic only when the cached bound indicates full/empty, cutting cross-core coherence traffic by **10x–64x** under batch drain.
3. **Size the ring for L3 residency:** A `192 B` slot (`PacketSlot`) at `65,536` slots consumes **12.0 MiB**—literally 100% of the i5-13420H's 12 MB L3 cache, forcing constant L3 eviction of flow-table entries. A **`16,384`-slot** ring consumes **3.0 MiB** (25% of L3) while buffering **16.4 ms** of bursts at 1M pps or **32.8 ms** at 500k pps.

---

## C. Hardware Prefetching & Pointer-Chasing Failure Modes

Intel P-cores include four primary hardware prefetchers: DCU Stream, DCU IP (stride), L2 Spatial (128B), and LLC Page Prefetcher.

| Access Pattern in NetChronos | Prefetcher Behavior | Effective Latency |
|---|---|---|
| **Ring slot write/read** (`idx = (idx + 1) & mask`) | Linear stride across 192B slots -> DCU + L2 stream prefetchers lock in within 2–3 accesses | **~1–4 ns** (L1/L2 hit) |
| **SoA column buffer append / block scan** | Contiguous `Vec<u32>` / `Vec<u8>` -> full L2 stream prefetching across 4 KB pages | **<1 ns/elem** |
| **Flow table (`HashMap`) <= 4k active flows** | Table (~256 KB) stays pinned in P-core's 1.25 MB private L2 | **~10–15 ns** total lookup |
| **Flow table (`HashMap`) > 150k active flows (SYN flood)** | Random hash indices defeat all stride/stream prefetchers; exceeds 12 MB L3 | **~55–65 ns per DRAM miss** (2–3 serialized misses = **120–200+ ns**) |

**Key takeaway:** Hardware prefetching saves your ring buffer and columnar engine, but it **cannot save a large `HashMap` under high flow cardinality**. Software prefetching (`_mm_prefetch`) only helps if you process packets in batches (e.g., hash 8 packets from the ring, issue prefetch hints for all 8 `hashbrown` slots, then probe).

---

## D. Branch Misprediction in Packet Parsing & Compression

On an i5-13420H P-core, a branch misprediction flushes ~12 pipeline stages (**14–15 cycles**, or **~3.5–5 ns** directly, plus lost out-of-order issue slots across a 5–6-wide backend). On an E-core (Gracemont), the deeper ~20-stage pipeline costs **20+ cycles (~6–8 ns)** per misprediction.

### Where NetChronos Hot Paths Bleed Cycles

1. **Nested `match ethertype` / VLAN / IPv4 Options (`about.md` §10):**
   - Checking 802.1Q (`0x8100`), QinQ (`0x88A8`), IPv6 (`0x86DD`), ARP (`0x0806`), non-5 `IHL`, IP fragmentation flags, and TCP/UDP/ICMP branches per packet creates unpredictable instruction streams when traffic mixes protocols.
   - **TCP option loops (MSS, WScale, SACK, Timestamps, NOPs):** Never walk TCP options on non-SYN packets. Compute header end immediately via `(tcp_byte_12 >> 4) * 4`, bounds-check once, and skip options completely unless `flags & SYN != 0` and MSS/WScale/TSopt telemetry is explicitly requested.
2. **DNS Label Compression Loops:**
   - Untrusted DNS packets mix label lengths and `0xC0` pointer jumps. Bound jump count strictly (e.g., `<= 4` jumps) and defer DNS parsing *only* when `src_port == 53 || dst_port == 53` and `payload_len >= 12` (fast-path non-DNS packets skip the DNS parser with one predictable branch).
3. **Scalar LEB128 Varint Loops (`about.md` §12):**
   - Decoding `dod_i` timestamps, `wire_len`, and `payload_len` via byte-by-byte `while b & 0x80 != 0` loops mispredicts whenever integer byte-widths vary (1B vs 2B vs 3B values), stalling at **50–150M ints/sec (7–20 ns/int)**.

**Optimization Rule:** Put the common 95% path (`EtherType == 0x0800 && IHL == 5 && !fragmented && (proto == 6 || proto == 17)`) at the top of `parse_packet()` as a flat, single-check fast path (`u16::from_be_bytes` + mask checks), routing VLAN/options/errors to `#[cold]` helper functions so I-cache stays dense.

---

## E. Memory Layout: AoS vs. SoA Across `PacketMeta`, `Flow`, and `BlockBuilder`

### 1. Why `PacketMeta` AoS Must Never Be Stored or Scanned in Bulk

`about.md` §10 defines `PacketMeta` (~40–48 bytes with alignment padding). As an **ephemeral stack value** returned by `parse(&[u8]) -> Result<PacketMeta, ParseError>`, AoS is ideal—it lives in registers and L1 stack.

As soon as `PacketMeta` enters `BlockBuilder` (65,536 packets):
- **AoS (`Vec<PacketMeta>`):** `65,536 × 48 B = 3.0 MiB`. Exceeds the 1.25 MB P-core L2 cache! Filtering `dst_port == 443 && (tcp_flags & RST) != 0` touches 3.0 MiB to read 3 bytes per packet (**93.75% wasted memory traffic**).
- **SoA (`BlockBuilder` column `Vec`s):** `65,536 × 1 B` (`tcp_flags`) = **64 KB** (nearly fits in L1D + tiny slice of L2); `65,536 × 2 B` (`dst_port`) = **128 KB** (10% of L2). Scanning both takes microseconds instead of milliseconds, and sequential appends saturate write-combining / L1 streaming.

### 2. `Flow` Struct Bloat Audit (`about.md` §11)

`about.md` §11 sketches `Flow`:
```rust
struct Flow {
    first_ts: u64,
    last_ts: u64,
    packets: [u32; 2],
    bytes: [u64; 2],
    max_seq_end: [u32; 2],
    syn_ts: Option<u64>,   // 16 bytes due to Option<u64> discriminant!
    state: TcpState,
    retransmits: u32,
    rsts: u32,
    rtt_samples: ...,      // variable / large
}
```
With `Option<u64>` (16 B) + `rtt_samples`, each `Flow` value inflates to **96–160+ bytes** (2–3 cache lines), plus `5-tuple` key (`16 B` packed) + `hashbrown` control byte = **~128–192 B per table slot**. At 100k flows, that is **~13–19 MB**, exceeding the 12 MB L3 cache.

**Fix:** Split or pack `Flow` into a **64-byte (`#[repr(C)]`) hot struct** (exact 1 cache line, using `syn_ts: u64` with `0` sentinel or packed flags instead of `Option<u64>`, `u32` relative timestamps/counters where safe, and EWMA `rtt_us: u32` instead of a sample ring). That doubles L2/L3 flow capacity from ~60k to ~120k–180k flows before spilling to DDR4 DRAM.

---

## F. Allocator Costs & Zero-Allocation Hot-Path Discipline

| Allocator | Uncontended Thread-Local `alloc+free` | Cross-Thread / Contended / Slow Path | Why Hot-Path Zero-Alloc Is Mandatory |
|---|---|---|---|
| **glibc `ptmalloc2`** (Linux default) | ~25–50 ns | 100–500+ ns (arena mutex / `brk`/`mmap`) | Capture allocates/Writer frees causes lock contention + tail jitter. |
| **`jemalloc`** | ~15–40 ns | ~50–150 ns | Better scaling, still breaks 1,000 ns budget if called 2–3x/pkt. |
| **`mimalloc`** | ~10–30 ns | ~40–100 ns (atomic delayed-free list) | Fastest general allocator, still incurs page-fault/OS stalls on growth. |

**Rule:** **0 heap allocations per packet** in Capture and Writer threads after startup initialization:
- **Ring (`nc-ring`):** Single `Box<[UnsafeCell<MaybeUninit<PacketSlot>>]>` allocated once at startup.
- **Parser (`nc-parse`):** Borrowed `&[u8]` -> `Copy` `PacketMeta`. DNS first-question name uses stack `[u8; 64]` + `u8` len (never `String` or `Vec`).
- **Flow table (`nc-flow`):** Pre-allocated `hashbrown::HashMap` with fixed capacity (`MAX_FLOWS`, e.g., 131,072 entries) and **in-place eviction** (open-addressed or fixed-slab index + clock/LRU sweep overwriting dead slots rather than unbounded `insert` triggering resize stalls of 5–20 ms!).
- **Column engine (`nc-store`):** `BlockBuilder` allocates 12 `Vec`s at capacity `65,536` once; `flush()` calls `.clear()` (preserving heap capacity) and writes into a pre-sized reusable `compress_buf: Vec<u8>`.
- *(Optional)* Enable `mimalloc` as `#[global_allocator]` strictly to accelerate the cold/multi-threaded `axum` query server (`nc-server`)—never rely on it to mask hot-path allocations.

---

## G. Memory Bandwidth vs. Latency Hierarchy

- **Ingest is NOT DDR4 bandwidth-bound:** On K3605VC DDR4-3200 (~35–42 GB/s real STREAM bandwidth), even **1M pps** touches:
  - 192 B ring slot write (Capture) + 192 B read (Writer) + ~48 B SoA column write + ~16 B compressed block write = **~448 B/pkt -> 448 MB/s** (<1.3% of DDR4 bandwidth, and mostly absorbed inside L2/L3!).
- **Ingest IS latency- and CPU-cycle-bound:** Under high flow churn, **2–3 uncached DDR4 reads** per packet (`2 × 60 ns = 120 ns`) plus kernel copy + compression stalls dominate.
- **Query path CAN hit memory bandwidth limits:** Scanning or decompressing 50M packets (~600–800 MB compressed, ~1.6–2.4 GB decoded columns) approaches single-core memory read/write limits (~15–25 GB/s single-thread memcpy on DDR4-3200), which is why `about.md` §13 pre-aggregated buckets (1 ms–10 s) and block skipping are essential.

---

## H. Syscalls, Context Switches & `libpcap` `TPACKET_V3` Mechanics

### 1. Why `recvfrom()` Collapses vs. `TPACKET_V3`

- **Per-packet `recvfrom()` / `read()`:** 1 syscall + context switch per packet (~150–400 ns on bare-metal Linux with Spectre/Retbleed mitigations, higher on WSL2 VM exits) + 2 memory copies (NIC DMA -> `sk_buff` -> user buffer). Saturates a single core around **100k–300k pps**.
- **`AF_PACKET` `TPACKET_V3` (`PACKET_MMAP`):** Kernel allocates a circular `mmap` ring of large flex blocks (e.g., 64 KB–1 MB). Packets pack into the block in kernel space; user space blocks on `poll()` and wakes **once per full block or block timeout (`tp_retire_blk_tov`)**—amortizing syscall cost across hundreds/thousands of packets.

### 2. Critical `about.md` §8 Audit (`pcap` Crate Pitfalls)

1. **`immediate_mode(true)` kills `TPACKET_V3` batching:** `about.md` §8 recommends `immediate_mode` (and §22 uses live mode). Enabling `immediate_mode(true)` shrinks kernel delivery coalescing to flush immediately on packet arrival, raising `poll()` wakeups by orders of magnitude. **Use `timeout(10)` ms + `buffer_size(32 * 1024 * 1024)` (32 MB) for high-pps mode**, and restrict `immediate_mode(true)` to a `--low-latency` demo flag.
2. **`cap.next_packet()` vs. `cap.for_each()` (`pcap_dispatch`):** In `libpcap` (`pcap-linux.c`), `TPACKET_V3` dispatches packets zero-copy directly from the mmap block in callback mode (`pcap_dispatch()` / Rust `cap.for_each()`), whereas `pcap_next_ex()` / `next_packet()` forces per-packet wrapper invocation and can introduce extra buffer copies when crossing block lifetimes. Note also that NetChronos **intentionally** performs one 128 B copy (`slot.data[..len_cap].copy_from_slice(...)`) into `nc-ring` so the capture thread frees the `TPACKET_V3` block immediately and isolates kernel pacing from writer stalls.
3. **WSL2 Virtualization Overhead:** On WSL2, `eth0` sits behind Hyper-V vSwitch; virtual interrupt batching adds millisecond bursts, and `promisc(true)` does not see host physical Wi-Fi frames. Additionally, Linux kernel `NET_RX` softirq burns **300–800 ns/pkt** before `TPACKET_V3` delivers the packet. Pinning `NET_RX` IRQ/softirq away from NetChronos P-cores matters on bare-metal Linux, while on WSL2 live rates reflect virtual NIC limits rather than raw NIC hardware.

---

## I. Where SIMD Helps vs. Where SIMD Hurts

| Workload in NetChronos | SIMD Verdict | Architecture / Crate Mechanism | Measured / Realistic Speedup |
|---|---|---|---|
| **Block CRC32C** (`nc-store`) | **HUGE WIN** | `crc32c` crate: Intel SSE4.2 `_mm_crc32_u64` + `PCLMULQDQ` fusion | **15–44 GB/s** vs ~0.5–1 GB/s scalar (~1 ns/pkt on 1 MB block). *Use CRC32C over software CRC32.* |
| **Byte delimiter search** (`nc-parse` / filter) | **WIN** | `memchr` crate (AVX2 32-byte lanes) | **15–50 GB/s** for finding strings/patterns in payloads/logs. |
| **Column predicate filtering** (`nc-store` query) | **HUGE WIN** | AVX2 `_mm256_cmpeq_epi16/32` + `movemask` on SoA columns | Scans 65,536 `dst_port`/`tcp_flags` in **<5 µs** (<0.1 ns/pkt). |
| **Integer decode** (`nc-store` query) | **HUGE WIN** | **Stream VByte** (`stream-vbyte` / `PSHUFB`) for `u32` columns or `varint-simd` | **1.0–2.7B ints/s (~0.4–1.0 ns/int)** vs **50–150M ints/s (~7–20 ns/int)** scalar LEB128. |
| **Flow table probing** (`nc-flow`) | **BUILT-IN WIN** | `hashbrown` SwissTable SSE2 16-byte control probe (`_mm_cmpeq_epi8`) | Probes 16 bucket metadata tags in parallel in ~2 cycles. |
| **Packet header parsing** (`nc-parse`) | **DOES NOT HELP** | Variable-length serial deps (`IHL` -> TCP `data_offset` -> DNS jumps) | Vector gather/mask overhead + lane divergence loses to branch-minimized scalar Rust. |
| **Flow FSM & RTT update** (`nc-flow`) | **DOES NOT HELP** | Pointer-chasing + dependent `seq`/`ack` state mutations | Zero intra-packet lane parallelism. |

---

## J. 2026 Rust Profiling & Benchmarking Toolchain (with WSL2 Caveats)

`about.md` §18 & §21 specify only `criterion`, `cargo-criterion`, and `[profile.release] debug = true`. On Rust `1.97.1` + WSL2 Ubuntu 22.04, that setup breaks or misleads without four updates:

1. **Rust 1.90+ `lld` Linker Fix (Mandatory on Linux):**
   Rust `1.90` switched `x86_64-unknown-linux-gnu` to `rust-lld` by default. `lld`'s default `--rosegment` packing breaks DWARF stack unwinding in `perf`, `cargo-flamegraph`, and `samply` (producing flat/broken call stacks). Add to `.cargo/config.toml`:
   ```toml
   [target.x86_64-unknown-linux-gnu]
   rustflags = ["-Clink-arg=-Wl,--no-rosegment"]
   ```
   *(Also consider `-Ctarget-cpu=native` strictly for local benchmarks to unlock AVX2/AES-NI/SSE4.2 without runtime dispatch, while keeping portable builds for release binaries).*

2. **`perf` on WSL2 (Build & PMU Blackout Limitations):**
   - `sudo apt install linux-tools-generic` fails on WSL2 due to kernel version mismatch against `-microsoft-standard-WSL2`. You must compile `perf` directly from `github.com/microsoft/WSL2-Linux-Kernel` matching `uname -r`:
     `make -C tools/perf NO_JEVENTS=1 NO_JVMTI=1 NO_LIBTRACEEVENT=1`
   - **Hyper-V PMU Limitation:** Check `dmesg | grep -i perf` and `perf stat -e cycles,instructions,cache-misses,branch-misses ls`. If Hyper-V blocks hardware PMU counters on your Windows build (`<not supported>`), `perf` falls back to software sampling (`task-clock` / `cpu-clock`), giving function hotspots but **zero hardware cache-miss or branch-miss telemetry**.

3. **`samply` (Primary Interactive CPU Profiler in 2026):**
   - `samply record ./target/release/netchronos replay ...` opens the **Firefox Profiler** timeline UI with per-thread swimlanes. Essential for seeing whether Capture and Writer threads run concurrently on distinct cores or stall waiting on block compression / `vmmemWSL` preemption.

4. **`valgrind` / `cachegrind` / `dhat` (`dhat-rs`) — The WSL2 Hardware-PMU Workaround:**
   - **`dhat` crate (`dhat-rs`):** Wrap `#[global_allocator]` behind a Cargo feature (`--features dhat-heap`) to **assert 0 allocations in Capture and Writer loops** cross-platform with exact allocation call stacks (`dhat-heap.json`).
   - **`valgrind --tool=cachegrind`:** Simulated L1/LL cache miss and branch misprediction counts work inside WSL2 regardless of Hyper-V PMU passthrough!

5. **Benchmarking Harnesses (`criterion` + `gungraun` + `hdrhistogram`):**
   - **`criterion`** (`std::hint::black_box` mandatory): Great for wall-clock throughput on Linux/Windows, **but noisy on a laptop** due to Intel Turbo Boost thermal droop (4.6 GHz -> ~2.8 GHz mid-run). Lock Windows power plan/cool before runs and report median + IQR.
   - **`gungraun`** (v0.17+ official successor to `iai-callgrind` in 2025/2026): Runs one-shot Valgrind/Callgrind/Cachegrind instruction + cache + branch benchmarks in CI. Completely immune to laptop thermal throttling and background OS jitter.
   - **`hdrhistogram` crate:** Required for latency percentiles with Coordinated Omission correction (`record_correct`).

---

## K. Coordinated Omission & Concrete Nanosecond Budgets

### 1. Coordinated Omission (Gil Tene) in Packet Pipelines

Coordinated Omission occurs when a benchmark or monitor stops sampling or slows its input clock during a system stall, erasing tail latency from the data:

1. **Closed-loop traffic generator lie:** If your replay harness feeds packets as fast as `ring.try_push()` accepts them (or waits for `next()`), a 5 ms Zstd flush stall slows the generator instead of dropping/queuing packets. Reported latency stays <1 µs while real live traffic at 500k pps would drop 2,500 packets!
2. **Capture-timestamp lie (`Instant::now()` on pop):** If you stamp packets in user space *after* `libpcap` wakes up (`TPACKET_V3` block retire or Hyper-V interrupt coalesce), kernel queuing delay vanishes. You measure processing time (`800 ns`), not sojourn latency (`4.2 ms`).
3. **Mean-throughput lie:** Averaging `65,536 packets / 40 ms = 1.6M pps` hides the **3.5 ms block compression + `write()` spike** at packet #65,536—which overflows any ring smaller than `3.5 ms × pps`.

**Fix:** Benchmark ingest with an **open-loop scheduled pacer** (`t_due = t0 + i * interval_ns`), measure `t_done - t_due` via `HdrHistogram::record_correct(elapsed, interval_ns)`, and **always publish ring drops + kernel `stats().ps_drop` beside p99/p99.9**.

### 2. Concrete Nanosecond Budgets (i5-13420H P-core @ ~4.0 GHz sustained = ~0.25 ns/cycle)

Because NetChronos pipelines **Capture thread (Core P0)** -> `nc-ring` -> **Writer thread (Core P1)**, total wall-clock rate is gated by **`max(T_capture, T_writer)`**, not their sum—provided both threads sit on physical P-cores and kernel `NET_RX` softirq does not starve them.

#### Table 1: Component Execution Cost vs. Rate Budgets (ns/pkt)

| Pipeline Stage | Thread | Fast Path (L2-hot, <=15k flows, replay/batched `TPACKET_V3`) | Stress Path (SYN flood >250k flows in DDR4 + Zstd-3 + live `libpcap`) | What Actually Dominates |
|---|---|---|---|---|
| **1. Capture copy** (`snaplen=128 B`) | Capture | **20 ns** (mem replay) / **160 ns** (bare-metal `TPACKET_V3`) | **350–900+ ns** (WSL2 vSwitch + `next_packet` / softirq spill) | `libpcap` read/syscall + kernel `sk_buff` copy |
| **2. Ring push** (128B padded, cached tail) | Capture | **10 ns** | **25 ns** (cache-line RFO on near-full/empty) | 192B slot store + amortized `Release` |
| **3. Ring pop** (batch drain 32 slots) | Writer | **10 ns** | **25 ns** | `Acquire` load + 192B L2/L3 read |
| **4. Zero-copy parse** (`&[u8] -> PacketMeta`) | Writer | **28 ns** (Eth+IPv4+TCP/UDP happy path) | **85 ns** (VLAN + IP opts + DNS + branch mispredicts) | Serial offset dep + branch mispredicts (~4 ns/each) |
| **5. Flow-table hash + update** | Writer | **35 ns** (`ahash` + `hashbrown` + 64B `Flow` in L2/L3) | **190 ns** (2–3 DDR4 DRAM misses @ ~60 ns + eviction sweep) | L3 eviction -> 55–65 ns serialized DRAM misses |
| **6. Incident check** (1 ms bucket + EWMA) | Writer | **8 ns** (in-L1 bucket update + amortized rollup) | **25 ns** (high-cardinality top-offender heap maintenance) | Window rollup frequency at low/mid pps |
| **7. Column encode + compress + flush** | Writer | **55 ns** (SoA + delta/varint/dict + `crc32c` [1 ns] + `lz4_flex` [30 ns] + buffered `write()` [1 ns]) | **125 ns** (Zstd-3 [45–90 ns] + uncached dict + page-cache writeback stall) | Dict lookup + LZ4/Zstd match-finding |
| **Capture Thread Subtotal** | **Core P0** | **30 ns** (mem) / **170 ns** (`TPACKET_V3`) | **375–925+ ns** | Kernel `AF_PACKET` / Hyper-V boundary |
| **Writer Thread Subtotal** | **Core P1** | **136 ns** | **450 ns** | Flow DRAM misses + block compression |
| **Combined Single-Core Subtotal** | **1 Core** | **166 ns** (mem) / **306 ns** (`TPACKET_V3`) | **825–1,375+ ns** | Serialization + `NET_RX` softirq contention |

#### Table 2: Budget Fit Against Target Packet Rates (2-Core Pipelined vs. 1-Core)

| Target Rate | Total Budget (`ns/pkt`) | Capture + Writer (2 P-cores, Fast Path) | Writer Budget Margin (Fast / Stress) | Feasibility Verdict on i5-13420H (K3605VC) |
|---|---|---|---|---|
| **100k pps** | **10,000 ns** | 170 ns / **136 ns** (1.4% used) | **+9,864 ns** / **+9,550 ns** | **Easily sustained** even on 1 core, inside WSL2, with Zstd-3 and SYN-flood churn. |
| **500k pps** | **2,000 ns** | 170 ns / **136 ns** (8.5% used) | **+1,864 ns** / **+1,550 ns** | **Sustained on bare-metal Linux** (2 P-cores, `TPACKET_V3` batched); **borderline in WSL2 live** (Hyper-V + softirq jitter); **sustained on WSL2 replay**. |
| **1M pps** | **1,000 ns** | 170 ns / **136 ns** (17% used) | **+864 ns** / **+550 ns** | **Sustained ONLY on offline replay (`ext4.vhdx`, L2/L3-hot flows, LZ4)**; **fails sustained live `libpcap` in WSL2** and risks drops under >250k SYN-flood flows or Zstd-3 block stalls on 1 writer core! |

*(Wait: why does `136 ns` Writer Fast Path look like it can do `1 / 136 ns = 7.3M pps`, yet 1M pps live fails?)*
Three non-average costs bridge theory to reality:
1. **Block-Flush Latency Spike (3–8 ms stall every 65,536 packets):** While `30 ns/pkt` amortized sounds tiny, compressing and writing a 1 MB block synchronously **blocks the Writer thread for ~2–6 ms**. At 1M pps, 6,000 packets arrive during that stall. If `nc-ring` holds 4,096 slots, it **drops 1,904 packets every block boundary** despite having 86% idle average CPU! Even with a 16,384-slot ring, an `fsync()` or SSD writeback stall (>16 ms) overflows the ring.
2. **Kernel `NET_RX` + `libpcap` Burst Jitter:** `TPACKET_V3` + `NAPI` softirq consumes 300–800 ns/pkt in kernel space; if scheduled on the Capture P-core, Capture climbs from 170 ns to **500–1,000+ ns/pkt**, saturating at ~1M pps bare-metal or ~250k pps inside WSL2's Hyper-V vSwitch.
3. **Thermal & Clock Reality:** At 2.1 GHz base (plugged out / thermal soak on Vivobook K3605VC) or if Windows bumps a thread to a 1.5–3.4 GHz E-core, every cycle-bound stage slows **1.5x–2.2x** (`136 ns` -> `260 ns`; `450 ns` -> `900 ns`).

### 3. Brutally Honest Sustained PPS Expectations (ASUS K3605VC, i5-13420H)

| Workload Scenario | Realistic Sustained PPS | Primary Bottleneck |
|---|---|---|
| **In-memory `nc-parse` microbench** (`Criterion`, hot L2 slice) | **10M – 25M pps** | Instruction issue + branch prediction (fake ceiling; zero I/O or state) |
| **Offline `.pcap` replay -> disk** (WSL2 `~/`, `ext4.vhdx`, 2 P-cores, LZ4, <50k flows) | **1.0M – 2.0M pps** | Flow table L3 cache hits + LZ4 compression stalls + `.pcap` reader copy |
| **Offline `.pcap` replay -> disk** (SYN flood >250k flows + Zstd-3) | **350k – 750k pps** | Serialized DDR4 DRAM misses in `Flow` `HashMap` + Zstd-3 CPU cost |
| **Offline `.pcap` replay -> `/mnt/d` or `/mnt/c`** (WSL2 9P mount) | **50k – 180k pps** | 9P protocol serialization + Windows NTFS translation |
| **Live `libpcap` (`TPACKET_V3` batched) -> disk** (Bare-metal Linux, 2 P-cores, NIC/veth) | **350k – 700k pps** (0 drops) | Kernel `NET_RX` softirq + `libpcap` block copy + flush jitter |
| **Live `libpcap` -> disk inside WSL2** (`eth0` Hyper-V vSwitch, 0 drops) | **100k – 300k pps** | Hyper-V virtual NIC interrupt coalescing + `vmmemWSL` E-core scheduling |
| **Live `libpcap` -> disk on single combined core** (Capture + Writer + softirq) | **150k – 350k pps** | Single-core CPU starvation across kernel + user pipeline |

**Why 1M pps in-memory parser != 1M pps live `libpcap` ingest-to-disk:** An in-memory parser tests only Step 4 (`~28 ns`), ignoring kernel `sk_buff` allocation and softirq (`~400 ns`), `libpcap` ring extraction (`~150 ns`), `Flow` DRAM misses (`~190 ns` under churn), block compression (`~30–90 ns` amortized with multi-ms stall spikes), and WSL2's Hyper-V/9P virtualization boundary.

---

## 5.1 Verification & Measurement Plan (Verify)

1. **Zero-Allocation Proof (`dhat-rs`):** Run a 1M-packet replay under `--features dhat-heap`; verify `dhat-heap.json` shows **0 allocations** (`tot-blocks == 0` after startup) inside `nc_ring::Producer/Consumer`, `nc_parse::parse`, `nc_flow::FlowTable::update`, and `nc_store::BlockBuilder::push`.
2. **Instruction & Cache-Miss Regression (`gungraun` / `cachegrind`):** Add `gungraun` targets for `nc-parse` (happy path vs VLAN/options/DNS) and `nc-store` encode/decode; track `L1d misses`, `LL misses`, and `branch mispredicts` per packet so regressions fail CI even in noisy environments.
3. **CPU & Stall Timeline (`samply` + `--no-rosegment`):** Record 10s high-rate replay (`samply record`) with `.cargo/config.toml` `-Clink-arg=-Wl,--no-rosegment`; verify Capture and Writer run on distinct threads without multi-ms gaps where Writer stalls cause ring saturation.
4. **Coordinated-Omission-Free Ingest Benchmark (`HdrHistogram`):** Run an open-loop replay/veth pacer at 100k, 250k, 500k, and 1M pps for 30s; publish **p50 / p99 / p99.9 / max sojourn latency** (`record_correct`), **ring drops**, **kernel `stats().ps_drop`**, and **CPU clock + `vmmemWSL` P-core affinity state**.
5. **WSL2 `perf` & Storage Sanity Check:** Confirm native `ext4` (`~/`) vs `/mnt/d` never mixes into benchmarks, and verify `dmesg | grep -i perf` before relying on `perf stat` hardware counters inside WSL2.

---

## 5.2 Red-Team Review & Direct Challenges to `about.md`

1. **`about.md` §9 (`#[repr(align(64))]`) causes 128B Spatial-Prefetcher False Sharing:** On Intel 13th-gen, adjacent 64B lines share a 128B prefetch pair; `head` and `tail` bounce across cores. **Must upgrade to `#[repr(align(128))]`** and mandate cached local `head`/`tail` copies.
2. **`about.md` §8 (`immediate_mode` + `capture.next()`) bottlenecks live capture:** `immediate_mode(true)` undermines `TPACKET_V3` block batching, multiplying syscalls; `next_packet()` prevents clean batch drain compared to `for_each()` / `pcap_dispatch`.
3. **`about.md` §7 & §12 (Writer thread synchronously compressing + flushing 65k-pkt blocks) creates ring-overflow stalls:** Running LZ4/Zstd compression + `write()` on the same thread that drains `nc-ring` induces **2–6 ms blind spots** every block boundary. Either size `nc-ring` >= 16,384 slots (3 MiB) to absorb stalls or offload block compression/disk I/O to a 3rd background flusher thread via double-buffered blocks (putting Writer on P-core 1, Flusher on P-core 2 or E-core).
4. **`about.md` §11 (`Flow` struct with `Option<u64>` + `rtt_samples`) blows L3 cache:** At ~160 B/entry, 100k flows exceed the 12 MB L3 cache, forcing ~60 ns DDR4 DRAM misses. Compact `Flow` to **<=64 B (1 cache line)** and enforce a hard `MAX_FLOWS` cap with O(1) slot-reuse eviction.
5. **`about.md` §12 (Scalar LEB128 varints + unspecified CRC32)** leaves 10x–20x query decode speed on the table: LEB128 mispredicts per byte on query scans; use **`crc32c`** (hardware SSE4.2) for block integrity and **Stream VByte / `varint-simd`** for 32-bit/delta columns.
6. **`about.md` §21 (Criterion-only benchmarks without Coordinated Omission or WSL2 warnings):** Criterion microbenchmarks hide block-flush tail spikes, dropped-packet omission, laptop thermal droop, and WSL2 `/mnt/c` 9P traps.

---

## 5.3 Architecture Decision Records (ADRs)

| ID | Decision | Rationale | Tradeoff / Cost | Reversal Cost |
|---|---|---|---|---|
| **ADR-08-01** | **128-byte align (`#[repr(align(128))]`) ring `head`/`tail`, enforce local cached indices, and default `nc-ring` to `16,384` slots (3.0 MiB)** | Defeats Intel 128B L2 spatial-prefetcher false sharing and keeps the entire ring inside 25% of the 12 MB L3 cache while buffering ~16–32 ms bursts. | Uses +128 B struct padding; 16k slots absorbs up to ~16 ms stalls at 1M pps (larger stalls drop unless flusher is offloaded). | **Trivial** (constant + attribute change in `nc-ring`). |
| **ADR-08-02** | **Cap `Flow` hot struct to `<= 64 bytes` (`#[repr(C)]`), key with `ahash` in `hashbrown`, and bound table size with fixed-slot clock eviction** | Fits 1 cache line per flow (no multi-line DDR4 chase), cuts SYN-flood L3 pressure in half, and guarantees 0 heap reallocs on the hot path. | Drops per-flow RTT sample history in favor of EWMA `rtt_us` + `min/max`; slight accuracy loss under extreme flow churn. | **Low** (localized to `nc-flow`). |
| **ADR-08-03** | **Offload block compression + disk write (double-buffered 2× `BlockBuilder`) or verify `16k`-slot ring margin; use `crc32c` + `lz4_flex` default (`zstd` optional)** | Prevents 2–6 ms block compression/flush spikes from stalling `nc-ring` consumer; hardware SSE4.2 `crc32c` costs ~1 ns/pkt; `lz4_flex` runs pure Rust with minimal stall tail. | Double-buffered `BlockBuilder` adds ~4–6 MB RSS and one thread handoff per 65,536 packets. | **Low–Medium** (interface between `BlockBuilder` and disk sink). |
| **ADR-08-04** | **Default `libpcap` to `TPACKET_V3` batched mode (`timeout(10)`, `buffer_size(32 MB)`, `for_each`/`pcap_dispatch`), gating `immediate_mode(true)` behind `--low-latency`** | Preserves `TPACKET_V3` block wakeup amortization; `immediate_mode` is reserved strictly for low-pps interactive UI demos. | Adds up to 10 ms capture-to-ring visibility delay during quiet traffic. | **Trivial** (CLI/capture flag in `nc-capture`). |
| **ADR-08-05** | **Keep `nc-parse` scalar branch-minimized with a fast Ethernet+IPv4+TCP/UDP path; apply SIMD strictly to `crc32c`, `memchr`, `hashbrown`, and columnar query decode (`Stream VByte` / AVX2 filters)** | Variable packet headers have serial length dependencies that hurt SIMD; columnar queries and CRC32C achieve 10x–40x gains with vectorization. | Column format uses Stream VByte/SIMD-friendly layout for `u32` deltas instead of uniform LEB128 across all columns. | **Medium** (wire/disk format versioning in `nc-store`). |
| **ADR-08-06** | **Standardize profiling on `samply` + `--no-rosegment`, `dhat-rs` zero-alloc gate, `gungraun` CI checks, and open-loop `HdrHistogram::record_correct` ingest benchmarks inside native WSL2 `ext4`** | Fixes Rust `1.97.1` `lld` stack unwinding, bypasses WSL2 Hyper-V PMU gaps via `cachegrind`/`gungraun`, prevents 9P I/O skew, and eliminates Coordinated Omission. | Requires building `perf` from `WSL2-Linux-Kernel` if kernel sampling is needed and pinning `vmmemWSL` to P-cores on Windows host. | **Trivial** (`.cargo/config.toml` + benchmark harness). |
