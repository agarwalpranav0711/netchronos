# Domain 17: Honest Benchmarking, Profiling & Performance Methodology for NetChronos

**Priority:** P0  
**Date:** 2026-12-14  
**Builder Profile:** 2nd-year B.Tech CS  
**Target Hardware & OS:** ASUS Vivobook 16X (`K3605VC`), Intel Core i5-13420H (8C/12T hybrid: 4 P-cores / 8T up to 4.60 GHz + 4 E-cores / 4T up to 3.40 GHz, 2.10 GHz base, 7 MB L2, 12 MB L3, 45 W base / 115 W max turbo), 16 GB RAM (8 GB soldered + 8 GB DDR4 SO-DIMM), PCIe 4.0 x4 NVMe, no RJ45 Ethernet port (Wi-Fi 6E only), Windows 11 + WSL2 Ubuntu-22.04 (`D:\wsl`), `D:\` ~123 GB free, `C:\` restricted.  
**Reference Specification:** `d:\WebDev PROJECTS\NETChronos\about.md` (especially Sections 7–12, 18, 20, 21, 24, 25).

---

## Section A — Executive Diagnosis & Critique of `about.md`

`about.md` Section 21 already sets the right ethical posture ("publish only measured numbers", "do not claim wire speed", "microsecond-resolution software timestamps"). However, executing Section 21 verbatim on an `i5-13420H` Windows 11 + WSL2 laptop will produce **broken cold-cache numbers, misleading tail latencies, and hybrid-core variance** due to eight concrete gaps:

1. **Conflating Microbenchmarks and Macrobenchmarks (Section 21, Rule 1, line 807):**  
   `about.md` states *"Measure with Criterion (`cargo bench`) in release mode."*  
   - **Why it breaks:** Criterion runs 3s warmup + 5s measurement (~100 samples in tight loops). Running *"Query latency: 10 ms window at 1M and 5M packets, warm and cold"* or *"Ingest-to-disk throughput"* inside Criterion **destroys cold-cache state on iteration 2**, warms CPU branch predictors, and takes tens of minutes at 50M packets (inducing laptop thermal throttling). Furthermore, `cargo bench` does not take `--release`—it uses Cargo's `[profile.bench]`.
2. **Stale Tooling & Omitted `[profile.bench]` (Section 18, lines 689 & 708–712):**  
   - Line 689 recommends `cargo install cargo-criterion`. In 2026, `cargo-criterion` lags behind `criterion 0.8.x` and is semi-dormant; standard `cargo bench` with `criterion = { version = "0.8", features = ["html_reports"] }` is preferred.  
   - `Cargo.toml` defines `[profile.release]` (`lto = "fat"`, `codegen-units = 1`, `debug = true`) but leaves `[profile.bench]` implicit. While `[profile.bench]` inherits `release` defaults in Cargo, explicitly declaring `[profile.bench]` with `debug = true` and `-C force-frame-pointers=yes` ensures `samply`/`perf` stack unwinding works cleanly, while keeping a fast-iteration profile (`lto = "thin"`) prevents 10-minute compile loops on a 16 GB laptop.
3. **Blindness to Hybrid P-Core / E-Core & WSL2 Hyper-V Virtualization (Section 18 line 235, Section 21 lines 808 & 820):**  
   - Inside WSL2, Hyper-V abstracts physical cores into uniform vCPUs. Running `taskset -c 0-1` inside Ubuntu pins to *guest vCPUs*, which Windows Thread Director can still migrate onto 3.4 GHz E-cores or co-schedule onto SMT siblings of the same P-core—creating bimodal latency distributions and false cache-sharing artifacts in the SPSC ring buffer bench (line 819).
   - The `ASUS Vivobook K3605VC` has **no built-in RJ45 Ethernet port** (Wi-Fi 6E only), and WSL2 mirrored networking runs `libpcap` over virtualized `AF_PACKET` sockets rather than direct NDIS driver hooks. Live capture benchmarks in WSL2 therefore measure **kernel `veth` + `AF_PACKET` + NetChronos**, not physical wire capture.
4. **The WSL2 Double-Cache Trap (Section 21, line 812 & 823):**  
   - Running `echo 3 > /proc/sys/vm/drop_caches` inside WSL2 drops only the **Linux guest page cache**. Because `D:\wsl\ext4.vhdx` is an NTFS file on Windows 11, its blocks remain hot in the **Windows host Standby List**. A "cold query" benchmark on WSL2 without clearing Windows Standby List reads from host RAM (~50 µs), not NVMe (~200–800 µs), creating fake sub-millisecond cold-query claims.
5. **Coordinated Omission in Live Capture & Ring Latency (Section 21, lines 819–820):**  
   - Measuring writer per-packet parse time or closed-loop `replay` hides queueing delay during block compression + disk flush stalls (`block flush: encode + compress + write`). Under saturation or periodic flush spikes, packets wait tens of milliseconds in the SPSC ring or kernel `AF_PACKET` buffer while in-thread timers report ~300 ns.
   - Line 820 says *"watch drop counters; report the knee"* without specifying **window duration** (1s burst fits in kernel `SO_RCVBUF` + 115 W PL2 Turbo, whereas 60s hits PL1 thermal steady state) or separating **sender shortfall**, **kernel `pcap::Stats::dropped`**, and **NetChronos `dropped_ring`**.
6. **RSS Conflation with `mmap` (Section 12 line 522 & Section 21 line 825):**  
   - Line 522 uses `memmap2` for segment reads, and line 825 asks for *"Peak RSS during ingest and during query"*. Faulting pages from an `mmap`-backed 50M-packet file inflates `VmHWM`/`VmRSS` via `RssFile` page-cache mappings even when heap usage is < 10 MB. Total RSS must be split into `RssAnon` (private heap/stack) + `RssFile` + `dhat` peak live heap bytes.
7. **`PacketMeta` Size & 50M-Packet RAM Math (Section 12 line 509 & Section 21 line 824):**  
   - Line 509 writes *"Raw struct: ~32 bytes"*, but `PacketMeta` in lines 382–394 sums to **36 bytes** of fields (`u64` + 3×`u32` + 3×`u16` + 2×`u8` = `8 + 12 + 6 + 2 + 8` = 36 bytes), which pads to **40 bytes** under `#[repr(C)]` alignment (or 36 bytes under `#[repr(Rust)]` reordering—verify with `std::mem::size_of::<PacketMeta>()`!).
   - A 50M-packet raw pcap averages ~4–5 GB on disk; `50M × 40 B` raw structs = 2.0 GB. Inside WSL2 (which defaults to 50% of 16 GB host RAM = **8 GB** unless `.wslconfig` raises it, while `C:\` is restricted), loading 50M packets carelessly triggers guest OOM or swap thrashing onto `ext4.vhdx`.
8. **Weak Fuzzing Metric (Section 21, line 826):**  
   - *"Hours run, crashes found and fixed"* ignores `exec/s`, corpus size, and edge coverage. Reporting **total executions, corpus count, and branch/edge coverage %** is far more credible to senior engineers.

---

## Section B — Rust Benchmarking & Profiling Toolchain (2026 Standard)

### 1. Crate & Tool Selection

| Tool / Crate | 2026 Version & MSRV | Role in NetChronos | Key Mechanism & Why Selected |
|---|---|---|---|
| **`criterion`** | `0.8.2` (MSRV Rust `1.86.0`) | Microbenchmarks (`nc-parse`, `nc-ring` ops, `nc-store` block encode/decode) | Statistical outlier flagging (Tukey IQR, keeps samples), 100k bootstrap CIs, median/MAD & Welch's t-test baseline diffs. Note: `criterion::black_box` is **deprecated**—use `std::hint::black_box`. |
| **`divan`** | `0.1.21` (MSRV Rust `1.80.0`) | Allocation-enforcing microbenchmarks & multi-threaded ring contention | `divan::AllocProfiler` tracks exact heap alloc counts & bytes per iteration—can fail CI if hot-path parser/ring allocates > 0 bytes. |
| **`gungraun`** | `0.20.x` (successor to EOL `iai-callgrind`) | Deterministic CI regression checks (instruction & L1/LL cache miss counts) | Runs under Valgrind Callgrind/Cachegrind once per target; immune to WSL2 clock/thermal noise. *(Note: `iai-callgrind` is EOL; migrate directly to `gungraun`.)* |
| **`hdrhistogram`** | `7.6.0` | Macrobenchmarks (`nc-cli bench`), sojourn latency, coordinated-omission correction | Fixed-precision log-linear latency histograms (p50, p95, p99, p99.9, p99.99) + `record_correct(val, expected_interval)` for open-loop stall correction. |
| **`dhat`** | `0.3.3` | Exact heap profiling (`nc-flow`, `nc-store`, `nc-server`) | `#[global_allocator]` wrapper (`dhat::Alloc`) behind `--features dhat-heap`; proves zero-allocation fast path and measures true peak live heap (`t-gmax` bytes). |
| **`samply`** | CLI profiler | CPU flamegraphs in WSL2 (`profiler.firefox.com`) | Uses `perf_events` with automatic `cpu-clock` software-timer fallback when WSL2 Hyper-V blocks hardware PMU counters (`perf_event_paranoid=-1`). |

> [!WARNING]
> Do **not** install `cargo-criterion` as recommended in `about.md` line 689; run `cargo bench` directly with `criterion = "0.8"`. Also, run `gungraun` only inside WSL2 Ubuntu (Valgrind does not run natively on Windows).

### 2. `[profile.bench]` vs. `[profile.release]` Configuration

In workspace `Cargo.toml` (and keep `CARGO_TARGET_DIR` on `D:\`—never `C:\`):

```toml
[profile.release]
opt-level = 3
lto = "thin"           # Fast daily iteration on 4P+4E / 16 GB RAM
codegen-units = 1
debug = 1              # Line-tables + function names for samply/dhat without huge binaries

[profile.release-final]
inherits = "release"
lto = "fat"            # Used ONLY for final published benchmark numbers

[profile.bench]
inherits = "release"
debug = true           # Full DWARF symbols for profiling microbenches
lto = "fat"            # Matches final release codegen so inlining across crates isn't artificially crippled
codegen-units = 1
```

For accurate stack unwinding in `samply`/`perf` inside WSL2 (where DWARF unwinding can stall or drop frames), compile profiled runs with frame pointers:
```bash
RUSTFLAGS="-C force-frame-pointers=yes" cargo bench --bench parse_bench
```

### 3. Microbenchmark Hygiene (`criterion 0.8` + `std::hint::black_box`)

**Common failure mode:** Benchmarking a single static `&[u8]` packet slice in a tight loop lets LLVM keep the slice hot in L1d (32–48 KB) and train the branch predictor to 100% accuracy.

```rust
use std::hint::black_box;
use criterion::{criterion_group, criterion_main, BatchSize, Criterion, SamplingMode, Throughput};
use nc_parse::parse_packet;

fn bench_parse_mawi_corpus(c: &mut Criterion) {
    // Pre-split real/mixed packet slices (e.g., 10,000 frames from MAWI slice, > L3/L2 budget)
    let packets: Vec<Vec<u8>> = load_fixture_frames("testdata/mawi_10k_slice.pcap");
    let total_bytes: u64 = packets.iter().map(|p| p.len() as u64).sum();

    let mut group = c.benchmark_group("nc_parse_corpus");
    group.throughput(Throughput::Elements(packets.len() as u64));
    group.warm_up_time(std::time::Duration::from_secs(5));
    group.measurement_time(std::time::Duration::from_secs(10));

    group.bench_function("parse_10k_mixed_headers", |b| {
        b.iter(|| {
            let mut ok_count = 0u64;
            for pkt in &packets {
                // black_box on both input slice pointer/len and parsed PacketMeta result
                if let Ok(meta) = parse_packet(black_box(pkt.as_slice())) {
                    black_box(&meta);
                    ok_count += 1;
                }
            }
            black_box(ok_count)
        })
    });
    group.finish();
}

criterion_group!(benches, bench_parse_mawi_corpus);
criterion_main!(benches);
```

- **Why sweep a 10,000-packet mixed slice (`~1.2 MB`) instead of 1 packet?** It defeats trivial constant propagation, exercises real TCP/UDP/VLAN/fragment branches, and reports an honest amortized throughput (`Mpps` and `MB/s` separately via two groups or `Throughput::Elements` + derived `Bytes`).
- **Statistical reporting rules:**
  - Report **Median (p50)** and **MAD** (Median Absolute Deviation) or **IQR**, plus Criterion's **95% bootstrap confidence interval**.
  - Never delete outliers silently. Criterion flags *mild* and *severe* high outliers via Tukey's IQR rule—if severe outliers exceed **5%**, diagnose noisy neighbors, E-core migration, or thermal throttling rather than deleting points.
  - For regression checks between commits, rely on Criterion's baseline comparison (`--save-baseline` / `--baseline`, Welch's t-test + bootstrap) or `gungraun` instruction deltas.

---

## Section C — Hardware & OS Reality: Intel `i5-13420H` + Vivobook `K3605VC` + Windows 11 / WSL2

Benchmarking on a consumer hybrid-core laptop inside WSL2 introduces four major physical distortions that senior engineers spot immediately:

### 1. Hybrid CPU Architecture (`i5-13420H`: 4P + 4E, 12 Threads)
- **P-cores (4 cores / 8 threads via Hyper-Threading):** 2.10 GHz base, up to **4.60 GHz** Turbo, full out-of-order window, larger private L2.
- **E-cores (4 cores / 4 threads, no HT):** up to **3.40 GHz** Turbo, narrower pipeline, shared cluster L2.
- **Shared LLC:** 12 MB Intel Smart Cache; 7 MB total L2; 16 GB DDR4 (dual-channel if 8+8).
- **The WSL2 Affinity Trap:** Hyper-V presents WSL2 with uniform virtual CPUs (`/proc/cpuinfo` hides P-core vs E-core topology). Running `taskset -c 0,2` inside Ubuntu **does not guarantee P-core execution**—Windows Thread Director + Hyper-V can float `vmmemWSL` vCPUs onto 3.4 GHz E-cores mid-benchmark, causing 25–40% throughput drops and bimodal latency tails.
- **Mandatory Two-Layer Pinning Protocol:**
  1. **Host Layer (Windows PowerShell):** Identify P-core logical processor indices in Task Manager (`Performance -> CPU -> Logical processors` or Sysinternals `coreinfo`)—on Intel hybrid CPUs, P-cores with HT occupy the lower contiguous block (typically logical CPUs `0..7`, mask `0xFF`, while E-cores occupy `8..11`, mask `0xF00`; **verify on your machine before running**). Lock `vmmemWSL` strictly to P-cores:
     ```powershell
     $p = Get-Process -Name "vmmemWSL" -ErrorAction Stop
     $p.ProcessorAffinity = 0xFF   # Adjust to verified P-core logical CPU bitmask
     ```
  2. **Guest Layer (WSL2 Ubuntu):** Pin single-core parser benchmarks to one vCPU (`taskset -c 0`). For the **two-thread SPSC ring benchmark and capture pipeline**, pin Producer and Consumer to **distinct physical P-cores—NEVER SMT siblings!**  
     - Because P-core 0 has HT siblings `(0, 1)` sharing L1d, L2, and execution ports, pinning Producer to `0` and Consumer to `1` creates artificial L1/L2 contention and execution port stalls. Pin Producer to `vCPU 0` and Consumer to `vCPU 2` (or `sched_setaffinity` inside `nc-cli`), and report the exact `(producer_cpu, consumer_cpu)` mapping.

### 2. Thermal Throttling (PL2 -> PL1) & Power Policy
- The `i5-13420H` allows **115 W max turbo (PL2)** for short bursts before dropping to **35–45 W sustained base power (PL1)**—and on thin dual-heatpipe laptops like the `K3605VC` (sharing cooling with an NVIDIA RTX 3050), sustained all-core heat saturates chassis cooling within **30–90 seconds**.
- **Rules for every published run:**
  1. **AC Power Only:** Never benchmark on battery (Windows lowers PL1/PL2 and parks cores aggressively).
  2. **Windows Power Mode = Best Performance** + ASUS MyASUS fan mode = **Performance**. Keep the RTX 3050 idle (close browsers/GPU apps).
  3. **Separate Burst vs. Thermal Steady State:** Microbenchmarks (< 15s) need a **30s cooldown gap** between heavy groups so PL2 doesn't throttle halfway through. Macrobenchmarks (`sustained live capture knee`, `50M ingest`) MUST run **>= 60 seconds** (or log per-10s windows) so numbers reflect **thermal steady-state PL1**, not a 5-second PL2 spike.

### 3. WSL2 Clock, Storage I/O & `C:\` Isolation
- **Timer / Clocksource:** Inside WSL2, verify Hyper-V exposes stable TSC via vDSO:
  ```bash
  cat /sys/devices/system/clocksource/clocksource0/current_clocksource
  # Must print: tsc
  ```
  `std::time::Instant::now()` on `tsc` + vDSO takes ~10–25 ns. If Hyper-V falls back to synthetic timers/MSRs, timing tight loops inflates dramatically—abort and report if `current_clocksource != tsc`.
- **Storage Paths (`ext4.vhdx` vs 9P vs `C:\`):**
  - **NEVER** store benchmark pcaps, `target/`, or segment files under `/mnt/c` or `/mnt/d`—every syscall crosses the 9P RPC bridge and destroys metadata/append latency.
  - Because WSL2 Ubuntu lives in `D:\wsl` (`ext4.vhdx` on `D:\` with ~123 GB free) and `C:\` is restricted:
    - Keep all source, `target/`, datasets, and segments inside WSL2 native ext4 (`~/netchronos`, physically backed by `D:\wsl`).
    - If running any Windows-native Npcap binary, set `CARGO_TARGET_DIR=D:\WebDev PROJECTS\NETChronos\.target-win` and `TMPDIR` on `D:\` so **zero bytes write to `C:\`**.
  - Exclude `D:\wsl` from Windows Defender real-time scanning (if permitted by host policy), or explicitly state Defender active scanning as a background factor in `docs/benchmarks.md`.

### 4. Capture & Profiling Limits on `K3605VC` + WSL2
- **No RJ45 Port + Mirrored Mode `AF_PACKET` Caveat:** Without a physical Ethernet NIC (or external USB-C GbE dongle), live `libpcap` capture in WSL2 mirrored mode talks to virtualized `AF_PACKET` sockets that exhibit bursty delivery and fail promiscuous wire capture. Therefore:
  - Use a Linux **`veth` pair** inside WSL2 (`ip link add veth0 type veth peer name veth1`) for reproducible open-loop capture knee tests.
  - Label those results explicitly as **`veth` kernel-to-user-space `AF_PACKET` + NetChronos sustained rate**, NOT physical NIC wire-speed.
  - Optional supplement: validate real live capture functionality on Windows Npcap (`Wi-Fi` or loopback adapter) for demo/correctness, clearly distinguishing its throughput from Linux `veth`.
- **Profiling inside WSL2:** Stock `linux-tools-common` does not match Microsoft's WSL2 kernel, and Hyper-V hides hardware PMU events (`cycles`, `LLC-load-misses`). Set `sudo sysctl -w kernel.perf_event_paranoid=-1` and use **`samply record`** (which seamlessly falls back to `cpu-clock` timer sampling at 1–4 kHz) for CPU flamegraphs, plus `perf` built from `WSL2-Linux-Kernel/tools/perf` only if needed.

---

## Section D — Cold vs. Warm OS Page Cache Methodology (and the WSL2 Double-Cache Trap)

Query benchmarks (`10 ms window` and `full-range aggregate` at 1M / 5M / 50M packets) are meaningless unless page-cache residency is explicitly controlled and verified.

### 1. Native Linux Cache Controls
- **Evict per-file cleanly:** `vmtouch -e <segment_dir>` (calls `posix_fadvise(..., POSIX_FADV_DONTNEED)` under the hood) and verify `0/N pages (0%)` resident via `vmtouch <segment_dir>`.
- **Evict system-wide Linux page cache, dentries, inodes:**
  ```bash
  sync && echo 3 | sudo tee /proc/sys/vm/drop_caches
  ```
- **Warm cache pre-load:** `vmtouch -t <segment_dir>` (or one unmeasured warmup pass), verifying `100%` resident before measuring.

### 2. Windows Native Caveats
- Windows has **no per-file equivalent** to `POSIX_FADV_DONTNEED`.
- Reopening a file does **not** clear the Windows **Standby List**.
- `FILE_FLAG_NO_BUFFERING` forces sector-aligned uncached reads (good for raw disk I/O tests, but alters NetChronos's `mmap` / buffered-read codepath).
- Clearing Windows cache for an unmodified binary requires flushing the global **Standby List** via Sysinternals **RAMMap** (`Empty -> Empty Standby List`) or `EmptyStandbyList.exe` (Admin).

### 3. The WSL2 Double-Caching Trap & Two-Tier Cold Protocol

```
NetChronos Query (mmap / read)
   ├──► [Layer 1: WSL2 Linux Guest Page Cache]  ◄── cleared by `drop_caches` / `vmtouch -e`
   └──► [Layer 2: Windows Host NTFS Standby List caching D:\wsl\ext4.vhdx] ◄── NOT cleared by Linux `drop_caches`!
          └──► [Layer 3: Physical PCIe 4.0 x4 NVMe SSD]
```

If you only run `drop_caches` in Ubuntu, Layer 2 still holds `ext4.vhdx` blocks in Windows host RAM—your "cold" benchmark measures Hyper-V VHDX virtual block read from **host RAM**, not NVMe!

**NetChronos Mandatory Cache States (report all three separately—never collapse them):**

| Cache State Label | How Prepared | What It Actually Measures | When Used |
|---|---|---|---|
| **Warm (Guest-Hot)** | `vmtouch -t` or 1 full warmup scan; verify `100%` in `vmtouch` | Pure decode, index binary search, block skipping, and memory bandwidth | Iterated multi-sample median/MAD/p99 via `nc-cli bench-query` |
| **Guest-Cold / Host-Warm** | `vmtouch -e` + `sync; echo 3 > /proc/sys/vm/drop_caches` inside WSL2; verify `0%` in `vmtouch` | Linux page-fault + virtual SCSI `ext4.vhdx` traversal + Windows host RAM hit | Fast WSL2 development regression checks (must be labeled *"Host-Warm"*) |
| **True-Cold (Guest + Host Evicted)** | Run `sync; echo 3 > /proc/sys/vm/drop_caches` inside WSL2 **AND** flush Windows Standby List (RAMMap / `EmptyStandbyList` Admin, or `wsl --shutdown` -> cold restart -> single-shot run) | True end-to-end PCIe 4.0 NVMe I/O + block footer/index traversal from disk | **Required for final published cold-query numbers** (5–10 independent single-shot trials, report median + min/max + p95) |

---

## Section E — Coordinated Omission & Honest Live-Capture Knee Measurement

### 1. Why Closed-Loop & In-Thread Timing Lie (Gil Tene's Coordinated Omission)
Suppose NetChronos ingests at 200,000 pps (expected inter-packet interval = `5 µs`). Every 65,536 packets (~327 ms), the Writer thread flushes a compressed columnar block to `ext4.vhdx`, stalling for **40 ms**.
- **What naive timing reports:** Measuring `parse + flow_update` inside the Writer thread reports **p50 = 280 ns, p99 = 1.2 µs**—because the Writer wasn't timing packets while blocked on `write()`! Even a closed-loop generator that waits for the consumer stops sending during the 40 ms stall.
- **What actually happened:** **8,000 packets** piled up in the SPSC ring (or dropped!) waiting up to **40 ms** to be committed. Ignoring that queue wait time is **Coordinated Omission**.

### 2. Measuring End-to-End Sojourn Latency Honestly (`hdrhistogram 7.6.0`)
1. **Timestamp at Capture Boundary:** Capture thread stamps `slot.enqueue_ts_ns = monotonic_ns()` (vDSO `CLOCK_MONOTONIC`) right as it reads from `libpcap` into the SPSC ring slot.
2. **Compute Sojourn at Commit Boundary:** Writer thread computes `sojourn_ns = monotonic_ns().saturating_sub(slot.enqueue_ts_ns)` *after* parsing, flow update, and block push/flush completes.
3. **Open-Loop Correction (`record_correct`):** When benchmarking against a fixed offered rate $R$ pps (expected arrival interval $\Delta = 10^9 / R$ ns), if the capture thread itself stalls for $S > \Delta$ ns between polls, record via:
   ```rust
   // hdrhistogram = "7.6.0"
   hist.record_correct(sojourn_ns, expected_interval_ns)?;
   ```
   `record_correct` back-fills synthetic samples at `sojourn - k * expected_interval` so a 40 ms capture-thread stall properly weighs thousands of delayed packets in `p99` and `p99.9`, rather than counting as 1 sample.

### 3. Open-Loop "Drop-Free Knee" Protocol (Replacing `about.md` line 820)
1. **Setup:** Create a `veth` pair (`veth0 <-> veth1`) inside WSL2. Pin `tcpreplay` to P-core A (`vCPU 0`) and NetChronos Capture + Writer threads to P-cores B & C (`vCPU 2`, `vCPU 4`), with Windows `vmmemWSL` locked to P-cores.
2. **Preload Generator:** Use `tcpreplay --intf1=veth0 --pps=$RATE --pps-multi=16 --preload-pcap --loop=0 maWi_64_to_1500_slice.pcap` so the generator does not stall on disk I/O. Verify `tcpreplay` actual achieved transmit pps matches `$RATE` within ±1% (if the generator itself saturates CPU, you have not stressed NetChronos).
3. **Run Duration:** **60 seconds minimum** per rate step (after 10s warm-up), covering PL2->PL1 thermal decay and multiple 65,536-packet segment block flushes.
4. **Rate Sweep:** Binary/step search $R \in \{25\text{k}, 50\text{k}, 100\text{k}, 150\text{k}, 200\text{k}, 250\text{k}, \dots\}$ pps.
5. **Dual Drop Accounting:** Report **all three**:
   - **Generator Sent (`tx_pkts`):** packets emitted on `veth0`.
   - **Kernel `AF_PACKET` Drops (`pcap::Stats::dropped`):** packets dropped before NetChronos `next_packet()` ever saw them (tune `--pcap-bufsize`, e.g., 32 MB, and record that setting!).
   - **SPSC Ring Drops (`dropped_ring`):** packets dropped by NetChronos when Writer fell behind.
6. **Report the Knee, Not a Single Peak:**  
   - **Sustained Drop-Free Knee ($R_{\text{knee}}$):** highest rate with **0 ring drops AND 0 kernel drops** across the full 60s thermal steady-state run.
   - Publish a **knee curve table** at $0.5 R_{\text{knee}}$, $0.8 R_{\text{knee}}$, $1.0 R_{\text{knee}}$, and $1.2 R_{\text{knee}}$ showing actual pps, kernel drop %, ring drop %, and sojourn `p50` / `p99` / `p99.9`.

---

## Section F — Memory, Zero-Allocation Verification & 16 GB Budget Management

### 1. Proving Zero Hot-Path Allocation
- Wrap hot-path benchmarks (`nc-parse`, `nc-ring::try_push`/`try_pop`) with `divan::AllocProfiler` or a `dhat` (`0.3.3`) integration test asserting:
  ```rust
  let stats = dhat::HeapStats::get();
  assert_eq!(stats.total_blocks, baseline_blocks); // 0 allocations during steady-state packet loop
  ```
- Remember: `Vec` growth in `nc-flow` (new flows) or `nc-store` (block buffers) must be **pre-allocated/capped** or explicitly excluded from the "zero-alloc capture/parse hot path" claim. State exactly which stages allocate (e.g., `FlowTable` fixed capacity vs dynamic slab; `BlockBuilder` reusable buffer cleared via `.clear()` without reallocation).

### 2. Separating `VmHWM` from Private Heap (`mmap` Caveat)
Because `nc-store` reads segments via `memmap2`, OS Peak RSS (`VmHWM` from `/proc/self/status` or `/usr/bin/time -v`) includes **faulted file-backed page cache (`RssFile`)**, not just NetChronos's RAM footprint. For every ingest and query benchmark, record **three metrics** from `/proc/<pid>/smaps_rollup` + `dhat`:
1. **`dhat` Peak Live Heap (`t-gmax`):** exact Rust allocator bytes live at peak.
2. **Private Anonymous RSS (`RssAnon`):** process heap + thread stacks + SPSC ring allocation.
3. **File-Backed Mapped RSS (`RssFile`) & Total `VmHWM`:** OS page-cache pages mapped via `mmap`.

### 3. Fitting 50M-Packet Benchmarks on a 16 GB Windows + WSL2 Machine
- `50M` packets × `~80 B` average pcap record ≈ **4.0 GB pcap file**; `50M × 40 B` raw `PacketMeta` = **2.0 GB**; plus flow table + 1 ms aggregates + OS cache.
- On a 16 GB laptop where Windows 11 consumes ~5–6 GB, WSL2's default 50% memory cap (**8 GB**) leaves tight headroom during 50M-packet tests.
- **Rules:**
  1. Stream the 50M-packet synthetic/concatenated pcap from disk (`BufReader` / chunked reader)—never `fs::read()` a 4 GB pcap into a `Vec<u8>`.
  2. Cap `FlowTable` entries (e.g., 250k–1M flows with LRU/timeout eviction) and document the cap, so a high-cardinality synthetic trace cannot OOM `vmmemWSL`.
  3. Close heavy Windows apps (Chrome/VS Code tabs) during 50M macro runs and log free memory via `free -h` before and after.

---

## Section G — Dataset Selection, Synthetic Generators & Reproducibility Protocol

Senior engineers dismiss benchmarks run only on uniform zero-filled packets or discredited ML datasets. NetChronos uses a **3-tier corpus** stored inside WSL2 ext4 (`~/netchronos/benchdata/`, backed by `D:\wsl`, with SHA-256 checksums checked into Git):

| Tier | Dataset | Purpose & Characteristics | Known Caveats / Honesty Disclosure |
|---|---|---|---|
| **Tier 1: Golden & Edge Cases** | **Wireshark SampleCaptures** (checked-in small pcaps, < 5 MB total) | Correctness & fuzz seed corpus: 802.1Q VLAN tags, IPv4 options (`IHL > 5`), IPv4 fragments, truncated `caplen < wirelen`, DNS compression pointer loops, TCP SYN/RST/retransmits. | Too small for throughput/storage scale benchmarks; used strictly for `tshark` golden parity & parser edge-case branches. |
| **Tier 2: Real Backbone Traffic** | **MAWI / WIDE `samplepoint-F`** (15-min header-only `.pcap.gz` trace, sliced to 1M & 5M packets) | **Primary real-world benchmark** for parser throughput, flow-table eviction churn, delta-of-delta timestamp compression, and IP/port dictionary/RLE ratios. | Header-only traces (privacy-preserving—matches NetChronos's `snaplen=128` header model). Contains genuine backbone asymmetries, scanning noise, and bursty arrivals. |
| **Tier 3: Seeded Synthetic + Scripted Incidents** | **Deterministic Seeded Generator (`nc-cli gen-pcap --seed 20261214`)** + **`scapy` / `tc netem` incident scripts** | **Scale & Incident benchmarks:** 1M, 5M, and 50M packet traces with calibrated Zipfian flow skew (heavy hitters + tail flows), bursty inter-arrival jitter, plus deterministic SYN flood / RST storm / 10% loss scenarios. | **MUST be labeled "synthetic"** whenever reported. Compression & cache-locality results on synthetic data must always sit next to **MAWI real-trace** results to prove compression is not artificially inflated by repetitive headers. |

### Why CIC-IDS2017 and UNSW-NB15 Are Quarantined
Do **not** benchmark NetChronos compression, throughput, or incident accuracy against **CIC-IDS2017 CSVs** or **UNSW-NB15**:
- Independent forensic audits (Engelen et al., Lanvin et al.) documented severe **`CICFlowMeter` extraction bugs** (broken bulk features, protocol/IP misparses like `8.0.6.4`, dual-FIN flow splitting) and **misaligned attack timeframe labels** in CIC-IDS2017.
- **UNSW-NB15** exhibits IXIA PerfectStorm testbed artifacts and unrealistic flow/background distributions.
- If a corrected PCAP set (e.g., *LYCOS-IDS2017* PCAPs) is ever used, restrict it to **qualitative sanity testing of heuristic incident thresholds**—never cite it as ground-truth accuracy or throughput proof.

### Reproducibility Hygiene
- Commit a `testdata/MANIFEST.sha256` with exact download URLs + slice commands (`editcap -c 5000000 ...` or `tcpdump -r ... -c 1000000`) for MAWI so anyone can reproduce exact packet counts.
- Seed synthetic generation with an explicit `ChaCha8Rng::seed_from_u64(0x4E43_4852_4F4E_4F53)`—never `rand::thread_rng()`.
- Never store raw 4 GB pcaps in Git; provide a deterministic one-command generator (`cargo run --profile release-final -p nc-cli -- gen-bench-data --out ~/benchdata --seed 42`).

---

## Section H — "Red-Flag" Student Claims vs. Honest Senior-Engineer Replacements

| Claim Senior Engineers Instantly Distrust | Why It Triggers Skepticism | Honest NetChronos Replacement |
|---|---|---|
| *"Captures 10M pps on a laptop!"* | `libpcap`/`AF_PACKET` + single-thread disk/flow pipeline cannot sustain 10 Mpps on a 45 W laptop CPU; usually measures an empty in-memory parser loop or 64B `pktgen` drop counter. | *"In-memory single-core parser sustains **X Mpps** (MAWI slice); end-to-end `veth` capture-to-disk sustains **Y kpps** with 0 ring/kernel drops over 60s."* |
| *"Zero packet drops!"* | Unbounded claim without offered rate, duration, or kernel drop inspection (`pcap::Stats`). | *"Sustained **0 ring drops** and **0 kernel `AF_PACKET` drops** over 60s at **Y kpps** (`veth`, 32 MB libpcap buffer); drop knee observed at **Z kpps**."* |
| *"Microsecond-accurate latency/timestamps!"* | `libpcap` provides kernel **software** timestamps subject to NAPI/interrupt/hypervisor jitter, not NIC hardware PHC timestamps. | *"Microsecond-resolution kernel software timestamps; end-to-end ring-to-block sojourn latency is **p50 = A µs, p99 = B µs** under 80% knee load."* |
| *"99% storage compression!"* | Measured on sequential timestamps (`+1 µs` every packet) and identical 5-tuples (`src=10.0.0.1`), where delta-of-delta + RLE collapses everything to 1 byte/block. | *"Reduces 40 B raw `PacketMeta` to **X B/pkt** on real MAWI backbone headers (**Y:1** ratio) vs **Z B/pkt** on Zipfian synthetic traffic (columnar only vs +LZ4/Zstd ablation)."* |
| *"0.2 ms cold query latency across 50M packets!"* | Measured inside Criterion's 100-sample warm loop, or in WSL2 without clearing Windows host Standby List. | *"10 ms window query across 50M packets: **A ms** warm (`vmtouch -t`), **B ms** guest-cold/host-warm, **C ms** true-cold (guest + Windows Standby List flushed)."* |
| *"Fuzzed for 10 hours with zero crashes!"* | Slow target might do 50 exec/s; 10h could cover 5% of branches. | *"Fuzzed with `cargo-fuzz` for **X hours** (**Y million execs**, **Z exec/s**, **C** corpus inputs, **E%** edge coverage); found and fixed **K** panics/OOB reads."* |
| *"Uses only 15 MB RAM!"* (or *"Has a 1 GB memory leak!"*) | Confuses `dhat` heap usage with `VmHWM` inflated by `memmap2` file-mapped pages. | *"Ingest peak: **A MB** `dhat` live heap / **B MB** `RssAnon`. 50M-pkt query: **C MB** `RssAnon` + **D MB** `RssFile` (`mmap` page-cache)."* |
| *"Detects SYN flood attacks with 100% accuracy!"* | Heuristic detectors tested only on self-authored `scapy` scripts have zero false-positive calibration. | *"Heuristic incident markers (EWMA + hysteresis) trigger reliably on scripted `scapy`/`netem` scenarios; documented false positives on NAT/reordered MAWI paths."* |

---

## Section I — Revised NetChronos Benchmark Matrix (Replacing `about.md` Section 21)

Every published benchmark maps to a **specific tool**, **verified dataset**, **explicit cache/affinity state**, **tail-aware statistics**, and **bottleneck diagnosis**:

| # | Component / Metric | Harness & Tool | Dataset | Pinning & Cache State | Required Metrics (Median + Spread) | What Limits It (Hypothesis to Verify via `samply`) |
|---|---|---|---|---|---|---|
| **1** | **Zero-Copy Parser Throughput** | `criterion 0.8` + `divan` alloc check | (a) MAWI 10k slice (~1.2 MB), (b) Synthetic 64B uniform (labeled baseline) | Windows `vmmemWSL` P-core mask + `taskset -c 0`; Warm L2/L3 vs streaming | `Mpps` & `MB/s` (Median, MAD, 95% CI), `0` heap allocs | Bounds checks + IPv4/TCP branch misprediction on MAWI vs memory bandwidth on uniform |
| **2** | **SPSC Ring Throughput & Ping-Pong Latency** | `criterion 0.8` (streaming) + custom two-thread `rdtsc`/vDSO hist (`hdrhistogram`) | 100M fixed 192 B slots (`u64` seq + `128 B` payload) | Producer `vCPU 0`, Consumer `vCPU 2` (**distinct physical P-cores, NO SMT siblings**) | Throughput (`M items/s`, median/IQR); unbatched & batched latency (`p50`, `p99`, `p99.9`) | Cache-line coherency bounce (`MESI` RFOs on `head`/`tail`) vs `cached_head/tail` amortization |
| **3** | **Sustained Drop-Free Live Capture Knee** | `nc-cli record` + `tcpreplay --pps --preload-pcap` over `veth` | MAWI slice replayed at increasing pps (`60s` per step, thermal steady state) | `tcpreplay` `vCPU 0`, Capture `vCPU 2`, Writer `vCPU 4` (P-cores only) | Highest `R_knee` (`kpps`) with **0 kernel drops AND 0 ring drops** for 60s; sojourn `p50/p99/p99.9` via `record_correct` | Linux `AF_PACKET` copy + `nc-flow` hash lookup + periodic block compression/flush stall |
| **4** | **Full Ingest-to-Disk Throughput** | `nc-cli bench ingest` (single-shot runs × 5) | (a) MAWI 5M slice, (b) Seeded 5M & 50M synthetic (`D:\wsl` ext4) | P-cores pinned; AC plugged in, Performance mode; 60s+ thermal steady | Sustained `kpps` & `MB/s` (median, min/max across 5 runs) + `dhat` heap & `RssAnon` | Writer thread CPU (flow hash + column encode + CRC32) vs `ext4.vhdx` NVMe writeback |
| **5** | **Columnar Storage Compression Ablation** | `nc-cli bench compress` | (a) MAWI 5M slice, (b) Seeded 5M Zipfian synthetic | Deterministic single pass | `Bytes/packet` at 4 stages: `PacketMeta` (`std::mem::size_of`), Column Encodings only, `+LZ4`, `+Zstd`; plus encode/decode `MB/s` | IP/port entropy & timestamp jitter variance (MAWI high-entropy vs synthetic Zipf) |
| **6** | **10 ms Time-Window Query Latency** | `nc-cli bench query --window 10ms` | 1M, 5M, and 50M packet stores (MAWI-5M + Synthetic-50M) | **3 states separately:** Warm (`vmtouch -t`), Guest-Cold (`drop_caches`), **True-Cold** (Standby flushed / WSL restart) | `p50`, `p95`, `p99` over 100 random windows (Warm/Guest-Cold) and 5–10 single-shots (True-Cold); `RssAnon` vs `RssFile` | Warm: column varint/dict decode CPU; True-Cold: PCIe 4.0 NVMe random read latency + page fault |
| **7** | **Full-Range Aggregate Timeline Query** | `nc-cli bench query --full-range` | 5M and 50M stores across explicit **1-hour & 24-hour** time spans (~2,000 target buckets) | Warm & True-Cold | `p50`, `p99` ms; bytes read from disk | Fixed bucket scan cost (~2k–3.6k pre-aggregated buckets), independent of raw packet count |
| **8** | **Fuzzing & Property Coverage** | `cargo-fuzz` (`libFuzzer`) + `proptest` | Seeded Wireshark malformed + MAWI headers | WSL2 P-cores | Total execs, `exec/s`, corpus size, edge coverage %, crashes found & fixed | Bounds/loop-limit branches in `nc-parse` (especially DNS compression jumps) |

---

## Section J — Checked-In Benchmark Report Template (`docs/benchmarks.md`)

Use this exact template in `docs/benchmarks.md` (and link summary numbers in `README.md`):

```markdown
# NetChronos Benchmarks (`v0.1.0`)

## 1. Environment & Hardware Manifest
- **Commit / Rustc:** `<git rev-parse --short HEAD>` / `<rustc --version>` (`[profile.bench]` / `[profile.release-final]`: `opt-level=3`, `lto="fat"`, `codegen-units=1`)
- **Machine:** ASUS Vivobook 16X K3605VC, AC plugged in, Windows Power Mode: Best Performance, MyASUS Fan: Performance
- **CPU:** Intel Core i5-13420H (4 P-cores / 8T up to 4.60 GHz, 4 E-cores / 4T up to 3.40 GHz; 12 MB L3)
- **RAM / Storage:** 16 GB DDR4 / 512 GB PCIe 4.0 NVMe (`D:\wsl\ext4.vhdx`)
- **OS / Kernel:** Windows 11 `<build>` + WSL2 Ubuntu 22.04 (`uname -r`), clocksource=`tsc`
- **CPU Pinning:** Host `vmmemWSL` affinity = `<P-core mask, e.g., 0xFF>`; Guest `taskset` = non-SMT P-cores (`0, 2, 4`)
- **Capture Scope Note:** Laptop lacks built-in RJ45 Ethernet; live capture benchmarks run over a Linux `veth` pair (`libpcap` `AF_PACKET`, `--pcap-bufsize 32MB`) and measure kernel-to-user + NetChronos overhead, not physical NIC line rate.

## 2. Datasets & Checksums
| ID | Source / Generator | Packets | Time Span | SHA-256 (`first 12`) | Reproduce / Fetch |
|---|---|---:|---|---|---|
| `mawi-5m` | MAWI WIDE `samplepoint-F` (headers only) | 5,000,000 | `<span >` | `<sha>` | `scripts/fetch_mawi.sh` |
| `synth-50m` | `nc-cli gen-bench-data --seed 20261214` | 50,000,000 | 3,600 s | `<sha>` | `cargo run --profile release-final -p nc-cli -- gen-bench-data ...` |

## 3. Microbenchmarks (`criterion 0.8.2` + `divan 0.1.21`)
| Benchmark | Dataset | Median (MAD) | 95% Bootstrap CI | Heap Allocs (`divan`) | Bottleneck | Reproduce Command |
|---|---|---:|---:|---:|---|---|
| `nc-parse` single-core | `mawi-10k` | `<X> Mpps` (`<Y> ns/pkt`) | `[lo, hi]` | `0 B / 0 allocs` | `<note>` | `taskset -c 0 cargo bench -p nc-parse` |
| `nc-ring` SPSC streaming | 192 B slots | `<X> M/s` | `[lo, hi]` | `0 B / 0 allocs` | `<note>` | `taskset -c 0,2 cargo bench -p nc-ring` |

## 4. Sustained Live Capture Knee (`veth`, Open-Loop `tcpreplay`, 60s Thermal Steady State)
| Offered Rate | Actual TX | Kernel Drops (`pcap::Stats`) | Ring Drops (`dropped_ring`) | Sojourn p50 | Sojourn p99 (CO-corrected) | Sojourn p99.9 |
|---:|---:|---:|---:|---:|---:|---:|
| `50% knee` | `<kpps>` | `0 (0.00%)` | `0 (0.00%)` | `<us>` | `<us>` | `<us>` |
| `80% knee` | `<kpps>` | `0 (0.00%)` | `0 (0.00%)` | `<us>` | `<us>` | `<us>` |
| **`100% knee`** | **`<kpps>`** | **`0 (0.00%)`** | **`0 (0.00%)`** | `<us>` | `<us>` | `<us>` |
| `120% overload` | `<kpps>` | `<%>` | `<%>` | `<ms>` | `<ms>` | `<ms>` |

## 5. Storage Compression & Ingest Ablation
| Stage | `mawi-5m` (B/pkt) | `mawi-5m` Ratio | `synth-5m` (B/pkt) | `synth-5m` Ratio | Encode MB/s |
|---|---:|---:|---:|---:|---:|
| Raw `PacketMeta` (`size_of`) | `40` (or `36`) | `1.00x` | `40` | `1.00x` | — |
| Columnar encodings only (DoD + dict + RLE) | `<B>` | `<R>x` | `<B>` | `<R>x` | `<MB/s>` |
| Columnar + LZ4 | `<B>` | `<R>x` | `<B>` | `<R>x` | `<MB/s>` |
| Columnar + Zstd (level 3) | `<B>` | `<R>x` | `<B>` | `<R>x` | `<MB/s>` |

## 6. Query Latency & Memory Footprint
| Query | Scale | Cache State | p50 (ms) | p99 (ms) | `dhat` Peak Heap | `RssAnon` | `RssFile` (`mmap`) | Reproduce Command |
|---|---|---|---:|---:|---:|---:|---:|---|
| 10 ms raw window | 5M (`mawi-5m`) | Warm (`vmtouch -t`) | `<ms>` | `<ms>` | `<MB>` | `<MB>` | `<MB>` | `...` |
| 10 ms raw window | 5M (`mawi-5m`) | Guest-Cold / Host-Warm | `<ms>` | `<ms>` | `<MB>` | `<MB>` | `<MB>` | `...` |
| 10 ms raw window | 5M (`mawi-5m`) | **True-Cold (Standby Flushed)** | `<ms>` | `<ms>` | `<MB>` | `<MB>` | `<MB>` | `...` |
| 10 ms raw window | 50M (`synth-50m`) | **True-Cold (Standby Flushed)** | `<ms>` | `<ms>` | `<MB>` | `<MB>` | `<MB>` | `...` |
| Full-range timeline | 50M (`1h` @ `1s` res) | **True-Cold (Standby Flushed)** | `<ms>` | `<ms>` | `<MB>` | `<MB>` | `<MB>` | `...` |

## 7. Explicit Methodology Disclosures & Limitations
- WSL2 `True-Cold` flushed both Linux guest page cache and Windows host Standby List (`RAMMap` / `wsl --shutdown`).
- Incident detectors were evaluated qualitatively on scripted `scapy`/`tc netem` fault injections; false-positive behavior on reordered traffic is documented in `docs/limitations.md`.
```

---

## Section K — Pre-Benchmark Environment Verification Checklist

Run these checks before capturing any published number (all files and artifacts stay on `D:\` / `D:\wsl`; **zero writes to `C:\`**):

1. **Windows Host Prep (PowerShell, AC plugged in):**
   - Set Power Plan to **Best Performance**; close browsers, Discord, and background GPU apps.
   - Verify logical CPU topology (find exact P-core HT logical IDs vs E-core IDs) and pin `vmmemWSL` to P-cores:
     ```powershell
     Get-CimInstance Win32_Processor | Select-Object Name, NumberOfCores, NumberOfLogicalProcessors
     # Pin vmmemWSL strictly to verified P-core mask (example 0xFF for CPUs 0..7):
     (Get-Process vmmemWSL).ProcessorAffinity = 0xFF
     ```
2. **WSL2 Guest Kernel & Storage Sanity (Ubuntu-22.04):**
   - Confirm workspace & testdata reside inside native ext4 (`~`, backed by `D:\wsl\ext4.vhdx`), **not** `/mnt/c` or `/mnt/d`:
     ```bash
     pwd && df -T .
     # Filesystem Type MUST be ext4, NOT 9p
     ```
   - Verify stable TSC vDSO clocksource:
     ```bash
     cat /sys/devices/system/clocksource/clocksource0/current_clocksource
     # MUST print: tsc
     ```
   - Check memory headroom (`>= 6 GB` free before 50M-packet runs):
     ```bash
     free -h
     ```
   - Enable user-space `samply` profiling inside WSL2 session:
     ```bash
     echo '-1' | sudo tee /proc/sys/kernel/perf_event_paranoid
     ```
3. **Cache State Verification:**
   - Install `vmtouch` inside WSL2 (`apt`) when building, then verify `0%` resident after `drop_caches` and `100%` resident after `vmtouch -t`.
   - For **True-Cold** publication runs, flush Windows host Standby List (Sysinternals RAMMap `Empty Standby List`, or `wsl --shutdown` followed by single-shot query execution).

---

## Section 5.1 — Verify (Adversarial Measurement Checks)

Every benchmark number must pass these six falsification checks before entering `README.md` or resume bullets:

| Check | Test / Probe | Pass Criterion |
|---|---|---|
| **1. Dead-Code Elimination Check** | Toggle input slice bytes or inspect assembly (`cargo asm` / `objdump`) and verify changing packet payload length/flags changes execution time or checksum output. | `parse_packet` output `PacketMeta` fields actively feed an accumulator wrapped in `std::hint::black_box`; compiler cannot hoist loop invariants. |
| **2. P-Core Lock Verification** | Run single-core `nc-parse` 10 times; check Criterion outlier % and inspect `vmmemWSL` `ProcessorAffinity` before & after run. | Unimodal distribution, `< 5%` severe high outliers, `vmmemWSL` affinity matches P-core mask before and after. |
| **3. Non-SMT SPSC Verification** | Compare SPSC ring throughput across `(vCPU 0, vCPU 1)` vs `(vCPU 0, vCPU 2)`. | `(0, 2)` outperforms SMT-sharing `(0, 1)` (or reveals exact SMT topology if Hyper-V vCPU numbering differs—re-map accordingly!). |
| **4. Thermal Steady-State Verification** | Compare 10s-window throughput at `t=0..10s` vs `t=50..60s` during a 60s capture/ingest run. | Published sustained knee & ingest throughput use the **`t=30..60s` PL1 steady-state** rate (or full 60s average with PL1 decay explicitly noted), never `t=0..5s` PL2 burst. |
| **5. Double-Cache Falsification Check** | Compare `10 ms` query latency across: (a) `vmtouch -t` Warm, (b) `drop_caches` only, (c) `drop_caches` + Windows Standby flush. | True-Cold `(c)` must be measurably slower than `(a)` and `(b)` (showing NVMe seek/read overhead); if `(c) == (a)`, host cache was not evicted! |
| **6. Coordinated Omission Check** | Deliberately inject a 20 ms sleep into `nc-store` block flush during a `tcpreplay` `veth` run; check `hdrhistogram` `p99.9`. | `p99.9` sojourn latency must spike to `>= 20 ms` (plus `dropped_ring` if ring fills); if `p99.9` stays `< 100 µs`, your timer is omitting queue wait time! |

---

## Section 5.2 — Red-Team Review (What a Skeptical Staff Engineer Will Ask)

1. **"You ran this in WSL2 on a laptop with no Ethernet port—aren't your live capture numbers fake?"**  
   *Defense:* The methodology explicitly forbids calling `veth` tests "wire speed." All live-capture knee benchmarks declare `veth` (`AF_PACKET`, `--pcap-bufsize 32MB`) and measure NetChronos's capture-ring-parse-flow-disk pipeline under real kernel `sk_buff` copies, cleanly separating `pcap::Stats::dropped` from `dropped_ring`. Physical NIC limits (interrupt coalescing, NAPI, `AF_XDP`) are listed honestly as out-of-scope for a Wi-Fi-only laptop.
2. **"Why didn't your delta-of-delta compression benchmark just compress synthetic constant-rate traffic?"**  
   *Defense:* Section G & Section J mandate side-by-side reporting on **real MAWI `samplepoint-F` backbone traces** alongside **Zipfian seeded synthetic traces**. The MAWI delta exposes real IP/port entropy and irregular inter-arrival jitter so compression ratios cannot be gamed.
3. **"Your ring buffer bench has two threads on the same core or uses `Instant::now()` per packet—did you measure cross-core TSC skew or timer overhead?"**  
   *Defense:* Section C enforces non-SMT physical P-core pinning (`vCPU 0` and `vCPU 2`), Section C.3 verifies `clocksource=tsc` vDSO (~10–25 ns), and Section E samples end-to-end sojourn latency or amortized batch timing rather than adding a 20 ns syscall inside a 15 ns ring push microbench.
4. **"How do I know your `zero-alloc` parser doesn't quietly allocate on DNS compression or malformed packets?"**  
   *Defense:* `divan::AllocProfiler` + `dhat::HeapStats` assertions run over the full **Wireshark malformed corpus + MAWI slice + `proptest` random bytes**, asserting `0` allocations (`PacketMeta` is `Copy` on stack; DNS question name uses a fixed stack buffer or slice bounds without `String`/`Vec`).
5. **"Your cold-query test on WSL2 just hit Windows's page cache for `ext4.vhdx`."**  
   *Defense:* Section D exposes the WSL2 double-caching architecture directly and separates **Guest-Cold / Host-Warm** from **True-Cold (Windows Standby List flushed / WSL restarted)**—proving via differential timing that published True-Cold numbers actually touch NVMe.

---

## Section 5.3 — Architecture Decision Records (ADRs)

### ADR-17.1: Split Microbenchmarking (`criterion 0.8` + `divan` + `gungraun`) from Macrobenchmarking (`nc-cli bench` + `hdrhistogram 7.6`)
- **Context:** `about.md` prescribes Criterion (`cargo bench`) for everything from `nc-parse` to 50M-packet cold queries and live capture. Criterion's 100-sample closed-loop runner destroys cold cache, causes laptop thermal saturation on multi-minute tests, and obscures coordinated omission.
- **Decision:** Use **`criterion 0.8.2`** (with `std::hint::black_box`, median/MAD, 100k bootstrap CIs) + **`divan 0.1.21`** (allocation enforcement) + optional **`gungraun 0.20.x`** (deterministic CI instruction/cache counts) strictly for component microbenchmarks (`nc-parse`, `nc-ring`, `nc-store` block codecs). Build a dedicated **`nc-cli bench`** macro harness using **`hdrhistogram 7.6.0`** (`record_correct`) and **`dhat 0.3.3`** for ingest, live knee, memory (`RssAnon`/`RssFile`), and cold/warm queries.
- **Consequences:** Slightly more harness code in `nc-cli`, completely eliminates fake cold-cache metrics and thermal-skewed macro loops.

### ADR-17.2: Mandatory Two-Layer P-Core Pinning & Non-SMT SPSC Separation on `i5-13420H` + WSL2
- **Context:** On Intel 13th-gen hybrid CPUs (`4P+4E`) under WSL2, guest `taskset` only binds Hyper-V vCPUs; Windows Thread Director can still migrate vCPUs onto 3.4 GHz E-cores or place SPSC threads onto SMT siblings of one P-core.
- **Decision:** Every benchmark run script documents and enforces (1) host-side Windows `vmmemWSL` `ProcessorAffinity` restricted to verified P-core logical CPUs, (2) guest-side `taskset` pinning to **non-SMT physical P-cores** (`vCPU 0, 2, 4`), (3) AC power + Best Performance mode, and (4) `>= 60s` macro durations reflecting PL1 steady state.
- **Consequences:** Eliminates bimodal P/E-core latency and fake SMT ring-buffer contention; requires a one-line PowerShell affinity check before benchmark sessions.

### ADR-17.3: Open-Loop `veth` Knee Protocol with Coordinated-Omission Correction & Dual Drop Accounting
- **Context:** The `ASUS Vivobook K3605VC` has no RJ45 port, and WSL2 mirrored `libpcap` is virtualized. Closed-loop or in-writer timing hides stall queueing during block compression/flushes.
- **Decision:** Measure the live capture knee inside WSL2 over a pre-configured `veth` pair driven open-loop by `tcpreplay --pps --preload-pcap --pps-multi=16` for 60s steady-state steps. Measure capture-to-commit **sojourn time** via `hdrhistogram::record_correct`, and report **sender shortfall**, **`pcap::Stats::dropped` (kernel)**, and **`dropped_ring` (NetChronos)** separately. Frame results explicitly as `veth` kernel-to-user pipeline capacity, never physical NIC wire speed.
- **Consequences:** Prevents "10M pps" or "0 drops" hyperbole; exposes real flush-induced tail latency (`p99`/`p99.9`).

### ADR-17.4: Two-Tier Cold Cache Protocol for WSL2 `ext4.vhdx` Double Caching
- **Context:** `echo 3 > /proc/sys/vm/drop_caches` and `vmtouch -e` inside WSL2 only clear the Linux guest cache while Windows host NTFS Standby List keeps `D:\wsl\ext4.vhdx` hot in RAM.
- **Decision:** Separate **Warm (`vmtouch -t`)**, **Guest-Cold / Host-Warm** (WSL2 `drop_caches` only, used for fast dev checks), and **True-Cold** (guest cache dropped + Windows host Standby List flushed via RAMMap or `wsl --shutdown` single-shot). Publish **True-Cold** for all README/resume cold-query numbers.
- **Consequences:** Adds ~30s per True-Cold trial during final Week 4 runs; guarantees cold-query claims reflect real NVMe 4.0 I/O.

### ADR-17.5: Dual-Corpus Dataset Policy & Strict `D:\` Storage Isolation
- **Context:** Real backbone pcaps vs synthetic pcaps diverge sharply in entropy and branch patterns; standard IDS datasets (CIC-IDS2017 CSVs, UNSW-NB15) contain well-documented extraction/labeling flaws; `C:\` on this machine is restricted.
- **Decision:** Benchmark every parser, storage, and query path on **both** (1) real **MAWI WIDE `samplepoint-F`** header-only slices + Wireshark edge-case samples and (2) a **deterministic seeded generator** (1M/5M/50M synthetic Zipfian + scripted `scapy`/`netem` incidents), quarantining CIC-IDS2017/UNSW-NB15. Store all code, `target/`, `ext4.vhdx`, and 50M-packet fixtures exclusively inside WSL2 ext4 (`D:\wsl`) or `D:\`, never `C:\` or `/mnt/*` 9P mounts.
- **Consequences:** Prevents inflated synthetic compression claims and 9P/host-antivirus I/O penalties while keeping `C:\` completely untouched.
