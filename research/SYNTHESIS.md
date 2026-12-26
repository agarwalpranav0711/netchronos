# NetChronos: Cross-Domain Synthesis & Execution Blueprint (Section 5.7)

> **Date:** 2026-12-18 (synthesizing D01–D23 research dated 2026-12-14)
> **Machine:** ASUS Vivobook `K3605VC` (`i5-13420H` 4P+4E/12T, 16 GB RAM, Windows 11 + WSL2 `Ubuntu-22.04` on `D:\wsl`, Rust `1.97.1` on `D:\DEV Tools\Rust`). **`C:\` (~24 GiB free) is strictly off-limits; all work stays on `D:\` (~123 GiB free).**

---

## 1. Consolidated Architecture Decisions

NetChronos `v0.1.0` is a **4-crate Rust workspace + vanilla TypeScript Canvas2D web UI**, engineered around strict thread isolation, zero hot-path allocation, and `D:\`-only WSL2 native-`ext4` execution:

```text
Live NIC / veth (feature: live-capture, pcap 2.5.0 TPACKET_V3)
   or .pcap / .pcapng replay (pure Rust, pcap-file 3.0.0)
         │
         ▼  [Capture std::thread — P-core pinned in bench]
   nc-ring (zero-dep SPSC, 16,384 × 256B PacketSlot = 4 MiB,
            #[repr(align(12   8))], Rigtorp cached idx, Drop, loom+Miri)
         │  (drop + count on full; zeroize slot on pop)
         ▼  [Writer std::thread — separate P-core in bench]
   1. nc-parse: LinkType dispatch (Eth/VLAN/SLL/SLL2/Null/Raw) -> 48B PacketMeta
      (#![forbid(unsafe_code)], wire payload_len, cycle-proof DNS)
   2. nc-flow: <=64B Flow in hashbrown+ahash 0.8.16, two-tier eviction,
      Wireshark retx cascade, Karn + TSval/TSecr RTT
   3. nc-rollup + nc-detect: 2,048ms watermark ring -> sparse 1ms..10s buckets
      (DDSketch >=10ms, Exact->HLL++ >=100ms, SpaceSaving >=1s)
      + Rolling Median/MAD + CUSUM incident markers
   4. nc-store: PAX .nchr blocks (65K rows / 2MiB / 2-30s), 64×1,024 mini-blocks,
      adaptive dict/bitpack/RLE + selective lz4_flex, 3-stage CRC32C,
      live .nchr.idx (max_ts_prefix) + .nchr.flt (IP SBBF + roaring ports)
         │
         ├──► ArcSwap<StoreSnapshot> + watch/broadcast (non-blocking)
         ▼
   nc-app (axum 0.8.9 + tokio 1.54.2, 127.0.0.1:7420, Host/Origin checks)
      - Read path: spawn_blocking + FileExt::read_at + 128 MiB LruBlockCache
        + bounded 4-thread rayon + CancelOnDrop
      - Wire: aligned NCB1/NCP1 binary frames (u64 base + u32 delta, M4 downsampled)
        + JSON control/flows/incidents + streaming /api/v1/export.pcap
      - Embedded web/dist (Canvas2D timeline, Top Flows, 5k Flow Drilldown, .pcap export)
```

Full rationale and reversibility ratings for every choice live in [DECISIONS.md](DECISIONS.md).

---

## 2. Critical Bugs & Contradictions Caught in `about.md`

Pre-build research uncovered **15 concrete defects** in `about.md` that would have caused UB, broken tests, or missed deadlines:

1. **Workspace & Build Traps (`about.md` §17–18):** 8 crates on Day 1 creates boilerplate churn (**use 4 crates**); virtual root `benches/` fails; `fuzz/` must be in `exclude`; `lto = "fat"` slows iteration and risks 16 GB OOM; `resolver = "3"` fits Edition 2024; `apt install nodejs npm` on Ubuntu 22.04 installs EOL Node 12 (**use `fnm` + Node 22**).
2. **`Ring<T>` Undefined Behavior (`about.md` §9):** `Arc<Ring<T>>` with `&self` `try_push`/`try_pop` permits safe-Rust data race UB; missing `Drop` leaks unpopped `T`; `#[repr(align(64))]` suffers 128B Intel spatial-prefetcher false sharing (**use `#[repr(align(128))]`**); `loom` test sketch used `std::sync::Arc` instead of `loom::sync::Arc`.
3. **Wire Timestamp Truncation (`about.md` §15):** `Float32Array` has only 24 mantissa bits, corrupting microsecond timestamps after ~16.7 s (**use `u64` base + `u32` delta / `BigUint64Array`**).
4. **Day-1 Capture & `snaplen` Traps (`about.md` §8, §10, §18):** `tcpdump -i any` emits 20B `LINUX_SLL2` (not 14B Ethernet II); `immediate_mode(true)` disables Linux `TPACKET_V3`; unconditional `pcap` fails linking on Npcap-less Windows; `snaplen = 128` truncates Eth+VLAN+max IPv4/TCP options (`138B`) before DNS (**bump to `240B` inside `256B` slot**).
5. **Length & Retransmission Bugs (`about.md` §10–11):** `min(ip_tot_len, cap_len)` breaks `seq + payload_len` on snaplen-truncated frames; BIG TCP (`ip_tot_len == 0`) overflows `payload_len: u16` (**widen to `u32`**); `0x8100` "skip 4 bytes" misses inner EtherType; naive `seq < max_seq_end` flags keepalives, OOO, and mid-stream ISNs `>= 0x8000_0000` (missing `initialized` flag).
6. **HashDoS & DNS Loop (`about.md` §10–11):** `fxhash` is vulnerable to HashDoS under SYN floods (**use `ahash 0.8.16`**); jump-count alone allows backward mid-label DNS compression amplification loops (**add `[u64; 8]` visited-offset bitmap + `target < pos`**).
7. **Storage & Compression Flaws (`about.md` §12–13):** `memmap2` introduces `SIGBUS`/Miri/Windows-delete hazards (**use `read_at` + LRU**); body-only CRC prevents partial-column verification (**use 3-stage `CRC32C`**); footer-only index leaves active live blocks unindexed (**use `.nchr.idx` + `ArcSwap`**); `ts_max >= t0` binary search drops blocks on NTP backward steps (**use `max_ts_prefix`**); zigzag 1-byte LEB128 fits `[-64, +63]`, not `< 128`; `src_ip` dict explodes on floods (**cap at 4,096 -> `Raw`**).
8. **Aggregation & Chart Blindness (`about.md` §13–16):** Dense `1 ms` buckets waste 11 GB/day; HLL per `1 ms` wastes 259 GB/day; Top-K isn't mergeable `1 ms -> 10 s`; LTTB drops `1 ms` spikes (**use M4 / Max-preserving**).
9. **Gaussian EWMA & `tc netem` Trap (`about.md` §14, §18, §22):** Heavy-tailed/zero-inflated traffic breaks `mean + n*sigma` (**use Rolling Median + MAD + CUSUM**); stock WSL2 omits `CONFIG_NET_SCH_NETEM`; `scripts/gen_syn_flood.py` and `testdata/*.pcap` lack privacy/IP-allowlist guardrails.
10. **Horizontal Waterfall Overrun (`about.md` §19):** Estimated ~194–267 hours -> >85% overrun risk in 28 days for a Rust learner (**use Day-7 Walking Skeleton vertical slice + Track B 6–8 wk fallback**).

---

## 3. Updated NetChronos v1 (`v0.1.0`) Scope

| In v1 Core (Must Ship) | Promoted from Stretch into v1 | Explicitly Out (Stretch / v1.1+) |
|---|---|---|
| Pure-Rust `.pcap`/`.pcapng` replay + gated `live-capture` (`pcap` `TPACKET_V3`, `LinkType` dispatch) | **Window `.pcap` export** (`/api/v1/export.pcap` — essential Wireshark escape hatch) | WebGPU 2D port/RTT heatmap (Stretch #1) |
| Custom `nc-ring` (`loom` + `Miri` + 100M stress) | **Zero-setup `netchronos demo`** (bundled UI + safe synthetic incident `.pcap`) | Global 100k-row packet table (replaced by 5k single-flow drilldown) |
| `#![forbid(unsafe_code)]` `nc-parse` (Eth/VLAN/IPv4/TCP/UDP/DNS flags + `proptest`/`cargo-fuzz`/`tshark` golden) | **Bijective IP anonymization** (`--anonymize`) + `127.0.0.1`/CSWSH guards | IPv6, ICMP deep parse, TLS ClientHello/JA3, payload storage |
| `<=64B` `Flow` table (`ahash`, Wireshark retx cascade, Karn/TS RTT) | **WSL2 fault-proxy / offline perturbation** (`lab_proxy.py` alongside `tc netem`) | `AF_XDP` / `DPDK` / eBPF / multi-host ingestion |
| PAX `.nchr` blocks, DoD+dict/RLE/bitpack + selective `lz4_flex`, 3-stage `CRC32C`, `.nchr.idx` + `.nchr.flt` (SBBF + `roaring`) | | `Zstd` ablation if it causes ring drops (keep as bench/flag) |
| Sparse `1 ms`–`10 s` pyramid (`DDSketch` >=10 ms, `HLL++` >=100 ms, `SpaceSaving` >=1 s) + M4 downsampling | | Segment-level inverted `RoaringBitmap<block_id>` (v1.5) |
| Median/MAD + CUSUM markers (Microburst, Retx spike, SYN flood, RST storm, CaptureDrop) | | Seasonal Holt-Winters baselines; port-scan/amplification detectors |
| Isolated `axum` server + Canvas2D timeline, Top Flows, 5k Flow Drilldown, reproducible benchmarks & 30s GIF | | WebSocket live tail (keep in Slice 3, **first cut** on Day-14 gate if behind!) |

---

## 4. Top 10 Project Risks & Mitigations

| # | Risk | L / I | Early Warning Signal | Concrete Mitigation |
|---|---|---|---|---|
| 1 | **Rust / `unsafe` ramp stalls Week 1** | High / High | Ring or parser not compiling by Day 4 | Use D24 diagnostic to select Track A (4 wk) vs Track B (6–8 wk); keep hot path sync (`std::thread` + `Copy`); use `rtrb` temporarily only if `nc-ring` stalls past Day 5, then replace. |
| 2 | **"New Idea" / Prototype #71 syndrome** | Highest / Critical | Adding WebGPU/eBPF/IPv6 before Day-14 slice works | Strict Parking Lot; binary Day-7 and Day-14 Go/No-Go gates; ordered Scope-Cut Ladder. |
| 3 | **`C:\` disk exhaustion / 9P slowdown** | High / High | Builds take >60s or `C:` free drops <20 GB | Verify `Ubuntu-22.04` `BasePath == D:\wsl`; set `swapfile=D:\wsl\swap.vhdx`, `TEMP/TMP=D:\tmp`; build inside WSL2 `ext4`, never `/mnt/d`. |
| 4 | **Stock WSL2 missing `tc netem` & live quirks** | High / Med | `modprobe sch_netem` fails on Day 1 | Time-box 2h; never recompile kernel mid-sprint; use `lab_proxy.py` + `scapy` offline perturbation + `ip netns`/`iptables -m statistic`. |
| 5 | **Writer compression stall drops live packets** | Med / High | `ring_drops > 0` during block flush spikes | 16,384-slot (`4 MiB`) ring + `lz4_flex` default + double-buffered background flusher if needed. |
| 6 | **Spoofed SYN flood blows up dict/Flow/SBBF RAM** | Med / High | Peak RSS climbs during flood replay | Cap flow table (`MAX_FLOWS` + `SYN_ONLY` eviction), abort dict at 4,096 -> `Raw`, bypass SBBF at >12,288 NDV, cap `DDSketch`/`HLL++`. |
| 7 | **Unrealistic benchmark claims get roasted** | Med / High | Reporting parser microbench as ingest rate or WSL2 Guest-Cold as NVMe | Separate micro vs macro benches, two-layer P-core pin, `HdrHistogram` CO-corrected knee, publish hardware + drop counters + `Guest-Cold` vs `Host+Guest-Cold`. |
| 8 | **Campus NAC / privacy incident** | Low / Critical | Running `scapy` or promiscuous capture on BMU Wi-Fi | Hard IP/NIC allowlist (`lo`/`veth` + `127.0.0.0/8` or `198.18.0.0/15`), `promisc=false`, `cap_net_raw` only, `.gitignore` + CI magic check. |
| 9 | **Sem 4 coursework / OA season interrupts Week 3–4** | High / High | Daily hours drop below 3 hrs/day | Finish Walking Skeleton by Day 7 and Interactive Slice by Day 14 so an employable `v0.1.0-alpha` exists before classes peak. |
| 10 | **Cross-platform `libpcap` CI linker failure** | Med / Med | Windows/musl CI fails on `wpcap.lib` / `libpcap.a` | Gate `live-capture` behind Cargo feature; replay/demo build 100% pure Rust everywhere. |

---

## 5. Day-by-Day Week 1 Execution Plan (Risk-First)

> Designed around the **Day-7 Walking Skeleton** vertical slice, testing riskiest assumptions (`D:\` WSL2 layout, `netem`, Rust ring/parser) on Days 1–2.

| Day | Focus | Concrete Deliverables & Exit Check |
|---|---|---|
| **Day 1** | **Host Pre-Flight & Workspace** | Verify WSL2 `Ubuntu-22.04` `BasePath == D:\wsl`, `.wslconfig` (`swapfile=D:\wsl\swap.vhdx`, `memory=8GB`), `TEMP=D:\tmp`; check `zcat /proc/config.gz \| grep NETEM`; install `libpcap-dev`, `tshark`, `build-essential`, `clang`, `fnm`+Node 22 inside `ext4`; init 4-crate Cargo workspace (`nc-types`/parse, `nc-ring`, `nc-engine`, `nc-app`) in `~/work/netchronos` synced to `D:\WebDev PROJECTS\NETChronos`; verify `cargo test` builds cleanly on `x86_64-unknown-linux-gnu` & Windows MSVC (`--no-default-features`). |
| **Day 2** | **Safe Replay & `nc-parse` Eth/IPv4/TCP/UDP** | Pure-Rust `.pcap` reader + `LinkType` dispatch (`Ethernet`, `LinuxSll2`) + `#![forbid(unsafe_code)]` `PacketCursor` -> 48B `PacketMeta` (`wire payload_len`). Unit tests with D03 vectors + checked-in `.golden.tsv` matching `tshark -n -o tcp.relative_sequence_numbers:false`. |
| **Day 3** | **DNS, `proptest`, & `cargo-fuzz` Baseline** | Add cycle-proof DNS header/QNAME decoder (`[u64; 8]` bitmap + `MAX_JUMPS = 16`), `proptest` (0 panics on random bytes), and `fuzz_parse` running >=10 min with `etherparse` differential oracle in WSL2. |
| **Day 4** | **`nc-ring` SPSC + Stress** | Implement `nc-ring` (`Producer`/`Consumer`, `#[repr(align(128))]`, `Drop`, Rigtorp cached indices, `256B` `PacketSlot`). Pass 100M sequential item stress test with 0 loss/duplication. |
| **Day 5** | **`loom` + `Miri` Gate** | Run `loom 0.7.2` (`cap = 2..4`, including intentional broken-`Relaxed` check that fails as expected) and `cargo miri test` (Stacked + Tree Borrows). Gate: 0 UB, 0 leaks. |
| **Day 6** | **Thin Uncompressed Store + Axum `NCB1`** | Minimal `nc-engine` writer (`replay -> nc-ring -> nc-parse -> uncompressed block + 1 s sparse buckets`) + `nc-app` `axum` `/api/v1/status`, `/api/v1/buckets` (`NCB1` 40B header + aligned `TypedArray` columns, `127.0.0.1` + `Host` check). |
| **Day 7** | **Walking Skeleton UI + Go/No-Go Gate** | Minimal `web/` TS Canvas2D chart fetching `/api/v1/buckets` and rendering a replayed `.pcap` timeline in Chrome/Zen (`<= 4 ms` frame). **Day-7 Gate:** If Day 1–7 is green -> continue Track A (Week 2 compression/index/flow, Week 3 UI/drilldown, Week 4 incidents/bench/launch). If Rust ramp slipped -> lock **Track B** (`6–8 weeks`, shipping across Sem 4 weekends without cutting core depth). |

---

## 6. Explicit Go / No-Go Gates

- **Pre-Day-1 Gate:** Builder submits [D24 Diagnostic](D24-skills-gap-diagnostic.md) answers (sets Track A vs B); WSL2 `BasePath == D:\wsl` verified; `C:\` free space >= 20 GiB; `D:\` free space >= 100 GiB.
- **Day-7 Gate (Walking Skeleton):** End-to-end `replay -> nc-ring -> nc-parse -> uncompressed store -> axum NCB1 -> Canvas2D` renders a real `.pcap` in browser, **and** `loom` + `Miri` pass on `nc-ring`, **and** `fuzz_parse` survives 10+ min.
- **Day-14 Gate (Interactive Slice):** Compressed `.nchr` blocks (`CRC32C` + `.nchr.idx`), `nc-flow`, Top Flows + scrubbable zoom UI + `.pcap` export work end-to-end. On slippage, immediately trigger Scope-Cut Ladder (1. Cut `WS /ws/live`; 2. Cut port heatmap [already Stretch]; 3. Cap packet view to flow drilldown; 4. Keep 3 core detectors: SYN flood, Retx spike, RST storm).

---

## 7. Remaining Open Unknowns (Resolve via Spikes / User Input)

1. **Builder Rust Level & Sem 4 Start Date:** Pending [D24 Diagnostic](D24-skills-gap-diagnostic.md) answers.
2. **WSL2 Host Verification (15 min Spike):** Confirm `Ubuntu-22.04` registry `BasePath == D:\wsl`, whether `docker-desktop` VHDX is on `C:`, whether `CONFIG_NET_SCH_NETEM` is built in current kernel, and whether `Admin` / `RAMMap` is available for `Host+Guest-Cold` query benchmarks.
3. **Compression & Ring Sizing Ablation (Week 2 Spikes):** Measure `DodZigzagVarint128` vs `GorillaDod` on MAWI/real pcaps; measure `16,384` vs `65,536` slots drop rate during `lz4_flex` vs `zstd` block flushes on `i5-13420H`.
4. **Incident Threshold Floor (Week 3–4 Spike):** Measure WSL2 `lo`/`veth` software timestamp jitter floor on `i5-13420H` to tune `Microburst` (`1 ms` vs `10 ms`) and `LatencyTailSpike` floors.

