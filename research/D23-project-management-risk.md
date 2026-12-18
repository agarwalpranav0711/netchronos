# Domain 23: Project Management, Delivery Architecture & Risk Engineering

| Field | Value |
|---|---|
| **Project** | NetChronos (`v0.1.0` Flagship Systems Build) |
| **Domain** | D23 — Delivery System, Scope Governance & Risk Register |
| **Priority** | **P0** (Gating before Day-1 code) |
| **Date** | 2026-12-14 |
| **Builder Context** | 2nd-year B.Tech CS (BMU) + IIT Madras BS Data Science (Sem 3 complete; ~1-month break before Sem 4); ~70 repos (mostly 1–2 week prototypes); strong Python/TS/WebGPU (`mosaic`); learning/sharpening Rust |
| **Inputs Audited** | `about.md` (Sections 1, 4, 6, 17, 18, 19, 20, 21, 22, 26, 27, 29, 30) + empirical estimation & delivery literature |

---

## Executive Summary

NetChronos does **not** fail from lack of technical intelligence; it fails if it repeats the builder's dominant failure mode: **shipping 70 clever 1–2 week prototypes while abandoning deep projects in Week 2–3 when novelty decays and Rust/plumbing friction spikes**.

Auditing `about.md` ruthlessly reveals **five structural hazards** in the current 28-day plan:
1. **Horizontal waterfall disguised as a 28-day plan:** Section 19 spends Days 1–14 exclusively in Rust backend/storage internals with **zero server or browser UI until Day 15–16**—directly violating Section 29 Rule 3 ("crude UI working end to end by about day 14") and starving the builder of visual feedback during the exact Week 2–3 "messy middle."
2. **Planning Fallacy & Rust Ramp Blind Spot:** Kahneman & Tversky's *Inside View* + Google's internal Rust study (>1,000 engineers) show developers from Python/JS/TS backgrounds typically take **8–16+ weeks** (vs. 4–8 weeks for C++) to match prior productivity—even with structured mentorship. Packing `unsafe` lock-free atomics + `loom` + `Miri` + zero-copy parsing + `cargo-fuzz` + custom columnar encoding + crash recovery + `axum` WS + Canvas2D + incident detectors + benchmarks + GIF into **28 calendar days** leaves ~1 buffer day (Day 21) across 27 feature days.
3. **Premature 8-Crate Fragmentation (Section 17):** Creating 8 Cargo crates on Day 1 multiplies `Cargo.toml` wiring, cross-crate trait/error conversions, and refactor friction before interfaces stabilize.
4. **Hidden WSL2 `tc netem` & `libpcap` Landmine (Sections 8, 18, 22, 26):** `about.md` recommends WSL2 and schedules `scripts/netem_loss.sh` (`tc netem`) for Day 24. Default WSL2 Microsoft kernels omit `sch_netem` (`Module sch_netem not found`) and WSL2 NAT `eth0` breaks promiscuous/live capture without mirrored mode, Windows Npcap, or a native Linux VM.
5. **Toothless Scope Governance (Section 29):** "Time-box if >1 day over plan" and "no new project ideas" lack binary Go/No-Go gates, a structured parking lot, and an ordered Scope-Cut Ladder.

**Core Prescription:** Replace the horizontal 28-day schedule with a **Vertical-Slice Delivery Model** (Walking Skeleton by **Day 7**, Interactive Slice by **Day 14**, Hardened Engine by **Day 21**, Demo/Launch by **Day 28**), enforce a **2–3 crate workspace**, run a **Day-1 WSL2/Linux network pre-flight**, and enforce **binary Day-7 and Day-14 Go/No-Go gates** with an immediate **6–8 week fallback trigger** so NetChronos ships `v0.1.0` instead of becoming Prototype #71.

---

## A. Behavioral & Empirical Diagnosis: Why Prototype #71 Happens

### A.1 Empirical Anchors (Outside View vs. Inside View)
Applying Kahneman & Tversky's **Planning Fallacy** (1979) and Bent Flyvbjerg's **Reference Class Forecasting (RCF)**:
- **Inside View (`about.md` Section 19):** Bottom-up task scripting assumes best-case execution—Day 5 builds an `UnsafeCell<MaybeUninit<T>>` ring buffer, Day 6 clears `loom` and `Miri`, Day 10 ships delta-of-delta + dict/RLE encoding, Day 11 ships CRC crash recovery—treating compiler fights, WSL2 kernel quirks, and UI bugs as unlikely anomalies.
- **Outside View (Empirical Reality):**
  - **Effort Overruns (Magne Jørgensen, Simula):** Across empirical studies of software estimation, **60%–80%** of projects overrun effort/schedule, with typical overruns averaging **~30%**—driven by human optimism bias rather than missing math.
  - **Cone of Uncertainty (Barry Boehm):** At inception before architectural integration is proven, effort variance spans up to **4×**. Only an executed vertical slice collapses the cone.
  - **Optimism & Second-System Effect (Fred Brooks, *The Mythical Man-Month*):** *"All programmers are optimists."* Worse, builders who successfully ship fast prototypes (`mosaic`, `quantum-qtrace`, `agentlens`) fall into a variant of the **Second-System Effect**: designing an ornate "resume masterpiece" (8 crates, custom binary encodings, `loom`, `Miri`, `cargo-fuzz`, WebSocket streaming, heatmap, virtualized 100k table) all in v0.1.
  - **Rust Productivity Curve (Google Internal Study, >1,000 engineers):** While >2/3 of Google engineers contributed to Rust within 2 months, engineers coming from **GC languages (Python/JS/Java)** took **8–16+ weeks** to reach parity productivity (vs. 4–8 weeks for C++ engineers). The builder's verified strength (`about.md` Sec 1, L53) is **Python/TypeScript/JavaScript**, not C++.

### A.2 Mapping the Builder's Failure Signature
From `about.md` (Sec 1 L53–58; Sec 4 L105–112):
- **~70 repositories, mostly 1–2 week prototypes:** High dopamine in Days 1–7 (novelty, rapid visible progress), sharp drop-off around Day 10–14 when "glamorous architecture" turns into edge cases, error handling, serialization, and testing.
- **3-idea churn (`SystemicSim` -> `AI agent debugger` -> `NetChronos`):** Starting a new idea feels like instant progress ("0% to 30% in a weekend") and provides an escape hatch whenever the current project hits an uncomfortable wall (borrow checker, storage plumbing, UI state sync).
- **Hard External Deadline:** Sem 4 classes resume in **~1 month**. If `v0.1.0` is not structurally complete before Sem 4 coursework + IIT Madras BS Sem 4 load hits, unfinished plumbing will rot into Prototype #71.

---

## B. Ruthless Critical-Path Audit of `about.md` Section 19

### B.1 Quantitative Time & Effort Audit
Assuming a realistic, sustainable solo deep-work budget of **6–7 focused hours/day** during a break (accounting for sleep, meals, family, and cognitive fatigue from learning Rust), **28 days = ~170–195 focused hours** total (and **~130–145 hours** before Week 4 launch/docs freeze).

| `about.md` Block | Planned Days | Optimistic Inside-View Assumption | Realistic Solo Hours (Rust Learner) | Critical-Path Risk & Hidden Friction |
|---|---|---|---|---|
| **Days 1–4:** Workspace, pcap reader, Eth/VLAN/IPv4/TCP/UDP/DNS parser, `tshark` golden tests, `proptest`, `cargo-fuzz` | 4 days (~26h) | Clean zero-copy `&[u8]` slices + RFC 1035 DNS compression pointers + `cargo-fuzz` corpus in 4 days | **32–44h** (5–7 days) | DNS compression loops/forward pointers (RFC 1035/9267) + aligning truncated snaplen behavior with `tshark -T fields` edge cases; installing/configuring `cargo-fuzz` (libFuzzer) on nightly/WSL2. |
| **Days 5–6:** Custom `UnsafeCell<MaybeUninit<T>>` SPSC ring, 100M stress test, `loom`, `Miri`, Criterion bench | 2 days (~13h) | Write lock-free unsafe Rust + pass `loom` & `Miri` in 48 hours | **18–30h** (3–5 days) | **Highest technical trap.** `about.md` L278–335 sketch omits `Drop` (memory leak/UB risk if `T` isn't `Copy`); `loom` suffers combinatorial state-space explosion unless capacity is capped (2–4 slots) and ops bounded; `Miri` flags strict provenance/Stacked Borrows violations easily missed by Rust novices. |
| **Day 7:** End-to-end replay -> ring -> parse -> CLI counters + bench | 1 day (~6.5h) | Clean integration | **6–8h** | Manageable if Days 1–6 didn't slip; otherwise pushed to Day 10+. |
| **Days 8–14:** Flow table + eviction + block builder + raw round-trip + DoD/zigzag/varint + dict/RLE + segment footer + CRC + crash recovery + sparse index + filter scan + 5-level pre-aggregates + Criterion 1M/5M bench | 7 days (~45h) | **Zero slip** across 7 consecutive systems components | **55–75h** (9–12 days) | **Deadliest schedule bottleneck.** Flow table eviction (timeout wheel/LRU cap under flood), bit-level varint/dict encoders, truncated-file recovery tests, and 1ms->10s multi-res bucket merging are each 1–2 day tasks. Plus **zero UI exists yet**, killing motivation. |
| **Days 15–21:** Axum HTTP/WS + binary wire protocol + Canvas2D zoom/pan + scrubber + `/api/flows` + filters + 100k virtualized packet table + live WS mode + 1 buffer day | 7 days (~45h) | Full interactive frontend + binary backend + live WS + 100k virtualizer in 6 days + 1 buffer day | **45–60h** (7–9 days) | Builder knows TS/Canvas2D well (reduces risk), **but** binary typed-array framing (`Float32Array`/`Uint32Array` endian/alignment), debounced query cancellation, virtualized table, and async `axum` <-> sync capture/index lock contention eat Days 18–21. Buffer day evaporates immediately. |
| **Days 22–28:** 3+ detectors + EWMA + UI markers + Scapy/`tc netem` scripts + final benchmarks + `docs/benchmarks.md` + README + peer review + 30s GIF + CI + `v0.1.0` tag + Show HN/X/Reddit/LinkedIn | 7 days (~45h) | Demo, testing, docs, CI, and multi-channel launch in 7 days | **38–50h** (6–8 days) | **WSL2 `tc netem` failure** blows up Day 24; `lto="fat"` release benchmarks & 50M-packet tests expose memory/OOM or slow queries on Day 25 with no time left to fix. |
| **TOTAL** | **28 days (~180h)** | **Zero slack, zero unknown unknowns** | **194–267h (32–42 days)** | **Overrun Probability in 28-day form: >85% unless scope is hammered and vertically sliced.** |

### B.2 Critical-Path Verdict
- **Is 100% of `about.md` realistic in 28 calendar days for a Rust learner?** **No.** The full checklist (8 crates + custom unsafe ring + `loom` + `Miri` + `cargo-fuzz` + DNS compression + flow eviction + custom delta-of-delta/dict/RLE + CRC recovery + 5-level aggregates + `axum` WS live capture + Canvas2D + heatmap + 100k virtualizer + EWMA detectors + `tc netem` + benchmarks at 50M packets + docs + GIF) requires **~210–265 hours**, exceeding a 1-month break even at 7h/day with zero days off.
- **Can a flagship, interview-winning `v0.1.0` ship in 28 days?** **Yes—if and only if** we:
  1. Reorder the critical path into **vertical slices** (browser draws real replay packets by Day 7–10, not Day 16).
  2. Cut crate count from **8 crates -> 3 crates** initially.
  3. Move non-critical amplifiers (`WebSocket live mode`, `heatmap`, `100k virtualized table`, `dict/RLE compression`, `latency/port-scan detectors`) onto a strict **Scope-Cut Ladder**, preserving the **un-cuttable systems core** (SPSC ring + zero-copy parser + columnar delta-of-delta blocks + sparse time index + aggregates + incident demo + honest Criterion benchmarks + tests + GIF).

---

## C. Direct Challenges to `about.md` (Sections 17, 19, 26, 29)

### C.1 Challenge to Section 17 (`Repository structure` — 8 Separate Crates on Day 1)
- **What `about.md` proposes (L649–658):** Splitting Day 1 into `nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`, `nc-capture`, `nc-server`, `nc-cli`. Justification given (L677): *"signals engineering maturity."*
- **Why this hurts shipping:**
  1. Creating 8 crates before core structs (`PacketMeta`, `Bucket`, `BlockHeader`, `Incident`) stabilize forces cross-crate `pub` boundaries, `Cargo.toml` dependency duplication, trait/error-type boilerplate (`NcError` across 7 crates), and slow incremental linking across workspace targets.
  2. Senior engineers evaluate **clean module boundaries, tests, benchmarks, and unsafe hygiene**, not the raw count of `Cargo.toml` files. Over-fragmented empty crates on a solo v0.1 look like premature Java/enterprise ceremony, not Rust maturity.
- **Concrete Counter-Proposal (see ADR-D23-01):** Start with **3 focused crates**:
  1. `crates/nc-ring` — Isolated lock-free SPSC ring buffer (zero heavy deps so `Miri` and `RUSTFLAGS="--cfg loom"` compile in <3 seconds without `libpcap` or `axum`).
  2. `crates/nc-engine` — Modules `capture`, `parse`, `flow`, `store`, `index`, `detect` behind clean `pub` module boundaries (and `fuzz/` targeting `nc-engine::parse` directly).
  3. `crates/nc-app` — `axum` query server + CLI (`record | replay | serve | bench`), keeping async/Tokio completely isolated from `nc-engine` and `nc-ring`.
  *(If desired after `v0.1.0`, splitting `nc-engine` modules into crates is a 2-hour mechanical move once types are frozen.)*

### C.2 Challenge to Section 18 (`Day-1 setup` — `lto = "fat"` Profile Tax)
- **What `about.md` proposes (L708–713):** Workspace `[profile.release]` sets `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `debug = true`.
- **Why this hurts shipping:** Every `cargo bench` or `cargo build --release` run during Weeks 1–3 will serialize LLVM whole-program codegen over `axum`, `tokio`, `pcap`, and `criterion`—multiplied by `debug = true` DWARF generation—turning benchmark iteration loops into multi-minute waits.
- **Concrete Counter-Proposal:** Keep `lto = "thin"` during development/weekly benchmarks (`[profile.bench]`) and reserve `lto = "fat"` + `codegen-units = 1` strictly for a dedicated `[profile.release-dist]` or Day-25 final numbers. Configure `lld`/`mold` if available on Linux.

### C.3 Challenge to Section 19 (`Day-by-day execution plan`)
- **Internal Contradiction:** Section 29 Rule 3 (L997) states: *"Get replay to parse to store to query to a crude UI working end to end by about day 14, then improve each piece."* Yet Section 19 (L744–766) pushes **100% of storage, compression, recovery, and 5M benchmarks into Days 8–14** and delays the HTTP server and UI until **Day 15–16**!
- **Missing Integration Proof:** Under Section 19, the binary protocol between Rust and TypeScript isn't tested until Day 15, and incident markers aren't drawn in the UI until Day 23 (5 days before launch!). Any mismatch in timestamp units (`u64` ns/us vs JS IEEE-754 `Number` 53-bit integer limit `Number.MAX_SAFE_INTEGER`!) or CORS/binary framing is discovered in Week 3 instead of Week 1. *(Note that `u64` epoch microseconds fit in 53 bits, whereas nanoseconds overflow 53-bit JS numbers! Catching wire schema bugs in Week 1 matters.)*
- **Order Inversion:** Full dictionary/RLE compression and segment crash recovery happen *before* a single chart renders on screen. **Compression and crash recovery must come AFTER the Walking Skeleton renders uncompressed blocks end-to-end.**

### C.4 Challenge to Section 26 (`Risks and mitigations`)
`about.md` Section 26 omits five high-probability risks observed in the architecture and builder profile:
1. **WSL2 `tc netem` + `libpcap` NAT failure:** `about.md` (L235, L683, L949) treats WSL2 as interchangeable with Linux, while Section 17/22 depends on `scripts/netem_loss.sh` (`tc netem`). Standard WSL2 kernels lack `sch_netem`.
2. **Inconsistency on Scope Cuts:** Section 19 (L781) says cut `RTT heatmap` and `latency detector`, yet Section 16 lists the waterfall/heatmap as a core view without marking it stretch, and Section 27 omits it from Stretch goals. Meanwhile Section 19 puts `100k virtualized packet table` (Day 19) and `WebSocket live mode` (Day 20) ahead of incident detection (Day 22)! Incident detection is part of the **core 1-sentence pitch** (Sec 5 L129: *"something broke at 14:03:22.417, and here is why"*), whereas a 100k virtualized raw packet table and WS live streaming are secondary!
3. **`loom` combinatorial explosion & Ring Buffer `Drop` UB:** The sketch in Sec 9 omits `Drop` and lacks bounded loom test specs.
4. **Week 2–3 "Silent Abandonment" without Go/No-Go Checkpoints:** Saying "stretch each week to two if new to Rust" (L729) without specifying *when* to make that call guarantees the builder only realizes they are behind on Day 20—4 days before Sem 4 starts.
5. **Social media / README-driven procrastination:** Polishing diagrams/tweets before the engine passes tests.

### C.5 Challenge to Section 29 (`Rules to actually finish`)
- **Rule 3 ("about day 14"):** Enforce **Day 7** for Walking Skeleton (replay -> ring -> parse -> uncompressed store -> HTTP -> crude Canvas2D), not Day 14.
- **Rule 4 ("Commit daily — green commit streak"):** Daily commits encourage performative small refactors (`cargo fmt`, doc tweaks) that hide zero critical-path progress. Replace with **Daily Deliverable + Runnable Slice Rule**: every commit keeps `cargo test` green and updates a 3-line `BUILDLOG.md` stating what end-to-end capability improved.
- **Rule 7 ("more than a day over plan"):** A 24-hour rabbit-hole limit inside a 28-day sprint means 3 rabbit holes burn 11% of the entire month. Cap individual technical unknowns at **2–4 hours** (see Section F).

---

## D. Vertical-Slice Delivery Model (Walking Skeleton -> `v0.1.0`)

Grounded in **Alistair Cockburn's Walking Skeleton**, **Henrik Kniberg's Elephant Carpaccio**, and **Ryan Singer's Shape Up** (*Fixed Time, Variable Scope*): every slice cuts cleanly from **Ingest -> Storage/Aggregates -> Query API -> Browser UI**, keeping the whole system demoable at the end of every single week.

```
HORIZONTAL (about.md Sec 19 — High Integration Risk):
  Wk 1: [Capture/Ring/Parse] ------------------> (CLI print only)
  Wk 2: [Flow + Full Compression + Recovery] --> (CLI bench only)
  Wk 3: [Axum + Binary + UI + WS + 100k Table] -> FIRST VISUAL ON DAY 16!
  Wk 4: [Detectors + Scripts + Docs + GIF] -----> Late integration cliff

VERTICAL-SLICE MODEL (Recommended — Continuous Runnable Product):
  Slice 1 (Days 1–7):  [Pcap Replay -> Safe/Simple Ring -> Eth/IPv4/TCP/UDP -> Uncompressed Blocks + 1s Buckets -> Axum -> Crude Canvas2D Timeline]
  Slice 2 (Days 8–14): [Unsafe Ring + Loom/Miri + Flow Table + Delta-of-Delta/Varint + Sparse Index + 1ms/10ms/1s + Interactive Scrubber & Top Talkers]
  Slice 3 (Days 15–21):[Cargo-Fuzz + Crash CRC + Eviction + 3 Incident Detectors + UI Markers/Explain + Scenario Scripts + Criterion Bench]
  Slice 4 (Days 22–28):[Bug Bash + Hardware Benchmarks + Live Capture/WS (ONLY if green) + Docs/Limitations + 30s GIF + CI + v0.1.0 Tag + Launch]
```

### D.1 Track A: 28-Day Flagship Track (4 Slices)

#### Slice 1 — The Walking Skeleton (Days 1–7, Hard Cap: Day 10)
*Goal: Prove the entire architecture end-to-end with real `.pcap` bytes on a browser timeline in 7 days.*
- **Day 1 (Pre-Flight & Plumbing):**
  - Run WSL2/Linux environment check (`uname -r`, `sudo modprobe sch_netem`, `tcpdump -D`, `libpcap-dev`, `tshark`). Resolve capture/fault-injection host strategy *before* writing code (see ADR-D23-04).
  - Create 3-crate Cargo workspace (`nc-ring`, `nc-engine`, `nc-app`), sample `.pcap` fixtures (`testdata/sample.pcap`), and minimal `web/` Vite+TS Canvas2D shell.
  - Classic `.pcap` file reader (global header + packet records) matching `capinfos` packet count.
- **Day 2 (Zero-Copy Core Parser):**
  - Eth II (+ single 802.1Q VLAN `0x8100`) -> IPv4 (IHL validation, fragmentation check, `min(wire_len, caplen)`) -> TCP + UDP -> `PacketMeta` (`Copy`, zero heap allocation).
  - Golden unit test comparing parsed fields against `tshark -T fields` on `testdata/sample.pcap`.
- **Day 3 (SPSC Ring v1 — Safe/Minimal Interface First):**
  - Define clean `Producer<T>` / `Consumer<T>` channel API in `nc-ring`. Implement power-of-two `UnsafeCell<MaybeUninit<T>>` ring with cache-line padding AND `Drop` for non-`Copy` types (or if blocked >3h, temporarily back the trait with `rtrb` to protect the Day-7 skeleton and swap custom ring in Slice 2/3).
  - 10M-item cross-thread ordering test + `Miri` smoke check (`MIRIFLAGS="-Zmiri-disable-isolation"` or minimal unit test).
- **Day 4 (Uncompressed Block Store + 1s Buckets):**
  - **Scope Discipline:** Write *uncompressed* fixed-layout columnar blocks (header + raw arrays of `ts_us`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, `tcp_flags`) + simple in-memory/file block table + **1-second pre-aggregated bucket array**. No delta-of-delta, no dict/RLE, no CRC crash scan yet!
- **Day 5 (Thin `axum` Query Server + Binary Frame):**
  - Sync capture/writer threads feed shared `Arc<RwLock<SegmentIndex>>` + bucket store.
  - Endpoints: `GET /api/status`, `GET /api/range`, `GET /api/buckets?from&to&res` returning compact little-endian binary buffers (`u32`/`f32` typed arrays—explicitly cast timestamps relative to `range_start_us` as `u32`/`f64` to avoid JS `53-bit` precision loss).
- **Day 6 (Crude Canvas2D Timeline):**
  - Browser fetches `/api/buckets` and draws packet/sec bar or line chart for `testdata/sample.pcap` on Canvas2D + shows drop/parse error counters.
- **Day 7 (Slice-1 Integration + **DAY-7 GO/NO-GO GATE**):**
  - Run `netchronos replay testdata/sample.pcap --serve` -> open browser -> see real packet timeline.
  - Record Day-7 timing baseline & pass binary Go/No-Go audit (Section K.1).

#### Slice 2 — Interactive Engine & Real Compression (Days 8–14)
*Goal: Turn the thin skeleton into a fast, compressed, multi-resolution, interactive time-machine.*
- **Day 8 (Flow Table & TCP Heuristics):**
  - Normalized 5-tuple hash map (`ahash`/`fxhash`), SYN->SYN-ACK RTT, wraparound-safe retransmission heuristic (`seq.wrapping_sub(max) as i32 < 0`), `is_retransmit`/`is_syn`/`is_rst` flags, bounded flow cap + simple age eviction sweep.
- **Day 9 (Columnar Encoders):**
  - Upgrade `nc-engine::store` block writer/reader to **delta-of-delta + zigzag + LEB128 varint** timestamps, varint `wire_len`/`payload_len`, RLE `proto`/`tcp_flags` (dictionary IPs/ports if <3h, else varint/raw v1). Round-trip property test (`proptest`) + measure raw vs. encoded bytes/packet!
- **Day 10 (Sparse Time Index + Multi-Resolution Buckets + `mmap`):**
  - Segment footer index `(ts_min, ts_max, offset)` + binary search `O(log B)` + `memmap2` or positional slice reads + `1 ms`, `10 ms`, `100 ms`, `1 s`, `10 s` bucket rollup. Property test: indexed query == brute-force scan; fine sums == coarse sums.
- **Day 11 (DNS Parser + `cargo-fuzz` + `proptest`):**
  - Add bounded DNS header + first QNAME (`MAX_JUMPS = 8`, backward-only / visited-offset check). Run `proptest` (10k random slices, 0 panics) + start `cargo-fuzz` target.
- **Day 12 (Interactive Canvas2D Scrubber + Window Inspector):**
  - Mouse-wheel zoom (auto-switching bucket resolution `10s -> 1s -> 100ms -> 10ms -> 1ms`), drag pan, range selection, `GET /api/flows?from&to&top`, Window Inspector side panel (top talkers, TCP flags breakdown, retransmit count).
- **Day 13 (Basic Filters + Zoomed Raw Packet Rows):**
  - Filter parser (`ip=`, `port=`, `proto=`, `flags=SYN,RST`, `retransmit=true`), block-level `flag_summary` skip optimization, `GET /api/packets?from&to&filter&limit` (capped at 1,000 rows per page—*no complex 100k virtualizer yet*).
- **Day 14 (Buffer + Baseline Benchmarks + **DAY-14 GO/NO-GO GATE**):**
  - Run Criterion benchmarks (`parse`, `ring`, `encode/decode`, `query 10ms @ 1M & 5M synthetic/replayed packets`). Execute binary Day-14 Go/No-Go & Scope-Cut Ladder (Section K.2).

#### Slice 3 — Hardened Engine, Incidents & Reproducible Demo (Days 15–21)
*Goal: Complete the signature "Incident Rewind" loop and harden unsafe/untrusted boundaries.*
- **Day 15 (Concurrency & Fuzz Hardening):**
  - Run `loom` (capacity=2, bounded 3-op tests covering wraparound) + `Miri` + 100M-item stress test on `nc-ring`. Run `cargo-fuzz` on `nc-parse` for 2+ hours (continuously in background while working on Day 16), commit crash regressions as unit tests.
- **Day 16 (Segment Durability, CRC32 & Retention):**
  - Per-block CRC32 verification, corruption test (flip bit -> must error), truncated-segment crash recovery scan, segment rotation & disk-cap retention.
- **Day 17 (Incident Detectors + EWMA Baselines):**
  - Implement **3 core detectors** in writer loop: **SYN flood** (`SYN > K`, completion ratio `< R`), **RST storm** (`RST rate > baseline + n*sigma`), **Retransmission spike** (`retx / data > threshold`), with EWMA + 2-window hysteresis. Deterministic scenario unit tests.
- **Day 18 (Incident Markers & Explainability UI):**
  - `GET /api/incidents?from&to`, colored timeline markers, click-to-zoom incident panel ("SYN Flood at 14:03:22.417 — top source IP X, 4,120 SYNs / 12 ACKs").
- **Day 19 (Reproducible Incident Scenarios):**
  - Build `scripts/gen_syn_flood.py` (Scapy against local loopback/test sink) + loss/retransmit generator (using `tc netem` on native Linux/VM, or userspace packet-drop/delay proxy / deterministic Scapy loss generator if on WSL2 without `sch_netem`). Verify detector triggers 100% reliably across 5 consecutive runs.
- **Day 20 (Conditional Day — Live Capture OR Polish):**
  - *If ahead of schedule and Day-1 pre-flight passed live `libpcap`:* wire `nc-engine::capture` live interface + health bar drop counters (polling `/api/status` every 500ms first; WebSocket only if <3h!).
  - *If on/behind schedule:* cut live WS/polish extras, harden replay + live-file-tailing/loopback capture, and polish visual contrast for the demo GIF.
- **Day 21 (Feature Freeze & Bug Bash):**
  - **Hard feature freeze.** Profile slow queries (e.g., `flamegraph`/`perf`), fix known bugs, lock all CLI commands (`record`, `replay`, `serve`, `bench`).

#### Slice 4 — Benchmarks, Docs, GIF & Launch (Days 22–28)
*Goal: Ship honest, reproducible proof—zero new engine features.*
- **Day 22:** Clean release benchmarks (`cargo bench`, 1M & 5M—and 50M if disk/time allows within 2h), record CPU/RAM/NVMe/OS/kernel/rustc hardware spec, measure peak RSS and bytes/packet stages.
- **Day 23:** Write `docs/benchmarks.md` (with exact reproduce commands), `docs/storage-format.md`, `docs/limitations.md`.
- **Day 24:** Write `README.md` (architecture ASCII/diagram, quick-start 3 commands, honest limitations, comparison vs Wireshark/Arkime/Zeek). Send to 2 technical peers for 24h readability review.
- **Day 25:** Set up GitHub Actions CI (`cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `miri` on `nc-ring`). Incorporate peer README feedback.
- **Day 26:** Rehearse and record the **30-second GIF** following `about.md` Section 22 script (calm traffic -> incident spike -> red marker -> zoom 1s to 1ms -> click incident explanation panel). Verify on fresh clone.
- **Day 27:** Final dry run of quick-start on sample pcap, tag `v0.1.0`, publish GitHub Release with Linux binary + `testdata/sample.pcap`.
- **Day 28:** Launch (GitHub pinned, Show HN weekday US morning, X thread with GIF, LinkedIn, r/rust). Stay active in comments for honest Q&A.

---

### D.2 Track B: 6–8 Week Fallback Schedule (Triggered Automatically at Day-7 Fail)
If the builder discovers during Week 1 that Rust ownership, lifetimes, or `unsafe` concepts cause multi-day stalls—explicitly anticipating `about.md` Line 58 (*"budget 6 to 8 weeks instead of 4"*) and Sem 4 classes resuming at Day ~30—**do NOT cram Week 2–4 into broken code.** Trigger the two-release split on Day 7:

- **Phase 1 (Weeks 1–4 — Semester Break -> `v0.1.0-alpha`, Break-End Ship):**
  - Weeks 1–2: Slice 1 (Walking Skeleton: replay -> safe ring / `rtrb` -> Eth/IPv4/TCP/UDP parser -> uncompressed blocks -> `axum` -> Canvas2D).
  - Week 3: Slice 2 Lite (Flow table + delta-of-delta timestamps + 1ms/10ms/1s buckets + zoom/scrub + top talkers).
  - Week 4: Basic SYN flood + retransmit detectors + incident markers + honest preliminary README & GIF -> **Tag `v0.1.0-alpha` BEFORE Sem 4 starts!** (Guarantees a working, visual, resumable artifact even if Sem 4 hits hard.)
- **Phase 2 (Weeks 5–8 — Sem 4 Weekends, 8–10 hrs/weekend -> `v0.1.0` Public Launch):**
  - Weekend 5: Custom `UnsafeCell` ring + `loom` + `Miri` + `cargo-fuzz` + DNS parser.
  - Weekend 6: CRC32 + crash recovery + RLE/dict compression + live `libpcap` capture.
  - Weekend 7: Criterion benchmarks (1M/5M/50M), `docs/benchmarks.md`, CI badge.
  - Weekend 8: 30s GIF refresh, peer review, `git tag v0.1.0`, public Show HN / X / LinkedIn launch.

---

## E. Scope Freeze, Parking Lot & Defeating the "3-Idea Syndrome"

The builder cycled rapidly through `SystemicSim` -> `AI agent debugger` -> `NetChronos` and holds ~70 1–2 week prototypes. Stopping mid-project to chase Idea #4 (or an over-engineered side quest inside NetChronos) is an existential P0 threat.

### E.1 The "Zero New Repos" Lock
1. **Hard Rule:** From Day 1 until `git tag v0.1.0` is pushed and published, **zero new GitHub repositories** and zero side experiments (`cargo new`, Python PoCs outside `netchronos/scripts/`) may be created.
2. **Pre-commitment Artifact:** Create `PARKING_LOT.md` in the repo root on Day 1. Every time a "better" project idea (`SystemicSim v2`, `eBPF tracer`, `AI packet explainer`) or cool feature strikes, **stop typing code**, append a 3-line entry to `PARKING_LOT.md`, commit it if helpful, and return immediately to the current Slice's checklist.

### E.2 `PARKING_LOT.md` Entry Schema
```markdown
## [YYYY-MM-DD] Idea Title
- **Spark:** What triggered it and why it feels urgent right now.
- **Why Deferred:** Which Slice/Rule it threatens if started before v0.1.0.
- **Unlock Gate:** Explicit post-`v0.1.0` milestone (e.g., `v0.2.0` after 100 GitHub stars or Sem 4 Week 6).
```

### E.3 "Shiny Object" Triage Matrix

| Temptation | Classification | Rule |
|---|---|---|
| Adding LLM/AI "explain this packet" chat panel | **KILL (`Not v1`)** | Violates `about.md` Non-Negotiable Filter #1 (*Zero AI slop*). |
| WebGPU waterfall shader (leveraging `mosaic`) | **DEFER (`v0.2` Parking Lot)** | Zero WebGPU code until `v0.1.0` is tagged. Canvas2D handles 60 FPS for 1–2 buckets/px easily. |
| Custom proc-macros or generic trait-heavy storage abstractions | **KILL (`Over-Engineering`)** | Concrete structs + simple enums + `Copy` types compile fast and read cleanly. |
| AF_XDP / TPACKET_V3 / eBPF capture | **DEFER (`v0.2` Parking Lot)** | `libpcap` + `.pcap` replay already prove the pipeline; mention AF_XDP in interview/README "Next". |
| IPv6, TLS SNI/JA3, payload hex view, Zstd/LZ4 ablation, export-to-pcap | **DEFER (`v0.2` Parking Lot)** | Explicitly listed in `about.md` Sec 27; strictly post-`v0.1.0`. |
| New standalone startup/project idea #4 | **HARD LOCK (`Banned`)** | Re-read `about.md` Sec 4 L111: *"A finished, benchmarked, honest NetChronos beats any perfect unfinished idea."* |

---

## F. Time-Boxing Rabbit Holes (Hard Caps & Escape Hatches)

Rule 7 in `about.md` (*"more than a day over plan"*) is too slow for a 28-day build. Apply **strict hour-level circuit breakers**: start a timer before any high-risk task; when the cap expires without green tests, **immediately execute the Escape Hatch** and document it in `docs/limitations.md`.

| Rabbit Hole | Early Warning Signal | Hard Time Cap | Mandatory Escape Hatch (Zero-Ego Fallback) | README / Interview Story |
|---|---|---|---|---|
| **1. `loom` State-Space Explosion** | `loom::model` runs >60 seconds on a single test or OOMs | **3 hours** | Shrink test ring capacity to `2` (forcing wraparound immediately), bound test to `2 pushes + 2 pops` with `LOOM_MAX_PREEMPTIONS=2` or `3`; pair with `Miri` + 100M cross-thread stress test. If `UnsafeCell` ring itself still fails `Miri` after 4h total, swap `rtrb` behind `nc-ring`'s API for Slice 1–2 and revisit custom ring in Slice 3. | *"Bounded loom to cap=2 wraparound interleavings to prune combinatorial explosion, backed by Miri + 100M-item stress test."* |
| **2. WSL2 `tc netem` (`sch_netem`) & `libpcap` NAT** | `tc qdisc add` prints `Specified qdisc not found` / `Module sch_netem not found`; `tcpdump -D` misses traffic | **2 hours** (on Day 1!) | **Never compile a custom WSL2 kernel mid-sprint.** Fallback order: (a) Enable `.wslconfig` `networkingMode=mirrored` for loopback/NIC testing; (b) Run NetChronos + `tc netem` inside a standard Ubuntu VM (VirtualBox/WSL-independent QEMU/cloud micro-VM); (c) For loss/retransmit demo without kernel netem, use a tiny 40-line Python/Rust TCP proxy that deterministically drops/delays 10% of segments or generates synthetic loss `.pcap` with valid TCP seq gaps + retransmits. | *"WSL2 omits `sch_netem`, so incident verification runs via [VM / deterministic fault-injection proxy], tested against live loopback."* |
| **3. WebGPU Temptation** | Opening MDN WebGPU docs or inspecting `mosaic` shader boilerplate | **0 hours** | Strictly forbidden in `v0.1.0`. Stick to `CanvasRenderingContext2D` with typed arrays (`Float32Array`, `Uint32Array`) and single-pass `beginPath()`/`fillRect()`. | *"Chose Canvas2D for universal browser support and zero shader pipeline risk; WebGPU waterfall is next."* |
| **4. DNS RFC 1035 Compression Edge Cases** | Writing recursive multi-label decompression across TXT/MX/SRV answers | **3 hours** | Decode **DNS Header (12 bytes) + First Question Name + QTYPE/QCLASS only**. Enforce: (a) pointer check `(b & 0xC0) == 0xC0`; (b) backward-only jump target `target < current_offset && target >= 12`; (c) hard jump cap `MAX_JUMPS = 8` + max domain len `255`; return `ParseError::MalformedDns` otherwise. | *"Bounded QNAME pointer traversal (`MAX_JUMPS=8`, backward-only offset check) prevents RFC 1035 loop DoS."* |
| **5. Rust Lifetimes & Async `Send + Sync` Fights** | 3 consecutive compiler errors on `'a` lifetimes across `axum` handlers or threads | **2 hours** | Use **borrowing `&[u8]` strictly inside `nc_engine::parse`**, returning `Copy` `PacketMeta`. Capture & Writer run on plain OS **`std::thread`** (zero `tokio`!). `axum` reads sealed blocks + snapshots via `Arc<RwLock<...>>` or `tokio::task::spawn_blocking` returning owned `Vec<u8>`. Clone small structs freely outside the capture/parse hot path. | *"Kept hot path synchronous (`std::thread` + `Copy` values) and isolated async `axum` to query I/O, avoiding async overhead and lifetime complexity."* |
| **6. Columnar Compression & Codec Tuning** | Tweaking bit-packing/LZ4/Zstd ratios before queries work end-to-end | **4 hours** | Ship **delta-of-delta zigzag LEB128 varint** on `ts_us` + **RLE** on `proto`/`tcp_flags` + **varint** on lengths; store `src_ip`/`dst_ip`/`seq`/`ack` raw or simple per-block dictionary if <2h. Defer LZ4/Zstd ablation to Stretch. | *"Measured raw -> delta-of-delta+RLE bytes/packet directly without hiding weak encodings behind Zstd."* |
| **7. Virtualized 100k Packet Table / Complex UI** | Debugging DOM scroll jitter or CSS grid glitches | **3 hours** | Return max **500–1,000 packets per zoomed window** from `/api/packets?limit=500` in a clean HTML `<table>` / simple fixed-row list. Prioritize the timeline scrubber + incident markers + top talkers panel. | *"Time-window query limits raw rows to 1,000 per inspection slice; aggregates serve multi-hour views."* |

---

## G. Daily & Weekly Shipping Rituals + Definition of Done (DoD)

### G.1 Daily Cadence ("Maker's Schedule" Execution Loop)
1. **Morning Block (3–4 hrs — Deep Engine / Rust):** Zero browser tabs for X/Reddit/HN. Work on 1 atomic task from the active Slice.
2. **Afternoon Block (2–3 hrs — Integration / UI / Tests):** Connect backend changes to tests, benchmarks, or Canvas2D UI so visual feedback compounds daily.
3. **End-of-Day 15-Minute "Ship Gate" (Mandatory before closing laptop):**
   - Run `cargo fmt --check`, `cargo clippy --all-targets`, `cargo test`.
   - **Never leave `main` broken overnight.** Revert or stash broken experiments if tests don't pass within 15 min.
   - Append 3 lines to `BUILDLOG.md`: `(a) Built today, (b) Hill-Chart phase [Uphill: Unknowns | Downhill: Execution], (c) Exact first task tomorrow morning`.
   - Push 1 clean commit (no split-for-streak vanity commits).

### G.2 Hill-Chart Tracking (Anti-Illusion Progress)
Track every Slice feature in `BUILDLOG.md` using Ryan Singer's two phases rather than `% complete`:
- **Uphill (`↗` Figuring it out):** Researching APIs, resolving lifetimes, verifying `Miri`/`loom`, getting protocol format working. *Any item stuck Uphill for >2 days triggers Section F Time-Box.*
- **Downhill (`↘` Known execution):** Writing unit tests, wiring remaining CLI flags, styling UI panel, generating benchmark tables.

### G.3 Weekly Friday Ritual (30 Minutes Max)
1. **30-Second Internal Demo:** Record a quick raw screen capture of the system working right now (even Day 7's ugly timeline!). Watching the delta week-over-week prevents Messy-Middle despair.
2. **Friday Benchmark Check:** Run `cargo bench` and paste numbers into `BUILDLOG.md` (prevents Day-25 latency shocks).
3. **Scope Audit:** Move any overdue nice-to-haves into `PARKING_LOT.md`.

### G.4 Definition of Done (DoD) per Milestone

| Milestone | Mandatory Binary DoD Checklist |
|---|---|
| **Slice 1 (Day 7)** | `[ ]` `cargo test` green across all 3 crates; `[ ]` `netchronos replay testdata/sample.pcap --serve` writes uncompressed blocks & 1s buckets; `[ ]` Chrome loads Canvas2D timeline via `/api/buckets` showing real packet counts; `[ ]` Golden parser test matches `tshark` on >= 100 packets; `[ ]` Day-1 WSL2/Linux capture check documented. |
| **Slice 2 (Day 14)** | `[ ]` `proptest` (10k inputs, 0 panics) + bounded DNS parser; `[ ]` Delta-of-delta + RLE round-trip tests pass + measured bytes/packet reduction vs raw; `[ ]` Multi-res buckets (1ms..10s) match sum invariants; `[ ]` Canvas2D zoom/pan/scrub & `/api/flows` top talkers + filter (`ip=`, `port=`, `flags=`) work end-to-end; `[ ]` Criterion baseline captured. |
| **Slice 3 (Day 21)** | `[ ]` `nc-ring` passes `Miri`, bounded `loom`, & 100M stress test; `[ ]` `cargo-fuzz` ran >= 2h with 0 unhandled crashes; `[ ]` Segment CRC corruption & truncation recovery tests pass; `[ ]` 3 incident detectors (SYN flood, RST storm, retransmit spike) fire reliably on reproducible script scenarios & display clickable markers in UI; `[ ]` **Feature Freeze active.** |
| **Slice 4 / `v0.1.0` (Day 28)** | `[ ]` `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, & `nc-ring` Miri green on GitHub Actions CI; `[ ]` `docs/benchmarks.md` + `docs/limitations.md` published with exact hardware & reproduce commands; `[ ]` Peer-reviewed README + 30s GIF at top of README; `[ ]` `git tag v0.1.0` + GitHub Release with binary + sample pcap; `[ ]` Launch posts live. |

---

## H. Surviving the Week 2–3 "Messy Middle" & Motivation Dips

### H.1 Why Weeks 2–3 Are the Danger Zone
Per **Seth Godin (*The Dip*)** and **Scott Belsky (*The Messy Middle*)**, Week 1 runs on novelty and fast wins; Week 4 runs on launch adrenaline. **Days 10–20 are the Dip**: binary file offsets, endian bugs, flow eviction corner cases, UI mouse coordinate math, and compiler warnings feel tedious while the "finish line" looks far away. For a builder accustomed to 1–2 week prototypes, the brain interprets this friction as *"this project isn't fun—maybe Idea #4 would be cleaner."*

### H.2 Tactical Anti-Abandonment Protocol
1. **Separate Dip from Cul-de-sac (48-Hour Rule):** Never quit or pivot NetChronos on an emotional low day. If tempted to abandon during Week 2–3, complete a 15-minute written audit answering:
   - *Is the core technical premise broken, or am I just frustrated with one bug/subtask?* (If one bug -> apply Section F time-box, ask for help, keep going.)
   - *Have I already hit Slice 1?* (Seeing real packets render in Chrome proves the premise works; it is a Dip, not a Cul-de-sac.)
   - Mandatory **48-hour cooling-off period** before stopping—work only on "downhill" tasks during those 48h.
2. **Engineered Micro-Dopamine Loops:** Because Slice 1 lands a visual UI by Day 7, every Week 2–3 backend feature produces an immediate visual upgrade: delta-of-delta shrinks the storage badge on `/api/status`; flow table populates Top Talkers; incident detector lights up a bright red flag on the timeline. Never work >48 hours without seeing a visual or benchmark delta.
3. **Low-Energy "Downhill Day" Menu:** On days where brain fog prevents writing lock-free or storage algorithms, do **not** doomscroll or start a new repo. Pick one pre-tagged downhill task:
   - Add 5 `tshark` golden test pcaps
   - Write `docs/storage-format.md` ASCII diagram
   - Improve Canvas2D axis ticks, dark contrast, and typography
   - Automate `scripts/make_test_pcaps.sh`
4. **90-Minute Unblock Escalation:** Solo builders lose entire days staring at a Rust lifetime error or `loom` failure. After **90 minutes** stuck on one error, create a minimal reproduction (<50 lines) and ask Rust Users Forum / Rust Discord / peer mentor—then switch immediately to a downhill task while waiting.

---

## I. Build Log & Public Accountability (Without Social Media Procrastination)

Posting early on X/LinkedIn often creates **premature identity completion** (getting praise for a "coming soon" thread tricks the brain into feeling it already shipped) or burns 90 minutes/day formatting screenshots instead of writing Rust.

### I.1 Strict Anti-Procrastination Communication Rules
1. **No Public "Day 1: Starting X!" Announcement:** Silent execution for Week 1. Announcing before Slice 1 invites Prototype-#71 embarrassment or hollow dopamine.
2. **Internal `BUILDLOG.md` First (Daily, 5 mins):** Facts only (commit hash, benchmark number, blocker, next task). Zero prose essays.
3. **Private Peer Accountability (Weekly, Fridays, 10 mins):** Pick **1–2 honest technical peers** (BMU/IITM batchmates or senior mentors). Every Friday evening, send them: *(a) 30s unlisted screen recording of current working binary+UI, (b) 1 metric, (c) next Friday's target.* Peer expectation beats public likes by 10×.
4. **Optional Public Micro-Builds (Max 2x total before launch, ONLY after Slice 2 & Slice 3 pass):**
   - Allowed *only* after EOD git push, capped at **15 minutes**, containing a real terminal/UI clip (e.g., Day 14: *"Scrubbing 5M packets at 1ms resolution in Rust+Canvas2D"*; Day 21: *"Rewinding a live SYN flood marker"*). Zero philosophical threads until Day 28 launch.
5. **Show HN / Reddit Launch Readiness Gate:** Never post to Hacker News until `v0.1.0` builds cleanly in 3 commands on a fresh machine with a checked-in `testdata/sample.pcap` and zero fabricated numbers.

---

## J. Comprehensive Risk Register

| ID | Risk | Cat. | L | I | Early-Warning Metric | Exact Mitigation | Fallback Trigger & Action |
|---|---|---|---|---|---|---|---|
| **R01** | **Scope creep & "3-idea / Prototype #71" syndrome** | Behavioral | High (4) | Crit (5) | Opening a new repo dir, sketching non-NetChronos ideas >15 min, or editing files not in current Slice | Zero-new-repo lock; `PARKING_LOT.md`; weekly Scope Hammering; `about.md` Filter #1 (`No AI`) enforced | **Trigger:** Any urge to prototype Idea #4 -> log in `PARKING_LOT.md`, enforce 48h cooling-off, run Slice 1 demo locally |
| **R02** | **Rust borrow-checker / `unsafe` ramp stalls Week 1** | Technical | High (4) | High (4) | >2h stuck on single compiler error; Day 4 passed without working parser golden tests | Keep hot path synchronous (`std::thread` + `Copy` `PacketMeta`); avoid async/generics/macros; isolate `nc-ring` | **Trigger:** Day-7 Go/No-Go Gate FAILS -> immediately invoke **Track B (6–8 Week Fallback)** splitting `v0.1.0-alpha` (break end) & `v0.1.0` (Sem 4 weekends) |
| **R03** | **WSL2 omits `sch_netem` & NAT breaks live `libpcap`** | Env | High (4) | High (4) | Day-1 `modprobe sch_netem` fails or `tcpdump -D` shows no loopback/NIC packets | Mandatory Day-1 pre-flight test before writing capture code; develop primarily on pcap replay | **Trigger:** If WSL2 blocks `tc netem`/live capture -> test `networkingMode=mirrored`, run Linux VM (Ubuntu/QEMU), OR use userspace fault-injection proxy + Scapy generator (never recompile kernel mid-sprint!) |
| **R04** | **`loom` state-space explosion / `Miri` UB in `nc-ring`** | Technical | Med (3) | High (4) | `loom::model` hangs >60s or `Miri` panics on `UnsafeCell`/missing `Drop` | Cap loom capacity=2, bounded 3–4 ops; implement explicit `Drop` for `Ring<T>`; keep `unsafe` <25 lines | **Trigger:** >3h blocked on custom ring in Week 1 -> swap `rtrb` behind `nc-ring` trait for Slice 1–2; re-implement custom `UnsafeCell` ring in Slice 3 |
| **R05** | **DNS compression loop / untrusted packet parser panic** | Security / Tech | Med (3) | High (4) | `proptest` or `cargo-fuzz` finds panic, OOM, or timeout >10ms on 1 packet | Bounds-check every slice via `.get()`; enforce `min(wire_len, caplen)`, `ihl >= 5`, `MAX_JUMPS = 8` backward-only DNS pointers | **Trigger:** >3h on DNS edge cases -> restrict DNS to header + single non-looping QNAME; return `ParseError::MalformedDns` aggressively |
| **R06** | **Storage format churn breaks query/UI mid-sprint** | Arch | Med (3) | Med (3) | Changing `BlockHeader` layout >2x after Day 10; breaking binary wire protocol | Version magic header (`NCHR v1`), freeze `PacketMeta` & binary API frame schema on Day 5, test round-trip from Day 9 | **Trigger:** Encoding bug in Week 3 -> drop dictionary/RLE on IPs/ports, keep delta-of-delta `ts_us` + RLE `proto`/`flags` + varint lengths |
| **R07** | **Week 2–3 "Messy Middle" burnout / motivation drop** | Behavioral | High (4) | High (4) | 2 consecutive days with <2h progress or skipping EOD `BUILDLOG.md` | Day-7 visual UI gives daily feedback; Friday 30s demo clips; downhill task menu; 90m unblock rule | **Trigger:** 2 low-output days -> switch 48h strictly to downhill tasks (UI polish, golden tests, docs) + ping peer mentor |
| **R08** | **Compile-time tax (`lto="fat"`, 8 crates) kills flow** | Tooling | Med (3) | Med (3) | Clean/incremental builds >45s breaking concentration | Consolidate into **3 crates** (`nc-ring`, `nc-engine`, `nc-app`); use `lto="thin"` in bench profile; `lld`/`mold` linker | **Trigger:** `cargo check`/`test` >20s -> audit dependency tree (`cargo tree`), remove bloated crates, move `lto="fat"` to `release-dist` only |
| **R09** | **WebGPU / UI perfectionism steals backend/bench time** | Scope | High (4) | Med (3) | Writing shader code or refactoring TS layout >3h before incident markers work | Strict Canvas2D-only rule; zero WebGPU until `v0.1.0` tag; cap packet table at 1,000 rows (no 100k virtualizer needed for v0.1) | **Trigger:** UI work spills >1 day over slice -> cut virtualized packet table & heatmap immediately (Tier 1 Cuts) |
| **R10** | **Sem 4 classes resume before `v0.1.0` polish completes** | Schedule | High (4) | High (4) | Day 21 reached with core incident demo or benchmarks incomplete | Day-21 hard feature freeze; Week 4 reserved purely for benchmarks, docs, GIF, CI, launch | **Trigger:** At Day 14, if Slice 2 incomplete -> execute full Scope-Cut Ladder (cut WS live, heatmap, virtualizer, 2 detectors) to hit `v0.1.0` by Day 28 |
| **R11** | **Benchmark / query latency fails at 5M–50M packets** | Perf | Med (3) | High (4) | Friday Day-14 Criterion shows >200ms 10ms-window query or >2GB RSS | Measure end of every week; check block size (65,536 vs 16,384); ensure queries read pre-aggregates first and skip blocks via `ts_min`/`ts_max` | **Trigger:** Slow query at Day 21 -> report honest measured numbers at 1M & 5M (drop 50M target if time-prohibitive) + state bottleneck in `docs/benchmarks.md` |
| **R12** | **Social media / HN preparation becomes procrastination** | Behavioral | Med (3) | Low (2) | Drafting X threads, logos, or README badges before Slice 3 finishes | Zero public hype in Week 1; max 15m post-EOD micro-updates after Slice 2; peer review README only on Day 24 | **Trigger:** Spending >30m/day on social/aesthetics pre-Day 24 -> close browser tabs, enforce code-first morning lock |

---

## K. Binary Go/No-Go Checkpoints & Exact Scope-Cut Ladder

### K.1 Day-7 Go/No-Go Checkpoint (Walking Skeleton Gate)
Evaluate at **End of Day 7**. Every check is strictly **PASS (1)** or **FAIL (0)**:

| # | Binary Check | Pass Criteria |
|---|---|---|
| 1 | **Environment Pre-Flight** | Capture/demo path proven: either native Linux/`tc netem` works OR VM / mirrored-mode / fault-proxy path is verified and scripted. |
| 2 | **End-to-End Pipeline Runs** | Single command (`netchronos replay testdata/sample.pcap --serve`) ingests a real `.pcap` (>10k packets), writes uncompressed blocks + 1s buckets, and returns valid binary buffers at `GET /api/buckets`. |
| 3 | **Visual Browser Proof** | Chrome renders real packet volume over time on Canvas2D from `/api/buckets` and shows drop/error counters. |
| 4 | **Parser Correctness** | `nc-engine::parse` matches `tshark -T fields` on >= 100 Ethernet/IPv4/TCP/UDP packets with 0 panics. |
| 5 | **Test Hygiene** | `cargo test` is 100% green and `BUILDLOG.md` shows >= 5 working days. |

**Day-7 Decision Rule:**
- **5/5 PASS -> GREEN:** Proceed to Slice 2 on Track A (28-day launch).
- **3–4/5 PASS (missing UI/API wiring, parser works) -> AMBER:** Freeze new backend features for **48 hours (Days 8–9)** to wire `/api/buckets` + bare Canvas2D (and swap `rtrb` temporarily if `nc-ring` blocked you). Re-verify end of Day 9.
- **<= 2/5 PASS OR stuck fighting basic Rust ownership/toolchain -> RED:** **Immediately pivot to Track B (6–8 Week Fallback).** Do *not* hope to "catch up in Week 3."

---

### K.2 Day-14 Go/No-Go Checkpoint (Interactive Engine & Compression Gate)
Evaluate at **End of Day 14**. Every check is strictly **PASS (1)** or **FAIL (0)**:

| # | Binary Check | Pass Criteria |
|---|---|---|
| 1 | **Encoded Storage Works** | Delta-of-delta timestamps + varint/RLE blocks round-trip cleanly via `proptest` with measurable bytes/packet reduction vs raw. |
| 2 | **Index & Aggregates Exact** | Sparse block index query matches brute-force scan; `1 ms` -> `10 s` pre-aggregated bucket totals equal exact recomputation. |
| 3 | **Flow Table Sanity** | Normalized 5-tuple flow table outputs sane SYN-ACK RTT and retransmit counts on a test capture. |
| 4 | **Interactive Timeline** | Canvas2D supports mouse-wheel zoom (`10s` down to `1ms`), pan, window select -> Top Talkers inspector + at least `ip=`/`port=`/`flags=` filter works. |
| 5 | **Baseline Numbers Measured** | Criterion `parse` + `store` + `query` benchmarks run cleanly at >= 1M packets. |

**Day-14 Decision Rule:**
- **5/5 PASS -> GREEN:** Proceed to Slice 3 (Hardening, Incidents, Scenarios).
- **3–4/5 PASS -> AMBER (Execute Mandatory Scope-Cut Ladder now):** Drop Tier-1 cuts immediately before starting Slice 3 so Days 15–21 stay safe.
- **<= 2/5 PASS -> RED:** Cut Tier-1 **AND** Tier-2 items immediately (or lock into Track B `v0.1.0-alpha` break release).

---

### K.3 Exact Scope-Cut Ladder (Cut Strictly Top-to-Bottom)

#### Tier 1 — Cut First (Zero Impact on 1-Sentence Pitch)
1. **WebSocket `/ws/live` streaming** *(Cut first — replace with clean 500ms HTTP `GET /api/status` & bucket polling if live capture runs; zero WS state machine needed).*
2. **Waterfall / 2D Heatmap view** *(Section 16 View #3 — timeline stacked chart + incident markers + top talkers already prove the rewind story).*
3. **100k-row virtualized packet table** *(Cap `/api/packets` at 500 rows for zoomed window inspection in a plain scrolling table).*
4. **Port scan detector & p99 Latency spike detector** *(Keep the 3 high-signal TCP incident detectors: SYN flood, RST storm, Retransmission spike).*

#### Tier 2 — Cut Second (Only if >2 days behind at Day 14)
5. **Dictionary compression on IPv4/ports** *(Keep delta-of-delta + zigzag + varint timestamps and RLE flags/proto; store IPv4/ports as raw `u32`/`u16` columns—still achieves ~40–60% savings over raw `PacketMeta` and preserves the delta-of-delta interview story).*
6. **Live `libpcap` capture in `v0.1.0` UI** *(Keep live `netchronos record` CLI or fallback purely to deterministic `.pcap` replay + `netem`/Scapy generated `.pcap` scenarios—honestly documented as offline-first `v0.1.0`, live capture `v0.1.1`; note: avoid cutting live capture unless WSL2/driver friction exceeds 4h).*
7. **DNS question name parsing** *(Keep UDP port 53 traffic classification + basic DNS header `QR`/`RCODE` count; defer compression-pointer QNAME decoding to `v0.1.1`).*

#### Tier 3 — **NON-NEGOTIABLE CORE (NEVER CUT)**
*If any item below is missing, do **not** tag `v0.1.0` (stay on Track B until complete):*
1. Lock-free SPSC ring buffer (`nc-ring`) with `Miri` + stress test (and bounded `loom` when custom ring lands).
2. Zero-copy bounds-checked Ethernet/IPv4/TCP/UDP parser with `proptest` + `tshark` golden tests + `cargo-fuzz` hours reported.
3. Custom columnar store with **delta-of-delta varint timestamps**, sparse block index, and multi-res pre-aggregates (`1ms`–`1s`/`10s`).
4. Interactive Canvas2D timeline scrubber zooming from macro view down to `1 ms` + Window Inspector (top talkers/flows).
5. **Reproducible Incident Demo** (>= 2 incident markers: SYN flood + retransmit spike) visible on timeline + **30-second GIF**.
6. **Honest Criterion benchmarks** (recorded hardware + reproduce commands) + **`README.md` with explicit limitations**.
7. Green CI (`fmt`, `clippy -D warnings`, `test`).

---

## 5.1 Verify (Cross-Checking Schedule Math, Invariants & `about.md` Alignment)

1. **Schedule Arithmetic Verification:**
   - Track A allocates **4× 7-day slices = 28 days**: Slice 1 (6 build days + 1 integration/gate day), Slice 2 (6 build/UI days + 1 bench/gate day), Slice 3 (5 hardening/incident days + 1 conditional polish day + 1 hard feature-freeze bug bash), Slice 4 (0 new feature days: 6 days purely for benchmarks, docs, CI, GIF, peer review, release tag, plus Day 28 launch).
   - Compare against `about.md` Sec 6 Success Definition (L156–162):
     1. *Captures live & replays pcap* -> Covered (replay Day 1; live Day 20 or CLI `record`, cut only at Tier 2 #6 if WSL2 blocks after Day-1 pre-flight).
     2. *Stores headers compactly & queries fast* -> Covered (Slice 1 raw blocks, Slice 2 delta-of-delta + sparse index + multi-res aggregates).
     3. *Timeline scrubs smoothly with filters* -> Covered (Day 12–13).
     4. *Incident markers appear for generated scenarios* -> Covered (Day 17–19).
     5. *README with GIF, architecture, honest benchmarks, limitations* -> Covered (Day 22–26).
2. **Wire Precision Verification:** Checked JS integer limit (`Number.MAX_SAFE_INTEGER = 2^53 - 1 ≈ 9.007e15`). Microsecond Unix timestamps (`~1.79e15` in 2026) fit safely inside 53-bit `Number`/`f64` for display, whereas relative `offset_us` (`u32`/`f64`) from segment `ts_start` guarantees zero precision loss even if internal timestamps later upgrade to nanoseconds (`> 1.79e18`, which *would* silently lose precision in JS `Float64Array`).
3. **Unresolved Gap Check in `about.md`:**
   - `about.md` L781 mentions cutting `RTT heatmap` and `latency detector` while L615 lists `Waterfall / heatmap` as a core browser view and L563 lists `Latency spike` without marking it stretch. Our Scope-Cut Ladder (Section K.3) resolves this ambiguity explicitly under Tier 1 cuts.
   - `about.md` L278–335 `Ring<T>` sketch lacks `impl<T> Drop for Ring<T>`. Caught and promoted to Slice 1 DoD / Risk R04.

---

## 5.2 Red-Team (Adversarial Stress-Test of This Delivery Plan)

1. **Red-Team Attack 1: "Is all this process (Risk Register, Hill Chart, `BUILDLOG.md`, `PARKING_LOT.md`) itself a procrastination trap for a solo builder?"**
   - *Critique:* Yes, if implemented in Notion/Jira/custom scripts. A solo student with 28 days needs code, not bureaucracy.
   - *Countermeasure:* Total process overhead is capped at **<= 15 minutes/day**: three plain markdown lines in `BUILDLOG.md` at EOD, one append-only list in `PARKING_LOT.md`, and two 20-minute gate audits (Day 7 and Day 14). Zero project-management tools outside Git.
2. **Red-Team Attack 2: "Does swapping `rtrb` in Slice 1 violate `about.md` Section 3 ('Build the hard parts yourself') and weaken interviews?"**
   - *Critique:* If `rtrb` stays in `v0.1.0`, a senior systems interviewer at JPMC/Google asking *"Walk me through your Acquire/Release ring buffer"* exposes that a crate did the work.
   - *Countermeasure:* `rtrb` is strictly a **time-boxed Slice-1/2 unblocking scaffold**, NOT a permanent substitution. Our Tier-3 Non-Negotiable Core (Section K.3) explicitly forbids tagging `v0.1.0` without the hand-built `nc-ring` passing `Miri` + stress test (and bounded `loom`). If the custom ring isn't ready by Day 21, either cut Tier-1 UI items to buy 2 days for `nc-ring`, or stay on Track B until `nc-ring` is real.
3. **Red-Team Attack 3: "If WSL2 breaks `tc netem` and live capture, won't Hacker News dismiss an offline pcap-replay tool as trivial?"**
   - *Critique:* "Network flight recorder" implies live capture. If live mode is cut at Tier 2 #6, HN commenters *will* ask why it doesn't capture live packets.
   - *Countermeasure:* That is why **Day 1 runs the Environment Pre-Flight** before any Rust code is written! On Day 1, either confirm Linux VM / mirrored WSL2 live `libpcap` works on loopback (`lo`) + `veth` pair, OR move development to a lightweight Ubuntu VM/native dual-boot so live capture + `tc netem` work natively. Tier 2 #6 only triggers as an extreme emergency valve if hardware/driver blocks persist >4h.
4. **Red-Team Attack 4: "What if Sem 4 prep, travel, or illness deletes 5 days in Week 3?"**
   - *Critique:* Even with Scope-Cut Tier 1, losing 5 of 28 days compresses benchmarks/docs/GIF dangerously.
   - *Countermeasure:* Because **Track B (`v0.1.0-alpha` at Day 28 -> `v0.1.0` over Sem 4 weekends)** is pre-defined and triggered cleanly at Day 7 or Day 14, losing 5 days does *not* cause messy abandonment—it gracefully shifts final polish/launch to Weekend 5–6 while leaving a working, visual, tested `v0.1.0-alpha` tagged at the end of break.

---

## 5.3 Architecture & Process Decision Records (ADRs)

### ADR-D23-01: 3-Crate Pragmatic Workspace at `v0.1.0` vs. 8-Crate Split on Day 1
- **Status:** Proposed (Challenges `about.md` Section 17)
- **Context:** `about.md` Section 17 proposes 8 separate Cargo crates (`nc-ring`, `nc-parse`, `nc-flow`, `nc-store`, `nc-detect`, `nc-capture`, `nc-server`, `nc-cli`) on Day 1.
- **Decision:** Start `v0.1.0` with **3 crates**: `nc-ring` (minimal zero-dep lock-free crate for fast `Miri`/`loom`), `nc-engine` (modules `capture`, `parse`, `flow`, `store`, `index`, `detect`), and `nc-app` (`axum` server + CLI binary). Split `nc-engine` into sub-crates only post-`v0.1.0` if external consumers arise.
- **Consequences:** Eliminates cross-crate trait/error churn during rapid schema iteration, speeds up incremental builds, and keeps `nc-ring` cleanly isolated for formal verification (`Miri`/`loom`).

### ADR-D23-02: Vertical-Slice Milestone Sequence (Walking Skeleton by Day 7) vs. Horizontal Build
- **Status:** Accepted (Challenges `about.md` Sections 19 & 29)
- **Context:** `about.md` Section 19 defers HTTP + Canvas2D UI until Days 15–16 while executing a 14-day backend/compression/recovery waterfall, contradicting Section 29 Rule 3 and risking Week 2–3 motivation collapse.
- **Decision:** Enforce 4 vertical slices: **Slice 1 (Day 7)** proves `.pcap` replay -> ring -> Eth/IPv4/TCP/UDP parse -> **uncompressed** blocks + 1s buckets -> `axum` binary frame -> Canvas2D timeline; **Slice 2 (Day 14)** adds delta-of-delta compression, sparse index, multi-res buckets, flow table, scrubber, and filters; **Slice 3 (Day 21)** hardens `loom`/`Miri`/`fuzz`/CRC and adds 3 incident detectors + demo scripts; **Slice 4 (Day 28)** freezes features for benchmarks, docs, CI, GIF, and launch.
- **Consequences:** Surfaces binary wire-protocol and JS timestamp-precision issues in Week 1 and guarantees visible UI feedback during the Week 2–3 Dip.

### ADR-D23-03: Sync Hot Path (`std::thread` + `Copy` Values) Isolated from Async `axum`
- **Status:** Accepted (Refines `about.md` Sections 7, 15, 19)
- **Context:** Mixing `tokio` async lifetimes/futures into capture, parsing, or storage creates steep Rust compiler friction (`Send + Sync + 'static`) for developers ramping from Python/TS.
- **Decision:** Keep capture, `nc-ring`, parser, flow table, detector, and segment writer 100% synchronous on dedicated `std::thread` workers using `Copy` `PacketMeta`. Run `axum` in `nc-app` reading sealed segments (`mmap`/positional I/O) and snapshot indexes via `Arc<RwLock<SegmentIndex>>` + `spawn_blocking`.
- **Consequences:** Eliminates async runtime interference with capture latency and avoids 80% of beginner Rust lifetime errors while keeping the hot path allocation-free.

### ADR-D23-04: Mandatory Day-1 WSL2/Linux Capture & Fault-Injection Pre-Flight
- **Status:** Accepted (Challenges `about.md` Sections 8, 18, 22, 26)
- **Context:** Default WSL2 kernels lack `sch_netem` (`tc netem`), and WSL2 NAT networking interferes with raw `libpcap` capture. Waiting until Day 24 (`scripts/netem_loss.sh`) creates a catastrophic pre-launch blocker.
- **Decision:** Validate `modprobe sch_netem` and `tcpdump -D` on Day 1. Time-box WSL2 troubleshooting to **2 hours**; never recompile a WSL2 kernel mid-sprint. If blocked, run live/netem demo in a standard Ubuntu VM or use a deterministic userspace TCP loss/delay proxy + Scapy generator.
- **Consequences:** Guarantees reproducible demo incidents weeks before launch without derailing Week 4.

### ADR-D23-05: Binary Day-7 / Day-14 Go/No-Go Gates + Ordered Scope-Cut Ladder + 6–8 Week Fallback
- **Status:** Accepted (Hardens `about.md` Sections 1, 19, 29)
- **Context:** Open-ended advice ("stretch week to two if new") lacks clear triggers, causing late panic when Sem 4 resumes.
- **Decision:** Evaluate binary checklists on Day 7 and Day 14. On Day 7 failure (Rust ramp stall), immediately pivot to **Track B** (`v0.1.0-alpha` replay+timeline tagged before Sem 4 starts; `v0.1.0` completed across Sem 4 Weekends 5–8). On Day 14 slippage, execute the strict Scope-Cut Ladder (cut WS live -> heatmap -> 100k table virtualizer -> 2 secondary detectors first; never cut custom `nc-ring`, zero-copy parser, delta-of-delta+index, interactive timeline, incident GIF, honest benchmarks, or tests).
- **Consequences:** Protects the flagship quality bar (`v0.1.0`) while eliminating the risk of unfinished Prototype #71.

### ADR-D23-06: Profile Split (`lto="thin"` vs `release-dist`) & Bounded Verification Tools
- **Status:** Accepted (Challenges `about.md` Sections 9, 10, 18)
- **Context:** Workspace-wide `lto = "fat"` + `codegen-units = 1` + `debug = true` slows every dev benchmark cycle; unbounded `loom` and full RFC 1035 DNS decompression risk multi-day stalls.
- **Decision:** Use `lto = "thin"` for iterative `[profile.bench]` and reserve `lto = "fat"` for `[profile.release-dist]` final Day-22 measurements. Cap `loom` tests at ring capacity=2 with bounded push/pop counts, require explicit `Drop` on `Ring<T>`, and bound DNS QNAME parsing to first question only (`MAX_JUMPS = 8`, backward-only offset).
- **Consequences:** Preserves tight 10-second compile/test feedback loops and formal safety guarantees without tool-induced schedule collapse.

---

## Sources & Empirical References Checked
- `about.md` (Sections 1, 4, 6, 7–16, 17–22, 26–30) — workspace single source of truth.
- Alistair Cockburn (*Walking Skeleton*) & Cockburn/Henrik Kniberg (*Elephant Carpaccio*) — vertical slicing and thin end-to-end increments.
- Ryan Singer (*Shape Up*) — Fixed Time / Variable Scope, Hill Charts (Uphill vs. Downhill), Scope Hammering.
- Kahneman & Tversky (*Planning Fallacy*, 1979) & Bent Flyvbjerg (*Reference Class Forecasting*) — Inside View vs. Outside View debiasing.
- Magne Jørgensen (Simula Research Laboratory) & Barry Boehm (*Cone of Uncertainty* / *Software Engineering Economics*) — empirical software effort overrun rates (60%–80%, ~30% average) and narrowing uncertainty through early architectural execution.
- Fred Brooks (*The Mythical Man-Month*) — programmer optimism bias and the Second-System Effect.
- Google Open Source Blog (*Rust Fact vs. Fiction: 5 Insights from Google's Rust Journey*, >1,000 engineers) — Rust ramp-up curve by prior language background (C++ vs. Python/JS/Java).
- Seth Godin (*The Dip*) & Scott Belsky (*The Messy Middle*) — navigating mid-project momentum drops vs. dead ends.
- RFC 1035 Section 4.1.4 & RFC 9267 — DNS name compression pointer loops, backward-offset checks, and parser DoS history.
- Microsoft WSL2 Linux Kernel documentation/issue trackers & Rust Cargo/Loom documentation — `sch_netem` omission in default WSL2 kernels, WSL2 NAT `pcap` quirks, `lto = "fat"` link-time impact, and `loom` state-space pruning.
