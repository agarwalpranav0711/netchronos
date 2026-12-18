# NetChronos: Pre-Build Research Plan

> Companion to [about.md](about.md). Every domain below ends in concrete **Architecture Decision Records (ADRs)**, **verified primary sources**, **red-team objections**, and **runnable spikes** — never open-ended notes.

---

## 1. Verified Builder Context & Machine Constraints

| Item | Verified Value (2026-12-14) |
|---|---|
| **Builder** | 2nd-year B.Tech CS (BML Munjal University) + IIT Madras BS in Data Science (finished Sem 3) |
| **Strengths** | Fast shipping, Python/TypeScript/JS, WebGPU compute shaders (`mosaic`), byte/signal analysis (`quantum-qtrace`), dev tooling (`agentlens`, `finetune-doctor`) |
| **Gap to close** | Systems-grade flagship with lock-free concurrency, custom binary storage, fuzzing, and honest benchmarks |
| **Rust level** | Pending calibration via [D24 Diagnostic](research/D24-skills-gap-diagnostic.md) (`rustc 1.97.1` / `cargo 1.97.1` installed) |
| **Host OS & WSL** | Windows 11 Home (`10.0.26300`, 64-bit) + WSL2 `Ubuntu-22.04` (`D:\wsl\ext4.vhdx` present) |
| **Hardware** | ASUS Vivobook `K3605VC` · Intel Core `i5-13420H` (8 cores / 12 threads, hybrid P+E) · 16 GB RAM |
| **Disks** | **`C:\`**: ~24.0 GiB free / 215.3 GiB total (**DO NOT USE**) · **`D:\`**: ~123.3 GiB free / 258.8 GiB total |

### Strict `D:\`-Only Disk & Cache Policy
`C:\` has limited free space (~24 GiB). **All workspace files, research notes, spikes, Cargo `target/` artifacts, test pcaps, and temp files must stay on `D:\`:**
- Already on `D:\`: `CARGO_HOME=D:\DEV Tools\Rust\cargo`, `RUSTUP_HOME=D:\DEV Tools\Rust\rustup`, `PNPM_HOME=D:\DEV Tools\pnpm\global`, `PIP_CACHE_DIR=D:\pip-cache`, `UV_CACHE_DIR=D:\uv-cache`, `D:\tmp`, `D:\npm-cache`, `D:\pnpm-store`.
- **Mandatory per-shell override before builds/downloads on Windows:**
  ```powershell
  $env:TEMP = "D:\tmp"
  $env:TMP  = "D:\tmp"
  ```
- **Mandatory check before installing packages in WSL2:** verify `Ubuntu-22.04` `BasePath` points to `D:\wsl` (not `C:\Users\agarw\AppData\Local\...`), and store project checkouts / test pcaps under `/mnt/d/WebDev PROJECTS/NETChronos` or inside the `D:\wsl` vhdx.

---

## 2. Research Rules (Anti-Procrastination & Rigor)

1. **Time-box pre-build research to 5–7 days.** P0 domains finish before Day 1 of coding; P1 domains are prepared now as just-in-time references during Weeks 2–4 so coding never stalls.
2. **Every domain produces a decision, not just notes.** Every domain ends with explicit ADRs recorded in [DECISIONS.md](research/DECISIONS.md).
3. **Rule of three:** Any claim driving an architecture choice needs (a) a primary source (RFC section, paper, crate source/docs), (b) a local spike, or (c) agreement across at least two independent primary/reputable sources.
4. **Confidence labels:** Every factual claim carries `HIGH` (primary source retrieved), `MEDIUM` (reputable secondary source), or `LOW` (needs spike/source verification before coding).
5. **Honesty over hype:** Track limitations, false positives, and laptop/WSL2 constraints explicitly.

---

## 3. Domain Map & "Done When" Criteria

### P0 Domains (Must complete before Day 1)

| ID | Domain | File | Done When (Exit Criteria) |
|---|---|---|---|
| **D1** | Prior art & competitive landscape | [D01-prior-art.md](research/D01-prior-art.md) | Positioning vs Wireshark/Arkime/Zeek/Stenographer/Time Machine locked; 1-sentence differentiator & skeptical-engineer rebuttal written |
| **D2** | Users, problems & use cases | [D02-users-and-use-cases.md](research/D02-users-and-use-cases.md) | Primary v1 persona chosen; top 3 UI queries locked; header-only limits documented |
| **D3** | Protocol fundamentals | [D03-protocol-fundamentals.md](research/D03-protocol-fundamentals.md) | RFC field offsets, validation rules, malformed cases, and hex test vectors documented for Eth/VLAN/IPv4/TCP/UDP/DNS |
| **D4** | TCP behavior & analysis | [D04-tcp-behavior-analysis.md](research/D04-tcp-behavior-analysis.md) | Minimal retransmit heuristic + RTT (Karn's rule) + TSO/GRO/checksum offload pitfalls & packet-sequence test plan defined |
| **D5** | Packet capture mechanisms | [D05-packet-capture.md](research/D05-packet-capture.md) | v1 capture path (`pcap` crate / `pcap-file` / WSL2 vs Npcap), snaplen/buffer/timestamp model, and legal traffic generation chosen |
| **D6** | Rust language & ecosystem | [D06-rust-ecosystem.md](research/D06-rust-ecosystem.md) | Build-vs-buy table locked with verified 2026 crate versions (`pcap`, `rtrb`, `loom`, `axum`, etc.) + 3-day Rust ramp plan |
| **D7** | Concurrency & SPSC ring buffer | [D07-concurrency-spsc-ring.md](research/D07-concurrency-spsc-ring.md) | Memory ordering invariants, cached head/tail, drop-on-full policy, slot layout, and `loom` + Miri verification plan locked |
| **D9** | Safe binary parsing & fuzzing | [D09-safe-binary-parsing-fuzzing.md](research/D09-safe-binary-parsing-fuzzing.md) | Zero-copy slice parser pattern, `ParseError` taxonomy, `tshark` golden test method, 15 malformed cases, and `cargo-fuzz`/`proptest` plan ready |
| **D10** | Storage engines & file formats | [D10-storage-engine.md](research/D10-storage-engine.md) | On-disk segment/block/footer/trailer binary layout, CRC, crash recovery, and `mmap` vs `pread` decision locked |
| **D11** | Compression & encodings | [D11-compression-encodings.md](research/D11-compression-encodings.md) | Per-column encoding table, realistic B/pkt estimates (normal vs flood), and raw→encoded→LZ4/Zstd ablation plan ready |
| **D17** | Honest benchmarking | [D17-honest-benchmarking.md](research/D17-honest-benchmarking.md) | Criterion setup, i5-13420H P/E-core & thermal caveats, warm/cold cache rules, dataset definitions, and anti-hype claim checklist locked |
| **D18** | Testing & verification | [D18-testing-strategy.md](research/D18-testing-strategy.md) | First 20 prioritized tests, CI workflow (`fmt`, `clippy`, `test`, `miri`), and small legal test-pcap fixture strategy defined |
| **D19** | Environment, tooling & packaging | [D19-environment-tooling.md](research/D19-environment-tooling.md) | Windows vs WSL2 vs Linux setup verified on `D:\`, `setcap`/`veth`/`tc netem` workflow and `D:\tmp` guardrails locked |
| **D20** | Legal, ethics & privacy | [D20-legal-ethics-privacy.md](research/D20-legal-ethics-privacy.md) | India IT Act 2000 & campus/ISP boundaries researched, isolated-lab rules, privacy-by-design defaults, and README disclaimer drafted |
| **D21** | Career positioning & hiring | [D21-career-positioning.md](research/D21-career-positioning.md) | Analysis of real systems/infra/SRE/low-latency postings, top 3 portfolio signals, resume/README emphasis, and India internship timeline |
| **D23** | Project management & risk | [D23-project-management-risk.md](research/D23-project-management-risk.md) | Scope-freeze rules, vertical-slice plan, risk register, and Day-7 / Day-14 Go/No-Go criteria locked |
| **D24** | Skills gap self-assessment | [D24-skills-gap-diagnostic.md](research/D24-skills-gap-diagnostic.md) | Builder completes 25 diagnostic questions -> calibrated timeline & targeted study hours |

### P1 Domains (Researched as Just-In-Time References for Build Weeks 2–4)

| ID | Domain | File | Build Phase |
|---|---|---|---|
| **D8** | CPU, memory & performance engineering | [D08-performance-engineering.md](research/D08-performance-engineering.md) | Week 1–2 profiling & budget |
| **D12** | Indexing & query execution | [D12-indexing-query-execution.md](research/D12-indexing-query-execution.md) | Week 2 (`nc-store` queries) |
| **D13** | Time-series aggregation & sketches | [D13-time-series-aggregation.md](research/D13-time-series-aggregation.md) | Week 2 (1 ms–10 s rollups) |
| **D14** | Incident detection & network security | [D14-incident-detection.md](research/D14-incident-detection.md) | Week 4 (`nc-detect` + demo) |
| **D15** | Query server & wire protocol | [D15-query-server-wire-protocol.md](research/D15-query-server-wire-protocol.md) | Week 3 (`nc-server`) |
| **D16** | Timeline UI & visualization | [D16-timeline-ui.md](research/D16-timeline-ui.md) | Week 3 (`web/`) |
| **D22** | Launch, community & storytelling | [D22-launch-strategy.md](research/D22-launch-strategy.md) | Week 4 (README, GIF, Show HN) |

### Cross-Domain Artifacts
- **Consolidated ADR Log:** [research/DECISIONS.md](research/DECISIONS.md) *(Complete — 2026-12-18)*
- **Cross-Domain Synthesis & Week-1 Plan:** [research/SYNTHESIS.md](research/SYNTHESIS.md) *(Complete — 2026-12-18)*
- **Devil's Advocate Review:** [research/DEVILS_ADVOCATE.md](research/DEVILS_ADVOCATE.md) *(Complete — 2026-12-18)*

> **Research Status (2026-12-18):** Domains **D01–D23** (all 16 P0 research domains + all 7 P1 build-time reference domains) and all cross-domain synthesis artifacts are written in `research/`. Remaining pre-Day-1 gate: answer [D24-skills-gap-diagnostic.md](research/D24-skills-gap-diagnostic.md) and run the Day-1 `D:\wsl` / `sch_netem` pre-flight check.

---

## 4. Standard Domain Note Template

Every domain file in `research/` follows the Master Prompt structure:
- **A.** Plain-English summary (max 10 lines)
- **B.** Key concepts
- **C.** Application to NetChronos
- **D.** State of the art & prior art
- **E.** Ranked pitfalls ("what goes wrong in practice")
- **F.** Decisions, trade-offs & recommendations
- **G.** Primary sources (MUST / SHOULD / OPTIONAL)
- **H.** 3–5 concrete Spikes (30–120 min, `D:\`-safe)
- **I.** Open questions
- **J.** Minimum viable knowledge
- **K.** Confidence & verification notes
- **Verify (5.1):** Top 10 factual claims with source, confidence, retrieved/memory status, version/date
- **Red-Team (5.2):** Top 10 skeptical objections & concrete fixes
- **ADRs (5.3):** Context, Options, Decision, Consequences, Revisit-when, Reversibility

---

## 5. P0 Spike Verification Log (Fill as Spikes Execute)

| Domain | Spike | Status | Measured Result / Surprises |
|---|---|---|---|
| D3 / D9 | Parse real pcap headers & diff against `tshark -T fields` | Pending | — |
| D4 | Scripted TCP retransmit / DupACK / handshake RTT test vector | Pending | — |
| D5 / D19 | Verify WSL2 `Ubuntu-22.04` disk path (`D:\wsl`) + capture loopback/veth | Pending | — |
| D6 / D7 | Two-thread SPSC ring throughput + intentionally broken ordering in `loom` + `miri` | Pending | — |
| D10 / D11 | Encode/decode 64K-row block, flip byte -> CRC fail, truncate -> recover | Pending | — |
| D17 | Criterion baseline on `i5-13420H` noting variance across runs | Pending | — |

