# NetChronos Incident Detectors (v1 Spec & Precision/Recall Report)

> **Honest Scope Caveat:** Every detector in `nc-engine::detect` outputs **statistical heuristic markers derived strictly from packet headers and timestamps** — never definitive attack attribution or malicious-intent verdict. NAT boxes, scanners, packet brokers, and asymmetric routing can resemble spoofed floods or loss bursts.

---

## 1. Architecture (`crates/nc-engine/src/detect.rs`)

Each `1 s` epoch-aligned `WindowTick` runs five stateful detectors (`SynFlood`, `RstStorm`, `RetransmitSpike`, `Microburst`, `CaptureDrop`) with **zero per-packet heap allocations in post-warmup steady state** (human summary strings materialize only on incident emit/query):

1. **Robust Rolling Baseline (`RollingRobustStats`):**
   - 60-sample circular stack buffer (`[f64; 60]`), reporting `(median, 1.4826 * MAD)` — immune to up to 50% outliers (replacing mean/EWMA).
   - Paired with per-metric minimum sigma floors (`syn_sigma_floor = 2.0`, `rst_sigma_floor = 1.5`, `retx_sigma_floor_bytes = 2048.0`) and minimum activity floors (`syn >= 100/s`, `rst >= 30/s`, `retx >= 64 KiB` or `>= 50` data pkts).
   - **Baseline Freeze (`D14` §D.3):** The 60s ring updates **only** in `Warmup` or `Normal` states; `Pending`, `Active`, and `Cooldown` freeze baseline updates so sustained floods cannot poison the normal median.
2. **Normalized Non-Parametric CUSUM (`SynFlood`):**
   - Tracks `S+ = clamp(S+ + (z - kappa), 0.0, 50.0)` over normalized handshake imbalance `(SYN - alpha * (FIN + RST)) / sqrt(max(avg_tcp, n_min))`.
3. **Five-State Schmitt Hysteresis Machine (`Cooldown = 4 s`):**
   - `Warmup (5 s)` -> `Normal` -> `Pending (M_enter = 2 consecutive 1 s windows; start backdated)` -> `Active` -> `Cooldown (4 s merge window)`.
   - `WarmupFloor`: During the initial 5 seconds before `RollingRobustStats` stabilizes, high hard emergency floors (`SYN >= 300/s`, `RST >= 100/s`, `RETX > 10%` over `>= 128 KiB`) still fire and tag `capture_mode = "warmup_floor"`.
   - `UnidirectionalDegraded`: When no `SYN-ACK` has been observed (`saw_any_synack == false`), NetChronos disables completion-ratio assertions, switches `SynFlood` to higher unidirectional CUSUM thresholds, and stamps `"unidirectional_degraded"`.
4. **Top-Offender Attribution (`SpaceSavingTopK`, `k = 16`):**
   - Fixed `[TopSlot; 16]` table (`384 B`, zero heap allocations in `push_packet`). Tracks uncompleted-SYN sources (decremented when `handshake_completed_now` fires), RST source IPs, byte-weighted retx flows, and burst flows.
5. **Persistence:** Incidents serialize to `<store>.ninc` (`NINC` magic + version + `crc32c`) and serve over `GET /api/v1/incidents?from=&to=&kind=&limit=` and `/api/v1/status`.

---

## 2. Measured Precision & Recall (`S1..S9` Suite + `incident_demo.pcap`)

Verified by `cargo test -p nc-engine --test detector_scenarios` and standalone Python PCAP generation (`python3 scripts/gen_scenarios.py benchdata/scenarios` replayed via `netchronos serve --pcap`):

| Scenario | Traffic Profile | Expected | Measured Output | Mode / Verdict |
|---|---|---|---|---|
| **S1** (`s1_benign.pcap`) | 120s combined bulk TCP (`1.4 KB` segs), browser fan-out (`40` handshakes/s), 2s health-check probes (`SYN->SYNACK->ACK->RST`), NAT (`1` src IP, `200+` ports completed), Happy-Eyeballs abortive RSTs (`29,535` pkts) | `0` Warn+ incidents | **`0` incidents (`[]`)** | `bidirectional` • **PASS (0 FP)** |
| **S2** (`s2_syn_flood.pcap`) | 8s calm baseline + 8s uncompleted spoofed SYN burst (`t=10..18 s`, `3,750` pkts) | `1` merged `syn_flood` (`~t=10s`, offender `203.0.113.55`) | **`1` `syn_flood` Crit `[10.0s..18.0s]`** | `bidirectional` • **PASS** |
| **S3** (`s3_rst_storm.pcap`) | 8s calm + 5s abortive RST burst (`t=10..15 s`, `1,400` pkts) | `1` `rst_storm` | **`1` `rst_storm` Crit `[10.0s..15.0s]`** | `bidirectional` • **PASS** |
| **S4** (`s4_retx_spike.pcap`) | 8s calm bulk + 5s >30% TCP retransmission burst (`t=10..15 s`, `2,603` pkts) | `1` `retransmit_spike` | **`1` `retransmit_spike` Crit `[10.0s..15.0s]`** | `bidirectional` • **PASS** |
| **S5** (`s5_microburst.pcap`) | 8s calm + dense 8ms burst inside `t=10 s` (`1,600` pkts) | `1` `microburst` (`t=10..11 s`) | **`1` `microburst` Crit `[10.0s..11.0s]`** | `bidirectional` • **PASS** |
| **S6** (`s6_paused_flood.pcap`) | Two SYN bursts separated by a `1.5 s` quiet pause inside 4s cooldown | `1` merged `syn_flood` | **`1` `syn_flood` Crit `[8.0s..17.0s]`** | `bidirectional` • **PASS** |
| **S7** (`s7_oneway_benign.pcap`) | 10s benign unidirectional client->server flow (`0` `SYN-ACK`s, `1,875` pkts) | `0` `syn_flood`, `unidirectional_degraded` | **`0` incidents (`[]`)** | `unidirectional_degraded` • **PASS (0 FP)** |
| **S8** (API `push_drops`) | Injected ring/kernel drops via `DetectEngine::push_drops(..., 5)` | `1` `capture_drop` | **`1` `capture_drop`** | Verified in `detector_scenarios` • **PASS** |
| **S9** (`s9_short_warmup_flood.pcap`) | 3s flood starting immediately at `t=0 s` (`1,650` pkts) | `1` `syn_flood` (`warmup_floor`) | **`1` `syn_flood` Crit `[0.0s..3.0s]`** | `warmup_floor` • **PASS** |
| `incident_demo.pcap` | 60s showcase (`90,924` pkts: microburst @ 20s, SYN burst @ 35-45s, RST burst @ 50-53s) | All 3 incidents visible | `microburst [20..21s]`, `syn_flood [38..45s]`, `rst_storm [50..53s]` | Verified in Chromium CDP UI • **PASS** |

*On `incident_demo.pcap`, the SYN burst starts with calm handshakes then ramps through `M_enter = 2` windows (`+38s` onset) without calm-period SYN-ACKs during the burst (`unidirectional_degraded` flag once ramp hits flood floor).*

---

## 3. Known Limitations & Non-Goals

- **Port-scan & RTT-tail detectors:** Explicitly cut/deferred per Week-3 scope ladder (`PARKING_LOT.md`); v1 focuses on SYN flood, RST storm, byte-weighted retransmission spike, 1 ms/10 ms microburst, and capture-drop markers.
- **Encrypted/L7 blindness:** Cannot distinguish legitimate high-churn L7 protocols (e.g., QUIC migrations over UDP or misconfigured health-checkers without SYN-ACK visibility) from packet-level floods.
- **Spoofed-IP attribution:** `SpaceSavingTopK` tracks observed `src_ip` (`syn_flood`/`rst_storm`) or `flow_id` (`retransmit_spike`/`microburst`). Under distributed source spoofing, top-offender IPs reflect ingress source distribution, not true origin.

