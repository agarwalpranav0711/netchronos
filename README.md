# NetChronos

**A single-binary, header-only network flight recorder in Rust with an indexed columnar store (`.nchr`), stateful incident markers, and an interactive `10 s -> 1 ms` Canvas2D timeline UI.**

> **Interactive Browser Triage (Flight Recorder Strip-Chart UI on `netchronos demo`):**
>
> ![NetChronos Flight Recorder paper strip-chart timeline showing microburst, SYN flood, RST storm, and retransmission markers](artifacts/design/03_incident_selected_1280x720.png)
> *(28-second demo MP4/GIF added in release assets; run `netchronos demo` locally for the live interactive chart.)*

---

## Why NetChronos

Packet troubleshooting usually forces a binary choice: `tcpdump` / Wireshark gives rich per-packet inspection but stalls on multi-hundred-megabyte captures without a time overview, while multi-node capture clusters (Arkime, ntopng + n2disk, ClickHouse stacks) require daemons, databases, and external index services. NetChronos is a single zero-runtime-daemon binary that ingests `.pcap` captures into a custom compressed columnar format with `1 ms..10 s` pre-aggregated rollups so you can spot anomalies on a timeline, scrub down to a 1 ms burst, inspect top flows, and export a filtered window back to `.pcap` for Wireshark. In short: **the instant time-scrubbing triage layer before Wireshark.**

### Explicit v0.1.0 Scope

- **Headers only (`240 B` `PacketSlot` snaplen):** Stores structured header metadata (`PacketMeta`), discarding L7 payloads and raw TCP option bytes before disk persistence.
- **IPv4 protocols only:** Ethernet II, up to 2 802.1Q/QinQ VLAN tags, Linux `SLL`/`SLL2`, Loopback `Null`, Raw IPv4, IPv4, TCP, UDP, and UDP/53 DNS QNAME/RCODE. IPv6 is safely counted under `IgnoredProto::Ipv6` and skipped.
- **Replay-first (`live-capture` is `EXPERIMENTAL / UNVERIFIED`):** Default binaries bind zero `libpcap` dependencies and analyze offline `.pcap` files or in-process synthetic demo streams; optional `--features live-capture` on `lo`/`veth*` has not been verified end-to-end with privileged kernel tests.
- **Microsecond-resolution software timestamps:** Records monotonic-clamped `u64` microseconds (`clock_clamped` tracks backward jumps), not hardware NIC timestamps (`SO_TIMESTAMPING`/PHC).
- **Heuristic incident markers (not attack attribution):** Stateful `Median + MAD` and CUSUM detectors surface statistical header timing/flag anomalies (`SynFlood`, `RstStorm`, `RetransmitSpike`, `Microburst`, `CaptureDrop`).

---

## 10-Second Tryout (`Synthetic Traffic`, No Root, No `libpcap`)

`netchronos demo` runs an **in-process deterministic generator using RFC 5737 TEST-NET addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)** — marked `"synthetic demo traffic • headers only"` in the UI — and drives the full capture ring, parser, flow tracker, `.nchr` store, detectors, and local HTTP server:

```bash
# Build release binary with embedded Canvas2D UI (requires Rust 1.97+ & Node 22+)
make release

# Option 1: Launch zero-setup synthetic demo (http://127.0.0.1:7420)
./target/release/netchronos demo --no-open

# Option 2: Inspect an existing .pcap CLI summary only
./target/release/netchronos replay testdata/synth_tcp_analysis.pcap

# Option 3: Replay your own .pcap into NetChronos UI (optional IP anonymization)
./target/release/netchronos serve --pcap your_capture.pcap --anonymize prefix
```

*(Building with plain `cargo build --release` without Node still compiles cleanly and serves JSON/binary `/api/v1/*` APIs plus a fallback HTML instruction page, or accepts `--ui-dir web/dist`.)*

**Windows PowerShell (MSVC + Node 22+):**

```powershell
cd web; npm ci; npm run typecheck; npm test; npm run build; cd ..
cargo test --workspace
cargo build --release -p nc-app --bin netchronos
.\target\release\netchronos.exe demo --no-open
.\target\release\netchronos.exe replay testdata\synth_tcp_analysis.pcap
```

---

## Known Limitations (Read Upfront)

See [docs/limitations.md](docs/limitations.md) for full details and [PARKING_LOT.md](PARKING_LOT.md) for `v0.2+` items:

1. **`live-capture` is `EXPERIMENTAL / UNVERIFIED`:** Real `setcap` / `veth` / `tc netem` kernel capture tests remain unverified without interactive `sudo`.
2. **Synthetic `/api/v1/export.pcap`:** Because payloads and raw option bytes are never saved to `.nchr`, exported `.pcap` streams reconstruct minimal Ethernet/IPv4/TCP/UDP headers with zeroed MACs/checksums and `orig_len = wire_len` (`500,000` pkt / `128 MiB` cap).
3. **Microsecond software timestamps:** No hardware PTP/`SO_TIMESTAMPING`; backward clock jumps clamp `delta_t` to `0 µs`.
4. **IPv4-only + non-first fragments unparsed:** IPv6, TLS payloads, and non-first IP fragments skip L4/L7 parsing.
5. **Bounded `FlowTable` eviction (`262,144` max active flows):** High-cardinality spoofed floods evict half-open entries first and spill `112 B` `FlowSummary` records to `.nflw`.
6. **Single-vantage TCP inference:** Matches `tshark 3.6.2` single-point flags; missing the 3-way handshake omits `WSopt`/`iRTT` (falling back to `3 ms` OOO threshold and `unidirectional_degraded` mode).
7. **Flood compression & scan floors:** Spoofed-IP blocks abort dictionaries at key `4097` (`14.02 B/pkt` floor); per-block IP Bloom / `RoaringBitmap` filters are deferred to `v0.2`, so rare-IP queries scan matching columns across candidate time blocks.
8. **OS cache & retention semantics:** WSL2 cannot flush Windows standby cache (`Guest-Cold / Host-Warm` only); Windows defers unlinking an evicted `.nchr` segment until open `Arc<SegmentReader>` handles drop.

---

## Where NetChronos Fits (Prior Art)

NetChronos stands directly on the shoulders of existing packet tooling — never a Wireshark or Zeek replacement:

| Tool | Strength | Storage / Ops Model | Complementary Role with NetChronos |
|---|---|---|---|
| **Wireshark / `tshark`** | Deepest L2–L7 dissection across 3,000+ protocols | Reads full `.pcap`/`.pcapng` in memory | **Downstream inspection:** Triage 1 ms anomalies in NetChronos, export window `.pcap`, dissect payloads in Wireshark |
| **`tcpdump`** | Ubiquitous CLI packet capture & BPF dump | Raw sequential `.pcap` stream | **Upstream capture:** Capture with `tcpdump -s 240`, replay into NetChronos for indexed timeline rewind |
| **Google Stenographer** | High-throughput kernel `AF_PACKET` ring-to-disk spool | Raw packet spools + disk ring | Cluster-grade packet spooler; NetChronos focuses on single-host columnar summaries + UI |
| **Arkime** | Full-session indexing, PCAP search, SOC UI | Elasticsearch / OpenSearch cluster + sensors | Fleet SIEM/SOC infrastructure; NetChronos runs zero-DB from one binary |
| **Zeek** | Deep L7 protocol scripting & structured logs | Protocol log pipelines | Full L7 metadata & policy engine; NetChronos tracks headers and TCP transport timelines only |
| **`ntopng` + `n2disk`** | Real-time flow dashboards + indexed continuous capture | Daemon + ClickHouse/RRD + commercial `n2disk` | Multi-host monitoring suite; NetChronos keeps an offline/local open binary workflow |
| **Sniffnet** | Cross-platform desktop Rust traffic monitor | Live stream GUI | Live host connection overview; NetChronos adds historical `1 ms..10 s` rewind & columnar persistence |
| **`etherparse`** | Pure-Rust slice-based packet parser | Rust library crate | Used inside NetChronos's `fuzz_diff_etherparse` target as a differential verification oracle |

---

## Architecture & Engineering Highlights

Full pipeline diagram and thread boundaries: [docs/architecture.md](docs/architecture.md).

```text
  [.pcap / demo / experimental lo/veth*]
        │  sync ingest thread (monotonic ts clamp + optional Crypto-PAn / Feistel IPv4 anonymizer)
        ▼
  nc-ring (lock-free SPSC, 16,384 x 256B slots = 4 MiB, 128B cache-padded cursors, Rigtorp cache)
        │  drain_batch(64) on sync writer thread
        ▼
  nc-parse (#![forbid(unsafe_code)], checked slices, Eth/VLAN/SLL/SLL2/IPv4/TCP/UDP/DNS QNAME)
        ├──▶ nc-engine::flow   (normalized 5-tuple, RFC 1982 wrap, Wireshark retx/OOO, Karn RTT)
        ├──▶ nc-engine::store  (.nchr v1 65k PAX blocks, 3x CRC32C, adaptive codecs + lz4_flex)
        ├──▶ nc-engine::rollup (.nagg 2,048 ms watermark ring, [1ms..10s] pyramid + DDSketch)
        └──▶ nc-engine::detect (.ninc 60s Median/MAD + freeze, CUSUM, 5-state Schmitt hysteresis)
        │
        ▼  lock-free ArcSwap<StoreSnapshot>
  127.0.0.1:7420 axum server (Host 421 / Origin 403) ─▶ Embedded Canvas2D UI (M4 1ms..10s + Top Flows + Export)
```

- **Isolation of `unsafe`:** `unsafe` is permitted **only** inside `crates/nc-ring` (verified by `loom`, Stacked + Tree Borrows `Miri` across 16 seeds, and `100M`-item stress test). `crates/nc-parse` enforces `#![forbid(unsafe_code)]` and lint-denies slice indexing, `.unwrap()`, and `panic!()`.
- **Crash-safe columnar blocks ([docs/storage-format.md](docs/storage-format.md)):** 3-stage `crc32c` checks (64B preamble, 24B column directory, per-column chunk), pre-allocation bounds (`packet_count <= 65,536`, `body <= 16 MiB`), `128 MiB` positional LRU reads (`no mmap`), and idempotent tail crash recovery verified byte-for-byte against the written format spec.

---

## Measured Benchmarks & Ablations

**Test Hardware & Profile:** ASUS Vivobook `K3605VC` (`Intel Core i5-13420H` 4P+4E, 16 GB RAM), Windows 11 + WSL2 `Ubuntu-22.04` on `D:\wsl` (`ext4`), `rustc 1.97.1`, `--release` / `--bench` (`lto = "thin"`, **unpinned threads**, guest OS page-cache / host-warm).

### 1. End-to-End Replay Ingest & Storage Size (`bench-ingest`, 5 runs)

Leading with realistic **mixed burst/flood/RST (`incident_demo.pcap`)** and **high-cardinality spoofed SYN churn (`ablation_syn_flood.pcap`)**:

| Dataset | Parsed Pkts | `.nchr` B/pkt | Ingest Median (`Min..Max`) | Throughput (`RssAnon`) | What Limits It | Reproduce Command |
|---|---:|---:|---:|---:|---|---|
| **`incident_demo.pcap`** *(mixed + 10ms burst + SYN flood + RST)* | 90,924 | **17.88** *(4.55 MB -> 1.63 MB)* | **`93.17 ms`** (`79.03..101.91`) | **`975,935 pps`** (`126.78 MB/s`, `21,900 KiB`) | Flow/writer startup + `.nflw`/`.nagg` flush on 91k frames | `python3 scripts/gen_incident_pcap.py && ./target/release/netchronos bench-ingest benchdata/incident_demo.pcap --runs 5` |
| **`ablation_syn_flood.pcap`** *(100k random src IP/port/ISN)* | 100,000 | **14.02** *(5.00 MB -> 1.40 MB)* | **`115.82 ms`** (`111.72..146.99`) | **`863,438 pps`** (`60.44 MB/s`, `19,628 KiB`) | 100k cold `FlowTable` heap allocs + 4k-dict early abort + `.nflw` write | `python3 scripts/gen_ablation_pcaps.py && ./target/release/netchronos bench-ingest benchdata/ablation_syn_flood.pcap --runs 5` |
| **`ablation_bulk_tcp.pcap`** *(100k monotonic bulk flow)* | 100,000 | **4.74** *(5.00 MB -> 0.47 MB)* | **`50.72 ms`** (`47.24..52.30`) | **`1,971,429 pps`** (`382.46 MB/s`, `26,212 KiB`) | Flow tracking + `lz4_flex` over constant `seq` strides | `./target/release/netchronos bench-ingest benchdata/ablation_bulk_tcp.pcap --runs 5` |
| **`scale_2m.pcap`** *(2.1M uniform single-flow synthetic)* | 2,100,000 | `0.02` *(constant cols)* | `242.33 ms` (`230.00..278.59`) | `8,665,837 pps` (`693.27 MB/s`, `22,956 KiB`) | Synthetic constant columns compress away; bounded by `.pcap` decode & SPSC copy | `python3 scripts/gen_scale_pcap.py && ./target/release/netchronos bench-ingest benchdata/scale_2m.pcap --runs 5` |

### 2. Post-Warmup Steady-State Alloc Proof & `Criterion 0.8` Microbenches

- **Hot-path allocation delta (`dhat`, strictly post-warmup steady state):** **`delta_blocks = 0, delta_bytes = 0`** across `10,000` mixed packets (after 32 warmup packets populate 16 active flows; excludes initial flow insertions and block-flush disk I/O).
  Reproduce: `cargo test -p nc-engine --features dhat-heap --test hot_path_zero_alloc -- --nocapture`

| Microbench (`5 s` warmup / `10 s` measure) | Median | Throughput | What Limits It | Reproduce Command |
|---|---:|---:|---|---|
| `nc_parse/parse_10k_mixed` | **`170.15 µs`** | **`58.771 Melem/s`** (~`17.0 ns/pkt`) | Branch prediction & unaligned L2–L4 slice loads | `cargo bench -p nc-engine --bench hot_path` |
| `nc_flow/flow_update_4k_mixed` | **`84.082 µs`** | **`48.714 Melem/s`** (~`20.5 ns/pkt`) | L1 cache residency & `ahash` lookup across 1k flows | `cargo bench -p nc-engine --bench hot_path` |
| `nc_codec/ts_dod_encode_decode_65k` | **`311.92 µs`** | **`210.10 Melem/s`** | Scalar ZigZag/LEB128 delta branch mispredicts | `cargo bench -p nc-engine --bench hot_path` |
| `spsc_2thread_65k_slots/nc_ring_cached_4096` (`drain_batch(64)`) | **`656.43 µs`** | **`99.838 Melem/s`** | `256 B` slot memcpy + WSL2 unpinned scheduling | `cargo bench -p nc-engine --bench hot_path` |
| `spsc_2thread_65k_slots/rtrb_0_4_1_baseline_4096` (single `pop`) | **`2.5646 ms`** | **`25.555 Melem/s`** | Per-element `pop()` index checks vs batched cursor | `cargo bench -p nc-engine --bench hot_path` |
| `nc_store/block_encode_write_seal_65k` (`18 cols + 3x CRC32C`) | **`10.256 ms`** | **`6.3900 Melem/s`** | Dict build + 3-stage `crc32c` + `lz4_flex` + OS write | `cargo bench -p nc-engine --bench hot_path` |
| `nc_store/block_read_decode_65k` (`LRU-cold`) | **`971.70 µs`** | **`67.444 Melem/s`** | Decompression + `crc32c` check + decoded `Vec` fill | `cargo bench -p nc-engine --bench hot_path` |

### 3. Queries, Flow Index & Canvas2D Frame Time

- **Multi-block queries (`scale_2m.pcap`, 33 blocks):** `1 ms` `/buckets` = **`0.096 ms`**, `/packets (limit=2000)` `LRU-cold / Guest-warm (Host-warm)` = **`0.940 ms`** (`LRU-warm` = **`0.166 ms`**), full 2.1M-row scan `LRU-cold` = **`140.081 ms`**.
  Reproduce: `./target/release/netchronos bench-queries benchdata/scale_2m.pcap`
- **500k `FlowIndex` (`5 s` window top-50):** **`0.378 ms`** median (`p95 = 0.564 ms`; full 500k = `6.710 ms`).
  Reproduce: `./target/release/netchronos bench-flows-500k`
- **Canvas2D 4,000-bucket UI draw (`1280x820`, `dpr=1.5` headless Chromium):** **`0.60 ms`** median (`p99 = 1.10 ms`, `0` console errors).
  Reproduce: `node scripts/ui_smoke_test.mjs http://127.0.0.1:7420 9222 artifacts/ui_smoke.png`

Full tables and ablation notes: [docs/benchmarks.md](docs/benchmarks.md).

---

## Verification & Quality Controls

- **Workspace & Frontend Tests:** `84` Rust tests/doctests (`nc-ring`, `nc-parse`, `nc-engine` incl. `S1..S9` detector suite, `tshark 3.6.2` golden `.tsv` parity, 250-query differential `.nchr` oracle, 3-block crash recovery across 7 byte offsets, byte-for-byte `docs/storage-format.md` spec test, and CLI edge cases) + `4` TypeScript decoder tests (`node --test`).
- **Concurrency & UB:** `loom 0.7` (`3/3` exhaustive SPSC models + broken-`Relaxed` negative failure test) and nightly `Miri` (Stacked Borrows + Tree Borrows across 16 seeds, `0` UB / `0` leaks).
- **Fuzzing (`cargo-fuzz`):** 7 libFuzzer targets (`fuzz_parse_packet`, `fuzz_parse_dns`, `fuzz_diff_etherparse`, `fuzz_decode_nchr`, `fuzz_pcap_reader`, `fuzz_nagg_reader`, `fuzz_nflw_reader`) exercised over multi-hundred-million executions (`-rss_limit_mb=512`) with `0` crashes.
- **Detector Precision/Recall (`S1..S9`):** `0` Warn+ false positives on `120 s` mixed benign `S1` (`29,535` pkts) + `0` `SynFlood` false positives on one-way benign `S7`; `100%` recall on planted `S2..S6`, `S8`, `S9` scenarios ([docs/detectors.md](docs/detectors.md)).
- **Engineering Notes & Bug Post-Mortems:** [docs/interview-notes.md](docs/interview-notes.md).

---

## Experimental / UNVERIFIED Live Capture & Privacy Notice

> **Status: `EXPERIMENTAL / UNVERIFIED`.** Privileged `veth` / `setcap` / `netem` tests require `sudo` and are **not verified** in CI. Only offline `.pcap` replay, synthetic `demo`, and non-root interlock unit tests (`python3 scripts/lab/test_interlocks.py -v`, `python3 scripts/lab/lab_proxy.py --self-test`) have run.

```bash
# Optional Linux build requiring libpcap-dev; physical & wireless interfaces are refused
cargo build --release -p nc-app --features live-capture
```

- **Responsible & Legal Use:** Never run traffic generators or packet capture on campus, corporate, Wi-Fi, or public networks. Lab scripts in `scripts/lab/` strictly validate target IPs (`127.0.0.0/8` and RFC 5737 / `198.18.0.0/15` only) and `lo`/`veth*` virtual interfaces inside isolated routing namespaces (`no default route`).
- **Privacy Safeguards:** Persistence is headers-only, `--anonymize prefix` (Crypto-PAn) or `unlink` (8-round Feistel) masks IPv4 addresses with an ephemeral `zeroize` key, `--max-disk-bytes` / `--max-age` enforce retention caps, and the HTTP API binds strictly to `127.0.0.1` (`Host` `421` / `Origin` `403`).

---

## Roadmap (`v0.2+`), License & Security

- **Post-`v0.1.0` Backlog:** See [PARKING_LOT.md](PARKING_LOT.md) (`RoaringBitmap` + SBBF `.nchr.flt`, verified `live-capture`/`AF_XDP`, `RttTailSpike`/`PortScan`, IPv6, TLS SNI metadata, hardware timestamping, WebGPU heatmap).
- **License:** Dual-licensed under [`MIT OR Apache-2.0`](LICENSE-MIT) ([Apache-2.0](LICENSE-APACHE)) — Copyright © 2026 **Pranav Agarwal** (`agarwalpranav0711`).
- **Contributing & Security:** [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md).
