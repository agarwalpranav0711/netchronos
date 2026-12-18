# D01: Prior Art & Competitive Landscape — Continuous Packet Capture, Time-Travel & Incident Detection

- **Domain:** 1 — Prior Art, Existing Systems, and Positioning
- **Priority:** P0
- **Date:** 2026-12-14
- **Target Project:** NetChronos (Rust + TypeScript Network Flight Recorder)
- **Builder Environment:** ASUS Vivobook K3605VC (i5-13420H 8C/12T, 16 GB RAM, Windows 11 + WSL2 Ubuntu-22.04 on `D:\wsl`, Rust 1.97.1 on `D:\DEV Tools\Rust`)
- **Epistemic Tagging:** Claims are tagged **`[HIGH]`** (primary docs/repo/paper retrieved in this session), **`[MEDIUM]`** (secondary synthesis/summary retrieved), or **`[LOW]`** (unverified/uncertain). Statements are explicitly separated into **FACT**, **OPINION**, and **RECOMMENDATION**.

---

## A. Plain-English Summary

Continuous packet recording is a solved problem at enterprise scale (Arkime, Security Onion + Stenographer, ntopng + n2disk, EndaceProbe), and Rust already has popular live monitors (`sniffnet`, `bandwhich`, `trippy`) and zero-copy parsers (`etherparse`). What does **not** exist in clean form is a lightweight, single-binary, zero-external-DB recorder that combines header-only columnar block compression with pre-aggregated millisecond timeline pyramids and L4 incident markers. NetChronos's `about.md` correctly avoids claiming total novelty, but its positioning table misses major competitors—especially Google Stenographer, `ntopng` + `n2disk` + ClickHouse, `Sniffnet`, and the SIGCOMM 2008 Time Machine paper. NetChronos's real edge is not beating 100 Gbps hardware or replacing Wireshark; it is shipping an embeddable, inspectable Rust storage/query engine with instant visual rewind on a single 16 GB machine. Two technical assumptions in `about.md` need early validation: gorilla-style delta-of-delta timestamps on bursty microsecond traffic, and WSL2 Hyper-V virtual NIC capture distortions.

---

## B. Key Concepts

1. **Continuous Ring-Buffer Capture (Flight Recording):** `[FACT]` Always-on recording overwrites oldest disk segments once a capacity ceiling is reached (`DiskFreePercentage` in Google Stenographer; `-b files:N` in `dumpcap`; rolling disk buffers in Time Machine and EndaceProbe) `[HIGH]`.
2. **Write-Optimized vs. Read-Optimized Asymmetry:** `[FACT]` At multi-gigabit speeds, random disk seeks or synchronous per-packet indexing destroy capture throughput. Systems either separate sequential raw writes from asynchronous/lightweight indexes (Stenographer, Hyperion) or drop bulk payloads via traffic reduction (Time Machine) `[HIGH]`.
3. **Heavy-Tailed Flow Cutoff vs. Header-Only Truncation:** `[FACT]` Time Machine (Maier et al., SIGCOMM 2008) exploits heavy-tailed flow sizes by recording only the first $N$ bytes ($15\text{–}20\text{ KB}$) per connection, discarding ~98% of bytes while retaining full small flows `[HIGH]`. NetChronos takes the stricter extreme ($N = 0$ payload bytes; `snaplen = 128`), trading L7 forensic reconstruction for tiny columnar storage and simpler privacy `[HIGH]`.
4. **Two-Tier Timeline Pyramid (Aggregates + Sparse Index):** `[FACT]` Rendering an hour of traffic directly from raw packets requires scanning $10^7\text{–}10^9$ rows. Pre-aggregated time buckets (e.g., 1 ms to 10 s, or `ntopng`'s 15 s ClickHouse `Array(UInt64)` HR series) decouple overview rendering time from total packet volume, while block-level sparse min/max indexes bound raw drill-down scans `[HIGH]`.
5. **Delta-of-Delta Timestamp Encoding:** `[FACT]` Popularized by Facebook's Gorilla TSDB (Pelkonen et al., VLDB 2015), delta-of-delta stores $D = (t_n - t_{n-1}) - (t_{n-1} - t_{n-2})$. In periodic 60 s monitoring metrics, >96% of $D = 0$ (1 bit) `[HIGH]`. `[OPINION]` In microsecond packet streams, inter-arrival jitter makes $D = 0$ rare, so zigzag varint delta-of-delta must be benchmarked against simple delta + Zstd rather than assumed to average ~1 byte/packet.
6. **Kernel-Bypass vs. Portable Capture (`libpcap` / `TPACKET_V3` / `AF_XDP`):** `[FACT]` On Linux, `libpcap` wraps `AF_PACKET` `TPACKET_V3` shared ring blocks, which reduces syscalls but still traverses kernel `sk_buff` allocation. True 10–100 Gbps zero-loss software capture uses `AF_XDP` (`UMEM` rings), `PF_RING ZC`, or `DPDK` `[HIGH]`.

---

## C. How It Applies to NetChronos

### C.1 Explicit Critique of `about.md` Section 5 ("Honest positioning vs existing tools")

`about.md` Section 5 compares NetChronos only against **Wireshark, tcpdump, Arkime, Zeek, and generic commercial network DVRs**. While the core tone ("do not claim novelty") is disciplined, Section 5 has five concrete blind spots that a senior systems reviewer or Hacker News commenter will immediately expose:

1. **Omission of Google Stenographer (`google/stenographer`):** `[FACT]` `about.md` claims `tcpdump` has "no storage engine or timeline" and Arkime needs Elasticsearch, completely skipping Stenographer—an Apache-2.0, single-node continuous packet DVR with `AF_PACKET` + `O_DIRECT` disk ring rotation and BPF offset indexing via LevelDB SSTables `[HIGH]`. NetChronos differs because Stenographer is archived (Nov 2022), Linux-only, lacks a timeline UI, lacks time-series pre-aggregation, and offers zero incident detection—not because single-node continuous packet DVRs don't exist.
2. **Omission of `ntopng` + `n2disk` + ClickHouse:** `[FACT]` `about.md` claims *"Instant time-scrubbing plus automatic incident detection in a single small binary"* as its unique angle. In reality, **`ntopng` + ClickHouse + `n2disk` already ships an interactive timeline bar with drag-to-zoom, high-resolution sub-minute throughput charts, QoE/anomaly alerts, and click-through raw PCAP drill-down** `[HIGH]`. NetChronos's differentiator against `ntopng` is **deployment footprint and licensing**: `ntopng` requires running ClickHouse for historical flows, and `n2disk` + Enterprise timeline/PCAP bundles are closed-source commercial licenses, whereas NetChronos is one permissively licensed standalone binary.
3. **Omission of Rust Prior Art (`sniffnet`, `retis`, `etherparse`):** `[FACT]` `GyulyVGC/sniffnet` (`v1.6.0`, Nov 2026, ~43k+ stars) already implements cross-platform Rust `libpcap` capture, PCAP import/export, IPFIX collection, and a visual GUI `[HIGH]`. `retis-org/retis` implements Rust + eBPF kernel packet tracing with `pcapng` export `[HIGH]`. `JulianSchmid/etherparse` already provides zero-allocation, zero-syscall Rust packet slicing `[HIGH]`. NetChronos must position itself as a **storage-and-rewind engine** (unlike `sniffnet`'s live-first monitor) and acknowledge `etherparse` directly, defending the hand-written parser explicitly as a deliberate learning/fuzzing artifact (and benchmarking it against `etherparse`).
4. **Understating Wireshark 4.6 / 5.0 and Zeek + Time Machine:**
   - `[FACT]` Section 5 reduces Wireshark to *"manual filtering of captured files"*, missing `dumpcap` multi-file ring buffers (`-b`), Wireshark 4.6/5.0 live `zstd` compression into independent seekable ~4 MiB frames, and I/O Plots with EWMA graphing `[HIGH]`.
   - `[FACT]` Section 5 reduces Zeek to *"scripting and log-centric, not an interactive rewind UI"*, missing that Zeek's own authors built **Time Machine** (SIGCOMM 2008) specifically for retrospective rewind coupled to Bro/Zeek, and **Security Onion** integrates Zeek + Suricata + Stenographer + Elastic into a browser investigation UI `[HIGH]`.
5. **Technical Over-optimism in Adjacent Sections (`about.md` §8, §11, §12):**
   - `[OPINION]` **WSL2 Live Capture (§8):** Developing live capture on WSL2 Ubuntu-22.04 introduces a Hyper-V NAT virtual switch (`vEthernet`) that hides physical LAN/Wi-Fi traffic from other hosts and introduces virtual NIC GRO/TSO batching artifacts into software timestamps and wire lengths.
   - `[OPINION]` **Delta-of-Delta "~1 byte" claim (§12 & §25):** Unlike Gorilla's 60 s metrics, microsecond packet timestamps do not produce 96% zero second-differences. Section 25's prepared interview answer (*"zigzag varint stores them in about 1 byte"*) risks embarrassing pushback unless verified by benchmark.

### C.2 Honest Answers to the Five Strategic Questions

1. **What gap, if any, is left for NetChronos?**
   `[OPINION]` There is **no unaddressed market gap in enterprise SecOps**—Arkime, Security Onion, ntopng+n2disk, and Endace cover it. There *is* a genuine **technical and developer-UX gap**: a **zero-external-DB, single-binary, header-only flight recorder** that fits in <100 MB RAM on a laptop, VM, or edge box, indexes packets into columnar compressed blocks + pre-aggregated millisecond pyramids on the fly, flags L4 anomalies, and serves an interactive browser timeline out of the box without installing OpenSearch (JVM), ClickHouse, Node.js, or buying commercial licenses. As a 2nd-year B.Tech systems flagship, that exact slice showcases concurrency, binary storage design, fuzzing, and visualization without pretending to out-scale DPDK appliances.

2. **Most defensible one-sentence differentiator:**
   > *"NetChronos is a single-binary Rust network flight recorder that trades payload retention for custom compressed columnar header blocks and multi-resolution time pyramids—delivering instant browser timeline rewind and L4 incident markers without OpenSearch, ClickHouse, or commercial appliances."*

3. **Which existing designs to learn from vs. avoid copying:**
   - **Learn from:**
     - *Google Stenographer:* Non-blocking capture priority, automatic oldest-segment disk cap eviction, strict separation of write-optimized block spooling from query paths `[HIGH]`.
     - *Hyperion (2007) & NetStore (2010):* Block-level sparse/signature summaries and columnar storage instead of per-packet row/B-tree indexing `[HIGH]`.
     - *Time Machine (2008):* Heavy-tailed byte reduction (NetChronos's header-only `snaplen=128` is the extreme bound) + dual in-memory/on-disk ring architecture `[HIGH]`.
     - *ntopng + ClickHouse:* Pre-computed multi-resolution buckets so timeline scrubbing stays $O(\text{screen width})$ `[HIGH]`.
     - *Wireshark 4.6/5.0 `zstd`:* Self-contained independently seekable compressed blocks (`65,536` packets/block in NetChronos) `[HIGH]`.
   - **Avoid copying:**
     - *Arkime:* Heavy OpenSearch JVM (50% RAM / compressed-oops <32 GB heap tuning) + Node.js runtime dependencies `[HIGH]`.
     - *Google Stenographer:* Per-packet LevelDB key building on the capture CPU (>75% of 1 core at 1 Gbps) and zero pre-aggregated UI `[HIGH]`.
     - *Suricata:* Synchronous log writes stalling upstream capture rings (`eve.json` I/O backpressure) `[HIGH]`.
     - *Kentik:* Flow-only aggregation (5-minute/15-second NetFlow/IPFIX hides 50 ms RST storms and exact TCP sequence retransmissions) `[HIGH]`.

4. **What a skeptical senior engineer would say ("why not just use X?") & how to answer:**
   - **"Why not `dumpcap -b` + Wireshark/tshark?"** -> `dumpcap` splits unindexed `pcapng` rings. Rewinding across tens of gigabytes to find a brief SYN/retransmit burst forces linear file scans (`tshark` dissection). NetChronos pre-aggregates 1 ms–10 s pyramids during ingest and uses block-level `ts_min/ts_max` + `flag_summary` bitmaps to skip non-matching blocks `[FACT/RECOMMENDATION]`.
   - **"Why not Arkime or Security Onion?"** -> Arkime needs an OpenSearch/ES cluster and indexes *sessions*, not millisecond header pyramids; Security Onion bundles Elastic + Zeek + Suricata + Stenographer (multi-GB RAM minimum). NetChronos runs as one standalone binary on a 16 GB laptop or edge VM `[FACT/OPINION]`.
   - **"Why not `zeek` / `tshark` -> Parquet + DuckDB?"** -> That is a batch offline pipeline, not a bounded-disk continuous ring buffer with real-time L4 incident streaming and live browser timeline scrubbing `[FACT/OPINION]`.
   - **"Why not `ntopng` + `n2disk`?"** -> `n2disk` is closed-source commercial software licensed per-Gbps, and historical ClickHouse flow drill-down requires paid ntopng tiers; NetChronos is open-source, self-contained, and needs no external DBMS `[FACT]`.
   - **"Why write a parser when `etherparse` exists?"** -> Deliberate engineering proof of safe untrusted-input parsing in Rust (`proptest` + `cargo-fuzz` + golden differential tests vs `tshark`), benchmarked directly against `etherparse` in Criterion `[RECOMMENDATION]`.

5. **Which planned features in `about.md` already exist elsewhere (do not oversell novelty):**
   - Continuous ring-buffer file rotation -> `dumpcap -b`, `tcpdump -C/-W`, Stenographer, Time Machine, EndaceProbe, LiveWire.
   - Interactive web timeline + zoom + drill-down to packets -> `ntopng` + ClickHouse + `n2disk`, EndaceVision, LiveNX/LiveWire, Riverbed AppResponse.
   - Columnar network telemetry & inverted/sparse indexing -> NetStore (2010), ClickHouse, Apache Parquet, PacketQ.
   - Delta-of-delta timestamp compression -> Gorilla TSDB (VLDB 2015), TimescaleDB/ClickHouse codecs.
   - Automated SYN flood / RST / retransmission / latency anomaly alerts -> Suricata, Zeek, ntopng alerts/QoE, Corvil, AppResponse.
   - Rust `libpcap` GUI with PCAP import/export -> `Sniffnet` (`v1.6.0`).

---

## D. State of the Art and Prior Art

### D.1 Structured Comparison Matrix

| System / Paper | Latest Version / Era | Capture Mechanism | Storage Format & Persistence | Query Model | Claimed Perf & Credibility | Primary Weakness for NetChronos Use Case | License |
|---|---|---|---|---|---|---|---|
| **Wireshark / `tshark` / `dumpcap`** | `5.0.0` (Dec 2026); `4.6.x`/`4.4.x` `[HIGH]` | `dumpcap` via `libpcap`/`Npcap`/`etwdump`; `-b` ring buffer `[HIGH]` | `.pcap` / `.pcapng`; optional `zstd` 4 MiB seekable frames (4.6/5.0) `[HIGH]` | Sequential display filters (`tshark -Y`), GUI I/O Plots + EWMA `[HIGH]` | Reliable up to ~100s Mbps; high-pps drops on single `dumpcap` pipe `[MEDIUM]` | No columnar index or cross-file time-pyramid; linear scan on large rings `[HIGH]` | GPLv2+ `[HIGH]` |
| **`tcpdump` / `libpcap`** | `tcpdump 4.99.6` (Dec 2025); `libpcap 1.10/1.11` `[HIGH]` | Single-threaded `pcap_loop` over `TPACKET_V3` / BSD BPF / Npcap `[HIGH]` | Raw `.pcap` (`-C`/`-W`/`-G` rotation) `[HIGH]` | Capture-time BPF only; offline linear scan `[HIGH]` | Single core saturates at multi-Gbps / high small-packet pps `[HIGH]` | Zero indexing, zero UI, zero flow/incident tracking `[HIGH]` | 3-Clause BSD `[HIGH]` |
| **Arkime** *(ex-Moloch)* | `5.7.0` (Jun 2025); `6.0.0` (early 2026) `[HIGH]` | Multi-threaded C `capture` (`libpcap` / `TPACKET_V3` / `netmap`) `[HIGH]` | Local gzip/zstd `.pcap` on sensors + OpenSearch/ES JSON SPI sessions `[HIGH]` | OpenSearch/ES DSL in Node.js Viewer (Vue 3) or `alkeme` TUI `[HIGH]` | 1–10+ Gbps/sensor; `arkimeblast` 20 Gbps+ tests; credible with tuning `[HIGH]` | Heavy infra: OpenSearch JVM (50% RAM, <=31 GB heap) + Node.js >=22.15 `[HIGH]` | Apache-2.0 `[HIGH]` |
| **Zeek** *(ex-Bro)* | `8.0.0` LTS (Aug 2025) `[HIGH]` | C++20 engine + `libpcap` / `AF_PACKET` `PACKET_FANOUT` / PF_RING cluster `[HIGH]` | Structured TSV / JSON semantic logs (`conn.log`, `dns.log`); ZeroMQ cluster `[HIGH]` | CLI (`zeek-cut`, `jq`) or external SIEM (Elastic/Splunk) `[HIGH]` | Scales to 10–100 Gbps across worker nodes; event loop stalls under heavy scripts `[HIGH]` | Does **not** store packets or provide an interactive timeline rewind UI `[HIGH]` | 3-Clause BSD `[HIGH]` |
| **Suricata** | `8.0.0` (Jul 2025), `8.0.8` (Oct 2026) `[HIGH]` | Multi-threaded C + Rust parsers over `AF_PACKET`, `AF_XDP`, `DPDK` `[HIGH]` | Unified `eve.json` + conditional/triggered `pcap-log` `[HIGH]` | Rule/signature engine + SIEM queries on `eve.json` `[HIGH]` | 10–100 Gbps with RSS/DPDK; `memcap` & `eve.json` disk I/O traps `[HIGH]` | Signature/alert-first IDS; conditional PCAP lacks full-history rewind `[HIGH]` | GPLv2 (OISF dual-license) `[HIGH]` |
| **`ntopng` + `n2disk` + ClickHouse** | `ntopng 6.6` (Nov 2025) `[HIGH]` | `PF_RING` / `PF_RING ZC` / `Netmap` (`nProbe`/`Cento` + `n2disk`) `[HIGH]` | ClickHouse columnar flows (`Array(UInt64)` 15 s HR buckets) + `n2disk` PCAP `[HIGH]` | Web timeline drag-to-zoom SQL over ClickHouse -> PCAP pivot to `n2disk` `[HIGH]` | 1–100 Gbps (`n2disk`/`PF_RING ZC` commercial benchmarks) `[MEDIUM]` | Commercial paywall for `n2disk` + Enterprise ClickHouse drill-down; heavy stack `[HIGH]` | GPLv3 (Comm.) / Proprietary (`n2disk`/Pro) `[HIGH]` |
| **Google Stenographer** | Archived Nov 2022 `[HIGH]` | C++ `stenotype` via `AF_PACKET` + `O_DIRECT` zero-RAM-copy ring `[HIGH]` | 2–4 GB raw packet blockfiles + LevelDB SSTable offset indexes `[HIGH]` | Go mTLS server (`stenoread` / `stenocurl`) accepting BPF + time range `[HIGH]` | ~10 Gbps writes; indexing burns >75% of 1 core per 1 Gbps; reads >1% hurt writes `[HIGH]` | Archived; Linux-only; no UI, no aggregates, no flow/incident analysis `[HIGH]` | Apache-2.0 `[HIGH]` |
| **Sniffnet** *(Rust)* | `v1.6.0` (Nov 2026) `[HIGH]` | `libpcap`/Npcap/PCAP import + IPFIX + `sniffnet-agent` `[HIGH]` | In-memory active session graphs + PCAP export `[HIGH]` | Interactive Iced GUI filters, live charts, inspection `[HIGH]` | Smooth desktop monitoring; bound by `libpcap` + GUI state `[MEDIUM]` | No custom compressed historical store, multi-hour rewind, or TCP anomaly engine `[HIGH]` | MIT / Apache-2.0 `[HIGH]` |
| **Bandwhich** *(Rust)* | `0.22` / `0.23` (passive maint.) `[HIGH]` | Packet sniffing + `/proc`, `lsof`, WinAPI socket-to-PID mapping `[HIGH]` | None (stateless in-memory TUI) `[HIGH]` | Live terminal view only `[HIGH]` | Lightweight CLI overhead `[MEDIUM]` | Zero storage, zero time rewind, zero packet inspection `[HIGH]` | MIT `[HIGH]` |
| **Trippy** *(Rust)* | `v0.13.0` (May 2025) `[HIGH]` | Active raw sockets (ICMP/UDP/TCP TTL probing) `[HIGH]` | In-memory trace ring + TOML config `[HIGH]` | Interactive TUI + JSON report export `[HIGH]` | Low overhead active probing `[HIGH]` | Active traceroute tool, not passive packet capture `[HIGH]` | Apache-2.0 `[HIGH]` |
| **Retis** *(Rust + eBPF)* | Active (Red Hat) `[HIGH]` | Linux eBPF probes across netstack / Netfilter / OVS `[HIGH]` | Binary `retis.data` event trace + `.pcap`/`.pcapng` export `[HIGH]` | Post-processing CLI subcommands + Wireshark export `[HIGH]` | Kernel-hook overhead; built for debugging path drops `[HIGH]` | Linux kernel debugging tool, not continuous network DVR `[HIGH]` | GPL-2.0 `[HIGH]` |
| **EndaceProbe** *(Commercial)* | Current enterprise appliance `[HIGH]` | Custom hardware DAG NICs + lossless ring `[HIGH]` | Proprietary **ERF** format (hw ns timestamps + loss counters) + smart truncation `[HIGH]` | EndaceVision web timeline + VisionAPI + AHE (hosts Zeek/Suricata) `[HIGH]` | 100 Gbps+ zero-drop lossless hardware capture `[MEDIUM]` | Proprietary hardware appliance; closed ecosystem `[HIGH]` | Proprietary Commercial `[HIGH]` |
| **Riverbed AppResponse** | AppResponse 11 / NPM+ `[HIGH]` | Physical/virtual continuous capture + DPI `[HIGH]` | Proprietary microflow-indexed continuous packet store `[HIGH]` | Web APM/NPM timelines + BPF `.pcap` export `[HIGH]` | Multi-Gbps appliance; credible in enterprise NPM `[MEDIUM]` | Commercial proprietary closed appliance `[HIGH]` | Proprietary Commercial `[HIGH]` |
| **Corvil / Pico** | Corvil Analytics `[HIGH]` | Deep-buffered appliances + HPT hw trailer ingestion `[HIGH]` | Encrypted (AES-256) + 3x streaming-compressed indexed ring store `[HIGH]` | Real-time streaming latency analytics + `tshark`/BPF `.pcap` export `[HIGH]` | Up to 200 Gbps sustained HFT bursts `[MEDIUM]` | Ultra-expensive HFT commercial platform `[HIGH]` | Proprietary Commercial `[HIGH]` |
| **Kentik** | Cloud SaaS `[HIGH]` | Flow/telemetry ingestion (NetFlow/IPFIX/VPC/SNMP/BGP/Universal Agent) `[HIGH]` | Kentik Data Engine (cloud big-data TSDB); sunsetted `kprobe` `[HIGH]` | SaaS multi-dimensional web query & anomaly detection `[HIGH]` | Multi-million flows/sec cloud scale `[MEDIUM]` | Flow/telemetry SaaS—**not** continuous packet capture `[HIGH]` | Proprietary SaaS `[HIGH]` |
| **LiveAction LiveWire** | LiveWire + LiveNX `[HIGH]` | Edge appliances/VMs with Intelligent Packet Capture (slicing) `[HIGH]` | Rolling ring buffer (`.pkt`/`.wpz`/`.apc`) + `.pcap`/`.pcapng` export `[HIGH]` | LiveNX topology/timeline UI drilling down to LiveWire PCAPs `[HIGH]` | Multi-Gbps edge appliance `[MEDIUM]` | Commercial closed platform `[HIGH]` | Proprietary Commercial `[HIGH]` |
| **Time Machine (Maier et al.)** | IMC 2005 / **SIGCOMM 2008** `[HIGH]` | Endace DAG (1 Gbps) / `libpcap`; 750 MB RAM ring + disk ring `[HIGH]` | Cutoff ring ($N=15\text{–}20\text{ KB}$/flow) + classes + `conn4/3/2, ip` indexes `[HIGH]` | Bro/Zeek programmatic query API + CLI `[HIGH]` | LBNL 10 Gbps link (~1.5 TB/day): ~98% volume cut, ~0.016% drops; 143 ms median query `[HIGH]` | No interactive browser timeline UI, unmaintained C++ code, payload-focused `[HIGH]` | BSD `[HIGH]` |

### D.2 Per-Tool Deep Technical Notes

#### 1. Wireshark / `tshark` / `dumpcap`
- **What it does & Architecture:** `[FACT]` Separates privileged raw capture into `dumpcap` (minimal C binary piping packets to Wireshark GUI or `tshark` CLI dissectors) `[HIGH]`. Wireshark `5.0.0` (Dec 2026) and `4.6.x` added `--process-info` (`pcapng` process attribution), live `--compress zstd`, I/O Plot EWMA lines, and Windows `etwdump` decryption hooks `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Default `pcapng` supports multi-interface metadata, nanosecond timestamps, and `zstd` compression into independent frames (up to 4 MiB uncompressed each) enabling faster frame seeking `[HIGH]`. Ring buffering (`-b filesize:... -b files:...`) rotates fixed-size files `[HIGH]`. Querying uses stateful two-pass dissection (`tshark -Y`), not pre-built indexes `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Reliable for ad-hoc capture, but `dumpcap` lacks cross-file time/IP indexes, aggregate pyramids, or automatic L4 incident markers. Scanning 50 GB of ring-buffered `pcapng` for a 500 ms microburst stalls interactive investigation `[HIGH]`.
- **License:** `[FACT]` GPLv2 or later `[HIGH]`.

#### 2. `tcpdump` / `libpcap`
- **What it does & Architecture:** `[FACT]` Single-threaded `pcap_loop` pulling packets from OS kernel buffers: `TPACKET_V3` shared block rings on Linux, double-buffered BPF on BSD/macOS, and Npcap circular kernel driver buffer on Windows `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Classic `.pcap` (microsecond or nanosecond header) rotated via `-C` (size), `-W` (count), `-G` (seconds) `[HIGH]`. Filtering is capture-time kernel BPF only (`-B` sets buffer KiB); post-hoc querying requires linear file reading `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Single userland thread saturates on high small-packet pps and stalls if disk writes block `[HIGH]`. Zero visual timeline or flow/anomaly awareness `[HIGH]`.
- **License:** `[FACT]` 3-Clause BSD `[HIGH]`.

#### 3. Arkime (formerly Moloch)
- **What it does & Architecture:** `[FACT]` Three-tier distributed NSM/FPC platform: multi-threaded C `capture` sensors, Elasticsearch/OpenSearch cluster, and Node.js (`>=22.15` in 6.x) `viewer` + Vue 3 UI (plus `alkeme` TUI, `wise`, `parliament`, `cont3xt`) `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Separates raw data from metadata: sensors write local raw PCAPs (gzip/zstd), while extracting rich SPI session JSON (5-tuple, HTTP, DNS, TLS/JA4) into OpenSearch/ES `[HIGH]`. Analysts search indexed *sessions* in seconds and fetch matching sensor PCAPs on demand (Arkime 6.0 claims ~5x faster PCAP download / ~2x faster hunts vs 5.x) `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Proven 1–10+ Gbps/sensor (`arkimeblast` tests 20 Gbps+ with `TPACKET_V3`/bypass) `[HIGH]`. However, OpenSearch requires ~50% RAM heap (capped <=31 GB for JVM Compressed Oops, ~1% RAM-to-indexed-disk rule) `[HIGH]`. It indexes **sessions**, not raw packet-level sub-second time series, making it heavy for a single 16 GB node and blind to sub-session packet timing spikes without downloading PCAPs `[OPINION]`.
- **License:** `[FACT]` Apache License 2.0 `[HIGH]`.

#### 4. Zeek (formerly Bro)
- **What it does & Architecture:** `[FACT]` Passive NSM split into a C++20 Event Engine (Zeek `8.0.0` LTS, Aug 2025) and a Turing-complete scripting interpreter, scaling via Manager/Proxy/Worker clusters over ZeroMQ and `AF_PACKET` (`PACKET_FANOUT`) or `PF_RING` `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Outputs semantic TSV or JSON logs (`conn.log`, `dns.log`, `http.log`, `ssl.log`) queried via `zeek-cut`/`jq` or shipped to an external SIEM `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Scales across cores via worker fanout, but heavy script logic or high connection churn exhausts worker event queues and RAM `[HIGH]`. Crucially, **Zeek discards raw packets** and provides no rewind timeline UI `[HIGH]`.
- **License:** `[FACT]` 3-Clause BSD `[HIGH]`.

#### 5. Suricata
- **What it does & Architecture:** `[FACT]` Multi-threaded IDS/IPS/NSM (`8.0.0` Jul 2025; `8.0.8` Oct 2026) combining C core with Rust protocol parsers (LibHTP, FTP, ENIP, MIME, DoH, WebSocket) over `AF_PACKET`, `AF_XDP`, or `DPDK` `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Emits `eve.json` unified events plus **conditional `pcap-log`** (alert-triggered or retention-capped PCAPs) `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Hits 10–100 Gbps with RSS + DPDK/AF_XDP, yet misconfigured `memcap` drops TCP reassembly state (`tcp.ssn_memcap_drop`), RSS imbalance pins single cores, and synchronous `eve.json` disk writes create backpressure causing kernel packet drops `[HIGH]`. Conditional PCAP misses non-alerted baseline context needed for retrospective root-cause rewind `[OPINION]`.
- **License:** `[FACT]` GPLv2 (with commercial dual-licensing via OISF) `[HIGH]`.

#### 6. `ntopng` + `n2disk` + `PF_RING` + ClickHouse
- **What it does & Architecture:** `[FACT]` Modular suite: `PF_RING` (`ZC` zero-copy) feeds `n2disk` (continuous packet recorder) and `nProbe`/`Cento` -> `ntopng` (`6.6`, Nov 2025) backed by **ClickHouse** (`-F clickhouse`, `--direct-flows-dump`) `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Stores historical flows with embedded 15-second high-resolution timeseries `Array(UInt64)` columns in ClickHouse; `ntopng`'s web UI provides drag-to-zoom timelines, QoE metrics, and one-click PCAP extraction from `n2disk` `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Scales 1–100 Gbps `[MEDIUM]`. Main barriers are **commercial licensing** (`n2disk` priced per-Gbps, ClickHouse historical drill-down requires Pro/Enterprise) and multi-daemon operational complexity `[HIGH]`.
- **License:** `[FACT]` `ntopng` Community & standard `PF_RING` are GPLv3; `n2disk`, `PF_RING ZC`, and `ntopng` Pro/Enterprise are proprietary commercial `[HIGH]`.

#### 7. Google Stenographer (`google/stenographer`)
- **What it does & Architecture:** `[FACT]` Two-part Linux-only full-packet capture engine: C++ `stenotype` pulls packets via `AF_PACKET` and writes sequentially using `O_DIRECT` (zero RAM-to-RAM copy), while a Go server serves mTLS HTTP queries (`stenoread`/`stenocurl`) `[HIGH]`.
- **Storage & Query Model:** `[FACT]` Writes 2–4 GB raw packet blockfiles plus per-block **LevelDB SSTable** inverted indexes mapping `[1B type][value]` (IPv4/v6, ports, proto) -> blockfile byte offsets `[HIGH]`. Purges oldest files at disk capacity limits `[HIGH]`.
- **Performance & Flaws:** `[FACT]` Built for ~10 Gbps writes, but README explicitly warns: indexing 1 Gbps consumes **>75% of one CPU core**, reading back **>1% of written volume degrades capture**, and it supports zero TCP analysis, zero aggregation, and zero UI `[HIGH]`. Repository has been **archived read-only since Nov 2022** `[HIGH]`.
- **License:** `[FACT]` Apache License 2.0 `[HIGH]`.

#### 8. Rust Network Tools (`sniffnet`, `bandwhich`, `trippy`, `retis`, `etherparse`)
- **Sniffnet (`GyulyVGC/sniffnet`, v1.6.0 Nov 2026):** `[FACT]` Cross-platform Iced GUI monitor (`libpcap`/Npcap + PCAP import/export + IPFIX collector + `sniffnet-agent`). Dual MIT/Apache-2.0. Built for live session overview/export, not compressed multi-hour columnar rewind or automated L4 TCP incident diagnostics `[HIGH]`.
- **Bandwhich (`imsnif/bandwhich`, 0.22/0.23):** `[FACT]` MIT-licensed TUI correlating packet sizes with `/proc`/`lsof`/WinAPI PIDs; completely stateless in-memory, no disk capture or rewind `[HIGH]`.
- **Trippy (`fujiapple852/trippy`, v0.13.0 May 2025):** `[FACT]` Apache-2.0 TUI traceroute/ping generating active probes; not passive packet capture `[HIGH]`.
- **Retis (`retis-org/retis`):** `[FACT]` GPL-2.0 Red Hat Rust + eBPF kernel datapath/Netfilter/OVS tracer (`retis.data` + `.pcapng` export). Linux kernel debugging tool, not an L4 incident flight recorder `[HIGH]`.
- **Crates (`rust-pcap/pcap`, `JulianSchmid/etherparse`):** `[FACT]` Both dual MIT/Apache-2.0; `etherparse` provides zero-alloc header slicing (`SlicedPacket::from_ethernet`) `[HIGH]`.

#### 9. Commercial Network Recorders
- **Endace (`EndaceProbe`):** `[FACT]` Custom DAG hardware cards capture 100 Gbps+ zero-drop into proprietary **ERF** format (nanosecond hw timestamps, loss counters) on always-on RAID rings; EndaceVision web UI + VisionAPI + AHE hosting Zeek/Suricata `[HIGH]`.
- **Riverbed AppResponse:** `[FACT]` Physical/virtual appliances running continuous microflow-indexed packet storage + DPI APM metrics, exporting BPF `.pcap` slices `[HIGH]`.
- **Corvil / Pico:** `[FACT]` Financial HFT capture up to 200 Gbps sustained bursts using deep buffers, AES-256 + 3x streaming compression, nanosecond precision (e.g., Nexus 3550-F HPT trailers), streaming latency analytics + `tshark`/BPF PCAP export `[HIGH]`.
- **Kentik:** `[FACT]` Cloud SaaS telemetry platform (Kentik Data Engine) ingesting NetFlow/IPFIX/VPC flow logs/SNMP/BGP/synthetics; sunsetted `kprobe` host tap for Universal Agent. **Not** a packet recorder `[HIGH]`.
- **LiveAction LiveWire (+ LiveNX / Omnipeek):** `[FACT]` Edge rolling ring buffer with Intelligent Packet Capture (payload slicing), storing `.pkt`/`.wpz`/`.apc` with `.pcap`/`.pcapng` export, tied into LiveNX dashboards `[HIGH]`.

#### 10. Academic Systems: Time Machine, Hyperion, NetStore, Gorilla, PacketQ
- **Time Machine (Kornexl et al., IMC 2005; Maier, Sommer, Dreger, Feldmann, Paxson, Schneider, SIGCOMM 2008):** `[FACT]` BSD-licensed C++ recorder tightly coupled to Bro/Zeek. Exploited heavy-tailed flow distributions via a per-connection cutoff ($N = 15\text{–}20\text{ KB}$), discarding ~98% of volume to store 3–6 days of LBNL 10 Gbps campus traffic (~1.5 TB/day) in a 750 MB RAM + ~120 GB disk ring (~0.016% drops at 1 Gbps DAG/libpcap). Maintained 4 connection/IP indexes (`conn4`, `conn3`, `conn2`, `ip`) + dynamic alarm retention classes; median query latency was **143 ms** ($\sigma = 51\text{ ms}$, max 539 ms; 1,205/7,881 < 100 ms) `[HIGH]`. Weaknesses: no visual UI, no zoomed-out aggregate pyramids, legacy unmaintained codebase.
- **Hyperion (Deshpande et al., USENIX ATC 2007):** `[FACT]` Replaced random B-tree disk seeks with sequential `StreamFS` + distributed multi-level signature file indexes, archiving >1M pps `[HIGH]`. Key lesson: **never index individual packets with random-write trees on the capture path.**
- **NetStore (Giura & Memon, 2010):** `[FACT]` Demonstrated custom column-oriented storage + IP inverted indexes for network forensics, slashing query I/O vs row stores `[HIGH]`.
- **Gorilla (Pelkonen et al., VLDB 2015) & PacketQ / Parquet / DuckDB / ClickHouse:** `[FACT]` Gorilla proved delta-of-delta timestamp compression on regular 60 s series (10x memory cut); PacketQ (DNS-OARC) pioneered embedded SQL over PCAPs; modern pipelines convert PCAP -> Parquet and query with DuckDB/ClickHouse `[HIGH]`.

---

## E. Common Pitfalls & What Goes Wrong in Practice (Ranked)

1. **Per-Packet Indexing / Logging Blocking the Capture Ring (Critical):** `[FACT]` Doing LevelDB writes per packet (Stenographer: >75% CPU/core at 1 Gbps) or synchronous `eve.json` flushes (Suricata I/O stall) causes kernel ring overflows (`capture.kernel_drops`) `[HIGH]`. **Mitigation:** Build blocks/indexes strictly in bounded preallocated memory buffers and flush block-sized chunks (`65,536` rows) sequentially on the writer thread.
2. **WSL2 / Virtual-NIC Capture Distortions (High on Builder Machine):** `[FACT]` Running live `libpcap` inside WSL2 Ubuntu sees only the Hyper-V NAT vSwitch (`eth0`) with synthetic TCP Segmentation Offload (TSO/GRO) jumbo frames (>1500 B) and hypervisor timer jitter `[MEDIUM]`. **Mitigation:** Use checked-in/generated PCAP replay and Linux `veth` + `tc netem` namespaces inside WSL2 for deterministic benchmarks, and note Windows Npcap native binary as an optional capture target.
3. **Retransmission False Positives on Reordered/Offloaded Traffic (High):** `[FACT]` `about.md` §11 detects retransmissions via `seq < max_seq_end`. Real traces exhibit out-of-order packets, TCP keepalives, duplicate ACKs, and NIC GRO coalescing that trigger false flags `[HIGH]`. **Mitigation:** Track out-of-order windows (e.g., ignore pure zero-payload ACKs/keepalives, measure sequence gap), validate against `tshark -Y tcp.analysis.retransmission` golden diffs, and label them *probable* retransmissions.
4. **Unbounded Flow Table Memory Under SYN Floods (High):** `[FACT]` A high-rate randomized-IP SYN flood creates tens of thousands of new 5-tuple entries per second; an uncapped `HashMap` OOM-kills the process (the exact `memcap`/OOM trap documented in Suricata/Zeek) `[HIGH]`. **Mitigation:** Fixed-capacity flow arena or capped open-addressed table + ring/LRU eviction + eviction counter exposed in `/api/status`.
5. **Delta-of-Delta Encoding Bloat on Bursty Microsecond Captures (Medium):** `[OPINION]` Zigzag LEB128 delta-of-delta works poorly when inter-packet gaps alternate between tight microsecond bursts and longer idle pauses (multi-byte varints + negative zigzags). **Mitigation:** Benchmark delta-of-delta vs plain monotonic delta varint vs bitpacked frames + LZ4/Zstd in a 60-minute spike before locking the wire format.
6. **Read-vs-Write Disk Contention During Timeline Scrubbing (Medium):** `[FACT]` Stenographer explicitly notes >1% readback starves capture writes `[HIGH]`. **Mitigation:** Serve zoomed-out timeline scrubs from tiny pre-aggregated buckets kept in RAM/`mmap`, and throttle/bound raw block reads so queries cannot starve `Writer` disk flushes.
7. **SPSC `unsafe` Memory Ordering & Drop Leaks (Medium):** `[FACT]` Hand-rolled lock-free rings suffer subtle Acquire/Release bugs or `MaybeUninit` leaks on `Drop` `[HIGH]`. **Mitigation:** Verify with `loom` + `Miri` before integrating into the pipeline (as planned in `about.md` §9).

---

## F. Decisions to Make

| Decision | Options | Trade-Offs | Recommendation |
|---|---|---|---|
| **1. Capture Source on Win11 + WSL2 Hardware** | **(A)** Linux `libpcap` in WSL2 + `veth`/`netem` + PCAP replay<br>**(B)** Native Windows `Npcap` capture + WSL2<br>**(C)** Linux `AF_XDP` | (A) works out of box in `D:\wsl`, safe reproducible benchmarks, but `eth0` sees NAT traffic only. (B) captures real Wi-Fi NIC, adds Win32 build/driver friction. (C) fails or degrades inside WSL2 virtual NICs. | **Choose (A)** for v0.1 (`pcap` crate + file replay + `veth`/`tc netem` fault injection). Defer `AF_XDP` to post-v0.1 native Linux benchmarks. |
| **2. Zero-Copy Packet Parser Implementation** | **(A)** Hand-written bounded `&[u8]` slice parser<br>**(B)** Wrap `etherparse` crate | (A) proves systems/fuzzing skills on resume & benchmarks cleanly; higher bug risk. (B) battle-tested zero-alloc library; weaker "built the hard parts" signal. | **Choose (A)** for Eth/VLAN/IPv4/TCP/UDP/DNS, validated via `proptest` + `cargo-fuzz` + `tshark` golden tests AND benchmarked directly against `etherparse` in Criterion. |
| **3. On-Disk Timestamp & Block Compression** | **(A)** Pure hand-rolled delta-of-delta + RLE/Dict<br>**(B)** Delta/DoD + optional Zstd/LZ4 per block<br>**(C)** Write Apache Parquet via `arrow-rs` | (A) maximum learning, unknown ratio on jittery pcaps. (B) keeps custom binary format + adds proven compression (like Wireshark 4.6/5.0 seekable Zstd). (C) pulls giant `arrow`/`parquet` compile tree (~minutes to build). | **Choose (B)**: keep compact custom `.nchr` blocks (65,536 pkts/block) and run Spike 1 to pick delta vs delta-of-delta + optional LZ4/Zstd crate. Avoid `arrow-rs` bloat. |
| **4. Retransmission & Flow Table Bounds** | **(A)** Exact `tshark`-grade state machine<br>**(B)** Bounded-capacity `ahash` flow table + SACK/OOO-aware heuristic + eviction counter | (A) huge complexity & state bugs. (B) fits 1-month scope, prevents SYN-flood OOM, stays honest. | **Choose (B)** with hard max-entries cap (`memcap` equivalent), LRU/epoch eviction, and explicit mismatch rate measured vs `tshark`. |
| **5. Timeline Frontend Tech Stack** | **(A)** Canvas2D + TypedArrays<br>**(B)** WebGPU compute/fragment waterfall from day 1 | (A) ships fast, universal browser support. (B) showcases `mosaic` background, risks multi-day shader rabbit hole. | **Choose (A)** for v0.1; keep binary wire protocol (`Float32Array`/`Uint32Array`) ready to swap a WebGPU waterfall pass only after v0.1 ships. |

---

## G. Primary Sources Ranked (MUST / SHOULD / OPTIONAL)

### MUST Read / Consult
1. **Maier, G., Sommer, R., Dreger, H., Feldmann, A., Paxson, V., & Schneider, F. (2008).** *"Enriching Network Security Analysis with Time Travel"*, ACM SIGCOMM 2008 (ICIR / UC Berkeley). `[HIGH]` — Foundational paper on heavy-tailed traffic reduction, tiered memory/disk rings, class retention, and query latency bounds.
2. **Google Stenographer Repository (`github.com/google/stenographer`)** & design notes (`DESIGN.md` / `README.md`, Apache-2.0, archived Nov 2022). `[HIGH]` — Closest open-source single-node continuous packet recorder; direct warnings on LevelDB indexing CPU cost and read/write disk contention.
3. **Pelkonen, T. et al. (2015).** *"Gorilla: A Fast, Scalable, In-Memory Time Series Database"*, VLDB 2015. `[HIGH]` — Primary source for delta-of-delta timestamp compression and why periodicity governs compression ratio.
4. **Wireshark Official Release Notes (`https://www.wireshark.org/docs/relnotes/`)** (`4.4`, `4.6`, `5.0.0`). `[HIGH]` — Authoritative reference for `pcapng`, `dumpcap` ring buffers, `--compress zstd` seekable frames, and `--process-info`.

### SHOULD Read / Consult
5. **Deshpande, A. et al. (2007).** *"Hyperion: High-Volume Stream Archival for Retrospective Querying"*, USENIX ATC 2007. `[HIGH]` — Explains why `StreamFS` + multi-level signature files beat B-trees on 1M+ pps packet archival.
6. **Giura, P. & Memon, N. (2010).** *"NetStore: An Efficient Storage Infrastructure for Network Forensics and Monitoring"*, RAID 2010. `[HIGH]` — Validates columnar layout + IP inverted indexing for forensic network telemetry.
7. **Arkime Official Docs & Repo (`github.com/arkime/arkime`, `arkime.com`).** `[HIGH]` — Session vs packet split architecture, `arkimeblast` benchmarks, and OpenSearch heap scaling limits.
8. **ntopng + ClickHouse + n2disk Docs (`ntop.org`, `github.com/ntop/ntopng`).** `[HIGH]` — High-resolution 15 s ClickHouse `Array(UInt64)` timeline drill-down architecture.
9. **Suricata & Zeek Official Docs (`suricata.io`, `zeek.org`).** `[HIGH]` — `AF_PACKET` `PACKET_FANOUT`, `memcap` exhaustion behavior, and `eve.json` I/O backpressure pitfalls.

### OPTIONAL Reference
10. **Rust Ecosystem Repos:** `github.com/GyulyVGC/sniffnet`, `github.com/retis-org/retis`, `github.com/JulianSchmid/etherparse`, `github.com/rust-pcap/pcap`, `github.com/imsnif/bandwhich`, `github.com/fujiapple852/trippy`. `[HIGH]`
11. **Commercial & Academic Context:** Kornexl et al. (IMC 2005), Endace ERF/EndaceVision, Riverbed AppResponse, Corvil/Pico, LiveAction LiveWire, Kentik, DNS-OARC PacketQ, Security Onion docs. `[HIGH/MEDIUM]`

---

## H. Concrete Spikes (30–120 min each, `D:\`-safe)

> **Constraint Note:** Run all Rust builds/temp artifacts inside `D:\WebDev PROJECTS\NETChronos\spikes\` with `CARGO_TARGET_DIR` and `TMPDIR` pointed to `D:\` (never write to `C:\` or run system installs).

1. **Spike 1 (60 min): Delta-of-Delta vs. Delta + LZ4/Zstd on Real Microsecond PCAPs**
   - **Goal:** Empirically test whether `about.md`'s delta-of-delta zigzag varint timestamp codec actually beats plain delta varint or Gorilla bit-packing + LZ4/Zstd on real bursty traffic.
   - **Method:** Take a 100k-packet sample `.pcap` (e.g., Wireshark sample HTTP/TLS trace or loopback burst on `D:\wsl`), extract `ts_us` arrays, encode with (i) raw `u64`, (ii) delta + zigzag varint, (iii) delta-of-delta + zigzag varint, and (iv) each + Zstd(level 3) / LZ4 over 65,536-packet blocks.
   - **Expected Output:** Table of **bytes/timestamp** and **encode/decode MB/s** on i5-13420H. Decides ADR-003 permanently before building `nc-store`.

2. **Spike 2 (60 min): Hand-Rolled Zero-Copy Parser vs. `etherparse` & `tshark` Golden Diff**
   - **Goal:** Verify speed and correctness of custom `&[u8]` Eth/VLAN/IPv4/TCP/UDP parser vs `etherparse::SlicedPacket` and `tshark -T fields`.
   - **Method:** Parse 100k packets in Criterion (single-core, in-memory byte slice) and diff 5-tuple + TCP flags + IPv4/TCP header lengths + payload length against `tshark`.
   - **Expected Output:** Baseline single-core **Mpps** number on i5-13420H and exact list of edge-case discrepancies (IPv4 options, VLAN tags, trailer padding, truncated snaplens).

3. **Spike 3 (45 min): WSL2 `veth` + `tc netem` Capture & Timestamp Fidelity Check**
   - **Goal:** Verify whether WSL2 Ubuntu-22.04 kernel on `D:\wsl` supports `ip link add type veth`, `tc qdisc ... netem loss 5% delay 20ms`, and `libpcap` capture without GRO distortion or permission blocks.
   - **Method:** Create an isolated network namespace or `veth` pair inside WSL2, replay or generate a 10k-packet TCP flow with `netem` loss, capture via `tcpdump -s 128` (already in WSL or test `pcap` crate), and inspect timestamp monotonicity + `caplen` vs `wirelen`.
   - **Expected Output:** Go/no-go confirmation of WSL2 as the live demo & fault-injection testbed (and fallback plan if WSL2 kernel lacks `sch_netem` module).

4. **Spike 4 (90 min): Retransmission Heuristic Accuracy vs. `tshark`**
   - **Goal:** Measure exact false-positive / false-negative rate of `about.md`'s `seq < max_seq_end` rule on a real noisy capture.
   - **Method:** Run the simple flow heuristic on a 50k-packet mixed capture (including keepalives, out-of-order, and lossy `netem` traces) and diff packet indices flagged against `tshark -Y tcp.analysis.retransmission`.
   - **Expected Output:** Concrete precision/recall numbers showing whether adding a simple OOO/keepalive filter cuts false positives cleanly.

---

## I. Open Questions

1. Does the builder's WSL2 Ubuntu-22.04 kernel on `D:\wsl` have `sch_netem` and `veth` compiled in for Spike 3, or will fault-injection demos require generating synthetic lossy `.pcap` fixtures / native Windows Npcap? `[LOW — requires local check]`
2. What is the exact compression ratio (bytes/packet) of `.nchr` header blocks on real internet captures vs `zstd`-compressed `pcapng` with `snaplen=128` (Wireshark 4.6/5.0)? `[LOW — answered by Spike 1]`
3. At what sustained pps rate does `libpcap` on WSL2/Windows start reporting `ps_drop` (kernel drops) vs SPSC ring drops on the 8C/12T i5-13420H? `[LOW — requires implementation benchmark]`
4. Should NetChronos include `pcap` time-window export (`GET /api/export?from&to`) in v1 so users can hand off an anomaly slice directly to Wireshark (the standard "pivot-to-PCAP" workflow in Arkime, Endace, ntopng, and Stenographer)? `[OPEN DESIGN CHOICE]`

---

## J. Minimum Viable Knowledge (Before Writing Code)

If you remember nothing else from prior art, internalize these six engineering truths:
1. **Never allocate or build per-packet random-access trees on the capture hot path** (Stenographer's >75%/core indexing cost & Hyperion's `StreamFS` lesson).
2. **Never copy `about.md` Section 5 uncritically:** know Google Stenographer, `ntopng + n2disk + ClickHouse`, `Sniffnet`, `etherparse`, and `Time Machine (SIGCOMM 2008)` cold.
3. **Separate aggregate time pyramids from raw packet blocks** (`1 ms–10 s` summaries keep zoomed-out queries $O(\text{pixels})$, just like `ntopng`'s ClickHouse HR arrays).
4. **Bound every state table (`memcap` discipline):** an uncapped 5-tuple flow map is a deterministic OOM crash during the very SYN flood demo you want to show.
5. **Benchmark timestamp encodings on real microsecond jitter**—do not assume Gorilla's 60 s monitoring compression ratio applies to bursty NIC arrivals.
6. **Provide a PCAP escape hatch:** every successful forensic recorder (Endace, Arkime, Stenographer, LiveWire, Retis) exports `.pcap` so engineers can finish L7 dissection in Wireshark.

---

## K. Confidence & Verification Notes

- **Verified via live web retrieval (2026-12-14):** Releases, architectures, formats, query models, and licenses for Wireshark `5.0.0`/`4.6.x`/`4.4.x`, `tcpdump 4.99.6`, Arkime `5.7`/`6.0`, Zeek `8.0.0`, Suricata `8.0.0`/`8.0.8`, `ntopng 6.2–6.6` + `n2disk` + ClickHouse, Google Stenographer (archived Nov 2022), `Sniffnet v1.6.0`, `Bandwhich`, `Trippy v0.13.0`, `Retis`, `etherparse`, `rust-pcap/pcap`, EndaceProbe/ERF, Riverbed AppResponse, Corvil/Pico, Kentik, LiveAction LiveWire, Time Machine (SIGCOMM 2008 & IMC 2005), Hyperion (2007), NetStore (2010), Gorilla (2015), and PacketQ/Parquet/DuckDB.
- **Unverified local hypotheses (marked `LOW`):** Exact compression bytes/packet on the builder's machine and WSL2 `netem`/`veth` kernel config (deferred to Spikes 1–4).

---

## Verify (Section 5.1): Top 10 Factual Claims

| # | Claim | Primary Source | Confidence | Retrieved vs Memory | Version / Date Note |
|---|---|---|---|---|---|
| 1 | Time Machine (Maier et al., SIGCOMM 2008) drops ~98% of traffic volume with a 15–20 KB per-flow cutoff and achieved 143 ms median query latency ($\sigma=51$ ms, max 539 ms) on LBNL traffic (`~0.016%` libpcap/DAG drops). | Maier et al., *"Enriching Network Security Analysis with Time Travel"*, ACM SIGCOMM 2008 (`icir.org` / `usenix.org`) | **HIGH** | Retrieved | SIGCOMM 2008 (extends Kornexl et al., IMC 2005) |
| 2 | Google Stenographer (`google/stenographer`) was archived read-only in Nov 2022, uses `AF_PACKET` + `O_DIRECT` + LevelDB SSTables, burns >75% of 1 core at 1 Gbps for indexing, and degrades capture if reads exceed 1% of writes. | `github.com/google/stenographer` README & design docs | **HIGH** | Retrieved | Archived Nov 2022; Apache-2.0 |
| 3 | Wireshark `5.0.0` (Dec 2026) and `4.6.x` support `zstd` live capture compression into independent seekable frames (up to 4 MiB uncompressed), `--process-info`, and I/O Plot EWMA graphs under GPLv2+. | `https://www.wireshark.org/docs/relnotes/` | **HIGH** | Retrieved | Wireshark 5.0.0 (Dec 2026); 4.6.x / 4.4.x |
| 4 | `tcpdump 4.99.6` (Dec 2025) and `libpcap 1.10/1.11` are 3-clause BSD, using single-threaded `pcap_loop` over Linux `TPACKET_V3` / BSD BPF / Windows Npcap with `-C`/`-W`/`-G` rotation. | `github.com/the-tcpdump-group/tcpdump` & `libpcap` docs | **HIGH** | Retrieved | tcpdump 4.99.6 (Dec 2025) |
| 5 | Arkime (`5.7.0` Jun 2025, `6.0.0` early 2026; Apache-2.0) stores raw PCAPs on sensors and session SPI metadata in OpenSearch/ES, requiring Node.js `>=22.15` (6.x) and keeping JVM heaps `<=31 GB` (Compressed Oops, ~50% RAM). | `github.com/arkime/arkime` & `arkime.com` docs | **HIGH** | Retrieved | Arkime 5.7.0 / 6.0.0 (2025–2026) |
| 6 | Zeek `8.0.0` LTS (Aug 2025; 3-clause BSD) uses a C++20 event engine + ZeroMQ cluster backend outputting TSV/JSON logs (`conn.log`, etc.), without built-in raw packet retention or timeline rewind UI. | `zeek.org` release notes & docs | **HIGH** | Retrieved | Zeek 8.0.0 LTS (Aug 2025) |
| 7 | Suricata `8.0.0` (Jul 2025; `8.0.8` Oct 2026; GPLv2) writes `eve.json` + conditional `pcap-log` and can suffer `tcp.*_memcap_drop` or `eve.json` disk I/O backpressure drops under bursty load. | `suricata.io` release notes & performance docs | **HIGH** | Retrieved | Suricata 8.0.0–8.0.8 (2025–2026) |
| 8 | `ntopng` (`6.6` Nov 2025; GPLv3 Community / commercial Pro & Enterprise) integrates ClickHouse historical flows (`Array(UInt64)` 15 s HR buckets) with timeline drag-to-zoom and PCAP drill-down via commercial `n2disk`. | `ntop.org` & `github.com/ntop/ntopng` | **HIGH** | Retrieved | ntopng 6.2–6.6 (2024–2025) |
| 9 | `Sniffnet` (`v1.6.0` Nov 2026; MIT/Apache-2.0) already provides a Rust Iced GUI over `libpcap` with PCAP import/export and IPFIX; `etherparse` (MIT/Apache-2.0) already provides zero-alloc Rust packet slicing. | `github.com/GyulyVGC/sniffnet` & `github.com/JulianSchmid/etherparse` | **HIGH** | Retrieved | Sniffnet v1.6.0 (Nov 2026) |
| 10 | Gorilla (Pelkonen et al., VLDB 2015) achieved 10x compression using delta-of-delta timestamps where >96% of regular 60 s samples produced a `0` bit; `Hyperion` (2007) & `NetStore` (2010) proved sequential stream/columnar layouts outperform B-trees on packet/flow archives. | Pelkonen et al. VLDB 2015; Deshpande et al. USENIX ATC 2007; Giura & Memon 2010 | **HIGH** | Retrieved | Foundational papers (2007–2015) |

---

## Red-Team (Section 5.2): Top 10 Senior-Engineer Objections (Ranked by Severity)

1. **[CRITICAL] "You claim 'instant time-scrubbing + incident detection', yet `ntopng` + ClickHouse + `n2disk` (and EndaceVision) already ship that exact UX."**
   - *Evidence:* `ntopng 6.6` plots sub-minute ClickHouse timeseries timelines with drag-to-zoom, QoE alerts, and PCAP pivot to `n2disk` `[HIGH]`.
   - *Fix:* Rewrite `about.md` §5 to confront `ntopng`+`n2disk` and Stenographer head-on. Anchor NetChronos's positioning on **single-binary, zero-external-DB, open-source header flight recording** rather than claiming the timeline+alert UX itself is novel.

2. **[CRITICAL] "A headers-only capture (`snaplen=128`) without `.pcap` export leaves engineers stranded when they actually see an anomaly."**
   - *Evidence:* Every surviving DVR (Stenographer, Arkime, Endace, LiveWire, Retis) exports `.pcap`/`.pcapng` so analysts can inspect payloads/reassembled streams in Wireshark `[HIGH]`.
   - *Fix:* Promote **time-window `.pcap` export** (synthesizing valid Ethernet/IP/TCP/UDP truncated `.pcap` headers from stored columnar columns, or optional raw header slices) from stretch goal §27 #9 into v1 or `v0.1.1`.

3. **[HIGH] "Your `seq < max_seq_end` retransmission heuristic will cry wolf on out-of-order packets, keepalives, and WSL2/NIC GRO."**
   - *Evidence:* `about.md` §11 acknowledges OOO/keepalive false positives; virtual NICs on Windows/WSL2 routinely coalesce or reorder segments `[HIGH/MEDIUM]`.
   - *Fix:* Run Spike 4 against `tshark -Y tcp.analysis.retransmission`, filter zero-payload keepalives/pure ACKs, add a small OOO window tolerance, and publish precision/recall honestly in `docs/limitations.md`.

4. **[HIGH] "An unbounded 5-tuple flow HashMap will OOM during your own SYN flood demo."**
   - *Evidence:* Suricata/Zeek document `memcap`/RAM exhaustion under high connection churn `[HIGH]`.
   - *Fix:* Enforce a hard `max_flows` cap with clock/epoch eviction (`evicted_flows` counter in `/api/status`) and include a high-churn SYN flood memory-ceiling test in `nc-flow`.

5. **[HIGH] "Delta-of-delta zigzag varint won't give '~1 byte/packet' on bursty microsecond NIC timestamps."**
   - *Evidence:* Gorilla's 1-bit encoding depends on >96% constant periodicity (60 s scrapes) `[HIGH]`; NIC arrivals cluster in irregular microsecond bursts separated by millisecond gaps.
   - *Fix:* Execute Spike 1 first; adopt whichever encoding (`delta varint`, `delta-of-delta`, or block-level LZ4/Zstd) measures lowest bytes/packet at acceptable decode speed.

6. **[HIGH] "Why build a hand-written parser when `etherparse` already does zero-alloc Rust slicing?"**
   - *Evidence:* `JulianSchmid/etherparse` is MIT/Apache-2.0, zero-allocation, and covers Ethernet/VLAN/IPv4/IPv6/TCP/UDP `[HIGH]`.
   - *Fix:* Acknowledge `etherparse` in the README; justify the custom parser strictly as an untrusted-input systems exercise (`proptest` + `cargo-fuzz` + golden diff vs `tshark`), and include an honest Criterion throughput comparison against `etherparse`.

7. **[MEDIUM] "Developing live capture on WSL2 Hyper-V `eth0` gives fake timestamps and synthetic TSO packets."**
   - *Evidence:* WSL2 sits behind Hyper-V NAT virtual networking; `libpcap` timestamps are kernel software timestamps inside a VM `[HIGH/MEDIUM]`.
   - *Fix:* Use WSL2 `veth` + `netem` or `.pcap` replay for reproducible benchmarks, explicitly state "microsecond-resolution software timestamps", and test a native Windows Npcap build if real LAN Wi-Fi capture is desired.

8. **[MEDIUM] "Querying raw blocks during live capture will starve the writer thread on disk I/O."**
   - *Evidence:* Stenographer explicitly warns >1% readback degrades ingestion `[HIGH]`.
   - *Fix:* Serve overview/timeline/zoomed-out queries purely from RAM-cached pre-aggregated pyramids (`1 ms–10 s`) and put a concurrency semaphore / read-budget cap on raw block scans.

9. **[MEDIUM] "Writing blocks without `fsync` or torn-write handling corrupts your ring on crash, while `fsync` per block stalls capture."**
   - *Evidence:* `about.md` §12 flushes per 65,536-packet block and relies on CRC recovery scan `[HIGH]`.
   - *Fix:* Keep sequential buffered writes without per-block synchronous `fsync` in the capture path; verify truncated-tail recovery in an automated crash-recovery test (`nc-store`).

10. **[LOW] "Another Rust network monitor (`sniffnet`) has 43k stars—why does the world need NetChronos?"**
    - *Evidence:* `Sniffnet v1.6.0` excels at live desktop traffic monitoring and PCAP import/export `[HIGH]`, not compressed columnar multi-hour packet-header storage or sub-second rewind + L4 incident markers.
    - *Fix:* Position NetChronos explicitly as a **storage/index/rewind engine** ("the SQLite/DuckDB flight recorder for packet headers"), contrasting directly against live monitors (`sniffnet`, `bandwhich`).

---

## ADRs (Section 5.3): Compact Architecture Decision Records

### ADR-001: Header-Only Columnar Ring Store (`snaplen=128`) vs. Full/Cutoff PCAP
- **Context:** Full-packet recording (Arkime, Stenographer) exhausts commodity laptop/VM disks rapidly; Time Machine keeps 15–20 KB/flow for L7 security forensics. NetChronos targets lightweight L3/L4 incident rewind on a 16 GB laptop.
- **Options:** (A) Full raw PCAP + LevelDB index; (B) Time-Machine flow cutoff ($N=20\text{ KB}$); (C) Header-only columnar blocks (`snaplen=128`) + retention ring.
- **Decision:** **(C)** Store fixed parsed header fields in compressed columnar blocks (`65,536` packets/block) with size-capped oldest-segment deletion.
- **Consequences:** Drastically smaller header-only storage footprint vs. full-payload PCAPs (exact bytes/packet pending Spike 1) and instant column pruning for IP/port/flag queries; permanently sacrifices L7 payload inspection (mitigated by clear documentation).
- **Revisit-when:** Users need payload strings/TLS ClientHello SNI in v2 (`stretch goal`).
- **Reversibility:** Medium (requires adding an optional sidecar blob/payload column to `.nchr` v2).

### ADR-002: Sparse Block Index + Pre-Aggregated Time Pyramid vs. Per-Packet Inverted Index
- **Context:** Per-packet inverted indexing (Stenographer's LevelDB SSTables) burns >75% of a CPU core at 1 Gbps; full linear PCAP scans (`dumpcap`) fail interactive timeline scrub budgets.
- **Options:** (A) Per-packet LevelDB/B-tree index; (B) External OpenSearch/ClickHouse DB; (C) Append-only block sparse index (`ts_min`, `ts_max`, `flag_summary` bitmap) + `1 ms–10 s` pre-aggregated bucket pyramid.
- **Decision:** **(C)** No per-packet disk index and no external database process.
- **Consequences:** $O(1)$ write overhead per packet, $O(\text{pixels})$ overview timeline queries, zero operational dependencies; filtered queries inside a matching block scan up to `65,536` decoded column entries.
- **Revisit-when:** High-cardinality single-IP point lookups across >100M packets become too slow (add per-block Bloom filter or Roaring bitmap in block header).
- **Reversibility:** High (block header flags/filters are versioned metadata).

### ADR-003: Custom Binary Encoding + Optional Block LZ4/Zstd (Pending Spike 1)
- **Context:** `about.md` assumes zigzag varint delta-of-delta timestamps compress to ~1 B/packet, unverified on bursty microsecond captures.
- **Options:** (A) Custom encodings only (DoD + RLE + Dict); (B) Custom column layouts + optional LZ4/Zstd block compression; (C) Embedded Apache Parquet (`arrow-rs`).
- **Decision:** **(B)** Design clean column buffers first, run Spike 1 to pick delta vs delta-of-delta, and benchmark Zstd/LZ4 per-block compression (modeled on Wireshark 4.6/5.0 seekable frames). Reject `(C)` to avoid multi-minute builds and heavyweight dependencies.
- **Consequences:** Fast compile, small binary, honest measured ablation table (`raw -> columnar -> compressed`).
- **Revisit-when:** Interoperability with DuckDB/Polars becomes a primary goal (`v0.2` `.nchr -> parquet` exporter).
- **Reversibility:** High (format version field in `.nchr` header).

### ADR-004: Bounded Flow Table + Honest Heuristic Incident Markers
- **Context:** Unbounded flow state causes OOM under SYN floods (Suricata/Zeek `memcap` pitfall); naive `seq < max_seq_end` triggers false retransmissions.
- **Options:** (A) Full RFC-compliant TCP reassembly state machine; (B) Capped `ahash` 5-tuple flow table with LRU/epoch eviction + OOO/keepalive-filtered heuristic + `evictions` counter.
- **Decision:** **(B)** Hard-cap flow table memory, track eviction counts, filter zero-payload keepalives from retransmit checks, and expose markers strictly as heuristic *incident markers*.
- **Consequences:** Bounded RAM under flood demos, fast single-thread writer throughput, honest documented limitations vs `tshark`.
- **Revisit-when:** Spike 4 reveals an unacceptable false positive rate on normal real captures.
- **Reversibility:** High (`nc-flow` and `nc-detect` are isolated crates).

### ADR-005: `libpcap` + PCAP Replay / `veth` Testbed (vs. `AF_XDP` or Mandatory Windows Npcap)
- **Context:** Builder works on Windows 11 + WSL2 (`D:\wsl`) with 4–8 weeks target window. `AF_XDP` requires native Linux NIC driver support absent/crippled in WSL2 virtual switches.
- **Options:** (A) `libpcap` (`pcap` crate) on Linux/WSL2 + PCAP file replay; (B) Native `AF_XDP` in v0.1; (C) Windows-only Npcap capture.
- **Decision:** **(A)** Target Linux/WSL2 `pcap` + file replay for v0.1, explicitly decoupling `CaptureSource` trait so `AF_XDP` or Npcap is swappable later.
- **Consequences:** Guarantees deterministic Criterion + `veth`/`tc netem` benchmarks and zero kernel-driver blockers in a 1-month sprint; caps live NIC ceiling below 10 Gbps wire speed (explicitly disclosed).
- **Revisit-when:** Deploying on a native Linux bare-metal box with Intel/Mellanox NICs for 10 Gbps+ scaling benchmarks.
- **Reversibility:** High (`nc-capture` trait boundary isolates capture source from `nc-ring`).
