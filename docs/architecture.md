# NetChronos Architecture (`v0.1.0`)

NetChronos is organized as a **4-crate workspace** separating `unsafe` concurrency, `#![forbid(unsafe_code)]` protocol parsing, storage/flow/detection engines, and the local HTTP/CLI binary.

---

## 1. Crate Boundaries & Safety Model

| Crate | External Runtime Deps | `unsafe` Policy | Responsibility |
|---|---|---|---|
| `nc-ring` | **Zero** (`loom` under `cfg(loom)` only) | **Only crate allowing `unsafe`** (`// SAFETY:` invariant on every block) | Lock-free SPSC `Producer`/`Consumer` (`Send + !Sync + !Clone`), `128 B` `CachePadded` indices, Rigtorp cached cursors, `try_write_with`, panic-safe `drain_batch`, `256 B` `PacketSlot` |
| `nc-parse` | **Zero** (`proptest` dev-only) | `#![forbid(unsafe_code)]` + deny `indexing_slicing`, `unwrap_used`, `panic` | Bounds-checked `PacketCursor`, L2/IPv4/TCP/UDP/DNS QNAME decoder, `48 B` `#[repr(C)] PacketMeta`, out-of-band `TcpOpts`, flat `ParseOutcome` counters |
| `nc-engine` | `crc32c`, `arc-swap`, `hashbrown`, `ahash`, `lz4_flex`, `zeroize` (+ optional `pcap`, `dhat`) | Workspace `unsafe_code = "deny"` | `.pcap` reader, pipeline workers, `FlowTable`, `.nchr` v1 columnar store & LRU positional reader, `2,048 ms` `.nagg` rollup + `DDSketch`, `nc-engine::detect` + `.ninc`, IPv4 anonymizer |
| `nc-app` | `tokio`, `tokio-util`, `axum`, `tower-http`, `serde`, `serde_json`, `bytes` | Workspace `unsafe_code = "deny"` | `netchronos` CLI (`demo`, `replay`, `serve`, `record`, benches), `build.rs` UI embedding, `127.0.0.1` HTTP API (`NCB1`/`NCP1`/JSON/`export.pcap`) |

---

## 2. Runtime Threading & Data Flow

```text
  [.pcap / in-memory demo / experimental live]
                     │
                     ▼  (sync std::thread #1: nc-ingest)
         PcapReader (monotonic ts clamp + optional Crypto-PAn / Feistel IPv4 anonymizer)
                     │  try_write_with(&mut MaybeUninit<PacketSlot>)  [256B = 16B meta + 240B snaplen]
                     ▼
          nc-ring::Ring (16,384 slots = 4.0 MiB, 128B cache-padded cursors)
                     │  drain_batch(64)
                     ▼  (sync std::thread #2: nc-writer)
       ┌────────────────────────────────────────────────────────────┐
       │ nc-parse::parse_packet_full -> 48B PacketMeta + TcpOpts    │
       │ nc-engine::flow::FlowTable  -> Wireshark retx/OOO/RTT      │
       │ nc-engine::store            -> 65k-row PAX blocks (.nchr)  │
       │ nc-engine::rollup           -> 1ms..10s pyramid (.nagg)    │
       │ nc-engine::detect           -> Median/MAD + CUSUM (.ninc)  │
       └─────────────┬──────────────────────────────────────────────┘
                     │  lock-free ArcSwap<StoreSnapshot> publish
                     ▼  (isolated 4-worker tokio runtime, Host/Origin CSRF guards)
           127.0.0.1:7420 axum server
             ├─ GET /api/v1/status, /range, /incidents, /flows, /flows/{id}/packets
             ├─ GET /api/v1/buckets -> NCB1 binary (40B header + align8 TypedArray cols)
             ├─ GET /api/v1/packets -> NCP1 binary (keyset cursor + Semaphore(8) + CancelOnDrop)
             ├─ GET /api/v1/export.pcap -> synthetic header-only libpcap stream
             └─ GET / -> embedded Canvas2D TypeScript UI (no-Node HTML fallback if unbuilt)
```

---

## 3. Persistence Files (`<stem>.{nchr,nagg,nflw,ninc}`)

- **`<stem>.nchr` (`v1`):** Segmented columnar PAX store (rotate by size/age or `--max-disk-bytes` / `--max-age` retention). 3-stage `crc32c` (preamble, directory, column chunks) + `56 B` block index with `(ts_min, ts_max, max_ts_prefix, min_ts_suffix)` monotonic envelopes for skew-safe binary search + late-materialized scans over `128 MiB` LRU positional reads (`no mmap`). See [storage-format.md](storage-format.md).
- **`<stem>.nagg` (`v1`):** Non-empty rollup buckets at `[1 ms, 10 ms, 100 ms, 1 s, 10 s]` produced by a `2,048 ms` active watermark ring (`1,000 ms` seal lag), exact `min/max/sum/count` at `1 ms` and compact `DDSketch` (`alpha = 0.01`) from `10 ms` upward.
- **`<stem>.nflw` (`v1`):** Fixed `112 B` evicted + final `FlowSummary` records powering lazy `OnceLock<FlowIndex>` `/api/v1/flows` top-N queries (`0.38 ms` median 5s window across `500k` flows).
- **`<stem>.ninc` (`v1`):** Persisted `IncidentRecord` markers (`Microburst`, `SynFlood`, `RstStorm`, `RetransmitSpike`, `CaptureDrop`), `capture_mode`, `warmup_done`, and `SpaceSavingTopK (k=16)` offenders. See [detectors.md](detectors.md).

---

## 4. Client Timeline Architecture (`web/src/`)

- **Preallocated-Scratch Draw Loop (no per-frame allocations in steady-state `rAF` redraws):** `TimelineView` preallocates `Float64Array` / `Float32Array` scratch arrays outside `requestAnimationFrame`, scales backing canvas via `ResizeObserver` + `devicePixelRatio`, and renders dual Okabe-Ito-derived lanes (`sqrt` packet rate + purple `peak_1ms_pps` whiskers on top; `SYN`/`RST`/`RETX` counts below; geometric `●`/`▲`/`◆`/`■` incident markers).
- **Multi-Resolution LOD & M4 Downsampling:** Switches automatically across `10 s -> 1 s -> 100 ms -> 10 ms -> 1 ms` with hysteresis, applying **M4/Max-preserving reduction** per pixel column so `1 ms` spikes never disappear under zoom-out.
- **Triage Workflow:** Click an incident marker (or `Prev`/`Next`) -> inspect explanation & offenders -> `Shift+Drag` to brush Top Flows -> inspect virtualized `28 px` single-flow packet rows (`<= 5,000`) -> click `Export .pcap` for Wireshark.

