# Domain 15: Query Server Architecture & Binary Wire Protocol

- **Domain:** D15 — Query Server & Wire Protocol (`crates/nc-server`, `web/src/decode.ts`, `web/src/api.ts`)
- **Priority:** P1 (Build-time reference)
- **Date:** 2026-12-14
- **Target Environment:** Intel i5-13420H (12C/16T: 4P+8E, 16 GB RAM), Rust 1.97.1, Modern Browsers (Chrome 142+/145+, Firefox 126+, Safari 26.3+)
- **Upstream & Cross-Domain Constraints:**
  - **D10 (Storage Engine):** Uses positional I/O (`read_at` / `pread` / `seek_read`) + `LruBlockCache` inside `tokio::task::spawn_blocking` — **no `mmap`** (avoids `SIGBUS` on truncation/rotation and async reactor page-fault stalls).
  - **D18 (Frontend):** Identified critical `Float32Array` 24-bit mantissa precision bug in `about.md` Section 15 (truncates `u64` timestamps).
  - **D20 (Security):** Requires default `127.0.0.1` loopback bind, strict `Host` (DNS rebinding) & `Origin` (CSWSH) validation in v1, and explicit auth for non-loopback binds.

---

## Section A: Async Runtime Isolation & Threading Architecture

### A.1 Verified 2026 Rust Crate Stack

| Crate | Verified Series (2026) | MSRV | Role in `nc-server` | Key 2026 API Notes |
|---|---|---|---|---|
| `axum` | `0.8.9` (`features = ["ws"]`) | 1.80.0 | HTTP router + WebSocket upgrade | Uses `{id}` / `{*path}` (`matchit 0.8`), native async traits (no `#[async_trait]`), `Message::Binary(Bytes)` & `Message::Text(Utf8Bytes)` |
| `tokio` | `1.54.1` (`features = ["rt-multi-thread", "net", "sync", "time", "macros", "signal"]`) | 1.85 | Async server runtime & sync primitives | `broadcast::Sender::send` and `watch::Sender::send_replace` are synchronous & non-blocking from `std::thread` |
| `tower-http` | `0.7.1` (`features = ["cors", "compression-zstd", "compression-gzip", "trace", "fs"]`) | — | Middleware (CORS, compression, static UI, tracing) | `0.7` removed legacy `tokio`/`async-compression` features; rejected encodings return `406`; `fs` supports `ServeDir` |
| `tokio-util` | `0.7.x` | — | `CancellationToken` | Bridges Hyper request drops to cooperative cancellation inside `spawn_blocking` |
| `bytes` | `1.x` | — | Zero-copy refcounted byte buffers | Powers `Message::Binary(Bytes)` fan-out without per-client payload copies |
| `serde` / `serde_json` | `1.x` | — | Control/metadata JSON serialization | Used only for low-volume endpoints (`/status`, `/range`, `/incidents`, `/flows`, errors) |
| `subtle` | `2.x` | — | Constant-time token equality | Prevents timing side channels on non-loopback `Authorization: Bearer` checks |

> **Axum 0.8 Migration Guardrails (vs. legacy 0.7 snippets):**
> 1. Route parameters MUST use `{param}` and `{*rest}` — `:param` panics at startup in Axum 0.8.
> 2. `ws::Message::Binary` wraps `bytes::Bytes` (not `Vec<u8>`), and `ws::Message::Text` wraps `Utf8Bytes` (not `String`).
> 3. `WebSocketUpgrade::max_write_buffer_size` defaults to **unlimited** in Axum 0.8 and MUST be explicitly bounded.

### A.2 Thread & Runtime Isolation Topology

Capture and persistence must **never** share threads, locks, or queues that exert backpressure with HTTP/WebSocket clients.

```text
OS Thread: nc-capture (std::thread, high priority)
  └── libpcap / pcap-file ──[lock-free SPSC nc-ring]──► OS Thread: nc-writer (std::thread)
                                                          ├── 1. Zero-copy parse (nc-parse)
                                                          ├── 2. Flow table & detector (nc-flow, nc-detect)
                                                          ├── 3. Columnar block write (nc-store)
                                                          │
                                                          ├──[sync watch::send_replace]──► LatestStatusSnapshot
                                                          └──[sync broadcast::send(Bytes)]► WS Live Fan-out
                                                                     │
Tokio Multi-Thread Runtime (worker_threads=4, max_blocking_threads=16)│
  ├── Axum HTTP Handlers (async, zero blocking disk I/O) ◄───────────┘
  │     └── spawn_blocking + CancellationToken + Semaphore(8) ──► D10 Positional read_at + LruBlockCache
  └── WS Client Tasks (per-client bounded queue + write timeout)
```

1. **Dedicated OS threads (`std::thread::Builder`)** run capture and writer loops completely outside Tokio (`nc-capture`, `nc-writer`). Neither holds an async handle or awaits any future.
2. **Bounded Tokio Pool on i5-13420H:** Configure `tokio::runtime::Builder::new_multi_thread().worker_threads(4).max_blocking_threads(16)` instead of defaulting to all 16 logical CPUs. This reserves P-core/E-core headroom for capture + writer threads and caps concurrent `read_at` / decompression work.
3. **Sync-to-Async State Bridge:**
   - **`tokio::sync::watch` (`StatusSnapshot`):** Writer thread calls `status_tx.send_replace(snapshot)` synchronously every 100 ms (or on segment flush). `send_replace` is wait-free with respect to slow readers and keeps `O(1)` memory.
   - **`tokio::sync::broadcast` (`Arc<LiveTick>` / pre-encoded `Bytes`):** Writer thread emits finalized 100 ms / 1 s bucket ticks and incident alerts via `live_tx.send(frame)`. `broadcast::Sender::send` is synchronous, non-blocking, and overwrites the oldest slot if full — slow browser tabs **never** stall the writer.
4. **Blocking Disk Reads via `spawn_blocking` (D10 Alignment):** All `nc-store` block reads (`read_at` + `LruBlockCache` + block decompression) run inside `tokio::task::spawn_blocking`, gated by a query concurrency `Semaphore` (e.g., 8 permits) and a cooperative `CancellationToken`.

---

## Section B: WebSocket Fan-Out, Backpressure & Slow-Client Protection

### B.1 Why Naive `broadcast` + `socket.send().await` Fails

A browser tab throttled in the background, paused in DevTools, or connected over a congested remote tunnel stops draining its TCP receive window:
1. If the writer pushed directly over an unbounded `mpsc`, server RAM grows without bound until OOM.
2. If the WS task directly `.await`s `socket.send(msg)` fed from a `broadcast` channel without a timeout or write-buffer cap:
   - `tokio-tungstenite`'s internal write buffer grows unchecked because Axum 0.8's `WebSocketUpgrade::max_write_buffer_size` defaults to **unlimited**.
   - Meanwhile, `broadcast::Receiver` falls behind the ring buffer and errors with `RecvError::Lagged(skipped)`.

### B.2 Two-Layer Bounded Backpressure Architecture

1. **Layer 1 — Writer-to-Hub (`tokio::sync::broadcast`, capacity = `64` ticks):**
   - At 10 Hz live ticks (100 ms buckets), capacity `64` holds `6.4 s` of history in shared refcounted `bytes::Bytes`.
   - Each WS client receives `Message::Binary(bytes.clone())` — an atomic refcount bump with **zero per-client byte copying**.
   - On `RecvError::Lagged(n)`: **do not panic or crash the connection** for minor transient stalls (`n <= 32`). Emit a lightweight JSON control frame (`{"type":"lag_notice","dropped_ticks":n,"action":"resync_recommended"}`) and continue from the latest frame; if a client lags repeatedly (`>= 3` lag events within 10 s), terminate cleanly with WebSocket close code `1008` (`Slow consumer`).
2. **Layer 2 — Socket Writer Cap & Timeout (`WebSocketUpgrade` + `tokio::time::timeout`):**
   - Configure on `WebSocketUpgrade`:
     - `.write_buffer_size(64 * 1024)` (64 KiB flush threshold)
     - `.max_write_buffer_size(512 * 1024)` (512 KiB hard ceiling; returns error rather than buffering gigabytes)
     - `.max_message_size(64 * 1024)` & `.max_frame_size(64 * 1024)` (client only sends tiny control JSON!)
   - Split socket via `socket.split()`. Wrap every `sink.send(msg).await` in `tokio::time::timeout(Duration::from_secs(2), ...)`.
   - Maintain a server heartbeat (`Ping` every `15 s`; disconnect if no `Pong`/activity within `30 s`).
   - Run an explicit cap on concurrent live WS clients (e.g., `MAX_WS_CLIENTS = 32`, returning `503 Service Unavailable` when exceeded).

---

## Section C: Wire Format Trade-Off Analysis

### C.1 Serialization Format Comparison (NetChronos Context)

| Criterion | JSON (`serde_json`) | MessagePack (`rmp-serde` / `@msgpack/msgpack`) | Protobuf (`prost` / `protobufjs`) | FlatBuffers (`flatbuffers` `25.12.19`) | Apache Arrow IPC (`arrow-ipc` `59.3.0`) | Hand-Rolled Aligned Columnar Binary |
|---|---|---|---|---|---|---|
| **Browser JS Bundle Size** | `0 KB` (native `JSON.parse`) | `~15 KB` min | `~50–150 KB` min | `~20–40 KB` min | `~500 KB–1 MB+` min | `< 2 KB` (`decode.ts`) |
| **Zero-Copy JS `TypedArray`** | No (allocates JS objects, triggers V8 GC) | No (allocates JS objects/arrays) | No (allocates JS message objects) | Partial (`DataView` offset hops; scalar vectors need alignment care) | Yes (native columnar `TypedArray`s) | **Yes (direct `new TypedArray(buf, off, len)`)** |
| **10k Packet Rows Payload** | `~2.2 MB` | `~1.3 MB` | `~750 KB` (varint) | `~450–600 KB` (vtable/offset overhead) | `~300 KB` + schema IPC framing | **`~280 KB` (fixed-width SoA)** |
| **Browser Decode Latency (10k rows)** | ~15–35 ms + GC pause | ~10–25 ms + GC pause | ~8–20 ms | ~1–3 ms (pointer chasing) | `< 0.2 ms` | **`< 0.05 ms` (O(columns) views)** |
| **Rust Compile / Dep Footprint** | Already in workspace | Small | Requires `protoc` / build.rs | Requires `flatc` codegen + table boilerplate | Heavy (`arrow-array`, `arrow-buffer`, `arrow-schema`) | **Zero external dependencies (`bytes` / slices)** |
| **WebGPU Buffer Upload Ready** | No | No | No | Only for flat scalar vectors | Yes | **Yes (8-byte aligned column slices)** |
| **Human Debuggability** | Excellent (`curl \| jq`) | Poor | Needs `.proto` + decoder | Needs `.fbs` + decoder | Needs Arrow tools | Moderate (fixed hex header + magic) |

### C.2 Verdict: Hybrid Protocol Strategy

1. **Use Hand-Rolled Aligned Columnar Binary** for high-volume time-series and packet queries (`/api/v1/buckets`, `/api/v1/packets`, and `WS` binary bucket ticks). It delivers zero-copy `TypedArray` ingestion in `< 0.05 ms`, zero V8 GC pressure during 60 FPS scrubbing, `< 2 KB` frontend decoder code, and direct WebGPU storage-buffer readiness without pulling in a `~1 MB` Arrow JS dependency or `flatc`/`protoc` build pipelines.
2. **Use JSON** for low-volume metadata/control payloads (`/api/v1/status`, `/api/v1/range`, `/api/v1/incidents`, `/api/v1/flows`, WS text control events, and structured HTTP errors) where rows are `< 500` and human/CLI inspectability matters.
3. **Use Classic `.pcap`** for `/api/v1/export.pcap` so users can open filtered incident windows directly in Wireshark / `tshark`.

---

## Section D: Binary Wire Protocol & JS `TypedArray` Alignment Rules

### D.1 Refuting the `about.md` Section 15 `Float32Array` Timestamp Bug

`about.md` Section 15 states: *"wrap the buffer in a `Float32Array` or `Uint32Array` without parsing JSON"*. Using `Float32Array` for timestamps is a **data-corrupting bug**:
- IEEE-754 `f32` has only a **24-bit significand** (exact integers up to $2^{24} = 16,777,216$).
- A 2026 Unix epoch timestamp in microseconds is $\approx 1.797 \times 10^{15}\ \mu\text{s} \approx 2^{50.67}$.
- Truncating a 51-bit microsecond timestamp to `f32` drops the bottom **27 bits**, giving a unit in the last place (ULP) of $2^{27}\ \mu\text{s} \approx \mathbf{134.2\text{ seconds}}$! Over two minutes of distinct packets/buckets collapse onto the exact same `Float32` value.
- Even `Float64Array` (`f64`, 53-bit significand = $9.007 \times 10^{15}$) only holds microsecond timestamps cleanly until ~2255 CE and **fails completely** for nanosecond timestamps ($1.797 \times 10^{18} > 2^{53}$).

**Design Fix (Anchor + Relative `u32` Delta + `u64` Escape Hatch):**
- Store an exact **`base_ts_us: u64`** in the frame header.
- Store per-bucket timestamps as **`dt_ticks: u32`** (units of `res_us` from `base_ts_us`). At `1 ms` resolution, `u32` spans `49.7 days`; at `1 s` resolution, `136 years`.
- Store per-packet timestamps as **`dt_us: u32`** (microseconds from `base_ts_us`). `u32` covers `0..4,294.96 s` ($\approx 71.58\text{ minutes}$) per zoomed window at 1 $\mu$s precision — half the wire bandwidth of `u64`, and natively usable in Canvas2D `number` math and WebGPU `u32` shaders!
- If a raw packet query window ever exceeds `4,000 s`, set header flag `FLAG_TS_U64 (0x0002)` and emit a `ts_us: u64` (`BigUint64Array`) column first in the 8-byte-aligned region.

### D.2 ECMA-262 `TypedArray` Alignment & Endianness Rules

Per ECMA-262, `new TypedArray(buffer, byteOffset, length)` **throws `RangeError`** unless `byteOffset % TypedArray.BYTES_PER_ELEMENT === 0`:
- `Uint8Array` / `Int8Array`: 1-byte aligned (`byteOffset % 1 == 0`)
- `Uint16Array` / `Int16Array`: 2-byte aligned (`byteOffset % 2 == 0`)
- `Uint32Array` / `Int32Array` / `Float32Array`: 4-byte aligned (`byteOffset % 4 == 0`)
- `BigUint64Array` / `BigInt64Array` / `Float64Array`: 8-byte aligned (`byteOffset % 8 == 0`)

**Two Mandatory Layout Invariants for All NetChronos Binary Frames:**
1. **Header length is always a multiple of 8 bytes** (`40` bytes for `NCB1`/`NCP1`).
2. **Every column starts on an 8-byte boundary** (`offset = align8(prev_end)` where `align8(n) = (n + 7) & !7`), and columns are ordered from widest element (`u64`) to narrowest (`u8`).
   - Padding each column end to `align8` wastes at most **0–7 bytes per column** (~24 bytes total on an 80 KB payload) while making it structurally impossible for an odd `count` (`N = 1001`) to misalign a subsequent column or WebGPU `writeBuffer` upload (which requires 4-byte aligned sizes/offsets).
3. **Little-Endian Wire Contract:** All multi-byte scalars are encoded via `.to_le_bytes()` in Rust. Browsers on x86_64 and Apple Silicon/ARM64 are little-endian; `decode.ts` performs a one-time `IS_LITTLE_ENDIAN` check and keeps a `DataView` fallback for big-endian hosts.

### D.3 Frame Layout: `NCB1` (Buckets Response & WS Live Bucket Batch)

Header: **40 bytes** (`0..40`):

| Offset | Size | Type (LE) | Field | Description |
|---|---|---|---|---|
| `0` | 4 | `[u8; 4]` | `magic` | `"NCB1"` (`0x4E, 0x43, 0x42, 0x31`) |
| `4` | 2 | `u16` | `version` | `1` |
| `6` | 2 | `u16` | `flags` | `bit 0`: `includes_live_edge`, `bit 1`: `truncated` |
| `8` | 8 | `u64` | `base_ts_us` | Anchor epoch timestamp (microseconds) |
| `16` | 8 | `u64` | `res_us` | Bucket width (`1_000`, `10_000`, `1_000_000`, `60_000_000`) |
| `24` | 4 | `u32` | `count` | Number of non-empty buckets `N` (`0 <= N <= 100_000`) |
| `28` | 4 | `u32` | `reserved` | `0` (must be ignored by v1 readers) |
| `32` | 8 | `u64` | `sealed_before_ts_us` | Immutability watermark (D10/D13); `0` if unknown |

Columns (starting at `offset = 40`, each column `col_len = count * sizeof(T)` followed by `0..7` zero-pad bytes to `align8`):

| Order | Column | Element Type | JS View | Unit / Semantics |
|---|---|---|---|---|
| 1 | `bytes` | `u64` | `BigUint64Array` | Total wire bytes in bucket (avoids `u32` 4.29 GB overflow at 10s/60s resolutions) |
| 2 | `dt_ticks` | `u32` | `Uint32Array` | Bucket offset: `ts_us = base_ts_us + dt_ticks[i] * res_us` |
| 3 | `packets` | `u32` | `Uint32Array` | Total packets in bucket |
| 4 | `syn_count` | `u32` | `Uint32Array` | TCP SYN packet count |
| 5 | `rst_count` | `u32` | `Uint32Array` | TCP RST packet count |
| 6 | `retx_count` | `u32` | `Uint32Array` | TCP retransmission packet count |
| 7 | `rtt_p50_us` | `u32` | `Uint32Array` | Median SYN-ACK / data RTT in $\mu$s (`0` if no samples) |
| 8 | `rtt_p99_us` | `u32` | `Uint32Array` | p99 RTT in $\mu$s (`0` if no samples) |
| 9 | `drop_count` | `u32` | `Uint32Array` | Ring + kernel drops attributed to bucket interval |

Total payload size: $40 + 40N + \text{pad}(\le 32\text{ B})$. For `N = 2,000` buckets: **`80,040` bytes (~78.2 KiB)**.

### D.4 Frame Layout: `NCP1` (Packets Response)

Header: **40 bytes** (`0..40`):

| Offset | Size | Type (LE) | Field | Description |
|---|---|---|---|---|
| `0` | 4 | `[u8; 4]` | `magic` | `"NCP1"` (`0x4E, 0x43, 0x50, 0x31`) |
| `4` | 2 | `u16` | `version` | `1` |
| `6` | 2 | `u16` | `flags` | `bit 0`: `has_more`, `bit 1`: `ts_mode_u64` (0=`dt_us:u32`, 1=`ts_us:u64`) |
| `8` | 8 | `u64` | `base_ts_us` | Anchor epoch timestamp ($\mu$s) |
| `16` | 8 | `u64` | `next_cursor_ts_us` | Next keyset cursor timestamp (`0` if `!has_more`) |
| `24` | 4 | `u32` | `count` | Number of packet rows `N` (`0 <= N <= 50_000`) |
| `28` | 4 | `u32` | `next_cursor_seq` | Tie-breaker packet index at `next_cursor_ts_us` |
| `32` | 8 | `u64` | `scanned_blocks` | Diagnostic counter of blocks inspected (after index/bloom skip) |

Columns (starting at `offset = 40`, each column padded to `align8`):

| Order | Column | Element Type | JS View | Semantics |
|---|---|---|---|---|
| 1a | `ts_us` *(only if `flags & 2 != 0`)* | `u64` | `BigUint64Array` | Absolute epoch $\mu$s (8-byte aligned first!) |
| 1b | `dt_us` *(if `flags & 2 == 0`)* | `u32` | `Uint32Array` | `ts_us - base_ts_us` ($\le 4000\text{ s}$) |
| 2 | `flow_id` | `u32` | `Uint32Array` | Internal 32-bit flow ID (links to `/api/v1/flows/{id}`) |
| 3 | `src_ip` | `u32` | `Uint32Array` | IPv4 host-order bits (`Ipv4Addr::to_bits()`) |
| 4 | `dst_ip` | `u32` | `Uint32Array` | IPv4 host-order bits |
| 5 | `src_port` | `u16` | `Uint16Array` | Source port (0 for non-TCP/UDP) |
| 6 | `dst_port` | `u16` | `Uint16Array` | Destination port |
| 7 | `wire_len` | `u16` | `Uint16Array` | Original on-wire packet length |
| 8 | `cap_len` | `u16` | `Uint16Array` | Captured header length (`<= 128`) |
| 9 | `proto` | `u8` | `Uint8Array` | IP protocol (`6`=TCP, `17`=UDP, `1`=ICMP) |
| 10 | `tcp_flags` | `u8` | `Uint8Array` | TCP flags byte (`FIN..CWR`) |
| 11 | `analysis_flags` | `u8` | `Uint8Array` | `bit 0`: retx, `bit 1`: dup_ack, `bit 2`: out_of_order, `bit 3`: zero_win, `bit 4`: malformed |
| 12 | `l7_proto` | `u8` | `Uint8Array` | `0`=unknown, `1`=DNS, `2`=TLS_ClientHello, `3`=HTTP |

Total payload size (delta mode): $40 + 28N + \text{pad}(\le 44\text{ B})$. For `N = 50,000` rows: **`~1.40 MiB`**.

### D.5 Zero-Copy TypeScript Decoder (`web/src/decode.ts`)

```typescript
const align8 = (n: number): number => (n + 7) & ~7;

export interface DecodedBuckets {
  flags: number;
  baseTsUs: bigint;
  resUs: bigint;
  sealedBeforeTsUs: bigint;
  count: number;
  bytes: BigUint64Array;
  dtTicks: Uint32Array;
  packets: Uint32Array;
  synCount: Uint32Array;
  rstCount: Uint32Array;
  retxCount: Uint32Array;
  rttP50Us: Uint32Array;
  rttP99Us: Uint32Array;
  dropCount: Uint32Array;
}

export function decodeBuckets(buf: ArrayBuffer): DecodedBuckets {
  if (buf.byteLength < 40) throw new Error("NCB1 frame truncated (<40B)");
  const dv = new DataView(buf);
  const magic = String.fromCharCode(dv.getUint8(0), dv.getUint8(1), dv.getUint8(2), dv.getUint8(3));
  if (magic !== "NCB1") throw new Error(`Invalid magic: ${magic}`);
  const version = dv.getUint16(4, true);
  if (version !== 1) throw new Error(`Unsupported NCB1 version: ${version}`);

  const flags = dv.getUint16(6, true);
  const baseTsUs = dv.getBigUint64(8, true);
  const resUs = dv.getBigUint64(16, true);
  const count = dv.getUint32(24, true);
  const sealedBeforeTsUs = dv.getBigUint64(32, true);

  let off = 40;
  const sliceU64 = (): BigUint64Array => {
    const byteLen = count * 8;
    if (off + byteLen > buf.byteLength) throw new Error("NCB1 buffer overrun (u64)");
    const view = new BigUint64Array(buf, off, count); // off is guaranteed 8-byte aligned
    off = align8(off + byteLen);
    return view;
  };
  const sliceU32 = (): Uint32Array => {
    const byteLen = count * 4;
    if (off + byteLen > buf.byteLength) throw new Error("NCB1 buffer overrun (u32)");
    const view = new Uint32Array(buf, off, count);
    off = align8(off + byteLen);
    return view;
  };

  return {
    flags,
    baseTsUs,
    resUs,
    sealedBeforeTsUs,
    count,
    bytes: sliceU64(),
    dtTicks: sliceU32(),
    packets: sliceU32(),
    synCount: sliceU32(),
    rstCount: sliceU32(),
    retxCount: sliceU32(),
    rttP50Us: sliceU32(),
    rttP99Us: sliceU32(),
    dropCount: sliceU32(),
  };
}
```

---

## Section E: Complete HTTP & WebSocket API Specification (`/api/v1`)

All endpoints live under `/api/v1/...`. Errors return a uniform JSON envelope (`Content-Type: application/json`):
```json
{ "error": { "code": "INVALID_FILTER", "message": "unknown flag 'FOO'", "retryable": false } }
```

| Endpoint | Method | Response Format | Caching (`Cache-Control`) | Bounds / Guards |
|---|---|---|---|---|
| `/api/v1/status` | `GET` | `application/json` | `no-store` | Reads `watch::Receiver` in O(1), never hits disk |
| `/api/v1/range` | `GET` | `application/json` | `no-store` | Reads `watch::Receiver` + segment watermark |
| `/api/v1/buckets` | `GET` | `application/vnd.netchronos.buckets+bin` (`NCB1`) | `public, max-age=31536000, immutable` + `ETag` if `to <= sealed_before_ts_us`; else `no-store` | `res` $\in \{1000, 10000, 1000000, 60000000\}\ \mu\text{s}$; max `100_000` buckets; auto-coarsen or `400` if `(to-from)/res > 100_000` |
| `/api/v1/packets` | `GET` | `application/vnd.netchronos.packets+bin` (`NCP1`) | Same `ETag` / `sealed_before_ts_us` rule | `limit` default `2_000`, hard max `50_000`; keyset cursor `(cursor_ts, cursor_seq)`; `Semaphore(8)` + `CancellationToken` |
| `/api/v1/incidents` | `GET` | `application/json` | Same `ETag` / `sealed_before_ts_us` rule | `limit` default `200`, hard max `500` |
| `/api/v1/flows` | `GET` | `application/json` | Same `ETag` / `sealed_before_ts_us` rule | `top` default `50`, hard max `200`; `sort` $\in \{\text{bytes},\text{packets},\text{retx},\text{rtt\_p99}\}$ |
| `/api/v1/flows/{flow_id}` | `GET` | `application/json` | `no-store` (or `immutable` if closed & sealed) | Flow 5-tuple, TCP state, RTT quantiles, retx count, byte/pkt totals |
| `/api/v1/flows/{flow_id}/packets` | `GET` | `application/vnd.netchronos.packets+bin` (`NCP1`) | Same `ETag` / `sealed_before_ts_us` rule | Convenience drilldown pre-filtered by `flow_id`; `limit` max `50_000` |
| `/api/v1/export.pcap` | `GET` | `application/vnd.tcpdump.pcap` (streamed) | `no-store` | Hard max `500_000` packets OR `128 MiB` stream cap; `Content-Disposition: attachment` |
| `/api/v1/ws/live` | `WS` | Binary `NCB1` + Text JSON control | N/A | Strict `Origin` + `Host` check; max 32 clients; 512 KiB write buffer cap; 2s send timeout |

### E.1 Endpoint Payload Details

1. **`GET /api/v1/status` (JSON):**
   ```json
   {
     "mode": "live",
     "interface": "eth0",
     "uptime_ms": 482190,
     "pps": 48210,
     "bps": 391204000,
     "packets_seen": 23190412,
     "packets_parsed": 23190380,
     "ring_drops": 0,
     "kernel_drops": 12,
     "parse_errors": 32,
     "active_flows": 4120,
     "disk_bytes": 1482910208,
     "ring_occupancy_pct": 4.2
   }
   ```
2. **`GET /api/v1/range` (JSON):**
   Returns `min_ts_us`, `max_ts_us`, `sealed_before_ts_us`, `segment_count`, and `resolutions_us: [1000, 10000, 1000000, 60000000]`.
3. **`GET /api/v1/buckets?from=<u64>&to=<u64>&res=<u64>&filter=<str>`:**
   Returns `NCB1`. When `filter` is empty, reads directly from D13 pre-aggregated buckets (zero raw block scan). When `filter` is present, scans only matching blocks using block min/max + `flag_summary` skip indexes and aggregates on the fly inside `spawn_blocking`.
4. **`GET /api/v1/packets?from=<u64>&to=<u64>&filter=<str>&limit=<u32>&cursor_ts=<u64>&cursor_seq=<u32>`:**
   Returns `NCP1`. Uses `(cursor_ts, cursor_seq)` keyset pagination instead of `OFFSET` (avoids $O(N^2)$ scan on deep pages).
5. **`GET /api/v1/incidents?from=<u64>&to=<u64>&severity=<str>&kind=<str>&limit=<u32>`:**
   Returns `{ "incidents": [{ "id", "kind", "severity", "start_ts_us", "end_ts_us", "summary", "baseline_value", "observed_value", "top_offenders": [{"ip", "count", "flow_id"}] }] }`.
6. **`GET /api/v1/flows?from=<u64>&to=<u64>&sort=<str>&top=<u32>&filter=<str>` & `/api/v1/flows/{flow_id}`:**
   Returns top flows and top talkers (source/dest IP aggregates) plus direct flow drilldown into packet sequence via `/api/v1/flows/{flow_id}/packets`.
7. **`GET /api/v1/export.pcap?from=<u64>&to=<u64>&filter=<str>&limit=<u32>`:**
   Streams a valid **classic libpcap** file via `axum::body::Body::from_stream` in `64 KiB` chunks without buffering the full export in RAM:
   - **24-byte Global Header (Little-Endian):**
     - `magic_number = 0xA1B2C3D4` (microsecond LE)
     - `version_major = 2`, `version_minor = 4`
     - `thiszone = 0`, `sigfigs = 0`
     - `snaplen = 128` (or actual configured snaplen)
     - `network = 1` (`LINKTYPE_ETHERNET`)
   - **Per-Packet 16-byte Record Header + Raw Captured Bytes:**
     - `ts_sec = (ts_us / 1_000_000) as u32`
     - `ts_usec = (ts_us % 1_000_000) as u32`
     - `incl_len = cap_len as u32`
     - `orig_len = wire_len as u32`
     - Followed by `incl_len` raw captured header bytes (honestly documenting header-only truncation when `orig_len > incl_len`).
8. **`WS /api/v1/ws/live`:**
   - **Server -> Client Binary Frames:** `NCB1` frames containing the latest 1–10 finalized `100 ms` or `1 s` live buckets (`count <= 64`).
   - **Server -> Client Text Frames:** JSON envelopes `{ "type": "status" | "incident" | "lag_notice" | "hello", ... }`.
   - **Client -> Server Text Frames:** `{ "type": "subscribe", "res_us": 100000 }` or `{ "type": "pause", "paused": true }` (validated against strict max size `4 KiB`).

---

## Section F: Filter AST, Validation & Query DoS Bounds

### F.1 Typed Filter Grammar (Replacing Informal String Matching)

Replace ad-hoc string parsing with a strict, zero-regex recursive-descent parser into an immutable `FilterAst`:

```text
filter     := clause ( (" " | "&")+ clause )*
clause     := key "=" value
key        := "ip" | "src" | "dst" | "port" | "sport" | "dport" | "proto" | "flags" | "retransmit" | "flow"
ip_val     := IPv4 / CIDR (e.g. 10.0.0.1 or 10.0.0.0/24)
port_val   := u16 | u16 "-" u16 (e.g. 443 or 8000-8100)
proto_val  := "tcp" | "udp" | "icmp" | u8
flags_val  := flag ("," flag)*  where flag in {SYN,ACK,FIN,RST,PSH,URG}
bool_val   := "true" | "false"
```

- **Hard parser limits:** Max raw filter length `512 bytes`, max `16` clauses per query, max `8` flags per `flags=` clause. Invalid syntax immediately returns `400 Bad Request` before touching `Semaphore` or disk.
- **Block-skipping pushdown:** Before reading/decompressing any block in `nc-store`, convert `FilterAst` into a `BlockPredicate` checked against each block's header metadata (`min_ts`, `max_ts`, `proto_mask`, `tcp_flags_or`, `retx_count > 0`, IP bloom/min-max).

### F.2 Query Resource Ceilings

| Parameter / Resource | Hard Limit | Behavior on Exceeding |
|---|---|---|
| Time range | `from <= to` | `400 Bad Request` |
| `/buckets` bucket count | `(to - from) / res <= 100_000` | `400 Bad Request` (`"window too wide for resolution; step up res_us"`) |
| `/packets` `limit` | Default `2_000`, max `50_000` | Clamp or `400` if `limit > 50_000`; hard response size cap `8 MiB` |
| `/flows` `top` | Default `50`, max `200` | `400 Bad Request` if `> 200` |
| `/export.pcap` stream | Max `500_000` packets or `128 MiB` | Stream stops at limit with `X-NC-Truncated: true` header |
| Concurrent disk-scanning queries | `Semaphore(8)` | Reject immediately with `503 Retry-After: 1` if wait exceeds `500 ms` |

---

## Section G: Compression, Caching & Request Cancellation

### G.1 HTTP Compression Trade-Off on Localhost vs. Remote

1. **Loopback Math (`127.0.0.1`):** On an i5-13420H, loopback TCP achieves multi-GB/s throughput in kernel memory. Meanwhile, `zstd` level 3 compresses at roughly ~300–500 MB/s per core (~2–3 ms CPU per 1 MB). For pre-packed binary responses (`NCB1` ~80 KB, `NCP1` ~280 KB–1.4 MB), compressing on `127.0.0.1` **adds latency** rather than reducing it!
2. **Browser Quirks:** Chrome 123+, Firefox 126+, and Safari 26.3+ support `Content-Encoding: zstd` (RFC 8878), **but** Chrome restricts `zstd` negotiation to trustworthy/secure contexts and may omit `zstd` from `Accept-Encoding` over plain `http://127.0.0.1`.
3. **Recommended Policy (`tower-http 0.7` `CompressionLayer`):**
   - When bound to loopback (`127.0.0.1` / `::1`): **skip compression on `application/vnd.netchronos.*` and `.pcap`**; compress only JSON/static JS/CSS payloads `>= 1024 bytes` using `gzip`/`zstd` if negotiated.
   - When bound to a non-loopback address (`--bind` remote access): enable `CompressionLayer::new().zstd(true).gzip(true)` with a predicate allowing `application/vnd.netchronos.*` `>= 4 KiB` (columnar arrays with repetitive ports/flags compress strongly over slower WAN/SSH links).

### G.2 `ETag` & `Cache-Control` (Sealed vs. Live Edge)

Using `sealed_before_ts_us` from the storage engine (D10/D13):
- **Sealed Immutable Window (`to <= sealed_before_ts_us`):**
  - Return `Cache-Control: private, max-age=31536000, immutable`
  - Compute deterministic `ETag: "v1-{route}-{res}-{from}-{to}-{filter_hash}"`
  - Check `If-None-Match` header **before** acquiring the disk `Semaphore` -> return `304 Not Modified` in `< 0.1 ms`!
- **Live Edge Window (`to > sealed_before_ts_us`) & `/status`, `/range`:**
  - Return `Cache-Control: no-store` (never cache mutable tail data).

### G.3 Request Cancellation (`AbortController` -> Hyper -> `CancellationToken`)

When the user drags the timeline scrubber, the browser calls `abortController.abort()` on the previous `fetch`:
- Hyper/Axum drops the HTTP handler `Future` on client socket close.
- **Critical Tokio Pitfall:** Dropping the `JoinHandle` of `tokio::task::spawn_blocking` does **NOT** stop the closure running on Tokio's blocking thread pool! Without explicit cooperation, 30 scrubs/sec pile up 30 zombie disk scans.
- **Required Guard Pattern:**
  1. Create a `CancelOnDrop(CancellationToken)` guard inside the async handler (its `Drop` impl calls `self.0.cancel()`).
  2. Clone `token` into `spawn_blocking`, await the `JoinHandle`, and disarm the guard on normal completion.
  3. Inside `nc-store` block scan loops, check `if token.is_cancelled() { return Err(QueryError::Cancelled); }` before reading/decompressing each block.

---

## Section H: Security Architecture for a Local Capture Tool

Packet capture metadata exposes visited hosts, DNS queries, ports, and internal network topology. **Localhost (`127.0.0.1`) is not a complete trust boundary** against browser-based attacks (DNS rebinding, CSWSH, CSRF).

1. **Default Bind Address:** Always bind `127.0.0.1:7420` by default. Never bind `0.0.0.0` unless the user explicitly passes `--bind <addr>`.
2. **Same-Origin Static UI Serving:** Serve the compiled Vite/TypeScript bundle directly from `nc-server` (`tower_http::services::ServeDir` or embedded assets). When UI and API share `http://127.0.0.1:7420`, cross-origin attacks are completely unnecessary for normal use.
3. **DNS Rebinding Protection (`Host` Header Middleware):**
   - Validate `Host` on **every** HTTP and WS request against an explicit allowlist: `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>` (plus `--public-host` if explicitly configured).
   - Reject anything else (e.g., `attacker.com` rebound to `127.0.0.1`) with `421 Misdirected Request`.
4. **CSWSH Defense (`Origin` Header Validation):**
   - During `WS /api/v1/ws/live` upgrade (and any state-changing endpoint), require an `Origin` header matching `http://127.0.0.1:<port>`, `http://localhost:<port>`, `http://[::1]:<port>` (or explicit `--dev-origin http://localhost:5173` during frontend dev).
   - Reject missing or mismatched `Origin` with `403 Forbidden` (or require explicit Bearer auth for non-browser CLI clients).
5. **CORS & Chrome Local Network Access (LNA):**
   - Production mode: emit **no** permissive `Access-Control-Allow-Origin` header (deny cross-origin reads by default).
   - Dev mode (`--dev-origin`): allowlist only that exact origin, `GET`/`OPTIONS`, and `Authorization`/`If-None-Match` headers. Never use `CorsLayer::permissive()` (`*`).
   - Note: Chrome 142+/145+ enforces **Local Network Access (LNA)** (`loopback-network` permission) blocking remote HTTPS sites from contacting `127.0.0.1` without explicit user permission; keeping NetChronos self-hosted on `127.0.0.1:7420` avoids triggering LNA prompts.
6. **Non-Loopback Bind Authentication:**
   - Refuse to start on any non-loopback interface unless `--auth-token` is provided or `--ephemeral-token` generates a 256-bit random CSPRNG token printed once to `stderr` at startup.
   - Verify `Authorization: Bearer <token>` with `subtle::ConstantTimeEq`. For WebSockets on remote binds (where browser `new WebSocket(url)` cannot set custom `Authorization` headers), authenticate via a short-lived single-use ticket (`POST /api/v1/ws/ticket` over Bearer-authed HTTPS/HTTP -> ticket passed via `Sec-WebSocket-Protocol: netchronos.v1, ticket.<nonce>` — never put long-lived bearer secrets in URL `?token=` query logs!).
7. **Security Headers & Read-Only Posture:**
   - Emit `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a strict `Content-Security-Policy` on HTML responses.
   - v1 API has zero packet-injection, arbitrary file-path selection, or OS command endpoints.

---

## Section I: Challenges to `about.md` Section 15

| # | `about.md` Section 15 Claim / Gap | Technical Challenge | Resolution in D15 |
|---|---|---|---|
| 1 | *"wrap the buffer in a `Float32Array` or `Uint32Array`"* | **`Float32Array` has only 24-bit mantissa precision.** Epoch $\mu$s timestamps (~51 bits) collapse across ~134-second chunks. Also unaligned `byteOffset` throws `RangeError`. | Anchor `base_ts_us: u64` in 40B header + `u32` deltas (`dt_ticks` / `dt_us`) with `align8` column padding. |
| 2 | No bind address, `Host`, `Origin`, CORS, or auth specification | Leaves capture data exposed to **CSWSH** from malicious browser tabs, **DNS rebinding**, and accidental `0.0.0.0` LAN exposure. | Default `127.0.0.1` bind, strict `Host` + `Origin` checks, no permissive CORS, mandatory Bearer auth on remote bind. |
| 3 | Missing `.pcap` export and flow packet drilldown endpoints | Users cannot verify detected incidents in Wireshark/`tshark` or inspect a single suspicious flow's packet timeline from the Window Inspector. | Added streaming `GET /api/v1/export.pcap` and `GET /api/v1/flows/{id}` + `/packets`. |
| 4 | `GET /api/packets?from&to&filter&limit` lacks bounds & pagination | Unbounded `?limit=10000000` can OOM the server; deep offsets are $O(N^2)$; aborted scrubs leak `spawn_blocking` work. | Hard `limit <= 50_000`, `8 MiB` payload cap, keyset cursor `(cursor_ts, cursor_seq)`, `Semaphore(8)`, and `CancellationToken`. |
| 5 | Informal filter string, unversioned `/api/...` routes, no WS slow-client protection or ETag caching | Ad-hoc filter strings risk injection/DoS; unversioned paths break wire upgrades; slow tabs stall WS buffers (`max_write_buffer_size` is unlimited by default in Axum 0.8). | Typed `FilterAst`, `/api/v1/...`, `NCB1`/`NCP1` magic+version, 512 KiB WS buffer cap + 2s write timeout, `ETag` on `to <= sealed_before_ts_us`. |

---

## Section J: Resource, Latency & Wire Budget (Analytical Estimates)

*Note: All numbers below are pre-implementation engineering budgets for `i5-13420H` (16 GB RAM); actual numbers must be measured via Criterion and recorded in `docs/benchmarks.md`.*

| Workload | Estimated Wire Size | Estimated Memory Footprint | Latency Target |
|---|---|---|---|
| `GET /api/v1/status` | ~300 B JSON | `O(1)` (`watch` clone) | `< 0.2 ms` |
| `GET /api/v1/buckets` (2,000 visible buckets, pre-aggregated) | `80,040 B` (~78 KB `NCB1`) | `< 256 KB` transient | `< 2 ms` |
| `GET /api/v1/packets` (2,000 default rows) | `56,040 B` (~55 KB `NCP1`) | `< 512 KB` transient | `< 5 ms` (cached blocks) |
| `GET /api/v1/packets` (50,000 max rows) | `1,400,040 B` (~1.34 MB `NCP1`) | `< 4 MB` transient | `< 30 ms` |
| `WS /api/v1/ws/live` (10 Hz live tick, 1 bucket) | `80 B` `NCB1` frame | `<= 512 KB` write buffer + 64-slot ring shared across tabs | `< 0.5 ms` fan-out |
| `GET /api/v1/export.pcap` (500k pkt cap, 128 B snaplen) | Up to `~72 MB` streamed | `64 KB` chunk buffer (`Body::from_stream`) | Streaming at SSD read rate |

---

## Section K: Implementation Blueprint (`crates/nc-server`)

### K.1 Module Layout

```text
crates/nc-server/src/
├── lib.rs                 # serve(config, state, shutdown) entrypoint
├── config.rs              # ServerConfig { bind_addr, port, dev_origin, auth_token, max_ws_clients }
├── state.rs               # AppState { store, status_rx, live_tx, query_sem, config }
├── error.rs               # ApiError -> HTTP status + JSON envelope
├── filter.rs              # FilterAst + recursive parser + BlockPredicate translation
├── middleware/
│   ├── security.rs        # Host (anti-DNS-rebinding), Origin (anti-CSWSH), Bearer auth, CSP
│   └── cancel.rs          # CancelOnDrop(CancellationToken) helper
├── wire/
│   ├── mod.rs             # align8(), write_u32_le/u64_le helpers
│   ├── buckets.rs         # NCB1 binary encoder
│   ├── packets.rs         # NCP1 binary encoder
│   └── pcap.rs            # Classic 24B global + 16B per-packet stream encoder
└── routes/
    ├── mod.rs             # /api/v1 Router + static ServeDir fallback
    ├── status.rs          # /status, /range
    ├── buckets.rs         # /buckets (ETag + spawn_blocking + NCB1)
    ├── packets.rs         # /packets (keyset cursor + spawn_blocking + NCP1)
    ├── incidents.rs       # /incidents
    ├── flows.rs           # /flows, /flows/{flow_id}, /flows/{flow_id}/packets
    ├── export.rs          # /export.pcap (Body::from_stream)
    └── ws.rs              # /ws/live (broadcast + write cap + 2s timeout + ping/pong)
```

### K.2 Core Cancellation & State Sketch (Rust)

```rust
use std::sync::Arc;
use tokio::sync::{broadcast, watch, Semaphore};
use tokio_util::sync::CancellationToken;

pub struct CancelOnDrop(pub CancellationToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) { self.0.cancel(); }
}

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn StoreQueryReader + Send + Sync>, // wraps D10 read_at + LruBlockCache
    pub status_rx: watch::Receiver<Arc<StatusSnapshot>>,
    pub live_tx: broadcast::Sender<bytes::Bytes>,       // pre-encoded NCB1 / JSON frames
    pub query_sem: Arc<Semaphore>,                      // e.g. 8 concurrent disk queries
    pub auth_token: Option<Arc<[u8; 32]>>,
    pub allowed_hosts: Arc<Vec<String>>,
    pub allowed_origins: Arc<Vec<String>>,
}
```

---

## 5.1 Verification Plan

1. **Binary Framing & Alignment Tests:**
   - Property/unit tests encoding `NCB1` and `NCP1` for `count` $\in \{0, 1, 2, 3, 7, 999, 1001, 50\_000\}$ verifying every column offset satisfies `offset % 8 == 0`, little-endian decoding matches input fields bit-for-bit, and `ts_mode_u64` activates automatically when `to - from > 4_000_000_000`.
   - **Frontend TS/Vitest Guard:** Decode real Rust-generated byte fixtures via `decodeBuckets()` / `decodePackets()`, asserting no `RangeError` is thrown, `Float32Array` is **never** constructed for timestamps, and epoch microsecond timestamps from 2026 round-trip identically to the microsecond.
2. **Filter Parser & Bounds Tests:**
   - Golden + `proptest` tests on `FilterAst` verifying rejection of malformed CIDRs, inverted port ranges, `> 16` clauses, `> 512` byte strings, and `limit > 50_000`.
3. **Security & HTTP Semantics (`tower::ServiceExt::oneshot`):**
   - Verify `Host: evil.example:7420` returns `421` (DNS rebinding blocked).
   - Verify `WS /api/v1/ws/live` with `Origin: https://evil.example` or missing `Origin` returns `403` (CSWSH blocked).
   - Verify non-loopback `ServerConfig` without token refuses startup; valid `Authorization: Bearer` succeeds and wrong token fails with `401`.
   - Verify `ETag` + `If-None-Match` returns `304` for `to <= sealed_before_ts_us` and `Cache-Control: no-store` for `to > sealed_before_ts_us`.
4. **Cancellation & WS Backpressure Tests:**
   - Drop an in-flight `/api/v1/packets` future mid-scan and assert the `CancellationToken` trips and aborts the `spawn_blocking` loop within 1 block read.
   - Connect a paused WS receiver that never reads from the TCP socket while pushing 200 live ticks: assert writer thread does **not** block and the stalled WS connection is closed cleanly within the 2 s write timeout + 512 KiB buffer cap.
5. **PCAP Export Validation:**
   - Stream `/api/v1/export.pcap` from a fixture store and run `tshark -r exported.pcap` / `capinfos` to confirm valid magic, Ethernet link type, timestamps, and packet counts match.
6. **Benchmarks (Criterion):**
   - Measure `NCB1` (2k buckets) and `NCP1` (50k packets) encode throughput vs `serde_json::to_vec`, and loopback end-to-end latency with HTTP `zstd` off vs on.

---

## 5.2 Red-Team Adversarial Analysis

| Attack / Failure Scenario | Impact if Unmitigated | Concrete Mitigation |
|---|---|---|
| **1. Malicious Tab CSWSH + DNS Rebinding** | Arbitrary website reads live/historical network metadata from `127.0.0.1:7420`. | Default `127.0.0.1` bind; strict `Host` header check (`421`); strict `Origin` check on WS upgrade (`403`); no wildcard CORS. |
| **2. Backgrounded / Slow WS Tab** | `axum` unlimited write buffer bloats RAM until OOM; or naive sync hook stalls writer thread. | Writer uses non-blocking `broadcast::send`; WS uses `max_write_buffer_size(512 KiB)` + `2 s` `sink.send` timeout + `Ping`/`Pong` dead-peer reaper. |
| **3. Violent Timeline Scrubbing Storm** | 60 `AbortController`-cancelled fetches/sec spawn 60 un-cancellable `spawn_blocking` scans, starving CPU & SSD I/O. | `CancelOnDrop(CancellationToken)` checked per block inside `spawn_blocking` + `Semaphore(8)` concurrency cap + UI 50 ms debounce. |
| **4. Pathological Query / Unbounded `limit`** | `?limit=100000000` or 10-hour raw packet dump exhausts 16 GB RAM. | Hard clamp `limit <= 50_000`, `8 MiB` response byte budget, `from..to` resolution checks, and `500k` packet / `128 MiB` export cap. |
| **5. `u32` Timestamp Delta Overflow (>71.5 min)** | Zoomed-out raw packet query wraps `dt_us` silently, scrambling packet ordering. | Checked `to - base_ts_us <= 4_000_000_000`: automatically switch to `FLAG_TS_U64` (`ts_us: u64` column) when window exceeds 4,000 s. |
| **6. Concurrent Segment Rotation / Compaction** | In-flight `.pcap` export or `/packets` scan hits truncated/deleted file or sees torn block state. | D10 positional `read_at` keeps open file descriptors pinned safely (no `mmap` `SIGBUS`); reader acquires snapshot generation / refcounted segment handles before scan. |
| **7. Localhost Compression CPU Inversion** | Enabling `zstd`/`gzip` blindly on `127.0.0.1` binary frames drops throughput and raises query tail latency. | Compression predicate skips `application/vnd.netchronos.*` and `.pcap` on loopback; only compresses JSON/text `>= 1 KB` (or binary on non-loopback binds). |

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-15.1: Axum 0.8.9 + Tokio 1.54.1 Isolated From Capture/Writer `std::thread`s
- **Decision:** Run `nc-server` on a bounded multi-thread Tokio runtime (`worker_threads = 4`, `max_blocking_threads = 16`), isolated from `nc-capture` and `nc-writer` OS threads via non-blocking `watch`/`broadcast` channels and `spawn_blocking` (D10 `read_at` + `LruBlockCache`).
- **Rationale:** Zero async overhead on the packet hot path; slow browsers or heavy queries cannot stall capture or cause `mmap` `SIGBUS`.
- **Reversibility:** High — `AppState` interfaces through a `StoreQueryReader` trait and channel abstractions.

### ADR-15.2: Hybrid Wire Protocol (Aligned Columnar Binary + JSON + Classic PCAP)
- **Decision:** Use fixed-width, 8-byte-aligned SoA columnar binary (`NCB1`, `NCP1`) for `/buckets`, `/packets`, and live WS bucket ticks; JSON for `/status`, `/range`, `/incidents`, `/flows`, and errors; streamed classic `.pcap` for `/export.pcap`.
- **Rationale:** Achieves `< 0.05 ms` zero-copy `TypedArray` ingestion without Arrow JS's `~500 KB–1 MB` bundle bloat or Protobuf/FlatBuffers codegen complexity, while keeping control APIs inspectable and Wireshark-compatible.
- **Reversibility:** Medium — magic bytes (`NCB1`/`NCP1`) and `/api/v1/` prefixes permit v2 evolution cleanly.

### ADR-15.3: Anchor `u64` + `u32` Delta Timestamps (Replacing `Float32Array`)
- **Decision:** Replace `about.md`'s `Float32Array` proposal with a 40-byte header containing `base_ts_us: u64` + `dt_ticks: u32` (`NCB1`) or `dt_us: u32` (`NCP1`), automatically switching to `BigUint64Array` (`FLAG_TS_U64`) if a raw packet window exceeds `4,000 s`. All column byte offsets are `align8`-padded.
- **Rationale:** Fixes the 24-bit `f32` precision loss (~134 s collapse at 2026 epoch $\mu$s), eliminates `RangeError` on unaligned `TypedArray` views, and cuts timestamp wire size by 50% for normal zoomed windows.
- **Reversibility:** High — encapsulated behind `wire/` encoders and `web/src/decode.ts`.

### ADR-15.4: Two-Layer WebSocket Slow-Client Protection
- **Decision:** Combine non-blocking `broadcast::Sender::send` (`cap = 64`) on the writer thread with per-socket `write_buffer_size = 64 KiB`, `max_write_buffer_size = 512 KiB`, `2 s` `sink.send` timeout, and `15 s` Ping/`30 s` idle reaper.
- **Rationale:** Axum 0.8 defaults `max_write_buffer_size` to unlimited; bounding both the fan-out ring and per-TCP socket buffer prevents a single stalled tab from exhausting 16 GB RAM or blocking other tabs.
- **Reversibility:** High — self-contained in `routes/ws.rs`.

### ADR-15.5: Localhost-First Zero-Trust Browser Defense
- **Decision:** Default bind `127.0.0.1:7420`, same-origin static UI serving, strict `Host` validation (`421`), strict `Origin` validation (`403`) on WS upgrades, no wildcard CORS, and mandatory `Bearer` token + WS ticket auth if bound to a non-loopback IP.
- **Rationale:** Protects sensitive captured traffic metadata from CSWSH, DNS rebinding, and Chrome LNA friction in v1.
- **Reversibility:** High — implemented in `middleware/security.rs`.

### ADR-15.6: Cooperative `spawn_blocking` Cancellation & Query Admission Cap
- **Decision:** Wrap every disk-backed handler in `CancelOnDrop(CancellationToken)`, check `token.is_cancelled()` per block inside `nc-store` scans, and bound concurrent disk queries with `Semaphore(8)`.
- **Rationale:** Dropping a Hyper future on `AbortController.abort()` does not halt an in-progress `spawn_blocking` closure; cooperative polling prevents timeline scrubbing from saturating the blocking pool.
- **Reversibility:** High — localized to handlers and `nc-store` scan loop signature.

### ADR-15.7: Seal-Aware ETag Caching & Loopback Compression Bypass
- **Decision:** Return `Cache-Control: private, max-age=31536000, immutable` + `ETag` (`304` fast-path) when `to <= sealed_before_ts_us`, and `no-store` for live-edge queries. Bypass HTTP compression on binary wire frames when bound to loopback; enable `zstd` (`tower-http 0.7`) on JSON/static assets and remote-bind binary responses.
- **Rationale:** Avoids redundant disk scans when scrubbing sealed history and avoids `zstd` CPU inversion on multi-GB/s localhost TCP.
- **Reversibility:** High — controlled by `CompressionLayer` predicate and `ETag` helper.
