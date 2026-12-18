# Domain 16: High-Performance Browser Timeline & Trace UI

- **Priority:** P1 (Build-time reference)
- **Date:** 2026-12-14
- **Context:** NetChronos browser observability UI (`web/`), built by a 2nd-year B.Tech CS developer (TypeScript/JS + WebGPU compute shader experience from `mosaic`) targeting Windows 11 + Chrome/Chromium/Zen Browser.
- **Cross-Domain Inputs:**
  - **D2 (Product Scope):** Focus v1 UI on (1) 1 ms-burst & anomaly timeline, (2) offending flow/endpoint inspector, and (3) single-flow sequence drilldown + time-window `.pcap` export; de-prioritize 2D port heatmap and 100k-row packet table.
  - **D13 (Pre-Aggregation & Downsampling):** LTTB smooths out single-bucket spikes; use **Min-Max / M4** aggregation so isolated 1 ms bursts remain visible when zoomed out.
- **Reference Baseline:** [about.md](file:///d:/WebDev%20PROJECTS/NETChronos/about.md) Sections 15, 16, 19, 22, 27.

---

## A. Reference Architecture Study (Open-Source Trace & Time-Series Viewers)

Before picking a rendering stack, we compare five production browser viewers handling dense timelines, traces, and streaming telemetry:

| Viewer | Primary Renderer | Data / Memory Layout | Viewport & LOD Strategy | Text / Chrome Handling | Key Lesson for NetChronos |
|---|---|---|---|---|---|
| **Perfetto UI** | Hybrid: Mithril.js DOM shell + `VirtualOverlayCanvas` (Canvas2D); **v55+ added WebGL** for dense slice/counter tracks (**v59** added WebGL context-loss recovery) | Trace Processor (Wasm + SQLite) queried asynchronously per visible track range | **Virtual Track Scrolling**: off-screen tracks render lightweight DOM skeletons (preserving `Ctrl+F`) while only visible tracks query & paint | Canvas2D `fillText` / Mithril DOM chrome; never raw WebGL font shaping inside core chrome | Keep shell/inspectors in DOM; start timeline on Canvas2D; add GPU only for genuinely dense tracks with context-loss fallback |
| **Chrome DevTools Performance** | Immediate-mode `CanvasRenderingContext2D` (`FlameChart` + `FlameChartDataProvider`) | Decoupled `DataProvider` interface separating trace store from canvas coordinate math | View-frustum culling to `[t_start, t_end]` + vertical scroll bounds; `requestAnimationFrame` coalescing; cached time→pixel transform constants | `devicePixelRatio` backing-store scaling (`ctx.scale(dpr, dpr)`); skips text labels when bar width is too narrow | Clean separation between data provider (cache + LOD) and immediate-mode Canvas2D renderer |
| **uPlot** | Vanilla JS + **Canvas2D** (~50 KB minified; renders ~160k+ points in ~25 ms cold start) | **Columnar flat arrays** (`[x[], y0[], y1[], ...]`) instead of array-of-objects (`[{x,y}]`) to eliminate GC pauses | Binary-search viewport slice + **pixel-column min/max decimation** into batched `Path2D` objects | Canvas2D axes/labels; `rAF`-throttled crosshair + binary-search hover lookup | Columnar TypedArrays + single-pass `Path2D` + pixel-column min/max beats heavyweight abstractions |
| **Grafana TimeSeries** | Migrated from jQuery Flot (DOM) to **uPlot (Canvas2D)** in v7.4/8.0 (separating Cartesian `TimeSeries` from free-form `Canvas Panel`) | Flat numeric series buffers (~10–15 MB RAM during 30–60 FPS live streams) | Server/query bucketing matched to panel pixel width; avoided WebGL/WASM startup bloat for 2D charts | DOM legend/tooltips + Canvas2D grid/axes | For 2D Cartesian telemetry (`pps`, `retransmits`, `RTT`), Canvas2D hits the latency/complexity sweet spot |
| **Speedscope** | Vanilla **WebGL** (dropped `regl` because `eval()` violated strict CSP headers) | Rectangle geometry packed into `Float32Array` VBOs; uniform-driven pan/zoom | Minimap (macro overview) + zoomed stack view; culls off-screen rectangles & text on narrow frames | Skips narrow labels; relies on layout/overlay strategies instead of full GPU text layout | Use GPU (`WebGL`/`WebGPU`) only when rendering tens of thousands of unsorted rects/cells per frame—and avoid `eval`-based wrappers |

### Architectural Takeaways
1. **Do not put trace/chart primitives in the DOM or SVG:** Every studied viewer moved away from DOM/SVG for the timeline canvas to avoid layout thrashing.
2. **Do put the shell, filters, flow inspector, and drilldown table in the DOM:** Perfetto, Grafana, and DevTools all keep buttons, inputs, tables, and incident cards in HTML/CSS for crisp text, accessibility, and text selection.
3. **Zero-copy columnar arrays match NetChronos's Rust backend:** uPlot's flat-array layout (`[ts[], packets[], retransmits[], ...]`) mirrors `nc-store` and `about.md` Section 15's columnar wire design.

---

## B. Rendering Backend Tradeoff: Canvas2D vs WebGL2 vs WebGPU

### 1. Verified 2026 Browser WebGPU Support Matrix

While global Can I Use coverage for WebGPU is roughly **~90%** (~86.8% full + ~3.3% partial), support remains **OS-, browser-, and driver-conditional**:

| Browser / Engine | Windows 11 (Builder Primary) | macOS | Linux | Android / iOS |
|---|---|---|---|---|
| **Chrome / Chromium / Edge** | **Default** (since v113 via D3D12) | **Default** (since v113 via Metal) | **Conditional / Rolling out** (Vulkan & Mesa/GPU vendor dependent) | Chrome 121+ on Android 12+ (Adreno/Mali; some GPUs blocked) |
| **Mozilla Firefox** | **Default** (since **Firefox 141** via `wgpu`) | **Default** on Apple Silicon (v145) / expanded macOS (v147) | **Nightly / Disabled by default on Stable** (needs `dom.webgpu.enabled`) | Experimental / disabled by default |
| **Zen Browser** (Gecko fork) | Inherits upstream Firefox Gecko channel (works on Win11 builds >= Gecko 141) | Inherits Gecko channel | Inherits Gecko Linux gap (disabled by default on Stable-based builds) | N/A |
| **Apple Safari** | N/A | **Default** in **Safari 26** (macOS Tahoe, Metal) | N/A | **Default** in **Safari 26** (iOS / iPadOS / visionOS 26) |

**Implication:** Even in late 2026, shipping a WebGPU-only v1 UI guarantees broken renders for Linux Firefox/Zen reviewers, VM/headless demo viewers, and enterprise/driver-blocklisted GPUs.

### 2. Engineering & Frame-Budget Comparison (120 Hz = 8.33 ms Budget)

| Dimension | Canvas2D (`2d`) | WebGL2 | WebGPU |
|---|---|---|---|
| **Text & Axis Rendering** | Native `ctx.fillText()`, OS ClearType/subpixel AA, crisp `0.5px` / physical-pixel snapped grid lines | **Hard:** No text API. Must build MSDF glyph atlas (`msdf-atlas-gen`, custom shaders, kerning) OR layer a synced Canvas2D/DOM overlay | **Hard:** Same as WebGL2 (MSDF atlas + WGSL shaders OR synced Canvas2D/DOM overlay) |
| **120 Hz Cost at `< 4,000` Points** | **`< 0.5–1.5 ms`** per frame using 1–3 batched `Path2D` strokes/fills (`alpha: false`) | Fast draw call, but shader compile + VBO upload + synced Canvas2D overlay erodes simplicity | Async adapter/device setup + WGSL pipeline + bind groups + overlay sync = huge overkill for 4k points |
| **Cost at `> 100,000` Primitives** | CPU path rasterization stalls past ~20k–50k un-decimated segments | **Strong:** Instanced quads/lines render 100k–1M primitives at 120 FPS | **Strongest:** Compute shaders bin/cull raw records directly into storage buffers on GPU |
| **Boilerplate & Debugging** | ~200–400 LOC total in `timeline.ts` | ~1,000+ LOC shaders, VAOs, context loss | ~1,200+ LOC async init, WGSL, pipelines, alignment rules, `device.lost` recovery |

### 3. When GPU Helps vs When Server Pre-Aggregation Makes Canvas2D Trivial

For NetChronos's core timeline (`packets/s`, `retransmits`, `SYN`, `RST`):
- A 1920 px viewport (or 2560 px QHD / 3840 px 4K CSS-scaled viewport) at 1–2 buckets per CSS pixel queries **at most 1,000–4,000 pre-aggregated buckets** from Rust.
- Plotting 2,000 buckets across 3 series in Canvas2D takes **~6,000 `lineTo` commands** across 3 `Path2D` calls—well under **1.5 ms** on modern Chromium/Gecko Skia/Direct2D/Metal backends, leaving >6.8 ms of headroom inside a **120 Hz (8.33 ms)** frame budget.
- GPU acceleration (WebGPU) ONLY pays off when the visualization cannot be reduced to a 1D per-pixel envelope—specifically a **dense 2D heatmap/waterfall** (`time_bin × port_or_rtt_bin`, e.g., 512 × 512 = 262k cells) or raw un-aggregated 100k-point packet scatterplots.

---

## C. Binary Wire Decoding & TypedArray Memory Flow

`about.md` Section 15 proposes binary HTTP/WebSocket frames wrapped directly in TypedArrays to avoid JSON parsing overhead. However, naive `TypedArray` slicing causes two classic bugs: `RangeError` from unaligned `byteOffset`s and catastrophic timestamp precision loss in `Float32Array`.

### 1. Memory Alignment & `u64` Timestamp Rules

In JavaScript, `new TypedArray(buffer, byteOffset, length)` throws a **`RangeError`** unless `byteOffset % TypedArray.BYTES_PER_ELEMENT === 0` (`8` bytes for `Float64Array`/`BigUint64Array`, `4` bytes for `Uint32Array`/`Float32Array`).

Furthermore, look at timestamp precision:
- **Unix epoch in microseconds (2026):** $\approx 1.79 \times 10^{15}\ \mu\text{s}$.
- **`Float32` precision:** 24-bit significand ($\approx 1.67 \times 10^{7}$). Storing epoch timestamps—or even relative timestamps past **16.7 seconds**—in `Float32Array` silently destroys microsecond resolution!
- **`Uint32` precision:** Max $4.29 \times 10^{9}$. Storing relative microseconds overflows at **71.58 minutes** (`4,294.96 s`).
- **`Float64` (`number`) safe integer limit:** $2^{53} - 1 = 9,007,199,254,740,991 \approx 9.007 \times 10^{15}$. Microsecond epoch timestamps remain **exact integers in `Float64` until ~2255 AD** (nanoseconds would overflow `2^53`, so keep wire time in microseconds!).

### 2. Recommended Aligned Binary Bucket Frame Layout (`NCBK` v1)

Pad the header to **32 bytes** (a multiple of 8) and align every column length to `count * 4` or `count * 8` bytes (if `count` is odd, pad 4 bytes after any 4-byte column before an 8-byte column—or even simpler, put 8-byte columns FIRST right after the 32-byte header!):

```text
Offset   Size   Field (Little-Endian)        JS Reader
0        4      magic = "NCBK"               DataView.getUint32(0, true)
4        2      version = 1                  DataView.getUint16(4, true)
6        2      flags (e.g. bit0 = tail)     DataView.getUint16(6, true)
8        8      t0_us (u64 base timestamp)   Number(DataView.getBigUint64(8, true))
16       4      res_us (bucket width in us)  DataView.getUint32(16, true)
20       4      count (N buckets)            DataView.getUint32(20, true)
24       8      reserved / server_seq (u64)  DataView.getBigUint64(24, true)
--- 32-byte boundary (8-byte aligned!) ---
32       4*N    packets       (u32)          new Uint32Array(buf, 32 + 0*4*N, N)
...      4*N    bytes         (u32 or f32)   new Uint32Array(...) // or Uint32Array KB/bytes
...      4*N    syn           (u32)          new Uint32Array(...)
...      4*N    syn_ack       (u32)          new Uint32Array(...)
...      4*N    rst           (u32)          new Uint32Array(...)
...      4*N    retransmits   (u32)          new Uint32Array(...)
...      4*N    drops         (u32)          new Uint32Array(...)
...      4*N    peak_1ms_pps  (u32)          new Uint32Array(...) // D13 spike envelope!
...      4*N    rtt_p99_us    (f32)          new Float32Array(...) // bounded metric OK in f32
```

**Why implicit bucket index beats sending `ts[]` on the wire:** For contiguous pre-aggregated buckets at uniform width `res_us`, bucket `i` has exact timestamp `t0_us + i * res_us`! Omitting the `8 * N` timestamp column cuts wire size by **~18–20%** and avoids 8-byte padding altogether (every array is `4` bytes, and `32` is divisible by `4` and `8`). When sparse/non-uniform intervals are returned, compute `x` into a pre-allocated scratch `Float64Array` on decode.

### 3. Zero-GC Render Pipeline

- Never allocate `{ x, y }` point objects, temporary `.map()`/`.filter()` arrays, or strings inside `requestAnimationFrame`.
- Pre-allocate reusable TypedArray scratch buffers (`xs`, `yMin`, `yMax`) sized to `maxPlotWidthPx` (e.g., `4096` slots) for pixel-column reduction.

---

## D. Multi-Resolution LOD Switching & Spike-Preserving Decimation

### 1. Resolution Selection Formula with Hysteresis

`about.md` Section 13 defines 5 resolutions: `1 ms`, `10 ms`, `100 ms`, `1 s`, `10 s` (i.e., `1_000`, `10_000`, `100_000`, `1_000_000`, `10_000_000` $\mu\text{s}$).

Let $W_{\mu s} = t_{\text{end}} - t_{\text{start}}$ and let $P_{\text{px}}$ be the plot area's **CSS pixel width** (e.g., `1200` px). Let bucket count at resolution $R$ be $N(R) = \lceil W_{\mu s} / R \rceil$, and buckets-per-pixel density be $\rho(R) = N(R) / P_{\text{px}}$.

- **Target operating band:** $0.5 \le \rho(R) \le 2.0$ buckets/pixel (never exceeding `MAX_BUCKETS_PER_QUERY = 4096`).
- **Hysteresis rule (prevents request ping-pong at threshold boundaries):**
  - Upgrade to **finer** resolution $R_{\text{finer}}$ only when $\rho(R_{\text{finer}}) \le 1.8$ (so jumping down 10× from 1 s → 100 ms happens cleanly once zoomed in enough).
  - Downgrade to **coarser** resolution $R_{\text{coarser}}$ only when $\rho(R_{\text{current}}) > 2.8$.
  - *Example ($P_{\text{px}} = 1200$):* A 1-hour view ($3.6 \times 10^{9}\ \mu\text{s}$) picks `10 s` ($360$ buckets, $\rho = 0.30$); zooming to 30 min picks `1 s` ($1800$ buckets, $\rho = 1.50$); zooming to 3 min picks `100 ms` ($1800$ buckets, $\rho = 1.50$); zooming to 18 s picks `10 ms` ($1800$ buckets); zooming to $\le 2.16\text{ s}$ switches to **`1 ms`** ($\le 2160$ buckets).

### 2. Spike Preservation: Min-Max / M4 vs LTTB (D13 Cross-Domain Rule)

Cross-domain finding **D13** explicitly warns that **LTTB smooths out single-bucket spikes**. For a network flight recorder, losing a 1 ms microburst or 2 ms SYN burst when zoomed out to a 10 s bucket defeats the entire purpose of the tool.

Two-stage spike preservation:
1. **Server-side coarse bucket rollup (`nc-store`):** When merging `1 ms` buckets into `10 ms` / `100 ms` / `1 s` / `10 s`, store **both** the aggregate rate (`packets`, `retransmits`, `syn`, `rst`) **and** `peak_1ms_pps` (the `max` of underlying 1 ms buckets in that coarse interval). Plotting `avg pps` as a calm filled area and `peak_1ms_pps` as a translucent vertical peak envelope guarantees a 1 ms burst remains unmistakably visible even at the 1-hour zoom level!
2. **Client-side pixel-column reduction (when $1.0 < \rho(R) \le 2.8$):** If 2–3 buckets map to the same rounded CSS pixel column $x_p$, do **not** average or pick only the first bucket. Collapse into `(min, max)` (or **M4**: `first, min, max, last` per pixel column) and emit a vertical stroke `[y_max, y_min]` for that pixel column using a single `Path2D`.

---

## E. Viewport Navigation Math, Scrubbing UX & Request Lifecycle

### 1. Cursor-Anchored Zoom & Drag-Pan Math

Let the timeline plot occupy CSS rectangle `[plotLeft, plotLeft + P_px]`, displaying time span $[t_{\text{start}}, t_{\text{end}}]$ with duration $D = t_{\text{end}} - t_{\text{start}}$.

**Zoom toward cursor** (mouse `wheel` or pinch):
1. Compute normalized cursor ratio $u \in [0, 1]$:
   $$u = \text{clamp}\left(\frac{x_{\text{client}} - \text{plotLeft}}{P_{\text{px}}}, 0, 1\right)$$
2. Compute anchor timestamp under cursor before zoom:
   $$t_{\text{anchor}} = t_{\text{start}} + u \cdot D$$
3. Compute new duration from wheel `deltaY` (normalized across `DOM_DELTA_PIXEL` vs `DOM_DELTA_LINE`):
   $$k = \exp(\text{deltaY}_{\text{norm}} \cdot 0.0018), \qquad D' = \text{clamp}(D \cdot k,\ D_{\min}=20\text{ ms},\ D_{\max}=T_{\text{total}})$$
4. Recompute viewport bounds keeping $t_{\text{anchor}}$ pinned under pixel $u$:
   $$t'_{\text{start}} = t_{\text{anchor}} - u \cdot D', \qquad t'_{\text{end}} = t'_{\text{start}} + D'$$
5. Clamp $[t'_{\text{start}}, t'_{\text{end}}]$ softly to `[captureMin, captureMax]` (shifting if one edge hits the capture boundary while preserving $D'$).

**Drag-pan** (`PointerEvent` `setPointerCapture` so dragging outside the canvas doesn't lose events):
- On `pointerdown`: record `dragStartX`, `dragStartT0`, `dragStartT1`. Disengage `followLive` if the user drags backward in time!
- On `pointermove`:
  $$\Delta t = -\frac{x_{\text{client}} - \text{dragStartX}}{P_{\text{px}}} \cdot (t_1 - t_0)$$
  Set $t_{\text{start}} = \text{dragStartT0} + \Delta t$, $t_{\text{end}} = \text{dragStartT1} + \Delta t$ (clamped to capture bounds).

**Selection mode (`Shift + Drag` or Minimap brush):**
- Distinguishes pan (default drag) from **time-window selection** (`Shift + Drag` or clicking an incident marker), which sets `[selStart, selEnd]` and populates the **Window / Flow Inspector** via `GET /api/flows` and `GET /api/incidents`.

### 2. Optimistic Preview + `rAF` + `AbortController` Pipeline

Never wait for a network round-trip before repainting during a pan or wheel zoom:
1. **Immediate synchronous state update + dirty flag:** Update `(tStart, tEnd)` immediately on input and call `scheduleRender()` (which calls `requestAnimationFrame` at most once per vsync).
2. **Optimistic fallback render:** Inside `rAF`, draw immediately from whatever cached resolution covers `[tStart, tEnd]` (even if it's 10× coarser during a rapid zoom-in), clipping and scaling it linearly to the new `(tStart, tEnd)` while rendering a subtle top loading hairline if a higher-res fetch is in flight. The canvas **never blanks or flashes**.
3. **Request coalescing & cancellation:**
   - Debounce/coalesce network fetches by ~40–60 ms (or 1 fetch in-flight + 1 queued latest viewport) keyed by `(res, alignedStart, alignedEnd, filter)`.
   - Maintain an active `AbortController` per endpoint (`bucketsController`, `flowsController`). Whenever a new viewport fetch supersedes an uncompleted one, call `controller.abort()` so Rust's `axum` handler stops serializing discarded windows and out-of-order responses never overwrite newer zoom state.

---

## F. Client-Side Range Cache & Live-Edge Invalidation

`about.md` Section 16 states *"Cache fetched ranges client-side"*, but gives no invalidation model—which breaks as soon as live capture runs.

### 1. Three-Zone Temporal Partitioning

Align all HTTP bucket fetches to fixed, resolution-dependent **chunk boundaries** (e.g., `chunkWidth = 1024 * res_us`: 1.024 s chunks at 1 ms, 102.4 s chunks at 100 ms, ~2.84 h chunks at 10 s), and split time into three zones relative to `serverSealedTs` (sent in header/WebSocket heartbeats):

| Zone | Condition | Mutability | Storage & Invalidation |
|---|---|---|---|
| **1. Immutable History** | `chunkEnd <= serverSealedTs` (or `pcap` replay mode) | **Immutable** | Store in client **LRU Cache** (capacity e.g. `128` chunks ≈ `< 15 MB` RAM). Zero TTL, zero re-fetch unless `filter` changes. |
| **2. Mutable Tail** | `chunkStart <= serverSealedTs < chunkEnd` (active edge chunk still filling) | **Mutable** | Never mark immutable. Either give a short **stale-while-revalidate** TTL (e.g., 500 ms) OR attach `server_seq` / `ETag` and re-fetch only missing delta `[lastFetchedTs, now]`. |
| **3. Live Edge Stream** | `t > lastHttpFetchTs` when `WS /ws/live` connected | **Streaming** | Maintain a **fixed-capacity circular TypedArray ring buffer** (e.g., last 3,600 1 s buckets + last 2,000 100 ms/1 ms buckets) appended in place as binary WebSocket frames arrive. |

### 2. Cache Key & Filter Invalidation
- Cache key: `${resolutionUs}:${chunkIndex}:${normalizedFilterHash}`.
- Changing the filter string (`ip=... port=... flags=...`) does **not** purge the unfiltered LRU cache—keep unfiltered baseline cached separately so clearing a filter restores the main view instantaneously without re-querying!

---

## G. Virtualized Flow & Packet Inspection + Zero-Lag Hit-Testing

### 1. DOM Windowing vs Canvas for Tabular Data

| Criterion | Virtualized DOM Table (`<div>`/CSS Grid windowing) | Pure Canvas Table |
|---|---|---|
| **Text Selection & Copy** | Native copy-paste of IPs, ports, timestamps, flow 5-tuples | Requires re-implementing selection, clipboard, cursor |
| **Accessibility & `Ctrl+F`** | ARIA `role="grid"`, keyboard `↑`/`↓` row navigation, screen-reader readable | Opaque bitmap unless backed by hidden DOM |
| **Render Cost** | Only ~25–40 visible rows exist in DOM (`transform: translateY(rowIdx * rowHeight)`) | Slightly lower DOM count, high maintenance |

**Verdict:** Use **fixed-row-height DOM windowing** (`rowHeight = 28px`, overscan `5` rows), **never Canvas**.

### 2. Browser `scrollHeight` Limits & D2 Scope Alignment

- **Hard browser pixel limits:** Chromium caps element `scrollHeight` at **~33,554,428 px**; Firefox caps scrollable overflow at **~17,895,697 px**.
- At `28 px` per row:
  - `100,000` rows = `2,800,000 px` (fits, but fetching/sorting 100k packet rows over HTTP takes hundreds of milliseconds and violates D2's focus).
  - `1,000,000` rows = `28,000,000 px` (breaks Firefox scrollbars!).
- **D2-Aligned Architecture:**
  1. **Primary Inspection Table = Top Flows & Offenders (`<= 500` rows):** Aggregated by `(src_ip, dst_ip, dst_port, proto)` for the selected window: packets, bytes, SYN, SYN-ACK, completion %, RSTs, retransmits, p95 RTT. Clicking a flow opens the **Single-Flow Sequence Drilldown**.
  2. **Single-Flow / Zoomed Packet Drawer (hard-capped at `limit = 5,000` packets per window):** Shows relative timestamp (`+ms`), direction arrow (`→` / `←`), TCP flags (`SYN`, `SYN-ACK`, `ACK`, `PSH`, `RST`, `RET`), `seq`/`ack` delta, `payload_len`, plus a **`Export Window .pcap`** button (calls `GET /api/export.pcap?from=...&to=...&filter=...`) for deep inspection in Wireshark. If total matching packets exceed 5,000, display *"Showing first 5,000 of N packets — zoom in, filter by flow, or export `.pcap`."*

### 3. Zero-Lag Hover & Crosshair Hit-Testing

- Because buckets are monotonically sorted by time, map `mouseX` to timestamp $t_{\text{hover}} = t_{\text{start}} + \frac{x}{P_{\text{px}}} \cdot D$.
- For uniform grids: **O(1)** direct index `Math.floor((t_hover - t0_us) / res_us)`.
- For non-uniform / sparse arrays: **O(log N)** binary search (`<= 12` integer comparisons for $N \le 4096$, executing in `< 1 µs`).
- Track `lastHoveredIndex`: only update the DOM tooltip text/position (via `transform: translate3d(x, y, 0)`) when `hoveredIndex !== lastHoveredIndex` to prevent style recalculation on every sub-pixel pointer jitter.

---

## H. Visual Design, Accessibility & 30-Second Demo Readability

### 1. Dark Theme Hierarchy & CVD-Safe Palette (Okabe-Ito Adapted, WCAG 2.2 AA)

Standard red (`#EF4444`) vs green (`#22C55E`) fails for deuteranopia/protanopia (~8% of male viewers). Pure Okabe-Ito Blue (`#0072B2`) fails contrast on dark backgrounds. Use these dark-mode-calibrated, colorblind-safe tokens:

| Semantic Role | Hex Token | Contrast vs `#0F172A` | Visual Encoding (Dual-Encoded, Never Color-Only) |
|---|---|---|---|
| **Canvas Background** | `#0B0F17` | — | Deep neutral obsidian; subtle `#1E293B` 1 px gridlines |
| **Card / Inspector Surface** | `#111827` / `#1E293B` | — | 1 px `#334155` hairline borders; primary text `#F8FAFC` (>15:1) |
| **Normal Traffic (`pps`)** | `#38BDF8` (Sky Blue) + `#38BDF826` fill | **~9.2:1** | Smooth, calm area curve; unobtrusive baseline |
| **Healthy / Completed** | `#2DD4BF` (Okabe-Ito Bluish-Green) | **~10.6:1** | Paired with `✓` / `0 drops` label |
| **Retransmission Spike** | `#FB923C` (Okabe-Ito Vermilion/Amber) | **~8.3:1** | Dashed/stepped overlay + `△ RET` marker flag |
| **SYN Flood / RST Storm** | `#F43F5E` + `#FACC15` (Yellow border/badge) | **~5.4:1** / **~12.8:1** | Vertical translucent band + `⚠ SYN FLOOD` pill + hatched bar pattern (bright yellow `#FACC15` makes critical alerts pop cleanly even under full red-green CVD) |
| **Peak 1 ms Envelope** | `#E879F9` (Okabe-Ito Reddish-Purple) | **~7.9:1** | Thin 1 px vertical/top whisker on zoomed-out charts |

- **Typography:** `Inter` / system sans for labels, `JetBrains Mono` / `ui-monospace` with **`font-variant-numeric: tabular-nums`** on all live KPI numbers (`pps`, `drops`, `RTT`, timestamps) so digits never jitter horizontally in the demo GIF!

### 2. Choreography for `about.md` Section 22's 30-Second Demo GIF

Design the layout so every beat of the 30-second script reads at 720p/1080p GIF compression without zooming the browser:
- **0–5 s (Calm Baseline):** Top health bar shows `LIVE • 1,420 pps • Ring Drops: 0 • Kernel Drops: 0` in calm Sky Blue / Teal. Timeline shows a flat low-amplitude Sky Blue wave occupying the bottom 25% of the Y-axis.
- **5–15 s (Incident Erupts):** `gen_syn_flood.py` hits. A dramatic vertical **Amber/Yellow-bordered Incident Band** + `⚠ SYN FLOOD` badge appears immediately; `pps` spikes 10× and `SYN` count diverges sharply from `SYN-ACK`. (Use a **split or log-clamped / dual-lane Y-axis**: Lane 1 = Total `pps` + `1 ms Peak`, Lane 2 = Anomaly Rate `SYN` / `Retransmits` / `RST`, so a small-volume retransmission burst doesn't get visually crushed by background bulk traffic!)
- **15–25 s (Time Rewind & LOD Zoom):** User drags scrubber back and wheel-scrolls over the marker; a crisp pill indicator flips `1 s → 100 ms → 10 ms → 1 ms`, resolving the macro spike into individual millisecond bursts without frame flicker.
- **25–30 s (Flow Inspector & Drilldown):** Clicking the incident marker or dragging a range selects the window; the right/bottom Flow Inspector immediately highlights the #1 offender (`10.0.0.42 → 10.0.0.1:8080`, `14,820 SYN / 0 SYN-ACK (0.0% completion)`), and clicking that row opens the single-flow packet sequence + `Export .pcap`.

### 3. Mobile / Narrow-Viewport Fallbacks (`< 768 px`)

- Switch grid from side-by-side (`Timeline 65% | Inspector 35%`) to vertical stack (`Health Bar` → `Timeline` → `Tabbed Inspector [Incidents | Top Flows | Flow Packets]`).
- Replace hover-only crosshair inspection with **tap-to-pin** cursor + sticky summary strip above the canvas (fingers occlude tooltips).
- Provide explicit `+` / `-` zoom buttons and `Prev/Next Incident` jump buttons alongside touch pan (`touch-action: pan-y` on canvas, horizontal drag handled via Pointer Events).

---

## I. Phased Implementation Plan: Week 1–2 Walking Skeleton vs Week 3 Polish

Aligning `about.md` Section 19 + Section 29 Rule 3 (*"Ship vertical slices"*) + D2 scope tightening:

### Phase 1: Walking Skeleton (Deliverable by End of Week 2 / Day 14–16)
Build the minimum viable loop against a replayed `.pcap` file—**no WebSocket, no heatmap, no 100k table**:
1. **`web/src/decode.ts`:** Decode `NCBK` v1 aligned binary bucket frame into columnar `Uint32Array`/`Float32Array` + `t0_us` (`Number` from `BigUint64`).
2. **`web/src/api.ts`:** Typed fetch wrappers for `/api/range`, `/api/buckets`, `/api/incidents`, `/api/flows` using `AbortController` (no caching yet—just clean abort-on-pan).
3. **`web/src/timeline.ts`:** Single `Canvas2D` multi-lane timeline (`pps + 1ms peak` lane, `SYN / RST / Retransmit` lane, incident vertical markers), `dpr` crisp scaling, cursor-anchored wheel zoom, drag-pan, `Shift+drag` range selection, binary-search crosshair + tooltip, LOD resolution auto-switcher (`10s` down to `1ms`).
4. **`web/src/inspector.ts`:** Clickable Incident list + Top Offending Flows panel + Single-Flow packet drilldown (capped at 5,000 rows via fixed-height DOM windowing) + `Export .pcap` button.

### Phase 2: Polish & Live Flight Recorder (Week 3)
1. **3-Zone Client Cache (`web/src/cache.ts`):** Resolution+chunk aligned LRU cache for immutable history + mutable tail refresh + live ring buffer.
2. **Live Streaming (`WS /ws/live`) + Health Bar:** Live tail toggle (`Follow Live`), `tabular-nums` counters for `pps`, `bps`, `ring_drops`, `kernel_drops`, `parse_errors`.
3. **Filter Bar + Keyboard Shortcuts:** Instant `ip=... port=... flags=...` filter bar, `WASD`/arrow pan-zoom (Perfetto-inspired) or `[` / `]` jump-to-incident shortcuts, responsive `<768px` layout, and CVD-safe Okabe-Ito tokens verified for the 30-second GIF.

---

## J. Post-v1 WebGPU Roadmap (`mosaic` Compute Shader Integration)

Once `v0.1.0` ships with Canvas2D, the builder's `mosaic` WebGPU compute shader background maps cleanly to **Stretch #1: Interactive 2D Waterfall / Port & RTT Heatmap** without repeating v1's text-rendering pitfalls:

1. **Data & Compute Pass (`WGSL`):**
   - Upload raw or zoomed bucketed packet records (`dt_us`, `dst_port` or `rtt_us`, `flags`) into a GPU `GPUBuffer` (`STORAGE | COPY_DST`).
   - Run a `@compute @workgroup_size(64)` kernel that bins events into a 2D `grid[timeBin * numYBins + yBin]` using `atomicAdd(&grid[idx], 1u)` (or separate `syn`/`retx` channels) whenever zoom/range changes—only recomputing on dirty viewport/filter changes, not every idle frame.
2. **Render Pass + Hybrid Canvas2D Overlay:**
   - Fragment shader renders a fullscreen quad sampling the `storage` grid with `log2(1 + count) / log2(1 + maxCount)` normalization through a 1D perceptual colormap LUT (e.g., Inferno/Cividis-inspired CVD-safe ramp).
   - **Do NOT write MSDF text shaders.** Layer a transparent `Canvas2D` overlay (`pointer-events: none` or shared event target) directly on top of the `<canvas>` WebGPU surface for port/RTT Y-axis labels, time ticks, and crosshair tooltips—keeping the exact coordinate math from `timeline.ts`.
3. **Resilience & Fallback:**
   - Guard with `if (navigator.gpu && (await navigator.gpu.requestAdapter()))` and handle `device.lost` (mirroring Perfetto v59).
   - On Firefox/Zen Linux or missing WebGPU adapters, seamlessly fall back to a Canvas2D `ImageData` / `fillRect` render of server-aggregated 2D coarse buckets.

---

## K. Direct Challenges & Proposed Amendments to `about.md`

| `about.md` Target | Current Claim / Scope | Challenge & Evidence | Recommended Amendment |
|---|---|---|---|
| **Section 16 ("Start simple: Canvas2D")** (Line 609) | Calls Firefox & Safari WebGPU "patchy" without nuance | In 2026, WebGPU is ~90% globally (Safari 26 + Firefox 141 Win / 145–147 macOS ship by default), **but Linux Firefox/Zen remains gated**. More importantly, even with 100% WebGPU support, `<4,000` points per viewport at 120 Hz renders in `<1.5 ms` in Canvas2D without MSDF text pain. | Keep Canvas2D for v1, updated with the real rationale: *browser-universal + native crisp text + zero shader complexity when server buckets keep point count `<4,000` per viewport.* |
| **Section 16 Views & Section 19 Day 19** (Lines 615–617, 763) | Requires both a **Waterfall/heatmap** and a **100k-row Packet Table** in v1 | Neither appears in Section 22's 30-second GIF script, and 100k-row table plumbing adds Day 19 drag while D2 shows investigators want **Flow Inspector + Single-Flow Drilldown + `.pcap` Export**. | Move 2D Heatmap out of v1 into Stretch #1; promote **Window `.pcap` Export** from Stretch #9 into v1; cap UI packet drilldown to **5,000 rows per flow/window** via DOM windowing. |
| **Section 16 ("Cache fetched ranges client-side")** (Line 625) | Suggests generic range caching without invalidation rules | Caching arbitrary `[from, to]` intervals breaks at the **live edge**: active tail buckets continue mutating and WebSocket pushes conflict with HTTP caches. | Adopt the **3-zone chunk cache** (Immutable closed chunks, short-TTL/seq-checked tail, `WS /ws/live` circular buffer) keyed by `(res, chunkIdx, filterHash)`. |
| **Section 15 ("Binary format over the wire")** (Line 601) | Suggests wrapping buffer in `Float32Array` or `Uint32Array` | `Float32` (24-bit mantissa) corrupts microsecond timestamps beyond 16.7 s; `Uint32` µs overflows at 71.5 min; unaligned offsets throw `RangeError`. | Encode uniform `t0_us` (`u64` via `DataView.getBigUint64` → `Number`) + `res_us` in a 32-byte header and omit redundant `ts[]` column (or use `Float64Array` on 8-byte aligned offset for sparse data). |

---

## 5.1 Verification & Acceptance Criteria (Verify)

1. **Frame Budget (120 Hz Target):** Under synthetic continuous pan/zoom across 4,000 visible buckets (3 series + peak envelope + incident markers) in Chrome DevTools Performance trace, `timeline.ts` JS + Canvas2D paint time must stay **`<= 4.0 ms`** per frame (well inside the `8.33 ms` 120 Hz budget) with zero GC pauses `> 2 ms`.
2. **TypedArray & Timestamp Precision Test:** Vitest unit suite verifies `decode.ts` handles odd bucket counts (`N = 1, 17, 4095`), preserves exact microsecond timestamps near `2026` epoch (`~1.79e15`), and never throws `RangeError` on unaligned boundaries.
3. **LOD & Spike Preservation Test:** Inject a single `1 ms` burst of 5,000 packets inside 10 minutes of 100 pps baseline; assert that zooming out to `10 s` resolution retains the `peak_1ms_pps` visual spike (verified against M4/Min-Max semantics).
4. **Live-Edge Cache Correctness Test:** While streaming simulated `WS /ws/live` frames, scrub back 30 seconds and return to live edge; assert immutable historical chunks hit cache (`0` redundant HTTP requests) while the active tail updates continuously without flatlines or gaps.
5. **Accessibility & Contrast Audit:** Verify all dark-theme UI text passes **WCAG 2.2 AA (`>= 4.5:1`)** and chart/incident strokes pass **`>= 3.0:1`**, check screenshots under simulated Deuteranopia & Protanopia filters, and verify keyboard navigation + `<768 px` mobile layout.
6. **30-Second GIF Rehearsal:** Record on Windows 11 Chrome/Zen at 1080p; verify every stage of Section 22's script is unmistakable without zooming the browser.

---

## 5.2 Red-Team Analysis (Failure Modes & Mitigations)

| Failure Mode | Trigger / Root Cause | Impact | Mitigation |
|---|---|---|---|
| **`RangeError` on `new Float64Array(buf, offset)`** | Variable-length string or odd-count `u32` column precedes an 8-byte column | Hard crash decoding binary frames | Pad header to 32 bytes; place 8-byte fields in header or before 4-byte columns; explicitly round offsets to `8`-byte boundaries (`(off + 7) & ~7`) in both Rust and TS |
| **Frozen or Torn Live Edge** | Client caches `[t_now - 60s, t_now]` as immutable before the current 1 s/10 s bucket seals | Missing live spikes or duplicate/overlapping bars at `now` | Never cache chunks with `chunkEnd > serverSealedTs`; stitch WebSocket ring buffer strictly at `> lastHttpBucketEnd` |
| **Zoom-Boundary Request Thrashing** | User's trackpad wobbles right across the `1 s` ↔ `100 ms` threshold | Alternating `AbortController` storms and shifting bar widths | Add hysteresis (`<= 1.8` px/bucket to go finer, `> 2.8` to go coarser) + optimistic render from existing cache |
| **DPR Scaling Blur / Window Resize Jitter** | Moving window between a 100% external monitor and 150% laptop screen (`devicePixelRatio` changes) | Blurry Canvas2D lines or wrong mouse hit-test coordinates | Listen to `ResizeObserver` + `matchMedia('(resolution: ...dppx)')`; recalculate `canvas.width = Math.round(cssW * dpr)` and `ctx.setTransform(dpr, 0, 0, dpr, 0, 0)` |
| **Firefox `scrollHeight` Truncation** | Displaying raw 1M-packet capture in a DOM virtualizer (`28M px > 17.89M px`) | Bottom rows unreachable in Zen/Firefox | Hard-cap drilldown to `5,000` packets per flow/window with `.pcap` export (per D2) |
| **Out-of-Order Async Response Overwrite** | Slow `10 ms` query resolves after user already zoomed out to `10 s` | Chart flashes wrong timeframe | Pass `AbortSignal` to `fetch()` AND verify monotonic `requestGenerationId === activeGenerationId` before committing state |

---

## 5.3 Architecture Decision Records (ADRs)

### ADR-D16-01: Canvas2D Immediate-Mode Timeline in v1; WebGPU Deferred to Post-v1 Heatmap
- **Status:** Accepted
- **Context:** Builder knows WebGPU compute shaders (`mosaic`), and WebGPU reached ~90% browser support in 2026, yet Linux Firefox/Zen remains gated and WebGL/WebGPU lack native text rendering. Meanwhile, server-side buckets keep viewport data `< 4,000` points.
- **Decision:** Build the v1 timeline in vanilla TypeScript + **Canvas2D** (`Path2D` batching, `dpr` scaling, `rAF` loop). Defer WebGPU (`WGSL` compute binning + quad heatmap + Canvas2D axis overlay) to post-v1 Stretch #1.
- **Consequences:** Eliminates MSDF font/shader rabbit holes and ships cross-browser in Week 2–3; requires clean separation between `timeline.ts` viewport state and `renderer` so a WebGPU heatmap layer can mount cleanly later.
- **Reversibility:** High (coordinate state and `api.ts`/`cache.ts` remain renderer-agnostic).

### ADR-D16-02: Aligned Binary `NCBK` Frames with `t0_us` (`u64`) + Implicit Bucket Offsets
- **Status:** Accepted
- **Context:** `about.md` Section 15 suggests `Float32Array` / `Uint32Array` wire arrays, which silently truncate microsecond timestamps or fail alignment checks.
- **Decision:** Use a 32-byte `DataView`-parsed header containing `t0_us` (`u64` converted to JS `number`, exact to year 2255) and `res_us`, followed by 4-byte-aligned `Uint32Array` / `Float32Array` metric columns without duplicating timestamps on uniform grids.
- **Consequences:** Cuts payload size ~18–20%, eliminates `RangeError`, and keeps zero-copy `TypedArray` access.
- **Reversibility:** Medium (requires keeping Rust `nc-server` encoder and TS `decode.ts` versioned via `version` field).

### ADR-D16-03: Two-Stage Spike Preservation (Server `peak_1ms_pps` + Client Pixel Min-Max/M4)
- **Status:** Accepted (aligned with D13)
- **Context:** Averaging or LTTB hides single-millisecond network bursts when zoomed out to 10 s buckets.
- **Decision:** Carry `peak_1ms_pps` in every coarse bucket from Rust, render it as a translucent peak envelope above average `pps`, and use pixel-column Min-Max/M4 reduction on the client when `1 < buckets/px <= 2.8`.
- **Consequences:** Slight storage/wire overhead (+4 bytes/bucket) in exchange for guaranteed visual burst fidelity across all zoom levels.
- **Reversibility:** High.

### ADR-D16-04: Three-Zone Client Cache for Live-Edge Safety
- **Status:** Accepted
- **Context:** Naive range caching breaks live tailing over `WS /ws/live`.
- **Decision:** Partition into (1) immutable LRU-cached chunks (`chunkEnd <= serverSealedTs`) keyed by `(res, chunkIdx, filterHash)`, (2) short-lived mutable tail validation, and (3) a fixed-size circular TypedArray buffer fed by `WS /ws/live`.
- **Consequences:** Instantaneous backward scrubbing with zero stale live-edge renders.
- **Reversibility:** High (isolated in `cache.ts`).

### ADR-D16-05: D2-Aligned v1 Inspection (Flow Inspector + Single-Flow Drilldown + `.pcap` Export)
- **Status:** Accepted (amends `about.md` Sections 16 & 19)
- **Context:** Building a 2D heatmap and 100k-row packet grid adds scope without serving the core incident workflow or the 30-second demo GIF.
- **Decision:** Replace the v1 100k-row table and heatmap with (a) Top Offenders / Flows table, (b) DOM-windowed Single-Flow sequence drilldown capped at 5,000 packets, and (c) `Export Window .pcap` button.
- **Consequences:** Directly serves the incident debugging narrative, avoids browser `scrollHeight` ceilings, and saves ~2–3 days in Week 3.
- **Reversibility:** High.

### ADR-D16-06: Dark-Mode Okabe-Ito CVD-Safe Palette with Dual-Encoded Lanes
- **Status:** Accepted
- **Context:** Standard red/green indicators fail deuteranopia/protanopia; high-volume normal traffic can visually drown out low-volume retransmission spikes.
- **Decision:** Use Sky Blue / Teal for healthy traffic, Amber-Orange / Yellow-accented Red for alerts, Purple for 1 ms peak whiskers, split `pps` vs `anomaly` lanes, and pair all color states with icons/text badges and `tabular-nums` typography.
- **Consequences:** Passes WCAG 2.2 AA contrast and remains legible after lossy GIF compression.
- **Reversibility:** High (CSS tokens + canvas theme constants).
