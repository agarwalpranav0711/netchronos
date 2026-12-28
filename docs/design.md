# NetChronos Design System: Flight Recorder Printout (`v0.1.0`)

## 1. Concept & Reference Metaphor

NetChronos renders packet captures as an **engineering strip-chart / flight-data-recorder printout** on calibrated chart paper — never a dark neon dashboard. Paper provides optical contrast without glare; ink traces vary weight subtly with magnitude; events stamp onto the chart with geometric tags and feed a ruled monospace **Event Log**. Light chart paper is the default (`?theme=night` or `T` activates an optional dark cockpit mode).

---

## 2. Five-Color Ink & Paper Palette (WCAG 2.2 AA Verified)

All foreground tokens exceed **4.5:1** text contrast and **3.0:1** graphical stroke contrast against both Paper (`#FAF7F0`) and Desk (`#F2EDE2`).

| Role | Default Paper Hex | Contrast (`#FAF7F0` / `#F2EDE2`) | Optional Night Cockpit | Chart Dual-Encoding |
|---|---|---|---|---|
| **Paper / Desk / Grid** | `#FAF7F0` / `#F2EDE2` / `#CFC5B2` | — | `#141517` / `#0E0F11` / `#2B2E35` | Major/minor ruled chart lines; 0–2px square corners |
| **1. Ink Blue-Black** | `#162A45` *(+10% wash)* | **13.52:1 / 12.39:1** | `#ECE7DB` (`14.81:1`) | Primary traffic envelope (`pps`), stroke weight `1.3–2.3 px` |
| **2. Vermilion** | `#B82914` | **5.83:1 / 5.34:1** | `#F2725C` (`6.38:1`) | `SYN` (solid step + `▲ SYN`) & `RST` (dashed stroke + `◆ RST`) |
| **3. Ochre** | `#8F5300` | **5.76:1 / 5.28:1** | `#E5A93B` (`8.76:1`) | Retransmissions (`RETX`, dotted/heavy stroke + `■ RETX`) |
| **4. Slate-Teal** | `#0E5A54` | **7.52:1 / 6.89:1** | `#63B3B8` (`7.54:1`) | `1 ms` burst whisker (`● BURST`) & `done` state (`✓`) |
| **5. Graphite** | `#4B4E54` | **7.80:1 / 7.15:1** | `#A3A6AD` (`7.50:1`) | Axis scales, timestamps, crosshairs, `✕ DROP` |

---

## 3. Typography & 8 px Spacing Grid

- **Zero external webfonts:** Strict offline safety (`0` CDN fetches). Two system stacks only:
  1. **Monospace (telemetry, timecodes, paper speed, event log, tables):** `ui-monospace, "SF Mono", Menlo, Consolas, monospace` with `font-variant-numeric: tabular-nums`.
  2. **Sans (chrome headings & buttons):** `-apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif`.
- **Type Scale:**
  - `22px` (normal) / `30px` (present mode) bold monospace: mechanical **TIMECODE** (`T+00:20.013`)
  - `14px` semibold sans: brand (`NetChronos`) + section titles
  - `12px` mono/sans: KPI health strip, chart axis labels, table cells, controls
  - `11px` uppercase mono: **PAPER SPEED** badge (`1 s/div` .. `1 ms/div`), stamp tags, row headers
- **8 px Base Spacing Grid:** Outer padding `16px` (`8px` gaps in compact panes), panel header padding `8px 12px`, `1px` crisp structural borders (`#B8AD98` / `#2A2E37` active), `border-radius: 2px` max, zero `box-shadow`, zero gradients, zero blur.

---

## 4. Layout & Signature Components

- **Top Instrument Header:** Brand + one-line description (*"A flight recorder for network traffic."*), mode badge (`SYNTHETIC DEMO TRAFFIC` / `REPLAY` / `LIVE (experimental)`), optional `ANONYMIZED` stamp, live **TIMECODE** box (`fixed width`, jitter-free), condensed ingest metrics (`parsed`, `malformed`, `flows`), and actions (`Rewind (R)`, `Inspect`, `Export .pcap`, `Reset`, `Theme`, `?`).
- **Desktop Workspace (~70% / 30% split above; stacked at `<= 960px`):**
  - **Left (~70%):** Ruled **Chart Paper Canvas** displaying **PAPER SPEED** (`1 s/div`, `100 ms/div`, `10 ms/div`, `1 ms/div`) with dynamic grid density, dual traces (`pps` + `1 ms` burst whisker above; `SYN`/`RST`/`RETX` below), and vertical hairline **Event Stamps** (`▲ SYN T+00:22.000`).
  - **Right (~30%):** Monospace **Event Log** printout (`01 | T+00:10.000 | ● BURST | INFO`) + ruled **Incident Explanation** pane with clickable offender chips.
  - **Bottom Drawer (on brush/click/inspect):** **Top Flows** (`<= 200` rows) + **Virtualized Flow Drilldown** (`28px` fixed rows, `RETX`/`OOO`/`DUP` ink stamps) + `.pcap` export.
- **Present Mode (`?present=1` or `P`):** Hides secondary chrome/hints, enlarges timecode/stamps for video readability, and reveals a high-contrast **bottom caption strip** + optional end-card overlay.

---

## 5. Interactions & Accessibility

- **Mouse / Pointer:** Scroll-wheel cursor-anchored zoom (`10 s/div` -> `1 ms/div`), drag-pan, `Shift+Drag` range brush, click event stamp/row to zoom & inspect.
- **Keyboard:** `ArrowLeft`/`ArrowRight` pan (`15%` span), `+`/`-` zoom, `[`/`]` prev/next incident, `R` smooth tape-rewind (`<= 1.1 s`, jumps cleanly when `prefers-reduced-motion: reduce`), `P` present mode, `T` paper/night theme, `Esc` clear selection/help, `?` keyboard shortcut overlay. Focus outlines (`2px solid #162A45`) stay visible on `:focus-visible`.

---

## 6. Explicitly Not Done (and Why)

- **No glassmorphism, gradients, glow, drop-shadows, or WebFonts:** Keeps bundle small, contrast sharp on screenshots/video compression, and enforces strict zero-network offline execution.
- **No 2D WebGPU heatmap or global 100k packet table:** Deferred to `PARKING_LOT.md` (`v0.2+`); `v0.1.0` keeps Canvas2D fast (`<= 4 ms` frame budget) and focused on time rewind + single-flow triage.
- **No new backend API endpoints during P0:** Engine freeze stays intact; UI works exclusively with existing `/status`, `/range`, `/buckets`, `/incidents`, `/flows`, `/packets`, and `/export.pcap`.

