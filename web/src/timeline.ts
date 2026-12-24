import { tsUsToSafeNumber, type DecodedBuckets } from "./decode.ts";

const PAD_LEFT = 58;
const PAD_RIGHT = 18;
const PAD_TOP = 16;
const PAD_BOTTOM = 28;
const LANE_GAP = 16;
const MIN_VIEW_US = 2_000_000;

const COLOR_BG = "#0b0f17";
const COLOR_GRID = "#1e293b";
const COLOR_TEXT = "#94a3b8";
const COLOR_SKY = "#38bdf8";
const COLOR_SKY_FILL = "rgba(56, 189, 248, 0.20)";
const COLOR_PURPLE = "#e879f9";
const COLOR_AMBER = "#fb923c";
const COLOR_ROSE = "#f43f5e";
const COLOR_CROSSHAIR = "#64748b";

export interface ViewportChangeHandler {
  (fromUs: number, toUs: number, pxWidth: number): void;
}

export class TimelineChart {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private readonly onViewportChange: ViewportChangeHandler;

  private cssW = 800;
  private cssH = 400;
  private dpr = 1;

  private captureMinUs = 0;
  private captureMaxUs = 60_000_000;
  private viewStartUs = 0;
  private viewEndUs = 60_000_000;

  private data: DecodedBuckets | null = null;
  private dataBaseUs = 0;
  private dataResUs = 1_000_000;
  private cachedMaxRate = 1;
  private cachedMaxAnom = 1;

  // Preallocated scratch buffers (zero allocation inside rAF drawFrame)
  private xs = new Float64Array(8192);
  private ysPkt = new Float64Array(8192);
  private ysPeak = new Float64Array(8192);

  private rafPending = false;
  private dragging = false;
  private dragStartX = 0;
  private dragStartT0 = 0;
  private dragStartT1 = 0;
  private hoverX: number | null = null;
  private hoverY: number | null = null;
  private lastHoveredIdx = -1;

  constructor(
    canvas: HTMLCanvasElement,
    tooltip: HTMLElement,
    onViewportChange: ViewportChangeHandler,
  ) {
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("2D canvas context unavailable");
    }
    this.canvas = canvas;
    this.ctx = ctx;
    this.tooltip = tooltip;
    this.onViewportChange = onViewportChange;

    this.resizeToElement();
    const ro = new ResizeObserver(() => {
      this.resizeToElement();
      this.scheduleDraw();
    });
    ro.observe(canvas);

    canvas.addEventListener("wheel", this.handleWheel, { passive: false });
    canvas.addEventListener("pointerdown", this.handlePointerDown);
    canvas.addEventListener("pointermove", this.handlePointerMove);
    canvas.addEventListener("pointerup", this.handlePointerUp);
    canvas.addEventListener("pointercancel", this.handlePointerUp);
    canvas.addEventListener("pointerleave", this.handlePointerLeave);
  }

  private resizeToElement(): void {
    const rect = this.canvas.getBoundingClientRect();
    this.dpr = Math.max(1, window.devicePixelRatio || 1);
    this.cssW = Math.max(200, rect.width || 800);
    this.cssH = Math.max(220, rect.height || 400);
    this.canvas.width = Math.round(this.cssW * this.dpr);
    this.canvas.height = Math.round(this.cssH * this.dpr);
  }

  setCaptureBounds(minUs: number, maxUs: number): void {
    const paddedMax = Math.max(minUs + 1_000_000, maxUs + 1_000_000);
    this.captureMinUs = minUs;
    this.captureMaxUs = paddedMax;
    this.viewStartUs = minUs;
    this.viewEndUs = paddedMax;
    this.scheduleDraw();
  }

  resetZoom(): void {
    this.viewStartUs = this.captureMinUs;
    this.viewEndUs = this.captureMaxUs;
    this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
    this.scheduleDraw();
  }

  setData(buckets: DecodedBuckets): void {
    this.data = buckets;
    this.dataBaseUs = tsUsToSafeNumber(buckets.baseTsUs);
    this.dataResUs = Math.max(1, tsUsToSafeNumber(buckets.resUs));

    if (buckets.count > this.xs.length) {
      const cap = Math.max(buckets.count, this.xs.length * 2);
      this.xs = new Float64Array(cap);
      this.ysPkt = new Float64Array(cap);
      this.ysPeak = new Float64Array(cap);
    }

    let maxRate = 1;
    let maxAnom = 1;
    for (let i = 0; i < buckets.count; i++) {
      const p = buckets.packets[i] ?? 0;
      const pk = buckets.peak1msPps[i] ?? 0;
      const syn = buckets.synCount[i] ?? 0;
      const rst = buckets.rstCount[i] ?? 0;
      if (p > maxRate) maxRate = p;
      if (pk > maxRate) maxRate = pk;
      if (syn > maxAnom) maxAnom = syn;
      if (rst > maxAnom) maxAnom = rst;
    }
    this.cachedMaxRate = maxRate;
    this.cachedMaxAnom = maxAnom;
    this.lastHoveredIdx = -1;
    this.scheduleDraw();
  }

  plotWidth(): number {
    return Math.max(1, this.cssW - PAD_LEFT - PAD_RIGHT);
  }

  scheduleDraw(): void {
    if (this.rafPending) return;
    this.rafPending = true;
    requestAnimationFrame(() => {
      this.rafPending = false;
      this.drawFrame();
    });
  }

  /** Renders the scene synchronously for a single frame (also callable from perf microbenchmarks). */
  drawFrame(): void {
    const ctx = this.ctx;
    const w = this.cssW;
    const h = this.cssH;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

    ctx.fillStyle = COLOR_BG;
    ctx.fillRect(0, 0, w, h);

    const plotW = Math.max(1, w - PAD_LEFT - PAD_RIGHT);
    const totalInnerH = Math.max(80, h - PAD_TOP - PAD_BOTTOM);
    const lane1H = Math.round((totalInnerH - LANE_GAP) * 0.62);
    const lane2Top = PAD_TOP + lane1H + LANE_GAP;
    const lane2H = Math.max(36, totalInnerH - lane1H - LANE_GAP);

    const spanUs = Math.max(1, this.viewEndUs - this.viewStartUs);

    // Subtle horizontal gridlines
    ctx.strokeStyle = COLOR_GRID;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let k = 0; k <= 3; k++) {
      const y1 = PAD_TOP + (lane1H * k) / 3;
      ctx.moveTo(PAD_LEFT, Math.round(y1) + 0.5);
      ctx.lineTo(PAD_LEFT + plotW, Math.round(y1) + 0.5);
    }
    for (let k = 0; k <= 2; k++) {
      const y2 = lane2Top + (lane2H * k) / 2;
      ctx.moveTo(PAD_LEFT, Math.round(y2) + 0.5);
      ctx.lineTo(PAD_LEFT + plotW, Math.round(y2) + 0.5);
    }
    ctx.stroke();

    // Vertical time ticks (6 divisions)
    ctx.fillStyle = COLOR_TEXT;
    ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    for (let t = 0; t <= 6; t++) {
      const frac = t / 6;
      const x = PAD_LEFT + frac * plotW;
      const ts = this.viewStartUs + frac * spanUs;
      const relSec = (ts - this.captureMinUs) / 1_000_000;
      ctx.strokeStyle = COLOR_GRID;
      ctx.beginPath();
      ctx.moveTo(Math.round(x) + 0.5, PAD_TOP);
      ctx.lineTo(Math.round(x) + 0.5, PAD_TOP + totalInnerH);
      ctx.stroke();
      ctx.fillText(`+${relSec.toFixed(1)}s`, x, PAD_TOP + totalInnerH + 6);
    }

    // Y-axis labels (Lane 1 uses sqrt scale so calm ~1.2k pps & 500k peak both stay visible)
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const sqrtMaxRate = Math.sqrt(this.cachedMaxRate);
    ctx.fillText(formatCompact(this.cachedMaxRate), PAD_LEFT - 6, PAD_TOP + 6);
    ctx.fillText(formatCompact(Math.round(this.cachedMaxRate / 4)), PAD_LEFT - 6, PAD_TOP + lane1H * 0.5);
    ctx.fillText("pps (√)", PAD_LEFT - 6, PAD_TOP + lane1H - 4);

    ctx.fillText(formatCompact(this.cachedMaxAnom), PAD_LEFT - 6, lane2Top + 6);
    ctx.fillText("SYN/RST", PAD_LEFT - 6, lane2Top + lane2H - 4);

    const data = this.data;
    if (!data || data.count === 0) {
      ctx.fillStyle = COLOR_TEXT;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No buckets in range", PAD_LEFT + plotW * 0.5, PAD_TOP + lane1H * 0.5);
      return;
    }

    const n = data.count;
    const invSpan = plotW / spanUs;
    const lane1Bottom = PAD_TOP + lane1H;
    const lane2Bottom = lane2Top + lane2H;

    // Precompute x and lane1 Y coords in preallocated typed scratch
    let visibleCount = 0;
    for (let i = 0; i < n; i++) {
      const tick = data.dtTicks[i] ?? 0;
      const ts = this.dataBaseUs + tick * this.dataResUs;
      const x = PAD_LEFT + (ts - this.viewStartUs) * invSpan;
      if (x < PAD_LEFT - 24 || x > PAD_LEFT + plotW + 24) {
        continue;
      }
      const pps = data.packets[i] ?? 0;
      const peak = data.peak1msPps[i] ?? 0;
      this.xs[visibleCount] = x;
      this.ysPkt[visibleCount] = lane1Bottom - (Math.sqrt(pps) / sqrtMaxRate) * (lane1H - 4);
      this.ysPeak[visibleCount] = lane1Bottom - (Math.sqrt(peak) / sqrtMaxRate) * (lane1H - 4);
      visibleCount++;
    }

    if (visibleCount > 0) {
      // Lane 1 filled area (packets/s)
      ctx.save();
      ctx.beginPath();
      ctx.rect(PAD_LEFT, PAD_TOP, plotW, lane1H + 1);
      ctx.clip();

      ctx.beginPath();
      ctx.moveTo(this.xs[0]!, lane1Bottom);
      for (let i = 0; i < visibleCount; i++) {
        ctx.lineTo(this.xs[i]!, this.ysPkt[i]!);
      }
      ctx.lineTo(this.xs[visibleCount - 1]!, lane1Bottom);
      ctx.closePath();
      ctx.fillStyle = COLOR_SKY_FILL;
      ctx.fill();

      ctx.beginPath();
      ctx.moveTo(this.xs[0]!, this.ysPkt[0]!);
      for (let i = 1; i < visibleCount; i++) {
        ctx.lineTo(this.xs[i]!, this.ysPkt[i]!);
      }
      ctx.strokeStyle = COLOR_SKY;
      ctx.lineWidth = 1.6;
      ctx.stroke();

      // Peak 1ms envelope whiskers (vertical whisker from avg pps up to peak_1ms_pps)
      ctx.beginPath();
      for (let i = 0; i < visibleCount; i++) {
        const yP = this.ysPkt[i]!;
        const yPk = this.ysPeak[i]!;
        if (yPk < yP - 1) {
          const x = this.xs[i]!;
          ctx.moveTo(x, yP);
          ctx.lineTo(x, yPk);
        }
      }
      ctx.strokeStyle = COLOR_PURPLE;
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.restore();

      // Lane 2: SYN/s and RST/s bars/lines
      ctx.save();
      ctx.beginPath();
      ctx.rect(PAD_LEFT, lane2Top, plotW, lane2H + 1);
      ctx.clip();

      const maxAnom = Math.max(1, this.cachedMaxAnom);
      ctx.beginPath();
      let startedSyn = false;
      for (let i = 0; i < n; i++) {
        const x = PAD_LEFT + (this.dataBaseUs + (data.dtTicks[i] ?? 0) * this.dataResUs - this.viewStartUs) * invSpan;
        if (x < PAD_LEFT - 24 || x > PAD_LEFT + plotW + 24) continue;
        const y = lane2Bottom - ((data.synCount[i] ?? 0) / maxAnom) * (lane2H - 4);
        if (!startedSyn) {
          ctx.moveTo(x, y);
          startedSyn = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.strokeStyle = COLOR_AMBER;
      ctx.lineWidth = 1.8;
      ctx.stroke();

      ctx.beginPath();
      let startedRst = false;
      for (let i = 0; i < n; i++) {
        const x = PAD_LEFT + (this.dataBaseUs + (data.dtTicks[i] ?? 0) * this.dataResUs - this.viewStartUs) * invSpan;
        if (x < PAD_LEFT - 24 || x > PAD_LEFT + plotW + 24) continue;
        const y = lane2Bottom - ((data.rstCount[i] ?? 0) / maxAnom) * (lane2H - 4);
        if (!startedRst) {
          ctx.moveTo(x, y);
          startedRst = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.strokeStyle = COLOR_ROSE;
      ctx.lineWidth = 1.8;
      ctx.stroke();
      ctx.restore();
    }

    // Crosshair + hovered bucket highlight
    if (this.hoverX !== null && this.hoverX >= PAD_LEFT && this.hoverX <= PAD_LEFT + plotW) {
      ctx.strokeStyle = COLOR_CROSSHAIR;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(Math.round(this.hoverX) + 0.5, PAD_TOP);
      ctx.lineTo(Math.round(this.hoverX) + 0.5, PAD_TOP + totalInnerH);
      ctx.stroke();
      ctx.setLineDash([]);
    }
  }

  private handleWheel = (e: WheelEvent): void => {
    e.preventDefault();
    const rect = this.canvas.getBoundingClientRect();
    const plotW = this.plotWidth();
    const xRel = e.clientX - rect.left - PAD_LEFT;
    const u = Math.max(0, Math.min(1, xRel / plotW));

    const span = this.viewEndUs - this.viewStartUs;
    const anchorUs = this.viewStartUs + u * span;
    const deltaPx = e.deltaMode === WheelEvent.DOM_DELTA_LINE ? e.deltaY * 16 : e.deltaY;
    const scale = Math.exp(deltaPx * 0.0018);
    const maxSpan = Math.max(MIN_VIEW_US, this.captureMaxUs - this.captureMinUs);
    const nextSpan = Math.max(MIN_VIEW_US, Math.min(maxSpan, span * scale));

    let nextStart = anchorUs - u * nextSpan;
    let nextEnd = nextStart + nextSpan;
    if (nextStart < this.captureMinUs) {
      nextStart = this.captureMinUs;
      nextEnd = nextStart + nextSpan;
    }
    if (nextEnd > this.captureMaxUs) {
      nextEnd = this.captureMaxUs;
      nextStart = Math.max(this.captureMinUs, nextEnd - nextSpan);
    }

    this.viewStartUs = nextStart;
    this.viewEndUs = nextEnd;
    this.onViewportChange(this.viewStartUs, this.viewEndUs, plotW);
    this.scheduleDraw();
  };

  private handlePointerDown = (e: PointerEvent): void => {
    if (e.button !== 0) return;
    this.dragging = true;
    this.dragStartX = e.clientX;
    this.dragStartT0 = this.viewStartUs;
    this.dragStartT1 = this.viewEndUs;
    this.canvas.setPointerCapture(e.pointerId);
  };

  private handlePointerMove = (e: PointerEvent): void => {
    const rect = this.canvas.getBoundingClientRect();
    this.hoverX = e.clientX - rect.left;
    this.hoverY = e.clientY - rect.top;

    if (this.dragging) {
      const plotW = this.plotWidth();
      const span = this.dragStartT1 - this.dragStartT0;
      const dt = -((e.clientX - this.dragStartX) / plotW) * span;
      let next0 = this.dragStartT0 + dt;
      let next1 = this.dragStartT1 + dt;
      if (next0 < this.captureMinUs) {
        next0 = this.captureMinUs;
        next1 = next0 + span;
      }
      if (next1 > this.captureMaxUs) {
        next1 = this.captureMaxUs;
        next0 = Math.max(this.captureMinUs, next1 - span);
      }
      this.viewStartUs = next0;
      this.viewEndUs = next1;
      this.onViewportChange(this.viewStartUs, this.viewEndUs, plotW);
    }

    this.updateTooltip();
    this.scheduleDraw();
  };

  private handlePointerUp = (e: PointerEvent): void => {
    if (this.dragging) {
      this.dragging = false;
      if (this.canvas.hasPointerCapture(e.pointerId)) {
        this.canvas.releasePointerCapture(e.pointerId);
      }
    }
  };

  private handlePointerLeave = (): void => {
    this.hoverX = null;
    this.hoverY = null;
    this.lastHoveredIdx = -1;
    this.tooltip.style.display = "none";
    this.scheduleDraw();
  };

  private updateTooltip(): void {
    const data = this.data;
    if (!data || data.count === 0 || this.hoverX === null || this.hoverY === null) {
      this.tooltip.style.display = "none";
      return;
    }
    const plotW = this.plotWidth();
    if (this.hoverX < PAD_LEFT || this.hoverX > PAD_LEFT + plotW) {
      this.tooltip.style.display = "none";
      return;
    }

    const spanUs = Math.max(1, this.viewEndUs - this.viewStartUs);
    const targetUs = this.viewStartUs + ((this.hoverX - PAD_LEFT) / plotW) * spanUs;
    const idx = nearestBucketIndex(data, this.dataBaseUs, this.dataResUs, targetUs);
    if (idx < 0) {
      this.tooltip.style.display = "none";
      return;
    }

    if (idx !== this.lastHoveredIdx) {
      this.lastHoveredIdx = idx;
      const tick = data.dtTicks[idx] ?? 0;
      const tsUs = this.dataBaseUs + tick * this.dataResUs;
      const relSec = (tsUs - this.captureMinUs) / 1_000_000;
      const iso = new Date(tsUs / 1000).toISOString().replace("T", " ").replace("Z", " UTC");
      const pkts = data.packets[idx] ?? 0;
      const bytes = data.bytes[idx] ?? 0n;
      const syn = data.synCount[idx] ?? 0;
      const rst = data.rstCount[idx] ?? 0;
      const peak = data.peak1msPps[idx] ?? 0;

      this.tooltip.innerHTML =
        `<div><strong>t = +${relSec.toFixed(0)}s</strong></div>` +
        `<div style="color:#94a3b8">${iso}</div>` +
        `<div>packets/s: <strong>${pkts.toLocaleString()}</strong></div>` +
        `<div>bytes/s:   <strong>${Number(bytes).toLocaleString()}</strong></div>` +
        `<div>peak 1ms:  <strong style="color:#e879f9">${peak.toLocaleString()} pps</strong></div>` +
        `<div>SYN/s:     <strong style="color:#fb923c">${syn.toLocaleString()}</strong></div>` +
        `<div>RST/s:     <strong style="color:#f43f5e">${rst.toLocaleString()}</strong></div>`;
    }

    const left = Math.min(this.cssW - 210, Math.max(8, this.hoverX + 14));
    const top = Math.min(this.cssH - 135, Math.max(8, this.hoverY - 12));
    this.tooltip.style.left = `${left}px`;
    this.tooltip.style.top = `${top}px`;
    this.tooltip.style.display = "block";
  }
}

function nearestBucketIndex(
  data: DecodedBuckets,
  baseUs: number,
  resUs: number,
  targetUs: number,
): number {
  const n = data.count;
  if (n === 0) return -1;
  let lo = 0;
  let hi = n - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    const midTs = baseUs + (data.dtTicks[mid] ?? 0) * resUs;
    if (midTs < targetUs) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  if (lo > 0) {
    const curTs = baseUs + (data.dtTicks[lo] ?? 0) * resUs;
    const prevTs = baseUs + (data.dtTicks[lo - 1] ?? 0) * resUs;
    if (Math.abs(targetUs - prevTs) < Math.abs(curTs - targetUs)) {
      return lo - 1;
    }
  }
  return lo;
}

function formatCompact(v: number): string {
  if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(1)}M`;
  if (v >= 1_000) return `${(v / 1_000).toFixed(1)}k`;
  return String(v);
}

/** Exposes a standalone helper for synthetic frame-time benchmarking inside browser rAF. */
export function makeSyntheticBuckets(count: number): DecodedBuckets {
  const bytes = new BigUint64Array(count);
  const dtTicks = new Uint32Array(count);
  const packets = new Uint32Array(count);
  const synCount = new Uint32Array(count);
  const rstCount = new Uint32Array(count);
  const retxCount = new Uint32Array(count);
  const rttP50Us = new Uint32Array(count);
  const rttP99Us = new Uint32Array(count);
  const dropCount = new Uint32Array(count);
  const peak1msPps = new Uint32Array(count);

  for (let i = 0; i < count; i++) {
    dtTicks[i] = i;
    const pkts = 1200 + ((i * 73) % 400);
    packets[i] = pkts;
    bytes[i] = BigInt(pkts * 140);
    synCount[i] = i % 100 === 35 ? 1200 : 5;
    rstCount[i] = i % 100 === 50 ? 600 : 0;
    peak1msPps[i] = i % 100 === 20 ? 500_000 : 7_000;
  }

  return {
    flags: 0,
    baseTsUs: 1_766_534_400_000_000n,
    resUs: 1_000_000n,
    sealedBeforeTsUs: 1_766_534_400_000_000n + BigInt(count * 1_000_000),
    count,
    bytes,
    dtTicks,
    packets,
    synCount,
    rstCount,
    retxCount,
    rttP50Us,
    rttP99Us,
    dropCount,
    peak1msPps,
  };
}

