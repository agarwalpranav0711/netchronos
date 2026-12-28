import { type IncidentKind, type IncidentRecordJson } from "./api.ts";
import { tsUsToSafeNumber, type DecodedBuckets } from "./decode.ts";

const PAD_LEFT = 76;
const PAD_RIGHT = 18;
const PAD_TOP = 26;
const PAD_BOTTOM = 30;
const LANE_GAP = 16;
const MIN_VIEW_US = 50_000; // supports zooming down to 50 ms (~1 ms/div)
const STAMP_LANES = 3;

export type ThemeMode = "paper" | "night";

interface ThemePalette {
  paper: string;
  paperAlt: string;
  gridMinor: string;
  gridMajor: string;
  axisInk: string;
  inkBlue: string;
  inkWash: string;
  vermilion: string;
  vermilionWash: string;
  ochre: string;
  ochreWash: string;
  teal: string;
  tealWash: string;
  graphite: string;
  playhead: string;
}

const PAPER_PALETTE: ThemePalette = {
  paper: "#faf7f0",
  paperAlt: "#e8e1d2",
  gridMinor: "#e6dfd0",
  gridMajor: "#cfc5b2",
  axisInk: "#4b4e54",
  inkBlue: "#162a45",
  inkWash: "rgba(22, 42, 69, 0.09)",
  vermilion: "#b82914",
  vermilionWash: "rgba(184, 41, 20, 0.09)",
  ochre: "#8f5300",
  ochreWash: "rgba(143, 83, 0, 0.11)",
  teal: "#0e5a54",
  tealWash: "rgba(14, 90, 84, 0.09)",
  graphite: "#4b4e54",
  playhead: "#b82914",
};

const NIGHT_PALETTE: ThemePalette = {
  paper: "#141517",
  paperAlt: "#1b1d21",
  gridMinor: "#1e2026",
  gridMajor: "#2d313a",
  axisInk: "#a3a6ad",
  inkBlue: "#ece7db",
  inkWash: "rgba(236, 231, 219, 0.10)",
  vermilion: "#f2725c",
  vermilionWash: "rgba(242, 114, 92, 0.12)",
  ochre: "#e5a93b",
  ochreWash: "rgba(229, 169, 59, 0.12)",
  teal: "#63b3b8",
  tealWash: "rgba(99, 179, 184, 0.12)",
  graphite: "#a3a6ad",
  playhead: "#e5a93b",
};

export interface ViewportChangeHandler {
  (fromUs: number, toUs: number, pxWidth: number): void;
}

export interface BrushSelectHandler {
  (fromUs: number, toUs: number): void;
}

export interface IncidentSelectHandler {
  (inc: IncidentRecordJson): void;
}

export interface TimecodeChangeHandler {
  (tsUs: number | null): void;
}

interface IncidentVisualStyle {
  color: string;
  fill: string;
  tag: string;
  shape: "tri" | "diamond" | "sq" | "dot" | "cross";
}

export function formatTimecode(tsUs: number, captureMinUs: number): string {
  const relUs = Math.max(0, Math.round(tsUs - captureMinUs));
  const totalMs = Math.floor(relUs / 1_000);
  const mins = Math.floor(totalMs / 60_000);
  const secs = Math.floor((totalMs % 60_000) / 1_000);
  const ms = totalMs % 1_000;
  return `T+${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}.${String(ms).padStart(3, "0")}`;
}

export function formatPaperSpeed(resUs: number): string {
  if (resUs < 1_000_000) return `${Math.round(resUs / 1_000)} ms/div`;
  return `${Math.round(resUs / 1_000_000)} s/div`;
}

export class TimelineChart {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private readonly onViewportChange: ViewportChangeHandler;
  private readonly onBrushSelect: BrushSelectHandler | null;
  private readonly onIncidentSelect: IncidentSelectHandler | null;
  private readonly onTimecodeChange: TimecodeChangeHandler | null;

  private palette: ThemePalette = PAPER_PALETTE;
  private cssW = 800;
  private cssH = 400;
  private dpr = 1;

  private captureMinUs = 0;
  private captureMaxUs = 60_000_000;
  private viewStartUs = 0;
  private viewEndUs = 60_000_000;

  private brushStartUs: number | null = null;
  private brushEndUs: number | null = null;

  private data: DecodedBuckets | null = null;
  private incidents: IncidentRecordJson[] = [];
  private selectedIncidentId: number | null = null;
  private playheadUs: number | null = null;
  private paperSpeedUs = 1_000_000;
  private pointerDownX = 0;
  private dataBaseUs = 0;
  private dataResUs = 1_000_000;
  private cachedMaxRate = 1;
  private cachedMaxAnom = 1;

  // Preallocated scratch buffers (zero heap allocation inside rAF drawFrame)
  private colMinPktY = new Float64Array(4096);
  private colMaxPktY = new Float64Array(4096);
  private colPeakY = new Float64Array(4096);
  private colSynY = new Float64Array(4096);
  private colRstY = new Float64Array(4096);
  private colRetxY = new Float64Array(4096);
  private colHasData = new Uint8Array(4096);
  private readonly stampLaneEndX = new Float64Array(STAMP_LANES);

  private rafPending = false;
  private rewindRafId: number | null = null;
  private dragging = false;
  private brushing = false;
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
    onBrushSelect: BrushSelectHandler | null = null,
    onIncidentSelect: IncidentSelectHandler | null = null,
    onTimecodeChange: TimecodeChangeHandler | null = null,
  ) {
    const ctx = canvas.getContext("2d");
    if (!ctx) {
      throw new Error("2D canvas context unavailable");
    }
    this.canvas = canvas;
    this.ctx = ctx;
    this.tooltip = tooltip;
    this.onViewportChange = onViewportChange;
    this.onBrushSelect = onBrushSelect;
    this.onIncidentSelect = onIncidentSelect;
    this.onTimecodeChange = onTimecodeChange;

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

  setTheme(mode: ThemeMode): void {
    this.palette = mode === "night" ? NIGHT_PALETTE : PAPER_PALETTE;
    this.lastHoveredIdx = -1;
    this.scheduleDraw();
  }

  setPaperSpeedUs(resUs: number): void {
    this.paperSpeedUs = Math.max(1_000, resUs);
    this.scheduleDraw();
  }

  getPlayheadUs(): number | null {
    return this.playheadUs;
  }

  setPlayheadUs(tsUs: number | null): void {
    this.playheadUs = tsUs;
    this.onTimecodeChange?.(tsUs);
    this.scheduleDraw();
  }

  private resizeToElement(): void {
    const rect = this.canvas.getBoundingClientRect();
    this.dpr = Math.max(1, window.devicePixelRatio || 1);
    this.cssW = Math.max(200, rect.width || 800);
    this.cssH = Math.max(220, rect.height || 360);
    this.canvas.width = Math.round(this.cssW * this.dpr);
    this.canvas.height = Math.round(this.cssH * this.dpr);
    const needCols = Math.ceil(this.cssW) + 4;
    if (needCols > this.colHasData.length) {
      const cap = Math.max(needCols, this.colHasData.length * 2);
      this.colMinPktY = new Float64Array(cap);
      this.colMaxPktY = new Float64Array(cap);
      this.colPeakY = new Float64Array(cap);
      this.colSynY = new Float64Array(cap);
      this.colRstY = new Float64Array(cap);
      this.colRetxY = new Float64Array(cap);
      this.colHasData = new Uint8Array(cap);
    }
  }

  private incidentVisual(kind: IncidentKind): IncidentVisualStyle {
    const p = this.palette;
    switch (kind) {
      case "syn_flood":
        return { color: p.vermilion, fill: p.vermilionWash, tag: "SYN", shape: "tri" };
      case "rst_storm":
        return { color: p.vermilion, fill: p.vermilionWash, tag: "RST", shape: "diamond" };
      case "retransmit_spike":
        return { color: p.ochre, fill: p.ochreWash, tag: "RETX", shape: "sq" };
      case "microburst":
        return { color: p.teal, fill: p.tealWash, tag: "BURST", shape: "dot" };
      case "capture_drop":
        return { color: p.graphite, fill: p.inkWash, tag: "DROP", shape: "cross" };
    }
  }

  setCaptureBounds(minUs: number, maxUs: number): void {
    const paddedMax = Math.max(minUs + 1_000_000, maxUs + 1_000_000);
    this.captureMinUs = minUs;
    this.captureMaxUs = paddedMax;
    this.viewStartUs = minUs;
    this.viewEndUs = paddedMax;
    if (this.playheadUs === null) {
      this.playheadUs = minUs;
      this.onTimecodeChange?.(minUs);
    }
    this.scheduleDraw();
  }

  setBrushRange(fromUs: number | null, toUs: number | null): void {
    this.brushStartUs = fromUs;
    this.brushEndUs = toUs;
    this.scheduleDraw();
  }

  getViewRange(): { fromUs: number; toUs: number } {
    return { fromUs: this.viewStartUs, toUs: this.viewEndUs };
  }

  zoomToRange(fromUs: number, toUs: number): void {
    const maxSpan = Math.max(MIN_VIEW_US, this.captureMaxUs - this.captureMinUs);
    const span = Math.max(MIN_VIEW_US, Math.min(maxSpan, toUs - fromUs));
    let next0 = Math.max(this.captureMinUs, fromUs);
    let next1 = next0 + span;
    if (next1 > this.captureMaxUs) {
      next1 = this.captureMaxUs;
      next0 = Math.max(this.captureMinUs, next1 - span);
    }
    this.viewStartUs = next0;
    this.viewEndUs = next1;
    this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
    this.scheduleDraw();
  }

  panByFraction(frac: number): void {
    this.cancelRewind();
    const span = this.viewEndUs - this.viewStartUs;
    const dt = span * frac;
    let next0 = this.viewStartUs + dt;
    let next1 = next0 + span;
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
    const mid = next0 + span * 0.5;
    this.playheadUs = mid;
    this.onTimecodeChange?.(mid);
    this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
    this.scheduleDraw();
  }

  zoomByFactor(factor: number): void {
    this.cancelRewind();
    const span = this.viewEndUs - this.viewStartUs;
    const anchor = this.playheadUs !== null && this.playheadUs >= this.viewStartUs && this.playheadUs <= this.viewEndUs
      ? this.playheadUs
      : this.viewStartUs + span * 0.5;
    const u = Math.max(0, Math.min(1, (anchor - this.viewStartUs) / Math.max(1, span)));
    const maxSpan = Math.max(MIN_VIEW_US, this.captureMaxUs - this.captureMinUs);
    const nextSpan = Math.max(MIN_VIEW_US, Math.min(maxSpan, span * factor));
    let next0 = anchor - u * nextSpan;
    let next1 = next0 + nextSpan;
    if (next0 < this.captureMinUs) {
      next0 = this.captureMinUs;
      next1 = next0 + nextSpan;
    }
    if (next1 > this.captureMaxUs) {
      next1 = this.captureMaxUs;
      next0 = Math.max(this.captureMinUs, next1 - nextSpan);
    }
    this.viewStartUs = next0;
    this.viewEndUs = next1;
    this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
    this.scheduleDraw();
  }

  cancelRewind(): void {
    if (this.rewindRafId !== null) {
      cancelAnimationFrame(this.rewindRafId);
      this.rewindRafId = null;
    }
  }

  /** Animates the tape playhead smoothly backwards to `inc.start_ts_us` (<= 1.05 s, honors reduced motion). */
  rewindToIncident(inc: IncidentRecordJson, onDone?: () => void): void {
    this.cancelRewind();
    this.selectedIncidentId = inc.id;
    const rawSpan = Math.max(1_000_000, inc.end_ts_us - inc.start_ts_us);
    const pad = Math.max(2_000_000, Math.round(rawSpan * 0.6));
    const targetFrom = Math.max(this.captureMinUs, inc.start_ts_us - pad);
    const targetSpan = Math.max(
      MIN_VIEW_US,
      Math.min(this.captureMaxUs - this.captureMinUs, inc.end_ts_us + pad - targetFrom),
    );
    const targetTo = Math.min(this.captureMaxUs, targetFrom + targetSpan);
    const targetPlayhead = inc.start_ts_us;

    const reducedMotion =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    if (reducedMotion) {
      this.playheadUs = targetPlayhead;
      this.onTimecodeChange?.(targetPlayhead);
      this.zoomToRange(targetFrom, targetTo);
      onDone?.();
      return;
    }

    const startFrom = this.viewStartUs;
    const startTo = this.viewEndUs;
    // Always start the rewind head from the later side so timecode visibly spins backward
    const currentCenter = startFrom + (startTo - startFrom) * 0.5;
    const startHead =
      this.playheadUs !== null && this.playheadUs > targetPlayhead + 100_000
        ? this.playheadUs
        : Math.max(currentCenter, Math.min(this.captureMaxUs, targetPlayhead + 12_000_000));

    const durationMs = 900;
    const tStart = performance.now();
    let lastFetchStep = 0;

    const step = (now: number) => {
      const elapsed = now - tStart;
      const u = Math.min(1, elapsed / durationMs);
      // Tape transport deceleration easing: 1 - (1 - u)^3
      const ease = 1 - (1 - u) * (1 - u) * (1 - u);

      const curFrom = startFrom + (targetFrom - startFrom) * ease;
      const curTo = startTo + (targetTo - startTo) * ease;
      const curHead = startHead + (targetPlayhead - startHead) * ease;

      this.viewStartUs = curFrom;
      this.viewEndUs = Math.max(curFrom + MIN_VIEW_US, curTo);
      this.playheadUs = curHead;
      this.onTimecodeChange?.(curHead);

      if (now - lastFetchStep > 140 || u >= 1) {
        lastFetchStep = now;
        this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
      }
      this.drawFrame();

      if (u < 1) {
        this.rewindRafId = requestAnimationFrame(step);
      } else {
        this.rewindRafId = null;
        this.playheadUs = targetPlayhead;
        this.onTimecodeChange?.(targetPlayhead);
        this.zoomToRange(targetFrom, targetTo);
        onDone?.();
      }
    };

    this.rewindRafId = requestAnimationFrame(step);
  }

  setIncidents(incidents: IncidentRecordJson[]): void {
    this.incidents = incidents;
    this.scheduleDraw();
  }

  setSelectedIncidentId(id: number | null): void {
    this.selectedIncidentId = id;
    this.scheduleDraw();
  }

  zoomToIncident(inc: IncidentRecordJson): void {
    this.selectedIncidentId = inc.id;
    this.playheadUs = inc.start_ts_us;
    this.onTimecodeChange?.(inc.start_ts_us);
    const rawSpan = Math.max(1_000_000, inc.end_ts_us - inc.start_ts_us);
    const pad = Math.max(2_000_000, Math.round(rawSpan * 0.6));
    this.zoomToRange(inc.start_ts_us - pad, inc.end_ts_us + pad);
  }

  resetZoom(): void {
    this.cancelRewind();
    this.viewStartUs = this.captureMinUs;
    this.viewEndUs = this.captureMaxUs;
    this.playheadUs = this.captureMinUs;
    this.onTimecodeChange?.(this.captureMinUs);
    this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
    this.scheduleDraw();
  }

  setData(buckets: DecodedBuckets): void {
    this.data = buckets;
    this.dataBaseUs = tsUsToSafeNumber(buckets.baseTsUs);
    this.dataResUs = Math.max(1, tsUsToSafeNumber(buckets.resUs));
    this.paperSpeedUs = this.dataResUs;

    const rateMult = 1_000_000 / this.dataResUs;
    let maxRate = 1;
    let maxAnom = 1;
    for (let i = 0; i < buckets.count; i++) {
      const pps = (buckets.packets[i] ?? 0) * rateMult;
      const pk = buckets.peak1msPps[i] ?? 0;
      const synRate = (buckets.synCount[i] ?? 0) * rateMult;
      const rstRate = (buckets.rstCount[i] ?? 0) * rateMult;
      const retxRate = (buckets.retxCount[i] ?? 0) * rateMult;
      if (pps > maxRate) maxRate = pps;
      if (pk > maxRate) maxRate = pk;
      if (synRate > maxAnom) maxAnom = synRate;
      if (rstRate > maxAnom) maxAnom = rstRate;
      if (retxRate > maxAnom) maxAnom = retxRate;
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

  /** Renders a strip-chart frame with zero heap allocation using pixel-column M4 reduction. */
  drawFrame(): void {
    const ctx = this.ctx;
    const p = this.palette;
    const w = this.cssW;
    const h = this.cssH;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

    // Chart paper base
    ctx.fillStyle = p.paper;
    ctx.fillRect(0, 0, w, h);

    const plotW = Math.max(1, w - PAD_LEFT - PAD_RIGHT);
    const colCount = Math.max(1, Math.floor(plotW));
    const totalInnerH = Math.max(80, h - PAD_TOP - PAD_BOTTOM);
    const lane1H = Math.round((totalInnerH - LANE_GAP) * 0.62);
    const lane2Top = PAD_TOP + lane1H + LANE_GAP;
    const lane2H = Math.max(36, totalInnerH - lane1H - LANE_GAP);
    const spanUs = Math.max(1, this.viewEndUs - this.viewStartUs);

    // Left ruled margin tint
    ctx.fillStyle = p.paperAlt;
    ctx.fillRect(0, 0, PAD_LEFT - 1, h);

    // Minor vertical gridlines: grid density tightens as paper speed zooms in
    const majorDivs = 6;
    const subDivs = this.paperSpeedUs <= 10_000 ? 5 : 4;
    const totalMinor = majorDivs * subDivs;
    ctx.strokeStyle = p.gridMinor;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let m = 0; m <= totalMinor; m++) {
      if (m % subDivs === 0) continue;
      const x = Math.round(PAD_LEFT + (m / totalMinor) * plotW) + 0.5;
      ctx.moveTo(x, PAD_TOP);
      ctx.lineTo(x, PAD_TOP + totalInnerH);
    }
    for (let k = 1; k < 6; k++) {
      if (k % 2 === 0) continue;
      const y1 = Math.round(PAD_TOP + (lane1H * k) / 6) + 0.5;
      ctx.moveTo(PAD_LEFT, y1);
      ctx.lineTo(PAD_LEFT + plotW, y1);
    }
    ctx.stroke();

    // Major ruled horizontal gridlines + lane frame
    ctx.strokeStyle = p.gridMajor;
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (let k = 0; k <= 3; k++) {
      const y1 = Math.round(PAD_TOP + (lane1H * k) / 3) + 0.5;
      ctx.moveTo(PAD_LEFT, y1);
      ctx.lineTo(PAD_LEFT + plotW, y1);
    }
    for (let k = 0; k <= 2; k++) {
      const y2 = Math.round(lane2Top + (lane2H * k) / 2) + 0.5;
      ctx.moveTo(PAD_LEFT, y2);
      ctx.lineTo(PAD_LEFT + plotW, y2);
    }
    // Left scale rule
    ctx.moveTo(PAD_LEFT - 0.5, PAD_TOP);
    ctx.lineTo(PAD_LEFT - 0.5, PAD_TOP + totalInnerH);
    ctx.stroke();

    // Major vertical time divisions + ruler ticks
    ctx.fillStyle = p.axisInk;
    ctx.font = "600 11px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    for (let t = 0; t <= majorDivs; t++) {
      const frac = t / majorDivs;
      const x = PAD_LEFT + frac * plotW;
      const xr = Math.round(x) + 0.5;
      const ts = this.viewStartUs + frac * spanUs;
      const relSec = (ts - this.captureMinUs) / 1_000_000;
      const label = spanUs < 2_000_000 ? `+${relSec.toFixed(3)}s` : `+${relSec.toFixed(1)}s`;
      ctx.strokeStyle = p.gridMajor;
      ctx.beginPath();
      ctx.moveTo(xr, PAD_TOP);
      ctx.lineTo(xr, PAD_TOP + totalInnerH + 4);
      ctx.stroke();
      ctx.fillText(label, x, PAD_TOP + totalInnerH + 7);
    }

    // Y-axis calibrated labels inside ruled left margin
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const sqrtMaxRate = Math.sqrt(this.cachedMaxRate);
    ctx.fillText(formatCompact(Math.round(this.cachedMaxRate)), PAD_LEFT - 7, PAD_TOP + 6);
    ctx.fillText(
      formatCompact(Math.round(this.cachedMaxRate / 4)),
      PAD_LEFT - 7,
      PAD_TOP + lane1H * 0.5,
    );
    ctx.fillText("pps (√)", PAD_LEFT - 7, PAD_TOP + lane1H - 4);
    ctx.fillText(formatCompact(Math.round(this.cachedMaxAnom)), PAD_LEFT - 7, lane2Top + 6);
    ctx.fillText("SYN/RST/RTX", PAD_LEFT - 7, lane2Top + lane2H - 4);

    // Chart paper top margin strip: PAPER SPEED readout
    ctx.fillStyle = p.inkBlue;
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    ctx.font = "700 10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.fillText(`PAPER SPEED ${formatPaperSpeed(this.paperSpeedUs).toUpperCase()}`, PAD_LEFT + 4, 13);

    const data = this.data;
    if (!data || data.count === 0) {
      ctx.fillStyle = p.axisInk;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No buckets recorded in view", PAD_LEFT + plotW * 0.5, PAD_TOP + lane1H * 0.5);
      this.drawBrushPlayheadCrosshair(plotW, totalInnerH, spanUs);
      return;
    }

    // Client-side pixel-column M4 / max-preserving reduction across `colCount` columns
    const invSpanCols = colCount / spanUs;
    const lane1Bottom = PAD_TOP + lane1H;
    const lane2Bottom = lane2Top + lane2H;
    const rateMult = 1_000_000 / this.dataResUs;
    const maxAnom = Math.max(1, this.cachedMaxAnom);

    this.colHasData.fill(0, 0, colCount);

    for (let i = 0; i < data.count; i++) {
      const ts = this.dataBaseUs + (data.dtTicks[i] ?? 0) * this.dataResUs;
      const col = Math.floor((ts - this.viewStartUs) * invSpanCols);
      if (col < 0 || col >= colCount) {
        continue;
      }

      const pps = (data.packets[i] ?? 0) * rateMult;
      const peak = data.peak1msPps[i] ?? 0;
      const yPkt = lane1Bottom - (Math.sqrt(pps) / sqrtMaxRate) * (lane1H - 4);
      const yPk = lane1Bottom - (Math.sqrt(peak) / sqrtMaxRate) * (lane1H - 4);
      const ySyn = lane2Bottom - (((data.synCount[i] ?? 0) * rateMult) / maxAnom) * (lane2H - 4);
      const yRst = lane2Bottom - (((data.rstCount[i] ?? 0) * rateMult) / maxAnom) * (lane2H - 4);
      const yRetx = lane2Bottom - (((data.retxCount[i] ?? 0) * rateMult) / maxAnom) * (lane2H - 4);

      if (this.colHasData[col] === 0) {
        this.colHasData[col] = 1;
        this.colMinPktY[col] = yPkt;
        this.colMaxPktY[col] = yPkt;
        this.colPeakY[col] = yPk;
        this.colSynY[col] = ySyn;
        this.colRstY[col] = yRst;
        this.colRetxY[col] = yRetx;
      } else {
        if (yPkt < this.colMinPktY[col]!) this.colMinPktY[col] = yPkt;
        if (yPkt > this.colMaxPktY[col]!) this.colMaxPktY[col] = yPkt;
        if (yPk < this.colPeakY[col]!) this.colPeakY[col] = yPk;
        if (ySyn < this.colSynY[col]!) this.colSynY[col] = ySyn;
        if (yRst < this.colRstY[col]!) this.colRstY[col] = yRst;
        if (yRetx < this.colRetxY[col]!) this.colRetxY[col] = yRetx;
      }
    }

    // Lane 1 ink wash + variable-weight ink trace + Teal 1ms burst whiskers
    ctx.save();
    ctx.beginPath();
    ctx.rect(PAD_LEFT, PAD_TOP, plotW, lane1H + 1);
    ctx.clip();

    ctx.beginPath();
    let startedFill = false;
    let lastX = PAD_LEFT;
    for (let c = 0; c < colCount; c++) {
      if (this.colHasData[c] === 0) continue;
      const x = PAD_LEFT + c + 0.5;
      const yTop = this.colMinPktY[c]!;
      if (!startedFill) {
        ctx.moveTo(x, lane1Bottom);
        ctx.lineTo(x, yTop);
        startedFill = true;
      } else {
        ctx.lineTo(x, yTop);
      }
      lastX = x;
    }
    if (startedFill) {
      ctx.lineTo(lastX, lane1Bottom);
      ctx.closePath();
      ctx.fillStyle = p.inkWash;
      ctx.fill();
    }

    // Base baseline ink pen (1.35px)
    ctx.beginPath();
    let startedLine = false;
    for (let c = 0; c < colCount; c++) {
      if (this.colHasData[c] === 0) continue;
      const x = PAD_LEFT + c + 0.5;
      const yTop = this.colMinPktY[c]!;
      if (!startedLine) {
        ctx.moveTo(x, yTop);
        startedLine = true;
      } else {
        ctx.lineTo(x, yTop);
      }
    }
    ctx.strokeStyle = p.inkBlue;
    ctx.lineWidth = 1.35;
    ctx.stroke();

    // Heavy ink nib accent (2.25px) on steep M4 envelopes & peak bursts
    const highThresholdY = lane1Bottom - lane1H * 0.45;
    ctx.beginPath();
    for (let c = 0; c < colCount; c++) {
      if (this.colHasData[c] === 0) continue;
      const x = PAD_LEFT + c + 0.5;
      const yTop = this.colMinPktY[c]!;
      const yBot = this.colMaxPktY[c]!;
      if (yBot - yTop > 1.2 || yTop < highThresholdY) {
        ctx.moveTo(x, yTop);
        ctx.lineTo(x, Math.min(lane1Bottom, Math.max(yBot, yTop + 1.5)));
      }
    }
    ctx.strokeStyle = p.inkBlue;
    ctx.lineWidth = 2.25;
    ctx.stroke();

    // Teal peak_1ms_pps whisker stays crisp across every paper speed
    ctx.beginPath();
    for (let c = 0; c < colCount; c++) {
      if (this.colHasData[c] === 0) continue;
      const yTop = this.colMinPktY[c]!;
      const yPk = this.colPeakY[c]!;
      if (yPk < yTop - 1) {
        const x = PAD_LEFT + c + 0.5;
        ctx.moveTo(x, yTop);
        ctx.lineTo(x, yPk);
      }
    }
    ctx.strokeStyle = p.teal;
    ctx.lineWidth = 1.5;
    ctx.stroke();
    ctx.restore();

    // Lane 2: Dual-encoded ink traces (SYN solid, RST dashed, RETX dotted)
    ctx.save();
    ctx.beginPath();
    ctx.rect(PAD_LEFT, lane2Top, plotW, lane2H + 1);
    ctx.clip();

    const drawAnomSeries = (ys: Float64Array, color: string, dash: number[], width: number) => {
      ctx.beginPath();
      let started = false;
      for (let c = 0; c < colCount; c++) {
        if (this.colHasData[c] === 0) continue;
        const x = PAD_LEFT + c + 0.5;
        const y = ys[c]!;
        if (!started) {
          ctx.moveTo(x, y);
          started = true;
        } else {
          ctx.lineTo(x, y);
        }
      }
      ctx.strokeStyle = color;
      ctx.lineWidth = width;
      ctx.setLineDash(dash);
      ctx.stroke();
      ctx.setLineDash([]);
    };

    drawAnomSeries(this.colSynY, p.vermilion, [], 1.8);
    drawAnomSeries(this.colRstY, p.vermilion, [6, 3], 1.8);
    drawAnomSeries(this.colRetxY, p.ochre, [2, 2], 2.1);
    ctx.restore();

    this.drawIncidentStamps(plotW, totalInnerH, spanUs);
    this.drawBrushPlayheadCrosshair(plotW, totalInnerH, spanUs);
  }

  private drawIncidentStamps(plotW: number, totalInnerH: number, spanUs: number): void {
    const incs = this.incidents;
    if (incs.length === 0) return;
    const ctx = this.ctx;
    const p = this.palette;

    ctx.save();
    ctx.beginPath();
    ctx.rect(PAD_LEFT, PAD_TOP, plotW, totalInnerH);
    ctx.clip();

    ctx.font = "700 10px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";
    this.stampLaneEndX.fill(PAD_LEFT);

    for (let i = 0; i < incs.length; i++) {
      const inc = incs[i]!;
      if (inc.end_ts_us < this.viewStartUs || inc.start_ts_us > this.viewEndUs) {
        continue;
      }
      const vis = this.incidentVisual(inc.kind);
      const x0 = Math.max(
        PAD_LEFT,
        PAD_LEFT + ((inc.start_ts_us - this.viewStartUs) / spanUs) * plotW,
      );
      const x1 = Math.min(
        PAD_LEFT + plotW,
        PAD_LEFT + ((inc.end_ts_us - this.viewStartUs) / spanUs) * plotW,
      );
      const bandW = Math.max(2, x1 - x0);
      const isSel = inc.id === this.selectedIncidentId;

      ctx.fillStyle = vis.fill;
      ctx.fillRect(x0, PAD_TOP, bandW, totalInnerH);

      // Vertical annotation hairline + border
      ctx.strokeStyle = vis.color;
      ctx.lineWidth = isSel ? 2 : 1;
      ctx.strokeRect(x0, PAD_TOP, bandW, totalInnerH);

      // Stamp badge: geometric shape + label + short timecode (never color-only)
      const relSec = Math.max(0, (inc.start_ts_us - this.captureMinUs) / 1_000_000);
      const tcShort = `T+${relSec.toFixed(1)}s`;
      const stampText = `${vis.tag} ${tcShort}`;
      const boxW = stampText.length * 6.2 + 22;
      const sx = Math.min(PAD_LEFT + plotW - boxW - 4, Math.max(PAD_LEFT + 4, x0 + 4));

      // Place stamp in highest free row lane so adjacent markers don't collide
      let lane = 0;
      for (let l = 0; l < STAMP_LANES; l++) {
        if (sx >= this.stampLaneEndX[l]!) {
          lane = l;
          break;
        }
        lane = l;
      }
      this.stampLaneEndX[lane] = sx + boxW + 4;
      const cy = PAD_TOP + 12 + lane * 20;

      // Vertical hairline anchor to stamp
      ctx.fillStyle = p.paper;
      ctx.fillRect(sx, cy - 9, boxW, 18);
      ctx.strokeStyle = vis.color;
      ctx.lineWidth = isSel ? 2 : 1;
      ctx.strokeRect(sx, cy - 9, boxW, 18);

      const gx = sx + 8;
      ctx.fillStyle = vis.color;
      ctx.beginPath();
      if (vis.shape === "tri") {
        ctx.moveTo(gx, cy - 4);
        ctx.lineTo(gx + 4, cy + 3);
        ctx.lineTo(gx - 4, cy + 3);
        ctx.closePath();
        ctx.fill();
      } else if (vis.shape === "diamond") {
        ctx.moveTo(gx, cy - 4);
        ctx.lineTo(gx + 4, cy);
        ctx.lineTo(gx, cy + 4);
        ctx.lineTo(gx - 4, cy);
        ctx.closePath();
        ctx.fill();
      } else if (vis.shape === "sq") {
        ctx.fillRect(gx - 3.5, cy - 3.5, 7, 7);
      } else if (vis.shape === "dot") {
        ctx.arc(gx, cy, 3.5, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.moveTo(gx - 3, cy - 3);
        ctx.lineTo(gx + 3, cy + 3);
        ctx.moveTo(gx + 3, cy - 3);
        ctx.lineTo(gx - 3, cy + 3);
        ctx.stroke();
      }

      ctx.fillStyle = p.inkBlue;
      ctx.fillText(stampText, sx + 16, cy + 0.5);
    }
    ctx.restore();
  }

  private drawBrushPlayheadCrosshair(plotW: number, totalInnerH: number, spanUs: number): void {
    const ctx = this.ctx;
    const p = this.palette;

    if (this.brushStartUs !== null && this.brushEndUs !== null) {
      const b0 = Math.min(this.brushStartUs, this.brushEndUs);
      const b1 = Math.max(this.brushStartUs, this.brushEndUs);
      const x0 = Math.max(PAD_LEFT, PAD_LEFT + ((b0 - this.viewStartUs) / spanUs) * plotW);
      const x1 = Math.min(
        PAD_LEFT + plotW,
        PAD_LEFT + ((b1 - this.viewStartUs) / spanUs) * plotW,
      );
      if (x1 > x0) {
        ctx.fillStyle = p.inkWash;
        ctx.fillRect(x0, PAD_TOP, x1 - x0, totalInnerH);
        ctx.strokeStyle = p.inkBlue;
        ctx.lineWidth = 1.5;
        ctx.strokeRect(x0, PAD_TOP, x1 - x0, totalInnerH);
      }
    }

    // Playhead needle (set on select / rewind / arrow pan)
    if (
      this.playheadUs !== null &&
      this.playheadUs >= this.viewStartUs &&
      this.playheadUs <= this.viewEndUs
    ) {
      const px = Math.round(PAD_LEFT + ((this.playheadUs - this.viewStartUs) / spanUs) * plotW) + 0.5;
      ctx.strokeStyle = p.playhead;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.moveTo(px, PAD_TOP);
      ctx.lineTo(px, PAD_TOP + totalInnerH);
      ctx.stroke();

      // Mechanical triangular pointer at top margin
      ctx.fillStyle = p.playhead;
      ctx.beginPath();
      ctx.moveTo(px - 5, PAD_TOP - 2);
      ctx.lineTo(px + 5, PAD_TOP - 2);
      ctx.lineTo(px, PAD_TOP + 5);
      ctx.closePath();
      ctx.fill();
    }

    if (this.hoverX !== null && this.hoverX >= PAD_LEFT && this.hoverX <= PAD_LEFT + plotW) {
      ctx.strokeStyle = p.graphite;
      ctx.lineWidth = 1;
      ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.moveTo(Math.round(this.hoverX) + 0.5, PAD_TOP);
      ctx.lineTo(Math.round(this.hoverX) + 0.5, PAD_TOP + totalInnerH);
      ctx.stroke();
      ctx.setLineDash([]);
    }
  }

  private xToTimeUs(clientX: number): number {
    const rect = this.canvas.getBoundingClientRect();
    const plotW = this.plotWidth();
    const u = Math.max(0, Math.min(1, (clientX - rect.left - PAD_LEFT) / plotW));
    return this.viewStartUs + u * (this.viewEndUs - this.viewStartUs);
  }

  private handleWheel = (e: WheelEvent): void => {
    e.preventDefault();
    this.cancelRewind();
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
    this.cancelRewind();
    this.canvas.setPointerCapture(e.pointerId);
    if (e.shiftKey) {
      this.brushing = true;
      const t = this.xToTimeUs(e.clientX);
      this.brushStartUs = t;
      this.brushEndUs = t;
      this.scheduleDraw();
      return;
    }
    this.dragging = true;
    this.pointerDownX = e.clientX;
    this.dragStartX = e.clientX;
    this.dragStartT0 = this.viewStartUs;
    this.dragStartT1 = this.viewEndUs;
  };

  private handlePointerMove = (e: PointerEvent): void => {
    const rect = this.canvas.getBoundingClientRect();
    this.hoverX = e.clientX - rect.left;
    this.hoverY = e.clientY - rect.top;

    if (this.hoverX >= PAD_LEFT && this.hoverX <= PAD_LEFT + this.plotWidth()) {
      const t = this.xToTimeUs(e.clientX);
      this.onTimecodeChange?.(t);
    }

    if (this.brushing) {
      this.brushEndUs = this.xToTimeUs(e.clientX);
      this.scheduleDraw();
      return;
    }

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
    if (this.brushing) {
      this.brushing = false;
      if (this.canvas.hasPointerCapture(e.pointerId)) {
        this.canvas.releasePointerCapture(e.pointerId);
      }
      if (this.brushStartUs !== null && this.brushEndUs !== null) {
        const b0 = Math.floor(Math.min(this.brushStartUs, this.brushEndUs));
        const b1 = Math.ceil(Math.max(this.brushStartUs, this.brushEndUs));
        if (b1 - b0 >= 1_000 && this.onBrushSelect) {
          this.onBrushSelect(b0, b1);
        } else {
          this.brushStartUs = null;
          this.brushEndUs = null;
          this.scheduleDraw();
        }
      }
      return;
    }

    if (this.dragging) {
      this.dragging = false;
      if (this.canvas.hasPointerCapture(e.pointerId)) {
        this.canvas.releasePointerCapture(e.pointerId);
      }
      if (
        Math.abs(e.clientX - this.pointerDownX) < 4 &&
        this.onIncidentSelect &&
        this.incidents.length > 0
      ) {
        const clickUs = this.xToTimeUs(e.clientX);
        const spanUs = Math.max(1, this.viewEndUs - this.viewStartUs);
        const tolUs = Math.max(500_000, (18 / Math.max(1, this.plotWidth())) * spanUs);
        let best: IncidentRecordJson | null = null;
        let bestDist = Infinity;
        for (const inc of this.incidents) {
          const hitInside = inc.start_ts_us - tolUs <= clickUs && clickUs <= inc.end_ts_us + tolUs;
          if (!hitInside) continue;
          const dist = Math.abs(clickUs - inc.peak_ts_us);
          if (dist < bestDist) {
            bestDist = dist;
            best = inc;
          }
        }
        if (best) {
          this.onIncidentSelect(best);
        }
      }
    }
  };

  private handlePointerLeave = (): void => {
    this.hoverX = null;
    this.hoverY = null;
    this.lastHoveredIdx = -1;
    this.tooltip.style.display = "none";
    this.onTimecodeChange?.(this.playheadUs);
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
      const tc = formatTimecode(tsUs, this.captureMinUs);
      const iso = new Date(tsUs / 1000).toISOString().replace("T", " ").replace("Z", " UTC");
      const pkts = data.packets[idx] ?? 0;
      const bytes = data.bytes[idx] ?? 0n;
      const syn = data.synCount[idx] ?? 0;
      const rst = data.rstCount[idx] ?? 0;
      const retx = data.retxCount[idx] ?? 0;
      const peak = data.peak1msPps[idx] ?? 0;
      const p50 = data.rttP50Us[idx] ?? 0;
      const p99 = data.rttP99Us[idx] ?? 0;
      const p = this.palette;

      this.tooltip.innerHTML =
        `<div><strong>${tc}</strong></div>` +
        `<div style="color:${p.axisInk}">${iso}</div>` +
        `<div>packets:  <strong>${pkts.toLocaleString()}</strong></div>` +
        `<div>bytes:    <strong>${Number(bytes).toLocaleString()}</strong></div>` +
        `<div>peak 1ms: <strong style="color:${p.teal}">${peak.toLocaleString()} pps</strong></div>` +
        `<div>SYN/RST/RTX: <strong style="color:${p.vermilion}">${syn} / ${rst}</strong> / <strong style="color:${p.ochre}">${retx}</strong></div>` +
        `<div>RTT p50/p99: <strong>${p50} / ${p99} us</strong></div>`;
    }

    const tipH = this.tooltip.offsetHeight || 135;
    const left = Math.min(this.cssW - 235, Math.max(8, this.hoverX + 14));
    const top = Math.min(Math.max(8, this.cssH - tipH - 8), Math.max(8, this.hoverY - 12));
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
    retxCount[i] = i % 100 === 65 ? 90 : 0;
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
