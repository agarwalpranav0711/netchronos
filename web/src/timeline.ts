import { type IncidentKind, type IncidentRecordJson } from "./api.ts";
import { tsUsToSafeNumber, type DecodedBuckets } from "./decode.ts";

const PAD_LEFT = 74;
const PAD_RIGHT = 18;
const PAD_TOP = 16;
const PAD_BOTTOM = 28;
const LANE_GAP = 16;
const MIN_VIEW_US = 50_000; // supports zooming down to 50 ms (~1 ms resolution)

const COLOR_BG = "#0b0f17";
const COLOR_GRID = "#1e293b";
const COLOR_TEXT = "#94a3b8";
const COLOR_SKY = "#38bdf8";
const COLOR_SKY_FILL = "rgba(56, 189, 248, 0.20)";
const COLOR_PURPLE = "#e879f9";
const COLOR_AMBER = "#fb923c";
const COLOR_ROSE = "#f43f5e";
const COLOR_YELLOW = "#facc15";
const COLOR_CROSSHAIR = "#64748b";
const COLOR_BRUSH_FILL = "rgba(56, 189, 248, 0.16)";
const COLOR_BRUSH_BORDER = "#38bdf8";

export interface ViewportChangeHandler {
  (fromUs: number, toUs: number, pxWidth: number): void;
}

export interface BrushSelectHandler {
  (fromUs: number, toUs: number): void;
}

export interface IncidentSelectHandler {
  (inc: IncidentRecordJson): void;
}

interface IncidentVisualStyle {
  color: string;
  fill: string;
  tag: string;
  shape: "tri" | "diamond" | "sq" | "dot" | "cross";
}

function incidentVisual(kind: IncidentKind): IncidentVisualStyle {
  switch (kind) {
    case "syn_flood":
      return { color: COLOR_AMBER, fill: "rgba(251, 146, 60, 0.14)", tag: "SYN", shape: "tri" };
    case "rst_storm":
      return { color: COLOR_ROSE, fill: "rgba(244, 63, 94, 0.14)", tag: "RST", shape: "diamond" };
    case "retransmit_spike":
      return { color: COLOR_YELLOW, fill: "rgba(250, 204, 21, 0.14)", tag: "RETX", shape: "sq" };
    case "microburst":
      return { color: COLOR_PURPLE, fill: "rgba(232, 121, 249, 0.14)", tag: "BURST", shape: "dot" };
    case "capture_drop":
      return { color: COLOR_SKY, fill: "rgba(56, 189, 248, 0.14)", tag: "DROP", shape: "cross" };
  }
}

export class TimelineChart {
  private readonly canvas: HTMLCanvasElement;
  private readonly ctx: CanvasRenderingContext2D;
  private readonly tooltip: HTMLElement;
  private readonly onViewportChange: ViewportChangeHandler;
  private readonly onBrushSelect: BrushSelectHandler | null;
  private readonly onIncidentSelect: IncidentSelectHandler | null;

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
  private pointerDownX = 0;
  private dataBaseUs = 0;
  private dataResUs = 1_000_000;
  private cachedMaxRate = 1;
  private cachedMaxAnom = 1;

  // Preallocated scratch buffers (zero allocation inside rAF drawFrame)
  private colMinPktY = new Float64Array(4096);
  private colMaxPktY = new Float64Array(4096);
  private colPeakY = new Float64Array(4096);
  private colSynY = new Float64Array(4096);
  private colRstY = new Float64Array(4096);
  private colRetxY = new Float64Array(4096);
  private colHasData = new Uint8Array(4096);

  private rafPending = false;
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

  setCaptureBounds(minUs: number, maxUs: number): void {
    const paddedMax = Math.max(minUs + 1_000_000, maxUs + 1_000_000);
    this.captureMinUs = minUs;
    this.captureMaxUs = paddedMax;
    this.viewStartUs = minUs;
    this.viewEndUs = paddedMax;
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
    const span = Math.max(MIN_VIEW_US, toUs - fromUs);
    this.viewStartUs = Math.max(this.captureMinUs, fromUs);
    this.viewEndUs = Math.min(this.captureMaxUs, this.viewStartUs + span);
    this.onViewportChange(this.viewStartUs, this.viewEndUs, this.plotWidth());
    this.scheduleDraw();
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
    const rawSpan = Math.max(1_000_000, inc.end_ts_us - inc.start_ts_us);
    const pad = Math.max(2_000_000, Math.round(rawSpan * 0.6));
    this.zoomToRange(inc.start_ts_us - pad, inc.end_ts_us + pad);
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

  /** Renders a single frame with zero heap allocation using pixel-column M4 reduction. */
  drawFrame(): void {
    const ctx = this.ctx;
    const w = this.cssW;
    const h = this.cssH;
    ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);

    ctx.fillStyle = COLOR_BG;
    ctx.fillRect(0, 0, w, h);

    const plotW = Math.max(1, w - PAD_LEFT - PAD_RIGHT);
    const colCount = Math.max(1, Math.floor(plotW));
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
      const label = spanUs < 2_000_000 ? `+${relSec.toFixed(3)}s` : `+${relSec.toFixed(1)}s`;
      ctx.strokeStyle = COLOR_GRID;
      ctx.beginPath();
      ctx.moveTo(Math.round(x) + 0.5, PAD_TOP);
      ctx.lineTo(Math.round(x) + 0.5, PAD_TOP + totalInnerH);
      ctx.stroke();
      ctx.fillText(label, x, PAD_TOP + totalInnerH + 6);
    }

    // Y-axis labels
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    const sqrtMaxRate = Math.sqrt(this.cachedMaxRate);
    ctx.fillText(formatCompact(Math.round(this.cachedMaxRate)), PAD_LEFT - 6, PAD_TOP + 6);
    ctx.fillText(
      formatCompact(Math.round(this.cachedMaxRate / 4)),
      PAD_LEFT - 6,
      PAD_TOP + lane1H * 0.5,
    );
    ctx.fillText("pps (√)", PAD_LEFT - 6, PAD_TOP + lane1H - 4);

    ctx.fillText(formatCompact(Math.round(this.cachedMaxAnom)), PAD_LEFT - 6, lane2Top + 6);
    ctx.fillText("SYN/RST/RTX", PAD_LEFT - 6, lane2Top + lane2H - 4);

    const data = this.data;
    if (!data || data.count === 0) {
      ctx.fillStyle = COLOR_TEXT;
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No buckets in range", PAD_LEFT + plotW * 0.5, PAD_TOP + lane1H * 0.5);
      this.drawBrushAndCrosshair(plotW, totalInnerH, spanUs);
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
        if (yPkt < this.colMinPktY[col]!) this.colMinPktY[col] = yPkt; // higher rate -> smaller Y
        if (yPkt > this.colMaxPktY[col]!) this.colMaxPktY[col] = yPkt;
        if (yPk < this.colPeakY[col]!) this.colPeakY[col] = yPk;
        if (ySyn < this.colSynY[col]!) this.colSynY[col] = ySyn;
        if (yRst < this.colRstY[col]!) this.colRstY[col] = yRst;
        if (yRetx < this.colRetxY[col]!) this.colRetxY[col] = yRetx;
      }
    }

    // Lane 1 filled area + vertical min/max envelope + peak_1ms_pps whiskers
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
      ctx.fillStyle = COLOR_SKY_FILL;
      ctx.fill();
    }

    ctx.beginPath();
    let startedLine = false;
    for (let c = 0; c < colCount; c++) {
      if (this.colHasData[c] === 0) continue;
      const x = PAD_LEFT + c + 0.5;
      const yTop = this.colMinPktY[c]!;
      const yBot = this.colMaxPktY[c]!;
      if (!startedLine) {
        ctx.moveTo(x, yTop);
        startedLine = true;
      } else {
        ctx.lineTo(x, yTop);
      }
      if (yBot - yTop > 1) {
        ctx.moveTo(x, yTop);
        ctx.lineTo(x, yBot);
      }
    }
    ctx.strokeStyle = COLOR_SKY;
    ctx.lineWidth = 1.6;
    ctx.stroke();

    // Purple peak_1ms_pps whisker stays visible at every zoom level (incl. 10s)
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
    ctx.strokeStyle = COLOR_PURPLE;
    ctx.lineWidth = 1.6;
    ctx.stroke();
    ctx.restore();

    // Lane 2: SYN/s (amber), RST/s (rose), RETX/s (yellow)
    ctx.save();
    ctx.beginPath();
    ctx.rect(PAD_LEFT, lane2Top, plotW, lane2H + 1);
    ctx.clip();

    const drawAnomSeries = (ys: Float64Array, color: string) => {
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
      ctx.lineWidth = 1.7;
      ctx.stroke();
    };
    drawAnomSeries(this.colSynY, COLOR_AMBER);
    drawAnomSeries(this.colRstY, COLOR_ROSE);
    drawAnomSeries(this.colRetxY, COLOR_YELLOW);
    ctx.restore();

    this.drawIncidents(plotW, totalInnerH, spanUs);
    this.drawBrushAndCrosshair(plotW, totalInnerH, spanUs);
  }

  private drawIncidents(plotW: number, totalInnerH: number, spanUs: number): void {
    const incs = this.incidents;
    if (incs.length === 0) return;
    const ctx = this.ctx;
    ctx.save();
    ctx.beginPath();
    ctx.rect(PAD_LEFT, PAD_TOP, plotW, totalInnerH);
    ctx.clip();

    ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
    ctx.textBaseline = "middle";
    ctx.textAlign = "left";

    for (let i = 0; i < incs.length; i++) {
      const inc = incs[i]!;
      if (inc.end_ts_us < this.viewStartUs || inc.start_ts_us > this.viewEndUs) {
        continue;
      }
      const vis = incidentVisual(inc.kind);
      const x0 = Math.max(PAD_LEFT, PAD_LEFT + ((inc.start_ts_us - this.viewStartUs) / spanUs) * plotW);
      const x1 = Math.min(PAD_LEFT + plotW, PAD_LEFT + ((inc.end_ts_us - this.viewStartUs) / spanUs) * plotW);
      const bandW = Math.max(3, x1 - x0);
      const isSel = inc.id === this.selectedIncidentId;

      ctx.fillStyle = vis.fill;
      ctx.fillRect(x0, PAD_TOP, bandW, totalInnerH);

      ctx.strokeStyle = vis.color;
      ctx.lineWidth = isSel ? 2 : 1;
      ctx.strokeRect(x0, PAD_TOP, bandW, totalInnerH);

      // Marker header badge: shape icon + text label (never color-only)
      const cx = Math.min(PAD_LEFT + plotW - 46, Math.max(PAD_LEFT + 6, x0 + 6));
      const cy = PAD_TOP + 10;
      const boxW = vis.tag.length * 6.5 + 18;
      ctx.fillStyle = isSel ? "#1e293b" : "#0f172a";
      ctx.fillRect(cx - 5, cy - 8, boxW, 16);
      ctx.strokeStyle = vis.color;
      ctx.lineWidth = isSel ? 1.8 : 1;
      ctx.strokeRect(cx - 5, cy - 8, boxW, 16);

      ctx.fillStyle = vis.color;
      ctx.beginPath();
      if (vis.shape === "tri") {
        ctx.moveTo(cx + 2, cy - 4);
        ctx.lineTo(cx + 6, cy + 3);
        ctx.lineTo(cx - 2, cy + 3);
        ctx.closePath();
        ctx.fill();
      } else if (vis.shape === "diamond") {
        ctx.moveTo(cx + 2, cy - 4);
        ctx.lineTo(cx + 6, cy);
        ctx.lineTo(cx + 2, cy + 4);
        ctx.lineTo(cx - 2, cy);
        ctx.closePath();
        ctx.fill();
      } else if (vis.shape === "sq") {
        ctx.fillRect(cx - 2, cy - 3.5, 7, 7);
      } else if (vis.shape === "dot") {
        ctx.arc(cx + 2, cy, 3.5, 0, Math.PI * 2);
        ctx.fill();
      } else {
        ctx.moveTo(cx - 1.5, cy - 3.5);
        ctx.lineTo(cx + 5.5, cy + 3.5);
        ctx.moveTo(cx + 5.5, cy - 3.5);
        ctx.lineTo(cx - 1.5, cy + 3.5);
        ctx.stroke();
      }

      ctx.fillStyle = "#f8fafc";
      ctx.fillText(vis.tag, cx + 9, cy + 0.5);
    }
    ctx.restore();
  }

  private drawBrushAndCrosshair(plotW: number, totalInnerH: number, spanUs: number): void {
    const ctx = this.ctx;
    if (this.brushStartUs !== null && this.brushEndUs !== null) {
      const b0 = Math.min(this.brushStartUs, this.brushEndUs);
      const b1 = Math.max(this.brushStartUs, this.brushEndUs);
      const x0 = Math.max(PAD_LEFT, PAD_LEFT + ((b0 - this.viewStartUs) / spanUs) * plotW);
      const x1 = Math.min(
        PAD_LEFT + plotW,
        PAD_LEFT + ((b1 - this.viewStartUs) / spanUs) * plotW,
      );
      if (x1 > x0) {
        ctx.fillStyle = COLOR_BRUSH_FILL;
        ctx.fillRect(x0, PAD_TOP, x1 - x0, totalInnerH);
        ctx.strokeStyle = COLOR_BRUSH_BORDER;
        ctx.lineWidth = 1.2;
        ctx.strokeRect(x0, PAD_TOP, x1 - x0, totalInnerH);
      }
    }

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

  private xToTimeUs(clientX: number): number {
    const rect = this.canvas.getBoundingClientRect();
    const plotW = this.plotWidth();
    const u = Math.max(0, Math.min(1, (clientX - rect.left - PAD_LEFT) / plotW));
    return this.viewStartUs + u * (this.viewEndUs - this.viewStartUs);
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
      if (Math.abs(e.clientX - this.pointerDownX) < 4 && this.onIncidentSelect && this.incidents.length > 0) {
        const clickUs = this.xToTimeUs(e.clientX);
        const spanUs = Math.max(1, this.viewEndUs - this.viewStartUs);
        const tolUs = Math.max(500_000, (18 / Math.max(1, this.plotWidth())) * spanUs);
        let best: IncidentRecordJson | null = null;
        let bestDist = Infinity;
        for (const inc of this.incidents) {
          const hitInside = clickUs >= inc.start_ts_us - tolUs && clickUs <= inc.end_ts_us + tolUs;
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
      const retx = data.retxCount[idx] ?? 0;
      const peak = data.peak1msPps[idx] ?? 0;
      const p50 = data.rttP50Us[idx] ?? 0;
      const p99 = data.rttP99Us[idx] ?? 0;

      this.tooltip.innerHTML =
        `<div><strong>t = +${relSec.toFixed(3)}s</strong></div>` +
        `<div style="color:#94a3b8">${iso}</div>` +
        `<div>packets:  <strong>${pkts.toLocaleString()}</strong></div>` +
        `<div>bytes:    <strong>${Number(bytes).toLocaleString()}</strong></div>` +
        `<div>peak 1ms: <strong style="color:#e879f9">${peak.toLocaleString()} pps</strong></div>` +
        `<div>SYN/RST/RTX: <strong style="color:#fb923c">${syn}</strong> / <strong style="color:#f43f5e">${rst}</strong> / <strong style="color:#facc15">${retx}</strong></div>` +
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
