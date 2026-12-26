import {
  BucketFetchCoordinator,
  buildExportPcapUrl,
  fetchFlowPackets,
  fetchFlows,
  fetchIncidents,
  fetchRange,
  fetchStatus,
  selectLodResolutionUs,
  type FlowSortKey,
  type FlowSummaryJson,
  type IncidentKind,
  type IncidentRecordJson,
  type StatusResponse,
} from "./api.ts";
import {
  formatIpv4HostOrder,
  packetTsUs,
  type DecodedPackets,
} from "./decode.ts";
import { makeSyntheticBuckets, TimelineChart } from "./timeline.ts";

const ROW_HEIGHT = 28;
const OVERSCAN = 5;
const MAX_DRILLDOWN_ROWS = 5_000;

interface DrilldownRow {
  relUs: number;
  deltaUs: number;
  dirOut: boolean;
  flagsText: string;
  relSeq: number;
  relAck: number;
  win: number;
  payload: number;
  derived: number;
}

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
}

function formatResLabel(resUs: number): string {
  if (resUs < 1_000_000) return `${Math.round(resUs / 1_000)} ms`;
  return `${Math.round(resUs / 1_000_000)} s`;
}

function formatTcpFlags(flags: number): string {
  const names: string[] = [];
  if (flags & 0x02) names.push("SYN");
  if (flags & 0x10) names.push("ACK");
  if (flags & 0x01) names.push("FIN");
  if (flags & 0x04) names.push("RST");
  if (flags & 0x08) names.push("PSH");
  if (flags & 0x20) names.push("URG");
  return names.length > 0 ? names.join(",") : "-";
}

function formatDerivedBadges(derived: number): string {
  const badges: string[] = [];
  if (derived & 0x01) badges.push('<span class="badge b-retx">RETX</span>');
  if (derived & 0x02) badges.push('<span class="badge b-retx">FAST_RETX</span>');
  if (derived & 0x04) badges.push('<span class="badge b-retx">SPURIOUS</span>');
  if (derived & 0x08) badges.push('<span class="badge b-ooo">OOO</span>');
  if (derived & 0x10) badges.push('<span class="badge b-dup">DUP</span>');
  if (derived & 0x20) badges.push('<span class="badge b-ka">KEEPALIVE</span>');
  if (derived & 0x40) badges.push('<span class="badge b-gap">GAP</span>');
  return badges.join("");
}

function incidentBadgeInfo(kind: IncidentKind): { icon: string; color: string; label: string } {
  switch (kind) {
    case "syn_flood":
      return { icon: "▲", color: "#fb923c", label: "SYN Flood" };
    case "rst_storm":
      return { icon: "◆", color: "#f43f5e", label: "RST Storm" };
    case "retransmit_spike":
      return { icon: "■", color: "#facc15", label: "RETX Spike" };
    case "microburst":
      return { icon: "●", color: "#e879f9", label: "Microburst" };
    case "capture_drop":
      return { icon: "✕", color: "#38bdf8", label: "Capture Drop" };
  }
}

function updateHealthBar(st: StatusResponse): void {
  const pill = byId<HTMLElement>("mode-pill");
  pill.textContent = `${st.mode} • ${st.done ? "done" : "ingesting"}`;
  pill.className = st.done ? "pill ok" : "pill";

  const kindPill = byId<HTMLElement>("traffic-kind-pill");
  if (st.mode === "demo") {
    kindPill.textContent = "synthetic demo traffic • headers only";
  } else if (st.mode === "live") {
    kindPill.textContent = "live capture • headers only";
  } else {
    kindPill.textContent = "replay • headers only";
  }

  const anonPill = byId<HTMLElement>("anon-pill");
  if (st.anonymized) {
    anonPill.style.display = "inline-block";
    anonPill.textContent = `anonymized (${st.anonymize_mode ?? "prefix"})`;
    anonPill.className = "pill res";
  } else {
    anonPill.style.display = "none";
  }

  if (st.detector) {
    const dp = byId<HTMLElement>("detector-mode-pill");
    dp.textContent = st.detector.warmup_done
      ? `${st.detector.capture_mode}`
      : `warmup • ${st.detector.capture_mode}`;
  }

  byId("m-parsed").textContent = st.parsed.toLocaleString();
  byId("m-ignored").textContent = st.ignored.total.toLocaleString();
  byId("m-truncated").textContent = st.truncated.total.toLocaleString();
  byId("m-malformed").textContent = st.malformed.total.toLocaleString();
  byId("m-retries").textContent = st.ring_full_retries.toLocaleString();
  byId("m-flows").textContent = st.active_flows.toLocaleString();
}

async function boot(): Promise<void> {
  const canvas = byId<HTMLCanvasElement>("timeline-canvas");
  const tooltip = byId<HTMLElement>("tooltip");
  const statusNote = byId<HTMLElement>("status-note");
  const resPill = byId<HTMLElement>("res-pill");
  const inspector = byId<HTMLElement>("inspector-panel");
  const flowsTbody = byId<HTMLElement>("flows-tbody");
  const flowsWinLabel = byId<HTMLElement>("flows-window-label");
  const drillFlowLabel = byId<HTMLElement>("drill-flow-label");
  const drillScroll = byId<HTMLElement>("drill-scroll");
  const drillSpacer = byId<HTMLElement>("drill-spacer");
  const drillViewport = byId<HTMLElement>("drill-viewport");
  const btnExport = byId<HTMLAnchorElement>("btn-export");
  const btnExportFlow = byId<HTMLAnchorElement>("btn-export-flow");
  const btnLoadMore = byId<HTMLButtonElement>("btn-load-more");
  const incCountLabel = byId<HTMLElement>("inc-count-label");
  const incidentsList = byId<HTMLElement>("incidents-list");
  const incSelectedLabel = byId<HTMLElement>("inc-selected-label");
  const incExplain = byId<HTMLElement>("incident-explain");
  const btnIncPrev = byId<HTMLButtonElement>("btn-inc-prev");
  const btnIncNext = byId<HTMLButtonElement>("btn-inc-next");

  const coordinator = new BucketFetchCoordinator();
  let availableRes: number[] = [1_000, 10_000, 100_000, 1_000_000, 10_000_000];
  let currentResUs = 100_000;
  let captureMinUs = 0;
  let captureMaxUs = 60_000_000;

  let activeWindowFrom = 0;
  let activeWindowTo = 60_000_000;
  let currentFlows: FlowSummaryJson[] = [];
  let clientSortCol = "bytes";
  let clientSortDesc = true;
  let selectedFlow: FlowSummaryJson | null = null;
  let flowsController: AbortController | null = null;
  let drillController: AbortController | null = null;

  let drillRows: DrilldownRow[] = [];
  let drillFirstTs = 0n;
  let drillPrevTs = 0n;
  const baseSeqByDir: [number | null, number | null] = [null, null];
  const baseAckByDir: [number | null, number | null] = [null, null];
  let drillHasMore = false;
  let drillNextCursorTs = 0n;
  let drillNextCursorSeq = 0;
  let allIncidents: IncidentRecordJson[] = [];
  let selectedIncidentIdx = -1;

  const updateExportHref = (): void => {
    btnExport.href = buildExportPcapUrl(activeWindowFrom, activeWindowTo, null);
  };

  const renderDrilldownViewport = (): void => {
    const totalHeight = drillRows.length * ROW_HEIGHT;
    drillSpacer.style.height = `${totalHeight}px`;
    if (drillRows.length === 0) {
      drillViewport.innerHTML = "";
      return;
    }
    const scrollTop = drillScroll.scrollTop;
    const viewH = drillScroll.clientHeight || 220;
    const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
    const endIdx = Math.min(
      drillRows.length,
      Math.ceil((scrollTop + viewH) / ROW_HEIGHT) + OVERSCAN,
    );
    drillViewport.style.transform = `translateY(${startIdx * ROW_HEIGHT}px)`;

    let html = "";
    for (let i = startIdx; i < endIdx; i++) {
      const r = drillRows[i]!;
      const relStr = `+${(r.relUs / 1_000_000).toFixed(6)}s`;
      const deltaStr = r.deltaUs >= 1_000 ? `${(r.deltaUs / 1_000).toFixed(2)}ms` : `${r.deltaUs}us`;
      const dirArrow = r.dirOut ? "→" : "←";
      html +=
        `<div class="drill-row">` +
        `<span>${relStr}</span>` +
        `<span style="color:#94a3b8">${deltaStr}</span>` +
        `<span style="color:${r.dirOut ? "#38bdf8" : "#2dd4bf"}">${dirArrow}</span>` +
        `<span>${r.flagsText}</span>` +
        `<span>+${r.relSeq.toLocaleString()}</span>` +
        `<span>+${r.relAck.toLocaleString()}</span>` +
        `<span>${r.win}</span>` +
        `<span>${r.payload}B</span>` +
        `<span>${formatDerivedBadges(r.derived)}</span>` +
        `</div>`;
    }
    drillViewport.innerHTML = html;
  };

  drillScroll.addEventListener("scroll", () => {
    renderDrilldownViewport();
  });

  const appendPacketChunk = (flow: FlowSummaryJson, pkts: DecodedPackets): void => {
    for (let i = 0; i < pkts.count && drillRows.length < MAX_DRILLDOWN_ROWS; i++) {
      const ts = packetTsUs(pkts, i);
      if (drillRows.length === 0) {
        drillFirstTs = ts;
        drillPrevTs = ts;
      }
      const srcStr = formatIpv4HostOrder(pkts.srcIp[i] ?? 0);
      const sport = pkts.srcPort[i] ?? 0;
      const dirOut = srcStr === flow.src_ip && sport === flow.src_port;
      const dirIdx: 0 | 1 = dirOut ? 0 : 1;
      const rawSeq = pkts.seq[i] ?? 0;
      const rawAck = pkts.ack[i] ?? 0;
      if (baseSeqByDir[dirIdx] === null) baseSeqByDir[dirIdx] = rawSeq;
      if (baseAckByDir[dirIdx] === null) baseAckByDir[dirIdx] = rawAck;

      const relSeq = (rawSeq - (baseSeqByDir[dirIdx] ?? 0)) >>> 0;
      const relAck = (rawAck - (baseAckByDir[dirIdx] ?? 0)) >>> 0;
      const relUs = Number(ts - drillFirstTs);
      const deltaUs = Number(ts - drillPrevTs);
      drillPrevTs = ts;

      drillRows.push({
        relUs,
        deltaUs,
        dirOut,
        flagsText: formatTcpFlags(pkts.tcpFlags[i] ?? 0),
        relSeq,
        relAck,
        win: pkts.window[i] ?? 0,
        payload: pkts.payloadLen[i] ?? 0,
        derived: pkts.derivedFlags[i] ?? 0,
      });
    }
    drillHasMore = pkts.hasMore && drillRows.length < MAX_DRILLDOWN_ROWS;
    drillNextCursorTs = pkts.nextCursorTsUs;
    drillNextCursorSeq = pkts.nextCursorSeq;
    btnLoadMore.style.display = drillHasMore ? "inline-flex" : "none";
    drillFlowLabel.textContent =
      `#${flow.flow_id} ${flow.src_ip}:${flow.src_port} ↔ ${flow.dst_ip}:${flow.dst_port} [${flow.proto_name}] • ${drillRows.length} rows`;
    renderDrilldownViewport();
  };

  const openFlowDrilldown = async (flow: FlowSummaryJson, append = false): Promise<void> => {
    selectedFlow = flow;
    if (drillController) drillController.abort();
    drillController = new AbortController();

    if (!append) {
      drillRows = [];
      baseSeqByDir[0] = null;
      baseSeqByDir[1] = null;
      baseAckByDir[0] = null;
      baseAckByDir[1] = null;
      drillScroll.scrollTop = 0;
      drillFlowLabel.textContent = `Loading flow #${flow.flow_id}...`;
      btnExportFlow.href = buildExportPcapUrl(activeWindowFrom, activeWindowTo, flow.flow_id);
      btnExportFlow.style.display = "inline-flex";
      btnLoadMore.style.display = "none";
    }

    try {
      const pkts = await fetchFlowPackets(
        flow.flow_id,
        activeWindowFrom,
        activeWindowTo,
        1_000,
        append ? drillNextCursorTs : undefined,
        append ? drillNextCursorSeq : undefined,
        drillController.signal,
      );
      appendPacketChunk(flow, pkts);
      renderFlowsTable();
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      drillFlowLabel.textContent = `Drilldown error: ${String(err)}`;
    }
  };

  btnLoadMore.addEventListener("click", () => {
    if (selectedFlow && drillHasMore) {
      void openFlowDrilldown(selectedFlow, true);
    }
  });

  const renderFlowsTable = (): void => {
    const sorted = [...currentFlows].sort((a, b) => {
      const val = (f: FlowSummaryJson): number => {
        switch (clientSortCol) {
          case "packets":
            return f.packets;
          case "retx":
            return f.retx;
          case "ooo":
            return f.ooo;
          case "dup_acks":
            return f.dup_acks;
          case "rsts":
            return f.rsts;
          case "irtt_us":
            return f.irtt_us ?? -1;
          case "srtt_us":
            return f.srtt_us ?? -1;
          default:
            return f.bytes;
        }
      };
      return clientSortDesc ? val(b) - val(a) : val(a) - val(b);
    });

    let html = "";
    for (const f of sorted) {
      const isSel = selectedFlow?.flow_id === f.flow_id;
      const irtt = f.irtt_us !== null ? `${f.irtt_us}us` : "-";
      const srtt = f.srtt_us !== null ? `${Math.round(f.srtt_us)}us` : "-";
      html +=
        `<tr class="flow-row${isSel ? " selected" : ""}" data-flow-id="${f.flow_id}">` +
        `<td>${f.src_ip}:${f.src_port} ↔ ${f.dst_ip}:${f.dst_port}</td>` +
        `<td>${f.proto_name}</td>` +
        `<td class="num">${f.packets.toLocaleString()}</td>` +
        `<td class="num">${f.bytes.toLocaleString()}</td>` +
        `<td class="num" style="color:${f.retx > 0 ? "#facc15" : "inherit"}">${f.retx}</td>` +
        `<td class="num">${f.ooo}</td>` +
        `<td class="num">${f.dup_acks}</td>` +
        `<td class="num" style="color:${f.rsts > 0 ? "#f43f5e" : "inherit"}">${f.rsts}</td>` +
        `<td class="num">${irtt}</td>` +
        `<td class="num">${srtt}</td>` +
        `</tr>`;
    }
    flowsTbody.innerHTML = html;
  };

  flowsTbody.addEventListener("click", (e) => {
    const tr = (e.target as HTMLElement).closest<HTMLTableRowElement>("tr[data-flow-id]");
    if (!tr) return;
    const fid = Number(tr.dataset["flowId"]);
    const flow = currentFlows.find((f) => f.flow_id === fid);
    if (flow) {
      void openFlowDrilldown(flow, false);
    }
  });

  document.querySelectorAll<HTMLTableCellElement>("th[data-sort]").forEach((th) => {
    th.addEventListener("click", () => {
      const col = th.dataset["sort"] ?? "bytes";
      if (clientSortCol === col) {
        clientSortDesc = !clientSortDesc;
      } else {
        clientSortCol = col;
        clientSortDesc = true;
      }
      if (col === "bytes" || col === "packets" || col === "retx") {
        void loadTopFlows(activeWindowFrom, activeWindowTo, col as FlowSortKey);
      } else {
        renderFlowsTable();
      }
    });
  });

  const loadTopFlows = async (
    fromUs: number,
    toUs: number,
    sort: FlowSortKey = "bytes",
    filterStr = "",
  ): Promise<void> => {
    activeWindowFrom = Math.max(0, Math.floor(fromUs));
    activeWindowTo = Math.max(activeWindowFrom, Math.ceil(toUs));
    updateExportHref();
    inspector.classList.add("open");
    const rel0 = ((activeWindowFrom - captureMinUs) / 1_000_000).toFixed(2);
    const rel1 = ((activeWindowTo - captureMinUs) / 1_000_000).toFixed(2);
    flowsWinLabel.textContent = filterStr
      ? `[+${rel0}s .. +${rel1}s] • ${filterStr}`
      : `[+${rel0}s .. +${rel1}s]`;

    if (flowsController) flowsController.abort();
    flowsController = new AbortController();
    try {
      const resp = await fetchFlows(
        activeWindowFrom,
        activeWindowTo,
        sort,
        200,
        filterStr,
        flowsController.signal,
      );
      currentFlows = resp.flows;
      renderFlowsTable();
      if (currentFlows.length > 0 && selectedFlow === null) {
        void openFlowDrilldown(currentFlows[0]!, false);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      statusNote.textContent = `Flows fetch error: ${String(err)}`;
    }
  };

  const renderIncidentList = (): void => {
    incCountLabel.textContent = `${allIncidents.length} marker${allIncidents.length === 1 ? "" : "s"}`;
    if (allIncidents.length === 0) {
      incidentsList.innerHTML = `<div class="panel-sub" style="padding:6px">No incidents detected.</div>`;
      return;
    }
    let html = "";
    for (let i = 0; i < allIncidents.length; i++) {
      const inc = allIncidents[i]!;
      const info = incidentBadgeInfo(inc.kind);
      const t0 = ((inc.start_ts_us - captureMinUs) / 1_000_000).toFixed(1);
      const t1 = ((inc.end_ts_us - captureMinUs) / 1_000_000).toFixed(1);
      const isSel = i === selectedIncidentIdx;
      html +=
        `<button type="button" class="inc-item${isSel ? " selected" : ""}" data-inc-idx="${i}">` +
        `<span><span style="color:${info.color}">${info.icon}</span> <strong>${info.label}</strong> ` +
        `<span class="badge">${inc.severity.toUpperCase()}</span></span>` +
        `<span class="panel-sub">+${t0}s..+${t1}s</span>` +
        `</button>`;
    }
    incidentsList.innerHTML = html;
  };

  const selectIncident = (idx: number, zoom = true): void => {
    if (idx < 0 || idx >= allIncidents.length) return;
    selectedIncidentIdx = idx;
    const inc = allIncidents[idx]!;
    const info = incidentBadgeInfo(inc.kind);
    const t0 = ((inc.start_ts_us - captureMinUs) / 1_000_000).toFixed(2);
    const t1 = ((inc.end_ts_us - captureMinUs) / 1_000_000).toFixed(2);

    incSelectedLabel.textContent = `#${inc.id} ${info.label} (+${t0}s..+${t1}s)`;
    const offHtml =
      inc.offenders.length > 0
        ? inc.offenders
            .slice(0, 6)
            .map(
              (o) =>
                `<button type="button" class="offender-chip" data-kind="${o.kind}" data-ip="${o.ip}" data-flow-id="${o.flow_id ?? ""}">` +
                `${o.label} (${o.count.toLocaleString()})</button>`,
            )
            .join("")
        : `<span class="panel-sub">none attributed</span>`;

    incExplain.innerHTML =
      `<div><strong style="color:${info.color}">${info.icon} ${info.label}</strong> ` +
      `<span class="badge">${inc.severity.toUpperCase()}</span> ` +
      `<span class="pill">mode: ${inc.capture_mode}</span></div>` +
      `<div class="inc-metrics-row">` +
      `<span>observed peak: <strong>${inc.peak_value.toFixed(1)}</strong></span>` +
      `<span>threshold: <strong>${inc.threshold_value.toFixed(1)}</strong></span>` +
      `<span>baseline median: <strong>${inc.baseline_median.toFixed(1)}</strong></span>` +
      `</div>` +
      `<div>${inc.summary}</div>` +
      `<div style="margin-top:4px">Top offenders (click to drill): ${offHtml}</div>` +
      `<div class="inc-caveat">Note: statistical heuristic marker from header timing/flags only — not definitive attack attribution.</div>`;

    renderIncidentList();
    if (zoom) {
      chart.zoomToIncident(inc);
      selectedFlow = null;
      void loadTopFlows(inc.start_ts_us, inc.end_ts_us + 1, "bytes");
    } else {
      chart.setSelectedIncidentId(inc.id);
    }
  };

  incidentsList.addEventListener("click", (e) => {
    const btn = (e.target as HTMLElement).closest<HTMLButtonElement>("button[data-inc-idx]");
    if (!btn) return;
    selectIncident(Number(btn.dataset["incIdx"]), true);
  });

  incExplain.addEventListener("click", (e) => {
    const chip = (e.target as HTMLElement).closest<HTMLButtonElement>("button.offender-chip");
    if (!chip || selectedIncidentIdx < 0) return;
    const inc = allIncidents[selectedIncidentIdx]!;
    const kind = chip.dataset["kind"];
    const ip = chip.dataset["ip"] ?? "";
    const fidStr = chip.dataset["flowId"] ?? "";
    selectedFlow = null;
    if (kind === "flow" && fidStr) {
      void loadTopFlows(inc.start_ts_us, inc.end_ts_us + 1, "bytes", `flow=${fidStr}`);
    } else if (ip) {
      void loadTopFlows(inc.start_ts_us, inc.end_ts_us + 1, "bytes", `ip=${ip}`);
    }
  });

  btnIncPrev.addEventListener("click", () => {
    if (allIncidents.length === 0) return;
    const nextIdx = selectedIncidentIdx <= 0 ? allIncidents.length - 1 : selectedIncidentIdx - 1;
    selectIncident(nextIdx, true);
  });

  btnIncNext.addEventListener("click", () => {
    if (allIncidents.length === 0) return;
    const nextIdx = (selectedIncidentIdx + 1) % allIncidents.length;
    selectIncident(nextIdx, true);
  });

  let debounceTimer: number | null = null;
  const chart = new TimelineChart(
    canvas,
    tooltip,
    (fromUs, toUs, px) => {
      if (debounceTimer !== null) {
        window.clearTimeout(debounceTimer);
      }
      debounceTimer = window.setTimeout(() => {
        currentResUs = selectLodResolutionUs(toUs - fromUs, px, currentResUs, availableRes);
        resPill.textContent = `resolution: ${formatResLabel(currentResUs)}`;
        void coordinator.load(
          fromUs,
          toUs,
          px,
          currentResUs,
          (fallback) => chart.setData(fallback),
          (buckets) => {
            resPill.textContent = `resolution: ${formatResLabel(Number(buckets.resUs))}`;
            chart.setData(buckets);
          },
          (err) => {
            statusNote.textContent = `Bucket fetch error: ${String(err)}`;
          },
        );
      }, 45);
    },
    (brush0, brush1) => {
      selectedFlow = null;
      void loadTopFlows(brush0, brush1, "bytes");
    },
    (inc) => {
      const idx = allIncidents.findIndex((x) => x.id === inc.id);
      if (idx >= 0) {
        selectIncident(idx, true);
      }
    },
  );

  // Expose minimal debug/benchmark handle on window for Playwright & headless measurement
  (
    window as unknown as {
      __ncTimeline?: {
        chart: TimelineChart;
        makeSyntheticBuckets: typeof makeSyntheticBuckets;
        openFlowInspector: () => Promise<void>;
      };
    }
  ).__ncTimeline = {
    chart,
    makeSyntheticBuckets,
    openFlowInspector: async () => {
      const { fromUs, toUs } = chart.getViewRange();
      await loadTopFlows(fromUs, toUs, "bytes");
    },
  };

  byId<HTMLButtonElement>("btn-reset").addEventListener("click", () => {
    chart.resetZoom();
  });
  byId<HTMLButtonElement>("btn-inspect").addEventListener("click", () => {
    const { fromUs, toUs } = chart.getViewRange();
    void loadTopFlows(fromUs, toUs, "bytes");
  });
  byId<HTMLButtonElement>("btn-clear-brush").addEventListener("click", () => {
    chart.setBrushRange(null, null);
    selectedFlow = null;
    inspector.classList.remove("open");
  });

  const pollUntilDone = async (): Promise<void> => {
    for (let attempt = 0; ; attempt++) {
      const [st, range, incResp] = await Promise.all([
        fetchStatus(),
        fetchRange(),
        fetchIncidents(),
      ]);
      updateHealthBar(st);
      allIncidents = incResp.incidents;
      chart.setIncidents(allIncidents);
      renderIncidentList();
      if (allIncidents.length > 0 && selectedIncidentIdx < 0) {
        selectIncident(0, false);
      }
      if (range.resolutions_us.length > 0) {
        availableRes = range.resolutions_us;
      }
      if (range.min_ts_us !== null && range.max_ts_us !== null) {
        captureMinUs = range.min_ts_us;
        captureMaxUs = range.max_ts_us;
        if (attempt === 0 || (st.mode === "replay" && !st.done)) {
          chart.setCaptureBounds(range.min_ts_us, range.max_ts_us);
          activeWindowFrom = range.min_ts_us;
          activeWindowTo = range.max_ts_us;
          updateExportHref();
        }
        const px = chart.plotWidth();
        const curView = chart.getViewRange();
        const qFrom = st.mode === "live" && attempt > 0 ? curView.fromUs : range.min_ts_us;
        const qTo = st.mode === "live" && attempt > 0 ? curView.toUs : range.max_ts_us;
        currentResUs = selectLodResolutionUs(
          qTo - qFrom,
          px,
          currentResUs,
          availableRes,
        );
        await coordinator.load(
          qFrom,
          qTo,
          px,
          currentResUs,
          (fallback) => chart.setData(fallback),
          (buckets) => {
            resPill.textContent = `resolution: ${formatResLabel(Number(buckets.resUs))}`;
            chart.setData(buckets);
          },
          (err) => {
            statusNote.textContent = `Bucket fetch error: ${String(err)}`;
          },
        );
      }
      if (st.done && st.parsed === 0) {
        statusNote.textContent =
          "No IPv4/TCP/UDP packets decoded (see ignored/truncated/malformed counters above).";
      }
      if (st.done || (st.mode !== "live" && attempt >= 60)) {
        break;
      }
      await new Promise((r) => window.setTimeout(r, st.mode === "live" ? 1_000 : 150));
    }
  };

  await pollUntilDone();
}

void boot().catch((err) => {
  const note = document.getElementById("status-note");
  if (note) {
    note.textContent = `Startup error: ${String(err)}`;
  }
});
