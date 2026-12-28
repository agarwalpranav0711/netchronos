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
import {
  formatPaperSpeed,
  formatTimecode,
  makeSyntheticBuckets,
  TimelineChart,
  type ThemeMode,
} from "./timeline.ts";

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

function incidentBadgeInfo(kind: IncidentKind): { icon: string; varColor: string; label: string } {
  switch (kind) {
    case "syn_flood":
      return { icon: "▲", varColor: "var(--vermilion)", label: "SYN Flood" };
    case "rst_storm":
      return { icon: "◆", varColor: "var(--vermilion)", label: "RST Storm" };
    case "retransmit_spike":
      return { icon: "■", varColor: "var(--ochre)", label: "RETX Spike" };
    case "microburst":
      return { icon: "●", varColor: "var(--teal)", label: "Microburst" };
    case "capture_drop":
      return { icon: "✕", varColor: "var(--graphite)", label: "Capture Drop" };
  }
}

function updateHealthBar(st: StatusResponse): void {
  const pill = byId<HTMLElement>("mode-pill");
  pill.textContent = `${st.mode.toUpperCase()} • ${st.done ? "DONE" : "INGESTING"}`;
  pill.className = st.done ? "stamp ok" : "stamp";

  const kindPill = byId<HTMLElement>("traffic-kind-pill");
  if (st.mode === "demo") {
    kindPill.textContent = "SYNTHETIC DEMO TRAFFIC • HEADERS ONLY";
  } else if (st.mode === "live") {
    kindPill.textContent = "LIVE (EXPERIMENTAL) • HEADERS ONLY";
  } else {
    kindPill.textContent = "REPLAY • HEADERS ONLY";
  }

  const anonPill = byId<HTMLElement>("anon-pill");
  if (st.anonymized) {
    anonPill.style.display = "inline-block";
    anonPill.textContent = `ANONYMIZED (${st.anonymize_mode ?? "prefix"})`;
  } else {
    anonPill.style.display = "none";
  }

  if (st.detector) {
    const dp = byId<HTMLElement>("detector-mode-pill");
    dp.textContent = st.detector.warmup_done
      ? st.detector.capture_mode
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
  const timecodeReadout = byId<HTMLElement>("timecode-readout");
  const inspector = byId<HTMLElement>("inspector-panel");
  const flowsTbody = byId<HTMLElement>("flows-tbody");
  const flowsWinLabel = byId<HTMLElement>("flows-window-label");
  const drillFlowLabel = byId<HTMLElement>("drill-flow-label");
  const drillScroll = byId<HTMLElement>("drill-scroll");
  const drillSpacer = byId<HTMLElement>("drill-spacer");
  const drillViewport = byId<HTMLElement>("drill-viewport");
  const btnRewind = byId<HTMLButtonElement>("btn-rewind");
  const btnTheme = byId<HTMLButtonElement>("btn-theme");
  const btnHelp = byId<HTMLButtonElement>("btn-help");
  const btnHelpClose = byId<HTMLButtonElement>("btn-help-close");
  const helpOverlay = byId<HTMLElement>("help-overlay");
  const btnExport = byId<HTMLAnchorElement>("btn-export");
  const btnExportFlow = byId<HTMLAnchorElement>("btn-export-flow");
  const btnLoadMore = byId<HTMLButtonElement>("btn-load-more");
  const incCountLabel = byId<HTMLElement>("inc-count-label");
  const incidentsList = byId<HTMLElement>("incidents-list");
  const incSelectedLabel = byId<HTMLElement>("inc-selected-label");
  const incExplain = byId<HTMLElement>("incident-explain");
  const btnIncPrev = byId<HTMLButtonElement>("btn-inc-prev");
  const btnIncNext = byId<HTMLButtonElement>("btn-inc-next");
  const captionText = byId<HTMLElement>("caption-text");
  const captionSub = byId<HTMLElement>("caption-sub");
  const presentEndcard = byId<HTMLElement>("present-endcard");

  const params = new URLSearchParams(window.location.search);
  let themeMode: ThemeMode = params.get("theme") === "night" ? "night" : "paper";
  let presentMode = params.get("present") === "1";

  const coordinator = new BucketFetchCoordinator();
  let availableRes: number[] = [1_000, 10_000, 100_000, 1_000_000, 10_000_000];
  let currentResUs = 1_000_000;
  let captureMinUs = 0;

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

  const updatePaperSpeedBadge = (resUs: number): void => {
    const label = formatPaperSpeed(resUs);
    resPill.textContent = `PAPER SPEED ${label}`;
    chart.setPaperSpeedUs(resUs);
  };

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
        `<span style="color:var(--graphite)">${deltaStr}</span>` +
        `<span style="color:${r.dirOut ? "var(--ink-blue)" : "var(--teal)"}">${dirArrow}</span>` +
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
        `<td class="num" style="color:${f.retx > 0 ? "var(--ochre)" : "inherit"};font-weight:${f.retx > 0 ? "700" : "400"}">${f.retx}</td>` +
        `<td class="num">${f.ooo}</td>` +
        `<td class="num">${f.dup_acks}</td>` +
        `<td class="num" style="color:${f.rsts > 0 ? "var(--vermilion)" : "inherit"};font-weight:${f.rsts > 0 ? "700" : "400"}">${f.rsts}</td>` +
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
      incidentsList.innerHTML = `<div class="panel-sub" style="padding:8px">No incidents detected.</div>`;
      return;
    }
    let html = "";
    for (let i = 0; i < allIncidents.length; i++) {
      const inc = allIncidents[i]!;
      const info = incidentBadgeInfo(inc.kind);
      const tc = formatTimecode(inc.start_ts_us, captureMinUs);
      const isSel = i === selectedIncidentIdx;
      const num = String(i + 1).padStart(2, "0");
      html +=
        `<button type="button" class="inc-item${isSel ? " selected" : ""}" data-inc-idx="${i}">` +
        `<span class="inc-seq">${num}</span>` +
        `<span class="inc-tc">${tc}</span>` +
        `<span><span style="color:${info.varColor}">${info.icon}</span> <strong>${info.label}</strong></span>` +
        `<span class="inc-sev ${inc.severity}">${inc.severity.toUpperCase()}</span>` +
        `</button>`;
    }
    incidentsList.innerHTML = html;
  };

  const populateIncidentExplain = (inc: IncidentRecordJson): void => {
    const info = incidentBadgeInfo(inc.kind);
    const t0 = formatTimecode(inc.start_ts_us, captureMinUs);
    const t1 = formatTimecode(inc.end_ts_us, captureMinUs);

    incSelectedLabel.textContent = `#${inc.id} ${info.label} (${t0}..${t1})`;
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
      `<div><strong style="color:${info.varColor}">${info.icon} ${info.label}</strong> ` +
      `<span class="inc-sev ${inc.severity}">${inc.severity.toUpperCase()}</span> ` +
      `<span class="stamp">mode: ${inc.capture_mode}</span></div>` +
      `<div class="inc-metrics-row">` +
      `<span>observed peak: <strong>${inc.peak_value.toFixed(1)}</strong></span>` +
      `<span>threshold: <strong>${inc.threshold_value.toFixed(1)}</strong></span>` +
      `<span>baseline median: <strong>${inc.baseline_median.toFixed(1)}</strong></span>` +
      `</div>` +
      `<div>${inc.summary}</div>` +
      `<div style="margin-top:4px">Top offenders (click to drill): ${offHtml}</div>` +
      `<div class="inc-caveat">Note: statistical heuristic marker from header timing/flags only — not definitive attack attribution.</div>`;
  };

  const selectIncident = (idx: number, zoom = true): void => {
    if (idx < 0 || idx >= allIncidents.length) return;
    selectedIncidentIdx = idx;
    const inc = allIncidents[idx]!;
    populateIncidentExplain(inc);
    renderIncidentList();
    if (zoom) {
      chart.zoomToIncident(inc);
      selectedFlow = null;
      void loadTopFlows(inc.start_ts_us, inc.end_ts_us + 1, "bytes");
    } else {
      chart.setSelectedIncidentId(inc.id);
    }
  };

  const rewindToSelectedIncident = (): void => {
    if (allIncidents.length === 0) return;
    const idx = selectedIncidentIdx >= 0 ? selectedIncidentIdx : 0;
    selectedIncidentIdx = idx;
    const inc = allIncidents[idx]!;
    populateIncidentExplain(inc);
    renderIncidentList();
    chart.rewindToIncident(inc, () => {
      selectedFlow = null;
      void loadTopFlows(inc.start_ts_us, inc.end_ts_us + 1, "bytes");
    });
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
        updatePaperSpeedBadge(currentResUs);
        void coordinator.load(
          fromUs,
          toUs,
          px,
          currentResUs,
          (fallback) => chart.setData(fallback),
          (buckets) => {
            updatePaperSpeedBadge(Number(buckets.resUs));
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
    (tsUs) => {
      const t = tsUs ?? captureMinUs;
      timecodeReadout.textContent = formatTimecode(t, captureMinUs);
    },
  );

  const applyTheme = (mode: ThemeMode): void => {
    themeMode = mode;
    document.documentElement.setAttribute("data-theme", mode);
    btnTheme.textContent = mode === "night" ? "Paper [T]" : "Night [T]";
    chart.setTheme(mode);
  };

  const applyPresentMode = (enabled: boolean): void => {
    presentMode = enabled;
    document.body.classList.toggle("present-mode", enabled);
    chart.scheduleDraw();
  };

  applyTheme(themeMode);
  applyPresentMode(presentMode);
  if (params.get("caption")) {
    captionText.textContent = params.get("caption") ?? "";
  }

  btnRewind.addEventListener("click", () => {
    rewindToSelectedIncident();
  });

  btnTheme.addEventListener("click", () => {
    applyTheme(themeMode === "paper" ? "night" : "paper");
  });

  const setHelpOpen = (open: boolean): void => {
    helpOverlay.classList.toggle("open", open);
  };

  btnHelp.addEventListener("click", () => {
    setHelpOpen(!helpOverlay.classList.contains("open"));
  });

  btnHelpClose.addEventListener("click", () => {
    setHelpOpen(false);
  });

  helpOverlay.addEventListener("click", (e) => {
    if (e.target === helpOverlay) setHelpOpen(false);
  });

  window.addEventListener("keydown", (e) => {
    const tag = (e.target as HTMLElement | null)?.tagName;
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;

    if (e.key === "Escape") {
      if (helpOverlay.classList.contains("open")) {
        setHelpOpen(false);
        return;
      }
      presentEndcard.classList.remove("open");
      chart.cancelRewind();
      chart.setBrushRange(null, null);
      chart.setSelectedIncidentId(null);
      selectedIncidentIdx = -1;
      selectedFlow = null;
      inspector.classList.remove("open");
      renderIncidentList();
      return;
    }

    if (e.key === "?") {
      e.preventDefault();
      setHelpOpen(!helpOverlay.classList.contains("open"));
      return;
    }
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      chart.panByFraction(-0.15);
      return;
    }
    if (e.key === "ArrowRight") {
      e.preventDefault();
      chart.panByFraction(0.15);
      return;
    }
    if (e.key === "+" || e.key === "=") {
      e.preventDefault();
      chart.zoomByFactor(0.65);
      return;
    }
    if (e.key === "-" || e.key === "_") {
      e.preventDefault();
      chart.zoomByFactor(1.54);
      return;
    }
    if (e.key === "[") {
      e.preventDefault();
      btnIncPrev.click();
      return;
    }
    if (e.key === "]") {
      e.preventDefault();
      btnIncNext.click();
      return;
    }
    if (e.key === "r" || e.key === "R") {
      e.preventDefault();
      rewindToSelectedIncident();
      return;
    }
    if (e.key === "p" || e.key === "P") {
      e.preventDefault();
      applyPresentMode(!presentMode);
      return;
    }
    if (e.key === "t" || e.key === "T") {
      e.preventDefault();
      applyTheme(themeMode === "paper" ? "night" : "paper");
    }
  });

  // Minimal automation handle for Playwright smoke tests, benchmarks, and demo capture
  (
    window as unknown as {
      __ncTimeline?: {
        chart: TimelineChart;
        makeSyntheticBuckets: typeof makeSyntheticBuckets;
        openFlowInspector: () => Promise<void>;
        rewindToSelected: () => void;
        selectIncidentByIndex: (idx: number, zoom?: boolean) => void;
        setCaption: (main: string, sub?: string) => void;
        setEndCard: (visible: boolean) => void;
        setTheme: (mode: ThemeMode) => void;
        setPresentMode: (enabled: boolean) => void;
      };
    }
  ).__ncTimeline = {
    chart,
    makeSyntheticBuckets,
    openFlowInspector: async () => {
      const { fromUs, toUs } = chart.getViewRange();
      await loadTopFlows(fromUs, toUs, "bytes");
    },
    rewindToSelected: rewindToSelectedIncident,
    selectIncidentByIndex: selectIncident,
    setCaption: (main: string, sub?: string) => {
      captionText.textContent = main;
      if (sub !== undefined) captionSub.textContent = sub;
    },
    setEndCard: (visible: boolean) => {
      presentEndcard.classList.toggle("open", visible);
      presentEndcard.setAttribute("aria-hidden", visible ? "false" : "true");
    },
    setTheme: applyTheme,
    setPresentMode: applyPresentMode,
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
      if (range.resolutions_us.length > 0) {
        availableRes = range.resolutions_us;
      }
      if (range.min_ts_us !== null) {
        captureMinUs = range.min_ts_us;
      }
      allIncidents = incResp.incidents;
      chart.setIncidents(allIncidents);
      renderIncidentList();
      if (allIncidents.length > 0 && selectedIncidentIdx < 0) {
        selectIncident(0, false);
      }
      if (range.min_ts_us !== null && range.max_ts_us !== null) {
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
        updatePaperSpeedBadge(currentResUs);
        await coordinator.load(
          qFrom,
          qTo,
          px,
          currentResUs,
          (fallback) => chart.setData(fallback),
          (buckets) => {
            updatePaperSpeedBadge(Number(buckets.resUs));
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
  console.error("NetChronos boot failed:", err);
  const note = document.getElementById("status-note");
  if (note) {
    note.textContent = `Boot error: ${String(err)}`;
  }
});
