import { BucketChunkCache } from "./cache.ts";
import {
  decodeBuckets,
  decodePackets,
  type DecodedBuckets,
  type DecodedPackets,
} from "./decode.ts";

export interface ReasonCounts {
  total: number;
  by_reason: Record<string, number>;
}

export interface DetectorStatus {
  warmup_done: boolean;
  capture_mode: string;
  incident_count: number;
}

export interface StatusResponse {
  mode: string;
  done: boolean;
  anonymized?: boolean;
  anonymize_mode?: string;
  packets_read: number;
  parsed: number;
  ignored: ReasonCounts;
  truncated: ReasonCounts;
  malformed: ReasonCounts;
  clock_clamped: number;
  ring_full_retries: number;
  blocks: number;
  bytes_on_disk: number;
  min_ts_us: number | null;
  max_ts_us: number | null;
  active_flows: number;
  flow_evictions: number;
  late_packets: number;
  detector?: DetectorStatus;
}

export type IncidentKind =
  | "syn_flood"
  | "rst_storm"
  | "retransmit_spike"
  | "microburst"
  | "capture_drop";

export interface IncidentOffenderJson {
  kind: "ip" | "flow";
  label: string;
  ip: string;
  flow_id: number | null;
  count: number;
}

export interface IncidentRecordJson {
  id: number;
  kind: IncidentKind;
  severity: "info" | "warn" | "crit";
  start_ts_us: number;
  end_ts_us: number;
  peak_ts_us: number;
  peak_value: number;
  threshold_value: number;
  baseline_median: number;
  capture_mode: string;
  offenders: IncidentOffenderJson[];
  summary: string;
}

export interface IncidentsResponse {
  incidents: IncidentRecordJson[];
  total_incidents: number;
  detector_mode: string;
  warmup_done: boolean;
  caveat: string;
}

export interface RangeResponse {
  min_ts_us: number | null;
  max_ts_us: number | null;
  sealed_before_ts_us: number;
  resolutions_us: number[];
  late_packets: number;
}

export type FlowSortKey = "bytes" | "packets" | "retx" | "rtt_p99";

export interface FlowSummaryJson {
  flow_id: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  proto: number;
  proto_name: string;
  first_ts_us: number;
  last_ts_us: number;
  packets: number;
  bytes: number;
  packets_dir0: number;
  packets_dir1: number;
  bytes_dir0: number;
  bytes_dir1: number;
  retx: number;
  ooo: number;
  dup_acks: number;
  rsts: number;
  irtt_us: number | null;
  srtt_us: number | null;
  rtt_p99_us: number;
  flags: number;
}

export interface FlowsResponse {
  flows: FlowSummaryJson[];
  total_flows: number;
}

export const ALL_RESOLUTIONS_US = [1_000, 10_000, 100_000, 1_000_000, 10_000_000] as const;
const MAX_UI_BUCKETS = 4_096;

/**
 * LOD hysteresis controller (`D16` §D.1): keeps buckets/px inside `[0.5, 2.0]`,
 * switches finer only when `<= 1.8`, switches coarser only when `> 2.8`, and caps at `4096`.
 */
export function selectLodResolutionUs(
  spanUs: number,
  pxWidth: number,
  currentResUs: number,
  available: readonly number[],
): number {
  const levels = available.length > 0 ? available : ALL_RESOLUTIONS_US;
  const px = Math.max(100, pxWidth);
  let idx = levels.indexOf(currentResUs);
  if (idx < 0) {
    idx = levels.length - 1;
  }

  // Step coarser if current density > 2.8 buckets/px OR viewport would exceed 4096 buckets.
  while (idx < levels.length - 1) {
    const res = levels[idx]!;
    const countEst = spanUs / res;
    const density = countEst / px;
    if (density > 2.8 || countEst > MAX_UI_BUCKETS) {
      idx++;
    } else {
      break;
    }
  }

  // Step finer if density <= 1.8 AND next finer stays within <= 2.6 buckets/px and <= 4096 buckets.
  while (idx > 0) {
    const curRes = levels[idx]!;
    const finerRes = levels[idx - 1]!;
    const curDensity = spanUs / curRes / px;
    const finerEst = spanUs / finerRes;
    const finerDensity = finerEst / px;
    if (curDensity <= 1.8 && finerDensity <= 2.6 && finerEst <= MAX_UI_BUCKETS) {
      idx--;
    } else {
      break;
    }
  }

  return levels[idx] ?? 1_000_000;
}

export async function fetchStatus(signal?: AbortSignal): Promise<StatusResponse> {
  const resp = await fetch("/api/v1/status", { signal });
  if (!resp.ok) {
    throw new Error(`/api/v1/status HTTP ${resp.status}`);
  }
  return (await resp.json()) as StatusResponse;
}

export async function fetchRange(signal?: AbortSignal): Promise<RangeResponse> {
  const resp = await fetch("/api/v1/range", { signal });
  if (!resp.ok) {
    throw new Error(`/api/v1/range HTTP ${resp.status}`);
  }
  return (await resp.json()) as RangeResponse;
}

export async function fetchIncidents(
  fromUs?: number,
  toUs?: number,
  signal?: AbortSignal,
): Promise<IncidentsResponse> {
  const params: string[] = [];
  if (fromUs !== undefined) params.push(`from=${Math.max(0, Math.floor(fromUs))}`);
  if (toUs !== undefined) params.push(`to=${Math.max(0, Math.ceil(toUs))}`);
  const q = params.length > 0 ? `?${params.join("&")}` : "";
  const resp = await fetch(`/api/v1/incidents${q}`, { signal });
  if (!resp.ok) {
    throw new Error(`/api/v1/incidents HTTP ${resp.status}`);
  }
  return (await resp.json()) as IncidentsResponse;
}

export async function fetchBuckets(
  fromUs: number,
  toUs: number,
  px: number,
  resUs?: number,
  signal?: AbortSignal,
): Promise<DecodedBuckets> {
  const f = Math.max(0, Math.floor(fromUs));
  const t = Math.max(f, Math.ceil(toUs));
  const p = Math.max(1, Math.round(px));
  const resParam = resUs !== undefined ? `&res=${resUs}` : "";
  const resp = await fetch(`/api/v1/buckets?from=${f}&to=${t}&px=${p}${resParam}`, { signal });
  if (!resp.ok) {
    throw new Error(`/api/v1/buckets HTTP ${resp.status}`);
  }
  const buf = await resp.arrayBuffer();
  return decodeBuckets(buf);
}

export async function fetchFlows(
  fromUs: number,
  toUs: number,
  sort: FlowSortKey = "bytes",
  top = 100,
  filter = "",
  signal?: AbortSignal,
): Promise<FlowsResponse> {
  const f = Math.max(0, Math.floor(fromUs));
  const t = Math.max(f, Math.ceil(toUs));
  const flt = filter.trim() ? `&filter=${encodeURIComponent(filter.trim())}` : "";
  const resp = await fetch(`/api/v1/flows?from=${f}&to=${t}&sort=${sort}&top=${top}${flt}`, {
    signal,
  });
  if (!resp.ok) {
    throw new Error(`/api/v1/flows HTTP ${resp.status}`);
  }
  return (await resp.json()) as FlowsResponse;
}

export async function fetchFlowPackets(
  flowId: number,
  fromUs: number,
  toUs: number,
  limit = 5000,
  cursorTs?: bigint,
  cursorSeq?: number,
  signal?: AbortSignal,
): Promise<DecodedPackets> {
  const f = Math.max(0, Math.floor(fromUs));
  const t = Math.max(f, Math.ceil(toUs));
  const cursorQ =
    cursorTs !== undefined && cursorSeq !== undefined
      ? `&cursor_ts=${cursorTs.toString()}&cursor_seq=${cursorSeq}`
      : "";
  const resp = await fetch(
    `/api/v1/flows/${flowId}/packets?from=${f}&to=${t}&limit=${limit}${cursorQ}`,
    { signal },
  );
  if (!resp.ok) {
    throw new Error(`/api/v1/flows/${flowId}/packets HTTP ${resp.status}`);
  }
  const buf = await resp.arrayBuffer();
  return decodePackets(buf);
}

export function buildExportPcapUrl(fromUs: number, toUs: number, flowId?: number | null): string {
  const f = Math.max(0, Math.floor(fromUs));
  const t = Math.max(f, Math.ceil(toUs));
  const flt = flowId != null ? `&filter=${encodeURIComponent(`flow=${flowId}`)}` : "";
  return `/api/v1/export.pcap?from=${f}&to=${t}${flt}`;
}

/** Coordinates in-flight bucket requests using sealed LRU cache + `AbortController` + generation IDs. */
export class BucketFetchCoordinator {
  private currentGen = 0;
  private controller: AbortController | null = null;
  readonly cache = new BucketChunkCache(256);

  async load(
    fromUs: number,
    toUs: number,
    px: number,
    resUs: number,
    onOptimistic: (buckets: DecodedBuckets) => void,
    onData: (buckets: DecodedBuckets) => void,
    onError: (err: unknown) => void,
  ): Promise<void> {
    const f = Math.max(0, Math.floor(fromUs));
    const t = Math.max(f, Math.ceil(toUs));
    const p = Math.max(1, Math.round(px));
    const key = BucketChunkCache.makeKey(resUs, f, t, p);
    const cached = this.cache.get(key);
    if (cached !== undefined) {
      this.currentGen++;
      onData(cached);
      return;
    }

    const fallback = this.cache.findCoarserFallback(f, t);
    if (fallback !== null) {
      onOptimistic(fallback);
    }

    if (this.controller !== null) {
      this.controller.abort();
    }
    const gen = ++this.currentGen;
    const ctrl = new AbortController();
    this.controller = ctrl;

    try {
      const data = await fetchBuckets(f, t, p, resUs, ctrl.signal);
      this.cache.put(key, data);
      if (gen === this.currentGen) {
        onData(data);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") {
        return;
      }
      if (gen === this.currentGen) {
        onError(err);
      }
    }
  }
}
