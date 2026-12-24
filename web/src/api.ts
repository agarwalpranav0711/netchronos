import { decodeBuckets, type DecodedBuckets } from "./decode.ts";

export interface ReasonCounts {
  total: number;
  by_reason: Record<string, number>;
}

export interface StatusResponse {
  mode: string;
  done: boolean;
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
}

export interface RangeResponse {
  min_ts_us: number | null;
  max_ts_us: number | null;
  sealed_before_ts_us: number;
  resolutions_us: number[];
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

export async function fetchBuckets(
  fromUs: number,
  toUs: number,
  px: number,
  signal?: AbortSignal,
): Promise<DecodedBuckets> {
  const f = Math.max(0, Math.floor(fromUs));
  const t = Math.max(f, Math.ceil(toUs));
  const p = Math.max(1, Math.round(px));
  const resp = await fetch(`/api/v1/buckets?from=${f}&to=${t}&px=${p}`, { signal });
  if (!resp.ok) {
    throw new Error(`/api/v1/buckets HTTP ${resp.status}`);
  }
  const buf = await resp.arrayBuffer();
  return decodeBuckets(buf);
}

/** Coordinates in-flight bucket requests using `AbortController` + generation IDs. */
export class BucketFetchCoordinator {
  private currentGen = 0;
  private controller: AbortController | null = null;

  async load(
    fromUs: number,
    toUs: number,
    px: number,
    onData: (buckets: DecodedBuckets) => void,
    onError: (err: unknown) => void,
  ): Promise<void> {
    if (this.controller !== null) {
      this.controller.abort();
    }
    const gen = ++this.currentGen;
    const ctrl = new AbortController();
    this.controller = ctrl;

    try {
      const data = await fetchBuckets(fromUs, toUs, px, ctrl.signal);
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

