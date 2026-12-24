import type { DecodedBuckets } from "./decode.ts";

/**
 * Immutable sealed-chunk LRU cache keyed by `(resUs, chunkIdx)` (`ADR-UI-01`).
 *
 * Replay captures are fully sealed (`to <= sealedBeforeTsUs`), so chunks are immutable once
 * loaded. Mutable live-edge tail chunks and the live WS ring buffer arrive in Week 3.
 */
export const CHUNK_SPAN_BUCKETS = 1024;

export class BucketChunkCache {
  private readonly maxEntries: number;
  private readonly map = new Map<string, DecodedBuckets>();

  constructor(maxEntries = 256) {
    this.maxEntries = Math.max(16, maxEntries);
  }

  static makeKey(resUs: number, fromUs: number, toUs: number, px: number): string {
    const chunkSpanUs = Math.max(1, resUs) * CHUNK_SPAN_BUCKETS;
    const chunkStart = Math.floor(fromUs / chunkSpanUs);
    const chunkEnd = Math.floor(toUs / chunkSpanUs);
    return `${resUs}:${chunkStart}:${chunkEnd}:${fromUs}:${toUs}:${px}`;
  }

  get(key: string): DecodedBuckets | undefined {
    const val = this.map.get(key);
    if (val !== undefined) {
      // Refresh LRU recency
      this.map.delete(key);
      this.map.set(key, val);
    }
    return val;
  }

  put(key: string, buckets: DecodedBuckets): void {
    if (buckets.flags & 1) {
      // Never cache live-edge unsealed frames in immutable LRU
      return;
    }
    if (this.map.has(key)) {
      this.map.delete(key);
    } else if (this.map.size >= this.maxEntries) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) {
        this.map.delete(oldest);
      }
    }
    this.map.set(key, buckets);
  }

  /** Finds any cached frame overlapping `[fromUs, toUs]` to draw optimistically while fetching. */
  findCoarserFallback(fromUs: number, toUs: number): DecodedBuckets | null {
    let best: DecodedBuckets | null = null;
    for (const entry of this.map.values()) {
      if (entry.count === 0) continue;
      const entryStart = Number(entry.baseTsUs);
      const lastTick = entry.dtTicks[entry.count - 1] ?? 0;
      const entryEnd = entryStart + lastTick * Number(entry.resUs);
      if (entryEnd >= fromUs && entryStart <= toUs) {
        best = entry;
      }
    }
    return best;
  }

  clear(): void {
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }
}

