import { BucketFetchCoordinator, fetchRange, fetchStatus, type StatusResponse } from "./api.ts";
import { makeSyntheticBuckets, TimelineChart } from "./timeline.ts";

function byId<T extends HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`Missing DOM element #${id}`);
  return el as T;
}

function updateHealthBar(st: StatusResponse): void {
  const pill = byId<HTMLElement>("mode-pill");
  pill.textContent = `${st.mode} • ${st.done ? "done" : "ingesting"}`;
  pill.className = st.done ? "pill ok" : "pill";

  byId("m-parsed").textContent = st.parsed.toLocaleString();
  byId("m-ignored").textContent = st.ignored.total.toLocaleString();
  byId("m-truncated").textContent = st.truncated.total.toLocaleString();
  byId("m-malformed").textContent = st.malformed.total.toLocaleString();
  byId("m-retries").textContent = st.ring_full_retries.toLocaleString();
  byId("m-blocks").textContent = st.blocks.toLocaleString();
}

async function boot(): Promise<void> {
  const canvas = byId<HTMLCanvasElement>("timeline-canvas");
  const tooltip = byId<HTMLElement>("tooltip");
  const statusNote = byId<HTMLElement>("status-note");
  const coordinator = new BucketFetchCoordinator();

  let debounceTimer: number | null = null;
  const chart = new TimelineChart(canvas, tooltip, (fromUs, toUs, px) => {
    if (debounceTimer !== null) {
      window.clearTimeout(debounceTimer);
    }
    debounceTimer = window.setTimeout(() => {
      void coordinator.load(
        fromUs,
        toUs,
        px,
        (buckets) => {
          chart.setData(buckets);
        },
        (err) => {
          statusNote.textContent = `Bucket fetch error: ${String(err)}`;
        },
      );
    }, 32);
  });

  // Expose minimal benchmark handle on window for headless/console rAF measurement
  (
    window as unknown as {
      __ncTimeline?: { chart: TimelineChart; makeSyntheticBuckets: typeof makeSyntheticBuckets };
    }
  ).__ncTimeline = { chart, makeSyntheticBuckets };

  byId<HTMLButtonElement>("btn-reset").addEventListener("click", () => {
    chart.resetZoom();
  });

  const pollUntilDone = async (): Promise<void> => {
    for (let attempt = 0; attempt < 60; attempt++) {
      const [st, range] = await Promise.all([fetchStatus(), fetchRange()]);
      updateHealthBar(st);
      if (range.min_ts_us !== null && range.max_ts_us !== null) {
        if (attempt === 0 || !st.done) {
          chart.setCaptureBounds(range.min_ts_us, range.max_ts_us);
        }
        await coordinator.load(
          range.min_ts_us,
          range.max_ts_us,
          chart.plotWidth(),
          (buckets) => chart.setData(buckets),
          (err) => {
            statusNote.textContent = `Bucket fetch error: ${String(err)}`;
          },
        );
      }
      if (st.done) {
        break;
      }
      await new Promise((r) => window.setTimeout(r, 150));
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

