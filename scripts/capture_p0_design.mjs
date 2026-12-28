#!/usr/bin/env node
/**
 * Captures Checkpoint P0 Flight Recorder visual suite + CVD simulations + DPR=2 crop
 * against a running NetChronos demo server (`netchronos demo --no-open`).
 *
 * Usage: node scripts/capture_p0_design.mjs <server_url> <cdp_port> <out_dir>
 */

import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [serverUrl, cdpPortStr, outDir] = process.argv.slice(2);
if (!serverUrl || !cdpPortStr || !outDir) {
  console.error("Usage: node scripts/capture_p0_design.mjs <server_url> <cdp_port> <out_dir>");
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });

const targets = await (await fetch(`http://127.0.0.1:${cdpPortStr}/json/list`)).json();
const page = targets.find((t) => t.type === "page");
assert.ok(page, "No Chrome page target found");

const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((res, rej) => {
  ws.addEventListener("open", res, { once: true });
  ws.addEventListener("error", rej, { once: true });
});

let id = 1;
const pend = new Map();
const errs = [];
ws.onmessage = (ev) => {
  const m = JSON.parse(String(ev.data));
  if (m.id && pend.has(m.id)) {
    const { res, rej } = pend.get(m.id);
    pend.delete(m.id);
    if (m.error) rej(new Error(m.error.message));
    else res(m.result);
  } else if (m.method === "Runtime.exceptionThrown") {
    errs.push(JSON.stringify(m.params.exceptionDetails));
  } else if (m.method === "Log.entryAdded" && m.params.entry.level === "error") {
    errs.push(JSON.stringify(m.params.entry));
  }
};

const cdp = (method, params = {}) =>
  new Promise((res, rej) => {
    const k = id++;
    pend.set(k, { res, rej });
    ws.send(JSON.stringify({ id: k, method, params }));
  });

const evalJs = async (expression) => {
  const r = await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error(JSON.stringify(r.exceptionDetails));
  return r.result.value;
};

const waitSettled = async (ms = 260) => {
  await new Promise((r) => setTimeout(r, ms));
  await evalJs(`new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))`);
};

const shoot = async (filename, clip) => {
  const params = clip ? { format: "png", clip } : { format: "png" };
  const shot = await cdp("Page.captureScreenshot", params);
  writeFileSync(join(outDir, filename), Buffer.from(shot.data, "base64"));
};

await cdp("Page.enable");
await cdp("Runtime.enable");
await cdp("Log.enable");

// 1) 1920x1080 Overview
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1920,
  height: 1080,
  deviceScaleFactor: 1,
  mobile: false,
});
await cdp("Page.navigate", { url: serverUrl });
for (let i = 0; i < 60; i++) {
  const done = await evalJs(`(document.getElementById("mode-pill")?.textContent || "").toLowerCase().includes("done") && document.querySelectorAll("#incidents-list .inc-item").length >= 4`);
  if (done) break;
  await new Promise((r) => setTimeout(r, 150));
}
await waitSettled(350);
await shoot("01_overview_1920x1080.png");

// 2) Zoomed Microburst (1 ms/div @ 1280x720)
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1280,
  height: 720,
  deviceScaleFactor: 1,
  mobile: false,
});
await evalJs(`(() => {
  const h = window.__ncTimeline;
  h.selectIncidentByIndex(0, true);
})()`);
await waitSettled(300);
await evalJs(`(async () => {
  const incs = (await (await fetch("/api/v1/incidents")).json()).incidents;
  const micro = incs.find(i => i.kind === "microburst") || incs[0];
  window.__ncTimeline.selectIncidentByIndex(0, false);
  window.__ncTimeline.chart.zoomToRange(micro.start_ts_us + 260_000, micro.start_ts_us + 410_000);
})()`);
await waitSettled(400);
const zoomLabel = await evalJs(`document.getElementById("res-pill")?.textContent`);
await shoot("02_zoom_1ms_microburst_1280x720.png");

// 3) Incident Selected (SYN Flood) + Event Log + Top Flows + Drilldown
await evalJs(`window.__ncTimeline.selectIncidentByIndex(1, true)`);
await waitSettled(450);
await shoot("03_incident_selected_1280x720.png");

// 4) Reduced-motion rewind check + Night Cockpit screenshot
await cdp("Emulation.setEmulatedMedia", {
  features: [{ name: "prefers-reduced-motion", value: "reduce" }],
});
const tReq0 = Date.now();
await evalJs(`window.__ncTimeline.selectIncidentByIndex(2, false); window.__ncTimeline.rewindToSelected();`);
await waitSettled(120);
const reducedDeltaMs = Date.now() - tReq0;
assert.ok(reducedDeltaMs < 400, `Reduced-motion rewind took ${reducedDeltaMs}ms`);
await cdp("Emulation.setEmulatedMedia", { features: [] });

await evalJs(`window.__ncTimeline.setTheme("night")`);
await waitSettled(250);
await shoot("04_night_cockpit_1280x720.png");
await evalJs(`window.__ncTimeline.setTheme("paper")`);

// 5) Narrow ~820px responsive stacked view
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 820,
  height: 1120,
  deviceScaleFactor: 1,
  mobile: false,
});
await waitSettled(250);
await shoot("05_narrow_820px.png");

// 6) Present Mode 1080x1350 (4:5 LinkedIn)
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1080,
  height: 1350,
  deviceScaleFactor: 1,
  mobile: false,
});
await evalJs(`(() => {
  const h = window.__ncTimeline;
  h.setPresentMode(true);
  h.setCaption("Rewind to the millisecond.", "PAPER SPEED 1 ms/div • SYN Flood T+00:22.000");
})()`);
await waitSettled(300);
await shoot("06_present_portrait_1080x1350.png");

// 7) Present Mode 1200x627 (Link card)
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1200,
  height: 627,
  deviceScaleFactor: 1,
  mobile: false,
});
await evalJs(`window.__ncTimeline.setCaption("A flight recorder for network traffic.", "netchronos demo — one command, no root")`);
await waitSettled(250);
await shoot("07_present_linkcard_1200x627.png");
await evalJs(`window.__ncTimeline.setPresentMode(false)`);

// 8) CVD Simulations (deuteranopia + protanopia) at 1280x720
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1280,
  height: 720,
  deviceScaleFactor: 1,
  mobile: false,
});
await evalJs(`window.__ncTimeline.chart.resetZoom()`);
await waitSettled(260);
await cdp("Emulation.setEmulatedVisionDeficiency", { type: "deuteranopia" });
await waitSettled(200);
await shoot("08_cvd_deuteranopia_1280x720.png");
await cdp("Emulation.setEmulatedVisionDeficiency", { type: "protanopia" });
await waitSettled(200);
await shoot("09_cvd_protanopia_1280x720.png");
await cdp("Emulation.setEmulatedVisionDeficiency", { type: "none" });

// 9) DPR=2 crispness crop of chart paper & timecode
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1280,
  height: 720,
  deviceScaleFactor: 2,
  mobile: false,
});
await waitSettled(250);
await shoot("10_dpr2_crop.png", { x: 0, y: 0, width: 920, height: 480, scale: 2 });

// Measure 4k rAF draw frame budget at DPR=1
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1280,
  height: 820,
  deviceScaleFactor: 1.5,
  mobile: false,
});
await waitSettled(120);
const perf4k = await evalJs(`(async () => {
  const h = window.__ncTimeline;
  const b4k = h.makeSyntheticBuckets(4000);
  h.chart.setCaptureBounds(Number(b4k.baseTsUs), Number(b4k.baseTsUs) + 3999 * 1000000);
  h.chart.setData(b4k);
  const times = [];
  for (let i = 0; i < 200; i++) {
    await new Promise(resolve => requestAnimationFrame(() => {
      const t0 = performance.now();
      h.chart.drawFrame();
      const t1 = performance.now();
      times.push(t1 - t0);
      resolve();
    }));
  }
  times.sort((a, b) => a - b);
  return {
    frames: times.length,
    medianMs: Number(times[Math.floor(times.length / 2)].toFixed(3)),
    p99Ms: Number(times[Math.floor((times.length - 1) * 0.99)].toFixed(3)),
    maxMs: Number(times[times.length - 1].toFixed(3)),
  };
})()`);

assert.equal(errs.length, 0, `Console errors: ${errs.join("; ")}`);
console.log(JSON.stringify({ ok: true, zoomLabel, reducedDeltaMs, perf4k, outDir }));
ws.close();
