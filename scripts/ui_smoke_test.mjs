#!/usr/bin/env node
/**
 * Chromium CDP interactive Week-2 smoke + perf test for NetChronos (`1 ms` zoom,
 * Shift+drag brush -> Top Flows -> Virtualized Flow Drilldown -> .pcap export + 4k-bucket rAF).
 *
 * Usage: node scripts/ui_smoke_test.mjs <server_url> <cdp_port> <out_png_path>
 */

import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";

const [serverUrl, cdpPortStr, outPng] = process.argv.slice(2);
if (!serverUrl || !cdpPortStr || !outPng) {
  console.error("Usage: node scripts/ui_smoke_test.mjs <server_url> <cdp_port> <out_png>");
  process.exit(2);
}

const targetRes = await fetch(`http://127.0.0.1:${cdpPortStr}/json/list`);
const targets = await targetRes.json();
const page = targets.find((t) => t.type === "page");
if (!page) {
  throw new Error(`No Chrome page target found on CDP port ${cdpPortStr}`);
}

const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((resolve, reject) => {
  ws.addEventListener("open", resolve, { once: true });
  ws.addEventListener("error", reject, { once: true });
});

let nextId = 1;
const pending = new Map();
const consoleErrors = [];

ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(String(ev.data));
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) reject(new Error(msg.error.message));
    else resolve(msg.result);
  } else if (msg.method === "Runtime.exceptionThrown") {
    consoleErrors.push(JSON.stringify(msg.params.exceptionDetails));
  } else if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
    consoleErrors.push(JSON.stringify(msg.params.entry));
  }
});

const cdp = (method, params = {}) =>
  new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });

const evalJs = async (expression) => {
  const res = await cdp("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (res.exceptionDetails) {
    throw new Error(`JS error: ${JSON.stringify(res.exceptionDetails)}`);
  }
  return res.result.value;
};

await cdp("Page.enable");
await cdp("Runtime.enable");
await cdp("Log.enable");
await cdp("Emulation.setDeviceMetricsOverride", {
  width: 1280,
  height: 820,
  deviceScaleFactor: 1.5,
  mobile: false,
});

await cdp("Page.navigate", { url: serverUrl });

for (let i = 0; i < 60; i++) {
  const pill = await evalJs(`document.getElementById("mode-pill")?.textContent || ""`);
  if (String(pill).toLowerCase().includes("done")) break;
  await new Promise((r) => setTimeout(r, 150));
}
await new Promise((r) => setTimeout(r, 250));

// 0) Verify Incident Markers & Explanation Panel populated from /api/v1/incidents
for (let i = 0; i < 40; i++) {
  const cnt = Number(await evalJs(`document.querySelectorAll("#incidents-list .inc-item").length`));
  if (cnt >= 3) break;
  await new Promise((r) => setTimeout(r, 100));
}
const incCount = Number(await evalJs(`document.querySelectorAll("#incidents-list .inc-item").length`));
assert.ok(incCount >= 3, `Expected >=3 detected incidents on incident_demo, got ${incCount}`);
const incText = String(await evalJs(`document.getElementById("incidents-list")?.innerText || ""`));
assert.ok(
  incText.includes("SYN Flood") && incText.includes("RST Storm") && incText.includes("Microburst"),
  `Expected SYN Flood, RST Storm, Microburst in incidents list, got: ${incText}`,
);
const explainCaveat = String(await evalJs(`document.getElementById("incident-explain")?.innerText || ""`));
assert.ok(
  explainCaveat.includes("heuristic marker"),
  `Expected honest caveat in incident explanation panel, got: ${explainCaveat}`,
);

const rect = JSON.parse(
  await evalJs(`JSON.stringify((() => {
    const r = document.getElementById("timeline-canvas").getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })())`),
);

const apiIncCount = Number(
  await evalJs(`(async () => (await (await fetch("/api/v1/incidents")).json()).incidents.length)()`),
);
assert.equal(incCount, apiIncCount, `Event Log rows (${incCount}) must match /api/v1/incidents (${apiIncCount})`);

const plotLeft = rect.left + 76;
const plotWidth = rect.width - 76 - 18;
const yMid = Math.round(rect.top + rect.height * 0.40);
const x20s = Math.round(plotLeft + plotWidth * (20 / 61));
const x40s = Math.round(plotLeft + plotWidth * (40 / 61));

// 1) Hover over +20s vs +40s and assert tooltip updates cleanly
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x20s, y: yMid });
await new Promise((r) => setTimeout(r, 80));
const tt20 = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));

await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x40s, y: yMid });
await new Promise((r) => setTimeout(r, 80));
const tt40 = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));

assert.ok(tt20.includes("packets:"), `Expected tooltip at +20s, got: ${tt20}`);
assert.ok(tt40.includes("SYN/RST/RTX:"), `Expected SYN/RST/RTX line at +40s, got: ${tt40}`);
assert.notEqual(tt20, tt40, "Tooltip did not change across +20s and +40s");

// 2) Wheel-zoom deep at +20s microburst until resolution switches to 1 ms
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x20s, y: yMid });
let resAtZoom = "";
for (let step = 0; step < 24; step++) {
  await cdp("Input.dispatchMouseEvent", {
    type: "mouseWheel",
    x: x20s,
    y: yMid,
    deltaX: 0,
    deltaY: -220,
  });
  await new Promise((r) => setTimeout(r, 35));
  if (step % 4 === 3) {
    await new Promise((r) => setTimeout(r, 120));
    resAtZoom = String(await evalJs(`document.getElementById("res-pill")?.textContent || ""`));
    if (resAtZoom.includes("1 ms")) break;
  }
}
await new Promise((r) => setTimeout(r, 180));
resAtZoom = String(await evalJs(`document.getElementById("res-pill")?.textContent || ""`));
assert.ok(resAtZoom.includes("PAPER SPEED") && resAtZoom.includes("1 ms"), `Expected PAPER SPEED 1 ms/div, got: ${resAtZoom}`);
const ttZoomed = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));

// 3) Drag-pan at 1 ms zoom and verify view shifts
await cdp("Input.dispatchMouseEvent", { type: "mousePressed", button: "left", x: x20s, y: yMid, clickCount: 1 });
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", button: "left", x: x20s + 140, y: yMid });
await cdp("Input.dispatchMouseEvent", { type: "mouseReleased", button: "left", x: x20s + 140, y: yMid, clickCount: 1 });
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x20s, y: yMid });
await new Promise((r) => setTimeout(r, 180));
const ttAfterPan = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));
assert.notEqual(ttAfterPan, ttZoomed, "Tooltip did not shift after drag-pan");

// 4) Reset zoom and Shift+drag brush across SYN burst (+34s .. +44s)
await evalJs(`document.getElementById("btn-reset").click()`);
await new Promise((r) => setTimeout(r, 220));
const x34s = Math.round(plotLeft + plotWidth * (34 / 61));
const x44s = Math.round(plotLeft + plotWidth * (44 / 61));

await cdp("Input.dispatchMouseEvent", {
  type: "mousePressed",
  button: "left",
  x: x34s,
  y: yMid,
  clickCount: 1,
  modifiers: 8, // Shift
});
await cdp("Input.dispatchMouseEvent", {
  type: "mouseMoved",
  button: "left",
  x: x44s,
  y: yMid,
  modifiers: 8,
});
await cdp("Input.dispatchMouseEvent", {
  type: "mouseReleased",
  button: "left",
  x: x44s,
  y: yMid,
  clickCount: 1,
  modifiers: 8,
});

for (let i = 0; i < 40; i++) {
  const nFlows = Number(await evalJs(`document.querySelectorAll("#flows-tbody tr").length`));
  if (nFlows > 0) break;
  await new Promise((r) => setTimeout(r, 80));
}
const flowCount = Number(await evalJs(`document.querySelectorAll("#flows-tbody tr").length`));
assert.ok(flowCount > 0, `Expected Top Flows rows after Shift+drag brush, got ${flowCount}`);

for (let i = 0; i < 40; i++) {
  const nDrill = Number(await evalJs(`document.querySelectorAll("#drill-viewport .drill-row").length`));
  if (nDrill > 0) break;
  await new Promise((r) => setTimeout(r, 80));
}
const drillVisibleCount = Number(await evalJs(`document.querySelectorAll("#drill-viewport .drill-row").length`));
assert.ok(drillVisibleCount > 0, `Expected virtualized Flow Drilldown rows, got ${drillVisibleCount}`);

// 5) Verify export.pcap starts with classic little-endian pcap magic (0xd4 0xc3 0xb2 0xa1)
const exportHref = String(await evalJs(`document.getElementById("btn-export")?.getAttribute("href") || ""`));
assert.ok(exportHref.startsWith("/api/v1/export.pcap"), `Bad export href: ${exportHref}`);
const magicCheck = await evalJs(`(async () => {
  const r = await fetch(${JSON.stringify(exportHref + "&limit=50")});
  if (!r.ok) return { ok: false, status: r.status };
  const ab = await r.arrayBuffer();
  const u = new Uint8Array(ab);
  return {
    ok: u.length >= 24 && u[0] === 0xd4 && u[1] === 0xc3 && u[2] === 0xb2 && u[3] === 0xa1,
    bytes: u.length,
    magicHex: Array.from(u.slice(0, 4)).map(b => b.toString(16).padStart(2, '0')).join('')
  };
})()`);
assert.ok(magicCheck.ok, `Exported pcap magic invalid: ${JSON.stringify(magicCheck)}`);

// 4b) Click Next incident + click an offender chip -> zooms and drills offenders
await evalJs(`document.getElementById("btn-inc-next").click()`);
await new Promise((r) => setTimeout(r, 250));
const clickedExplain = String(await evalJs(`document.getElementById("incident-explain")?.innerText || ""`));
assert.ok(clickedExplain.includes("observed peak:"), `Missing metrics in incident explanation: ${clickedExplain}`);
const hasOffender = Boolean(await evalJs(`!!document.querySelector("#incident-explain .offender-chip")`));
if (hasOffender) {
  await evalJs(`document.querySelector("#incident-explain .offender-chip").click()`);
  await new Promise((r) => setTimeout(r, 250));
}

// Capture interactive Inspector + Timeline + Incident screenshot before synthetic perf bench alters data
const shot = await cdp("Page.captureScreenshot", { format: "png" });
writeFileSync(outPng, Buffer.from(shot.data, "base64"));

// 4c) P0 checks: keyboard controls ([ / ] / + / - / R rewind / ? help / P present / Esc)
await evalJs(`window.focus()`);
await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "?", text: "?" });
await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "?" });
await new Promise((r) => setTimeout(r, 80));
assert.ok(await evalJs(`document.getElementById("help-overlay").classList.contains("open")`), "Expected ? to open help overlay");
await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "Escape" });
await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "Escape" });
await new Promise((r) => setTimeout(r, 80));
const helpOpenAfterEsc = Boolean(
  await evalJs(`document.getElementById("help-overlay").classList.contains("open")`),
);
assert.ok(!helpOpenAfterEsc, "Expected Esc to close help overlay");

// Rewind check: select incident 1, press 'r', wait <= 1.2s, verify playhead landed within 5ms
await evalJs(`window.__ncTimeline.selectIncidentByIndex(1, false)`);
await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "r", text: "r" });
await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "r" });
await new Promise((r) => setTimeout(r, 1150));
const rewindDeltaUs = Number(await evalJs(`(async () => {
  const incs = (await (await fetch("/api/v1/incidents")).json()).incidents;
  const target = incs[1].start_ts_us;
  const head = window.__ncTimeline.chart.getPlayheadUs();
  return Math.abs(head - target);
})()`));
assert.ok(rewindDeltaUs <= 5_000, `Rewind landed ${rewindDeltaUs}us from incident start (>5ms tolerance)`);

// Present mode check: press 'p', confirm caption strip visible & health bar hidden, then toggle off
await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "p", text: "p" });
await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "p" });
await new Promise((r) => setTimeout(r, 100));
assert.ok(await evalJs(`document.body.classList.contains("present-mode")`), "Expected P to enable present mode");
assert.equal(await evalJs(`getComputedStyle(document.getElementById("health-bar")).display`), "none");
await cdp("Input.dispatchKeyEvent", { type: "keyDown", key: "p", text: "p" });
await cdp("Input.dispatchKeyEvent", { type: "keyUp", key: "p" });
await new Promise((r) => setTimeout(r, 100));
assert.ok(!(await evalJs(`document.body.classList.contains("present-mode")`)), "Expected second P to exit present mode");

// 6) Measure 200-frame rAF draw time median & p99 at ~4,000 buckets inside real Chrome rAF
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
    medianMs: times[Math.floor(times.length / 2)],
    p99Ms: times[Math.floor((times.length - 1) * 0.99)],
    maxMs: times[times.length - 1],
  };
})()`);

assert.ok(perf4k.medianMs <= 4.0, `Expected median <= 4.0 ms at 4k buckets, got ${perf4k.medianMs}`);
assert.equal(consoleErrors.length, 0, `Unexpected console errors: ${consoleErrors.join("; ")}`);

console.log(
  JSON.stringify({
    ok: true,
    incCount,
    resAtZoom,
    rewindDeltaUs,
    tt20_firstLine: tt20.split("\n")[0],
    tt40_firstLine: tt40.split("\n")[0],
    flowCount,
    drillVisibleCount,
    exportCheck: magicCheck,
    perf4k,
    consoleErrors: consoleErrors.length,
    screenshot: outPng,
  }),
);
ws.close();
