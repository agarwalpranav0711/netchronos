#!/usr/bin/env node
/**
 * Chromium CDP interaction smoke test for NetChronos Day-7+ UI.
 * Launches zero external npm dependencies (uses Node 22 built-in fetch + WebSocket).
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
  height: 760,
  deviceScaleFactor: 1.5,
  mobile: false,
});

await cdp("Page.navigate", { url: serverUrl });

for (let i = 0; i < 60; i++) {
  const pill = await evalJs(`document.getElementById("mode-pill")?.textContent || ""`);
  if (String(pill).includes("done")) break;
  await new Promise((r) => setTimeout(r, 150));
}
await new Promise((r) => setTimeout(r, 250));

const rect = JSON.parse(
  await evalJs(`JSON.stringify((() => {
    const r = document.getElementById("timeline-canvas").getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })())`),
);

const plotLeft = rect.left + 58;
const plotWidth = rect.width - 58 - 18;
const yMid = Math.round(rect.top + rect.height * 0.45);
// t=+20s inside [0, 61s] -> u ~= 20/61 ~= 0.328; t=+40s -> u ~= 40/61 ~= 0.656
const x20s = Math.round(plotLeft + plotWidth * (20 / 61));
const x40s = Math.round(plotLeft + plotWidth * (40 / 61));

// 1) Hover over 20s vs 40s and assert tooltip changes cleanly
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x20s, y: yMid });
await new Promise((r) => setTimeout(r, 80));
const tt20 = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));

await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x40s, y: yMid });
await new Promise((r) => setTimeout(r, 80));
const tt40 = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));

assert.ok(tt20.includes("packets/s"), `Expected tooltip content at +20s, got: ${tt20}`);
assert.ok(tt40.includes("SYN/s"), `Expected tooltip content at +40s, got: ${tt40}`);
assert.notEqual(tt20, tt40, "Tooltip text did not change when hovering between +20s and +40s");

// 2) Wheel-zoom centered at the +20s microburst
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x20s, y: yMid });
for (let step = 0; step < 5; step++) {
  await cdp("Input.dispatchMouseEvent", {
    type: "mouseWheel",
    x: x20s,
    y: yMid,
    deltaX: 0,
    deltaY: -180,
  });
  await new Promise((r) => setTimeout(r, 40));
}
await new Promise((r) => setTimeout(r, 180));
const ttZoomed = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));

// 3) Drag-pan horizontally and verify tooltip updates to a different time bucket
await cdp("Input.dispatchMouseEvent", {
  type: "mousePressed",
  button: "left",
  x: x20s,
  y: yMid,
  clickCount: 1,
});
await cdp("Input.dispatchMouseEvent", {
  type: "mouseMoved",
  button: "left",
  x: x20s + 160,
  y: yMid,
});
await cdp("Input.dispatchMouseEvent", {
  type: "mouseReleased",
  button: "left",
  x: x20s + 160,
  y: yMid,
  clickCount: 1,
});
// Move pointer back to original screen x to verify view shifted under cursor
await cdp("Input.dispatchMouseEvent", { type: "mouseMoved", x: x20s, y: yMid });
await new Promise((r) => setTimeout(r, 180));
const ttAfterPan = String(await evalJs(`document.getElementById("tooltip")?.innerText || ""`));
assert.notEqual(ttAfterPan, ttZoomed, "Tooltip should shift to earlier time bucket after drag-pan");

const shot = await cdp("Page.captureScreenshot", { format: "png" });
writeFileSync(outPng, Buffer.from(shot.data, "base64"));

assert.equal(consoleErrors.length, 0, `Unexpected console errors: ${consoleErrors.join("; ")}`);

console.log(
  JSON.stringify({
    ok: true,
    tt20_firstLine: tt20.split("\n")[0],
    tt40_firstLine: tt40.split("\n")[0],
    ttZoomed_firstLine: ttZoomed.split("\n")[0],
    ttAfterPan_firstLine: ttAfterPan.split("\n")[0],
    consoleErrors: consoleErrors.length,
    screenshot: outPng,
  }),
);
ws.close();
