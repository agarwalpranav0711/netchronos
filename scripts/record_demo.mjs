#!/usr/bin/env node
/**
 * Records the 28-second NetChronos Flight Recorder demo storyboard against
 * a running `netchronos demo --no-open` server via Chromium DevTools Protocol.
 *
 * Captures PNG frame sequences (15 fps x 28 s = 420 frames) at both:
 *   - 1080x1350 (4:5 portrait, LinkedIn feed)
 *   - 1280x720  (16:9 landscape, GitHub README / release card)
 *
 * Also writes poster PNGs and exact `ffmpeg` commands for H.264 MP4 (<=8 MB)
 * and palette-optimized GIF (<=5 MB) into <out_dir>/ffmpeg_commands.txt.
 *
 * Usage: node scripts/record_demo.mjs <server_url> <cdp_port> <out_dir>
 */

import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const [serverUrl, cdpPortStr, outDir] = process.argv.slice(2);
if (!serverUrl || !cdpPortStr || !outDir) {
  console.error("Usage: node scripts/record_demo.mjs <server_url> <cdp_port> <out_dir>");
  process.exit(2);
}

const FPS = 15;
const DURATION_SECS = 28;
const TOTAL_FRAMES = FPS * DURATION_SECS; // 420 frames

const targets = await (await fetch(`http://127.0.0.1:${cdpPortStr}/json/list`)).json();
const page = targets.find((t) => t.type === "page");
assert.ok(page, `No Chrome page target found on CDP port ${cdpPortStr}`);

const ws = new WebSocket(page.webSocketDebuggerUrl);
await new Promise((res, rej) => {
  ws.addEventListener("open", res, { once: true });
  ws.addEventListener("error", rej, { once: true });
});

let nextId = 1;
const pending = new Map();
const consoleErrors = [];
ws.onmessage = (ev) => {
  const m = JSON.parse(String(ev.data));
  if (m.id && pending.has(m.id)) {
    const { res, rej } = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) rej(new Error(m.error.message));
    else res(m.result);
  } else if (m.method === "Runtime.exceptionThrown") {
    consoleErrors.push(JSON.stringify(m.params.exceptionDetails));
  } else if (m.method === "Log.entryAdded" && m.params.entry.level === "error") {
    consoleErrors.push(JSON.stringify(m.params.entry));
  }
};

const cdp = (method, params = {}) =>
  new Promise((res, rej) => {
    const id = nextId++;
    pending.set(id, { res, rej });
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

const waitPaint = async (ms = 80) => {
  if (ms > 0) await new Promise((r) => setTimeout(r, ms));
  await evalJs(`new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))`);
};

await cdp("Page.enable");
await cdp("Runtime.enable");
await cdp("Log.enable");

async function recordVariant(width, height, label) {
  const framesDir = join(outDir, `frames_${label}`);
  mkdirSync(framesDir, { recursive: true });

  await cdp("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: false,
  });

  await cdp("Page.navigate", { url: `${serverUrl.replace(/\/$/, "")}/?present=1` });
  for (let i = 0; i < 60; i++) {
    const ok = await evalJs(
      `(document.getElementById("mode-pill")?.textContent || "").toLowerCase().includes("done") && document.querySelectorAll("#incidents-list .inc-item").length >= 4`,
    );
    if (ok) break;
    await new Promise((r) => setTimeout(r, 150));
  }
  await waitPaint(300);

  // Prepare clean full-range baseline before frame 0
  await evalJs(`(() => {
    const h = window.__ncTimeline;
    h.setEndCard(false);
    document.getElementById("btn-clear-brush")?.click();
    h.chart.resetZoom();
    h.setCaption("A flight recorder for network traffic.", "netchronos demo · synthetic RFC 5737 traffic");
  })()`);
  await waitPaint(200);

  const incidents = await evalJs(`(async () => (await (await fetch("/api/v1/incidents")).json()).incidents)()`);
  const micro = incidents.find((x) => x.kind === "microburst") || incidents[0];
  const syn = incidents.find((x) => x.kind === "syn_flood") || incidents[1];
  const capBase = Number(await evalJs(`window.__ncTimeline.chart.getViewRange().fromUs`));

  for (let f = 0; f < TOTAL_FRAMES; f++) {
    const sec = f / FPS;

    if (f === 0) {
      // 0-2 s: Hook
      await evalJs(`window.__ncTimeline.setCaption("A flight recorder for network traffic.", "headers only · microsecond software timestamps")`);
    } else if (f < 30) {
      // Subtle playhead sweep through calm preamble
      const t = capBase + (f / 30) * 6_000_000;
      await evalJs(`window.__ncTimeline.chart.setPlayheadUs(${t})`);
    } else if (f === 30) {
      // 2-7 s: Microburst spotted
      await evalJs(`(() => {
        const h = window.__ncTimeline;
        h.selectIncidentByIndex(0, false);
        h.setCaption("Something broke. When?", "4 markers stamped automatically on chart paper");
      })()`);
    } else if (f > 30 && f < 105) {
      const u = (f - 30) / 75;
      const t = capBase + 6_000_000 + u * (micro.start_ts_us - capBase - 6_000_000);
      await evalJs(`window.__ncTimeline.chart.setPlayheadUs(${t})`);
    } else if (f === 105) {
      // 7-13 s: Rewind & zoom to 1 ms/div
      await evalJs(`(() => {
        const h = window.__ncTimeline;
        h.setCaption("Rewind to the millisecond.", "Tape rewind -> PAPER SPEED 1 ms/div");
        h.selectIncidentByIndex(0, false);
        h.chart.setPlayheadUs(${capBase + 45_000_000});
        h.rewindToSelected();
      })()`);
    } else if (f === 135) {
      // Zoom tight onto microburst so PAPER SPEED hits 1 ms/div cleanly
      await evalJs(`(() => {
        const h = window.__ncTimeline;
        h.chart.zoomToRange(${micro.start_ts_us + 260_000}, ${micro.start_ts_us + 410_000});
        h.chart.setPlayheadUs(${micro.start_ts_us + 320_000});
      })()`);
      await waitPaint(140);
    } else if (f === 195) {
      // 13-20 s: Brush SYN flood -> Top Flows & offender
      await evalJs(`(() => {
        const h = window.__ncTimeline;
        h.setCaption("Which flow? Which host?", "SYN flood marker · Top Flows + SpaceSaving offenders");
        h.selectIncidentByIndex(1, true);
        h.chart.setBrushRange(${syn.start_ts_us}, ${syn.end_ts_us});
      })()`);
      await waitPaint(250);
    } else if (f === 240) {
      // Click top offender chip or sort/highlight top SYN offender
      await evalJs(`document.querySelector("#incident-explain .offender-chip")?.click()`);
      await waitPaint(220);
    } else if (f === 300) {
      // 20-25 s: Virtualized Flow Drilldown with RETX badges
      await evalJs(`(async () => {
        const h = window.__ncTimeline;
        h.setCaption("Packet by packet. Headers only.", "Virtualized sequence drilldown · RETX / OOO / DUP badges");
        h.selectIncidentByIndex(3, true);
      })()`);
      await waitPaint(260);
      await evalJs(`document.querySelector("#flows-tbody tr.flow-row")?.click()`);
      await waitPaint(260);
      // Save poster frame on active triage view
      const posterShot = await cdp("Page.captureScreenshot", { format: "png" });
      writeFileSync(join(outDir, `poster_${label}.png`), Buffer.from(posterShot.data, "base64"));
    } else if (f > 320 && f < 375 && f % 10 === 0) {
      const topPx = (f - 320) * 4;
      await evalJs(`document.getElementById("drill-scroll").scrollTop = ${topPx}`);
    } else if (f === 375) {
      // 25-28 s: End card
      await evalJs(`window.__ncTimeline.setEndCard(true)`);
      await waitPaint(80);
    }

    await evalJs(`new Promise(r => requestAnimationFrame(r))`);
    const frameShot = await cdp("Page.captureScreenshot", { format: "png" });
    const fname = `frame_${String(f).padStart(4, "0")}.png`;
    writeFileSync(join(framesDir, fname), Buffer.from(frameShot.data, "base64"));
    if (f % 60 === 0) {
      console.log(`[${label}] captured frame ${f}/${TOTAL_FRAMES} (t=${sec.toFixed(1)}s)`);
    }
  }
}

mkdirSync(outDir, { recursive: true });
await recordVariant(1080, 1350, "1080x1350");
await recordVariant(1280, 720, "1280x720");

const ffmpegCmds = `# NetChronos Demo Encoding Commands (after \`sudo apt install -y ffmpeg\`)
# Run from: /mnt/d/WebDev PROJECTS/NETChronos/artifacts/demo

# 1. 1080x1350 (4:5 LinkedIn MP4 <= 8 MB, 30 fps) + GIF (<= 5 MB)
ffmpeg -y -framerate 15 -i frames_1080x1350/frame_%04d.png \\
  -vf "fps=30,format=yuv420p" -c:v libx264 -crf 24 -preset slow -movflags +faststart \\
  netchronos_demo_1080x1350.mp4

ffmpeg -y -framerate 15 -i frames_1080x1350/frame_%04d.png \\
  -vf "fps=12,scale=720:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=96[p];[s1][p]paletteuse=dither=bayer" \\
  netchronos_demo_1080x1350.gif

# 2. 1280x720 (16:9 README / Release MP4 <= 8 MB, 30 fps) + GIF (<= 5 MB)
ffmpeg -y -framerate 15 -i frames_1280x720/frame_%04d.png \\
  -vf "fps=30,format=yuv420p" -c:v libx264 -crf 24 -preset slow -movflags +faststart \\
  netchronos_demo_1280x720.mp4

ffmpeg -y -framerate 15 -i frames_1280x720/frame_%04d.png \\
  -vf "fps=12,scale=960:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=96[p];[s1][p]paletteuse=dither=bayer" \\
  netchronos_demo_1280x720.gif
`;
writeFileSync(join(outDir, "ffmpeg_commands.txt"), ffmpegCmds, "utf8");

assert.equal(consoleErrors.length, 0, `Console errors during recording: ${consoleErrors.join("; ")}`);
console.log(JSON.stringify({ ok: true, fps: FPS, framesPerVariant: TOTAL_FRAMES, durationSecs: DURATION_SECS, outDir }));
ws.close();

