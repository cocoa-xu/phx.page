#!/usr/bin/env node
// Standalone clean-VM verification for dist/cdp-headless.erofs.
// Boots a CLEAN debian.erofs VM (NO apt-get, NO extra libs, NO network) with
// dist/cdp-headless.erofs attached as /dev/wdb, mounts /dev/wdb at /opt/cdp,
// verifies zero missing shared libraries, --version, CDP :9222, WebSocket
// Page.navigate + Page.captureScreenshot PNG (> 2 KB), latency, and RAM delta.
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const CDP_EROFS = path.join(POC_DIR, "dist", "cdp-headless.erofs");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");

if (!fs.existsSync(CDP_EROFS)) {
  console.error(`Missing ${CDP_EROFS}`);
  process.exit(1);
}

const erofsBytes = fs.statSync(CDP_EROFS).size;
console.log(`[verify-cdp] Target image: ${CDP_EROFS} (${erofsBytes} bytes / ${(erofsBytes / 1048576).toFixed(2)} MiB)`);

const { createKernel } = await import(pathToFileURL(UNKERNEL_NODE).href);

function parseMemInfo(text) {
  const out = {};
  for (const line of text.split("\n")) {
    const m = /^(\w+):\s+(\d+)\s+kB/.exec(line);
    if (m) out[m[1]] = Number(m[2]);
  }
  return out;
}

async function startTcpBridge(vm, guestPort) {
  const server = net.createServer((sock) => {
    let guest = null;
    let writer = null;
    let reader = null;
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      try { sock.destroy(); } catch {}
      try { reader?.cancel().catch(() => {}); } catch {}
      try { writer?.close().catch(() => {}); } catch {}
      try { guest?.close().catch(() => {}); } catch {}
    };

    sock.pause();
    vm.connect(guestPort).then(async (g) => {
      guest = g;
      writer = g.writable.getWriter();
      reader = g.readable.getReader();

      sock.on("data", (chunk) => {
        sock.pause();
        writer
          .write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
          .then(() => { if (!closed) sock.resume(); })
          .catch(cleanup);
      });
      sock.on("end", () => { writer?.close().catch(() => {}); });
      sock.on("error", cleanup);
      sock.on("close", cleanup);
      sock.resume();

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!sock.destroyed) {
            const ok = sock.write(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
            if (!ok) await new Promise((r) => sock.once("drain", r));
          }
        }
      } catch {}
      if (!sock.destroyed) sock.end();
      cleanup();
    }).catch(cleanup);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const addr = server.address();
  return { server, port: addr.port };
}

class CdpClient {
  constructor(url) {
    this.url = url;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.eventWaiters = [];
  }

  async connect(timeoutMs = 15000) {
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(this.url);
      this.ws = ws;
      const timer = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error(`WebSocket connect timeout: ${this.url}`));
      }, timeoutMs);

      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener("error", (ev) => {
        clearTimeout(timer);
        reject(new Error(`WebSocket error: ${ev.message || "connection failed"}`));
      });
      ws.addEventListener("message", (ev) => {
        const msg = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const p = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(p.timer);
          if (msg.error) p.reject(new Error(`CDP error (${msg.error.code}): ${msg.error.message}`));
          else p.resolve(msg.result);
        } else if (msg.method) {
          const rest = [];
          for (const w of this.eventWaiters) {
            if (w.method === msg.method) {
              clearTimeout(w.timer);
              w.resolve(msg.params);
            } else {
              rest.push(w);
            }
          }
          this.eventWaiters = rest;
        }
      });
      ws.addEventListener("close", () => {
        for (const p of this.pending.values()) {
          clearTimeout(p.timer);
          p.reject(new Error("CDP WebSocket closed"));
        }
        this.pending.clear();
      });
    });
  }

  send(method, params = {}, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  waitForEvent(method, timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      const w = {
        method,
        resolve,
        timer: setTimeout(() => {
          this.eventWaiters = this.eventWaiters.filter((x) => x !== w);
          reject(new Error(`Timed out waiting for CDP event ${method}`));
        }, timeoutMs),
      };
      this.eventWaiters.push(w);
    });
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

const tVm0 = performance.now();
console.log("[verify-cdp] Booting CLEAN debian.erofs VM (no apt-get, no network, cdp-headless.erofs on /dev/wdb)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  disks: [
    { kind: "file", path: CDP_EROFS, readOnly: true },
  ],
  cpus: 8,
  memoryMiB: 2048,
  shm: true,
});
const vmBootMs = Math.round(performance.now() - tVm0);
console.log(`[verify-cdp] Clean VM booted in ${vmBootMs} ms`);

let bridge = null;
let cdp = null;

try {
  // 1. Mount /dev/wdb at /opt/cdp
  const mountRes = await vm.exec("sh", ["-c", `
    set -e
    mkdir -p /opt/cdp
    mount -t erofs -o ro /dev/wdb /opt/cdp
    ls -la /opt/cdp /opt/cdp/bin
    echo "lib count: $(ls /opt/cdp/lib/*.so* 2>/dev/null | wc -l)"
    echo "nss count: $(ls /opt/cdp/lib/nss/*.so* 2>/dev/null | wc -l)"
  `], { user: "root", timeout: 30000 });
  console.log("=== Mount /dev/wdb -> /opt/cdp ===");
  process.stdout.write(mountRes.stdout || "");
  if (mountRes.stderr) process.stderr.write("[stderr]\n" + mountRes.stderr);
  if ((mountRes.exitCode ?? mountRes.code) !== 0) {
    throw new Error("Failed to mount /dev/wdb at /opt/cdp");
  }

  // 2. Check ldd for ANY missing shared libraries in the clean VM
  const lddRes = await vm.exec("sh", ["-c", `
    export LD_LIBRARY_PATH="/opt/cdp/lib:/opt/cdp/lib/nss:/opt/cdp/chromium"
    MISSING=""
    for f in /opt/cdp/chromium/chromium-headless-shell /opt/cdp/chromium/*.so* /opt/cdp/lib/*.so* /opt/cdp/lib/nss/*.so*; do
      [ -f "$f" ] || continue
      M=$(ldd "$f" 2>&1 | grep "not found" || true)
      if [ -n "$M" ]; then
        echo "MISSING in $f:"
        echo "$M"
        MISSING="yes"
      fi
    done
    if [ -n "$MISSING" ]; then
      exit 1
    fi
    echo "ldd check OK: 0 missing shared libraries across all binaries & .so files"
  `], { user: "root", timeout: 60000 });
  console.log("=== Clean-VM ldd check ===");
  process.stdout.write(lddRes.stdout || "");
  if (lddRes.stderr) process.stderr.write("[stderr]\n" + lddRes.stderr);
  if ((lddRes.exitCode ?? lddRes.code) !== 0) {
    throw new Error("Missing shared libraries detected by ldd in clean VM!");
  }

  // 3. Verify /opt/cdp/bin/cdp-chrome --version
  const verRes = await vm.exec("/opt/cdp/bin/cdp-chrome", ["--version"], { user: "root", timeout: 30000 });
  const verCode = verRes.exitCode ?? verRes.code;
  const verOut = (verRes.stdout || "").trim();
  const verErr = (verRes.stderr || "").trim();
  console.log(`=== /opt/cdp/bin/cdp-chrome --version (exit=${verCode}) ===`);
  console.log(verOut);
  if (verErr) console.log("[stderr]\n" + verErr);
  if (verCode !== 0) {
    throw new Error(`cdp-chrome --version failed with exit=${verCode}`);
  }
  if (/cannot open shared object|not found|error while loading shared libraries/i.test(verOut + "\n" + verErr)) {
    throw new Error(`Missing .so error in --version output:\n${verErr}`);
  }

  // 4. Record baseline memory before starting Chromium
  const memBeforeRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memBefore = parseMemInfo(memBeforeRaw.stdout || "");

  // 5. Launch cdp-chrome in background on :9222
  const tCdpStart = performance.now();
  const launchRes = await vm.exec("sh", ["-c", `
    set -e
    setsid /opt/cdp/bin/cdp-chrome \
      --remote-debugging-port=9222 \
      --window-size=800,500 \
      about:blank </dev/null >/tmp/cdp.log 2>&1 &
  `], { user: "root", timeout: 15000 });
  if ((launchRes.exitCode ?? launchRes.code) !== 0) {
    throw new Error(`Failed to launch cdp-chrome: ${launchRes.stderr}`);
  }

  // 6. Wait for /json/version and page target on /json/list
  let versionJson = null;
  let pageTarget = null;
  for (let i = 0; i < 120; i++) {
    try {
      if (!versionJson) {
        const rv = await vm.fetch("http://127.0.0.1:9222/json/version");
        if (rv.ok) versionJson = await rv.json();
      }
      if (versionJson) {
        const rl = await vm.fetch("http://127.0.0.1:9222/json/list");
        if (rl.ok) {
          const targets = await rl.json();
          pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
          if (pageTarget) break;
        }
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  const cdpReadyMs = Math.round(performance.now() - tCdpStart);

  if (!versionJson || !pageTarget) {
    const log = await vm.exec("sh", ["-c", "cat /tmp/cdp.log 2>/dev/null || true"], { user: "root" });
    throw new Error(`CDP :9222 failed to start within timeout.\n--- /tmp/cdp.log ---\n${log.stdout}`);
  }

  console.log(`=== CDP :9222 ready in ${cdpReadyMs} ms ===`);
  console.log("/json/version:", JSON.stringify(versionJson));
  console.log("Target:", pageTarget.webSocketDebuggerUrl);

  // 7. Connect over CDP WebSocket via local TCP bridge -> vm.connect(9222)
  bridge = await startTcpBridge(vm, 9222);
  const parsedWs = new URL(pageTarget.webSocketDebuggerUrl);
  const localWsUrl = `ws://127.0.0.1:${bridge.port}${parsedWs.pathname}${parsedWs.search}`;

  cdp = new CdpClient(localWsUrl);
  await cdp.connect();
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");

  const tNav0 = performance.now();
  const loadWait = cdp.waitForEvent("Page.loadEventFired", 15000);
  await cdp.send("Page.navigate", { url: "data:text/html,<h1>phx.page CDP OK</h1>" });
  await loadWait;
  const evalRes = await cdp.send("Runtime.evaluate", {
    expression: "document.querySelector('h1')?.textContent",
    returnByValue: true,
  });
  const shotRes = await cdp.send("Page.captureScreenshot", { format: "png" });
  const navAndShotMs = Math.round(performance.now() - tNav0);
  const totalBootAndShotMs = Math.round(performance.now() - tCdpStart);

  const pngBuf = Buffer.from(shotRes.data, "base64");
  const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const isValidPng = pngBuf.length >= 24 && pngBuf.subarray(0, 8).equals(pngMagic);
  const pngWidth = isValidPng ? pngBuf.readUInt32BE(16) : 0;
  const pngHeight = isValidPng ? pngBuf.readUInt32BE(20) : 0;

  console.log(`=== CDP Navigate + Screenshot (${navAndShotMs} ms; total boot+shot=${totalBootAndShotMs} ms) ===`);
  console.log(`DOM h1 text: ${JSON.stringify(evalRes?.result?.value)}`);
  console.log(`PNG valid=${isValidPng}, dimensions=${pngWidth}x${pngHeight}, size=${pngBuf.length} bytes`);

  if (!isValidPng) throw new Error("Screenshot is not a valid PNG!");
  if (pngBuf.length <= 2048) throw new Error(`Screenshot PNG too small: ${pngBuf.length} bytes (expected > 2048)`);
  if (evalRes?.result?.value !== "phx.page CDP OK") {
    throw new Error(`Unexpected h1 text: ${JSON.stringify(evalRes?.result?.value)}`);
  }

  // 8. Measure RAM delta + Chrome RSS/PSS while running
  const memPeakRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memPeak = parseMemInfo(memPeakRaw.stdout || "");
  const psRes = await vm.exec("sh", ["-c", `
    ps -eo pid,rss,vsz,args | grep -E "chromium|cdp-chrome" | grep -v grep || true
  `], { user: "root" });
  const pssRes = await vm.exec("sh", ["-c", `
    files=""
    for p in $(pgrep -f '[c]hromium-headless-shell'); do
      [ -r "/proc/$p/smaps_rollup" ] && files="$files /proc/$p/smaps_rollup"
    done
    if [ -n "$files" ]; then
      awk '/^Pss:/{p+=$2} /^Private_Dirty:/{d+=$2} END{print p+0, d+0}' $files
    else
      echo "0 0"
    fi
  `], { user: "root" });
  const rssLines = (psRes.stdout || "").trim().split("\n").filter(Boolean);
  let totalRssKiB = 0;
  for (const line of rssLines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2 && /^\d+$/.test(parts[1])) {
      totalRssKiB += Number(parts[1]);
    }
  }
  const [totalPssKiB = 0, totalPrivDirtyKiB = 0] = (pssRes.stdout || "0 0").trim().split(/\s+/).map(Number);

  const cdpLog = await vm.exec("sh", ["-c", "cat /tmp/cdp.log 2>/dev/null || true"], { user: "root" });
  const memAvailDeltaKiB = (memBefore.MemAvailable || 0) - (memPeak.MemAvailable || 0);
  const memFreeDeltaKiB = (memBefore.MemFree || 0) - (memPeak.MemFree || 0);
  const anonDeltaKiB = (memPeak.AnonPages || 0) - (memBefore.AnonPages || 0);

  console.log("=== Chromium Processes & Memory ===");
  for (const line of rssLines) console.log("  " + line);
  console.log(`Total Chromium RSS (sum across ${rssLines.length} procs): ${(totalRssKiB / 1024).toFixed(1)} MiB | True PSS: ${(totalPssKiB / 1024).toFixed(1)} MiB | Private_Dirty: ${(totalPrivDirtyKiB / 1024).toFixed(1)} MiB`);
  console.log(`MemAvailable: ${(memBefore.MemAvailable / 1024).toFixed(1)} MiB -> ${(memPeak.MemAvailable / 1024).toFixed(1)} MiB (delta: ${(memAvailDeltaKiB / 1024).toFixed(1)} MiB)`);
  console.log(`MemFree:      ${(memBefore.MemFree / 1024).toFixed(1)} MiB -> ${(memPeak.MemFree / 1024).toFixed(1)} MiB (delta: ${(memFreeDeltaKiB / 1024).toFixed(1)} MiB)`);
  console.log(`AnonPages:    ${((memBefore.AnonPages || 0) / 1024).toFixed(1)} MiB -> ${((memPeak.AnonPages || 0) / 1024).toFixed(1)} MiB (delta: ${(anonDeltaKiB / 1024).toFixed(1)} MiB)`);
  if ((cdpLog.stdout || "").trim()) {
    console.log("=== /tmp/cdp.log ===");
    console.log((cdpLog.stdout || "").trim());
  }

  // Check /tmp/cdp.log for any missing shared library errors
  if (/cannot open shared object|error while loading shared libraries/i.test(cdpLog.stdout || "")) {
    throw new Error(`Shared library error found in /tmp/cdp.log:\n${cdpLog.stdout}`);
  }

  // 9. Clean kill Chromium and verify RAM reclaimed
  cdp.close();
  cdp = null;
  const killRes = await vm.exec("sh", ["-c", `
    pkill -TERM -f '[c]hromium-headless-shell' 2>/dev/null || true
    for i in $(seq 1 30); do
      pgrep -f '[c]hromium-headless-shell' >/dev/null 2>&1 || break
      sleep 0.1
    done
    pkill -9 -f '[c]hromium-headless-shell' 2>/dev/null || true
    rm -rf /tmp/cdp_cfg /tmp/cdp_cache
    sync
    sleep 0.3
    if pgrep -f '[c]hromium-headless-shell' >/dev/null 2>&1; then
      echo "STILL_RUNNING"
      ps -ef | grep '[c]hromium-headless-shell'
      exit 1
    fi
    echo "Chromium cleanly terminated (0 processes remaining)"
  `], { user: "root", timeout: 15000 });
  process.stdout.write(killRes.stdout || "");
  if ((killRes.exitCode ?? killRes.code) !== 0) {
    throw new Error(`Clean kill failed: ${killRes.stdout || killRes.stderr}`);
  }

  const memAfterRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memAfter = parseMemInfo(memAfterRaw.stdout || "");
  const reclaimedAvailKiB = (memAfter.MemAvailable || 0) - (memPeak.MemAvailable || 0);
  const reclaimedFreeKiB = (memAfter.MemFree || 0) - (memPeak.MemFree || 0);
  const reclaimedAnonKiB = (memPeak.AnonPages || 0) - (memAfter.AnonPages || 0);
  console.log(`After clean kill: MemAvailable=${(memAfter.MemAvailable / 1024).toFixed(1)} MiB (+${(reclaimedAvailKiB / 1024).toFixed(1)} MiB), MemFree=${(memAfter.MemFree / 1024).toFixed(1)} MiB (+${(reclaimedFreeKiB / 1024).toFixed(1)} MiB), AnonPages=${((memAfter.AnonPages || 0) / 1024).toFixed(1)} MiB (-${(reclaimedAnonKiB / 1024).toFixed(1)} MiB)`);

  console.log("\n=== SUMMARY ===");
  console.log(JSON.stringify({
    erofsBytes,
    erofsMiB: +(erofsBytes / 1048576).toFixed(2),
    version: verOut,
    vmBootMs,
    cdpBootMs: cdpReadyMs,
    navAndShotMs,
    totalBootAndShotMs,
    pngBytes: pngBuf.length,
    pngDimensions: `${pngWidth}x${pngHeight}`,
    chromeProcCount: rssLines.length,
    chromeRssSumMiB: +(totalRssKiB / 1024).toFixed(1),
    chromePssMiB: +(totalPssKiB / 1024).toFixed(1),
    chromePrivDirtyMiB: +(totalPrivDirtyKiB / 1024).toFixed(1),
    memAvailableBeforeMiB: +(memBefore.MemAvailable / 1024).toFixed(1),
    memAvailablePeakMiB: +(memPeak.MemAvailable / 1024).toFixed(1),
    memAvailableDeltaMiB: +(memAvailDeltaKiB / 1024).toFixed(1),
    memFreeDeltaMiB: +(memFreeDeltaKiB / 1024).toFixed(1),
    anonPagesDeltaMiB: +(anonDeltaKiB / 1024).toFixed(1),
    memAvailableAfterKillMiB: +(memAfter.MemAvailable / 1024).toFixed(1),
    memReclaimedAvailMiB: +(reclaimedAvailKiB / 1024).toFixed(1),
    memReclaimedAnonMiB: +(reclaimedAnonKiB / 1024).toFixed(1),
  }, null, 2));
} finally {
  try { cdp?.close(); } catch {}
  try { bridge?.server.close(); } catch {}
  try { vm.stop(); } catch {}
}
process.exit(0);
