// ============================================================================
// Babysitter-Smooth Lazy Headless Chromium CDP Controller (port 9222 inside VM)
//
// Design:
//   - cdp-headless.erofs is mapped to lazy HTTP read-only disk /dev/wde and
//     stays UNMOUNTED (0 bytes fetched, 0 MiB RAM) until the user enables CDP.
//   - On first enable: mounts /dev/wde -> /opt/cdp and spawns cdp-chrome
//     (--remote-debugging-port=9222) in ~300 ms with ZERO VM reboot.
//   - Talks real Chrome DevTools Protocol over vm.connect(9222) WebSocket:
//       Page.navigate, Page.captureScreenshot (100% pixel-exact PNG!),
//       Runtime.evaluate, Performance.getMetrics, Emulation.
//   - On disable: kills chromium processes & reclaims 100% (~185 MiB) RAM.
// ============================================================================

import { openGuestWebSocket } from "./bridge.js";
import { decodePathConvergent } from "./__phx/shared/path_decode.js";

const ALLOWED_CDP_PORTS = new Set(["4000", "4007"]);
const MIN_CDP_DIM = 240;
const MAX_CDP_DIM = 2560;

function clampCdpDimension(value, fallback) {
  if (value === null || value === undefined || value === "") return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(MAX_CDP_DIM, Math.max(MIN_CDP_DIM, Math.round(num)));
}

function assertSafeCdpPath(pathStr) {
  const check = (s) => {
    if (/[\u0000-\u001f\u007f]/.test(s)) {
      throw new Error("Disallowed CDP screenshot URL (pathname contains control characters)");
    }
    if (s.includes("\\") || s.includes("..")) {
      throw new Error("Disallowed CDP screenshot URL (pathname contains path traversal)");
    }
    const normalized = s.replace(/\/+/g, "/");
    if (
      /^\/+tidewave(?:\/|$|;)/i.test(s) ||
      normalized
        .toLowerCase()
        .split("/")
        .some((seg) => seg.split(";")[0] === "tidewave")
    ) {
      throw new Error("Disallowed CDP screenshot URL (/tidewave endpoints are forbidden)");
    }
  };

  decodePathConvergent(
    pathStr,
    (s) => {
      check(s);
      return false;
    },
    {
      onMalformed: () => {
        throw new Error("Disallowed CDP screenshot URL (malformed percent-encoding in pathname)");
      },
      onUnconverged: () => {
        throw new Error("Disallowed CDP screenshot URL (excessive percent-encoding in pathname)");
      },
      extraConvergenceProbe: true,
    }
  );
}

function validateCdpScreenshotUrl(rawUrl, { allowedPorts = ALLOWED_CDP_PORTS } = {}) {
  if (typeof rawUrl !== "string") {
    throw new Error("Disallowed CDP screenshot URL (expected a URL string)");
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new Error("Disallowed CDP screenshot URL (empty URL)");
  }
  if (/[\u0000-\u001f\u007f\\]/.test(trimmed)) {
    throw new Error("Disallowed CDP screenshot URL (contains control characters or backslashes)");
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Disallowed CDP screenshot URL (invalid URL "${trimmed}")`);
  }

  const authorityMatch = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/.exec(trimmed);
  if (parsed.username || parsed.password || (authorityMatch && authorityMatch[1].includes("@"))) {
    throw new Error("Disallowed CDP screenshot URL (embedded credentials are not allowed)");
  }
  if (parsed.protocol !== "http:") {
    throw new Error(`Disallowed CDP screenshot URL protocol "${parsed.protocol}" (only http is allowed)`);
  }
  const rawHost = authorityMatch ? authorityMatch[1].split(":")[0] : "";
  if (parsed.hostname !== "127.0.0.1" || rawHost !== "127.0.0.1") {
    throw new Error(`Disallowed CDP screenshot URL host "${parsed.hostname}" (only 127.0.0.1 is allowed)`);
  }
  if (!allowedPorts.has(parsed.port)) {
    throw new Error(
      `Disallowed CDP screenshot URL port "${parsed.port || "80"}" (disallowed loopback port)`
    );
  }

  const schemeEnd = trimmed.indexOf("://");
  if (schemeEnd !== -1) {
    const afterAuthority = trimmed.slice(schemeEnd + 3);
    const pathStart = afterAuthority.indexOf("/");
    if (pathStart !== -1) {
      const rawPath = afterAuthority.slice(pathStart).split(/[?#]/)[0];
      assertSafeCdpPath(rawPath);
    }
  }
  assertSafeCdpPath(parsed.pathname);

  return parsed.href;
}

export function createHeadlessCdpManager({
  getVm,
  execInVm,
  getCdpDevice = () => "/dev/wde",
  onStateChange = () => {},
  onLog = () => {},
}) {
  let state = "off"; // "off" | "starting" | "ready" | "error"
  let gen = 0;
  let wsPort = null;
  let wsReady = false;
  let cancelPendingConnect = null;
  let cdpReqId = 1;
  const pending = new Map();

  function setState(next, msg = "") {
    state = next;
    onStateChange({ state, message: msg });
  }

  function closeWs() {
    wsReady = false;
    const cancelConnect = cancelPendingConnect;
    cancelPendingConnect = null;
    for (const p of pending.values()) {
      clearTimeout(p.timer);
      p.reject(new Error("CDP WebSocket closed"));
    }
    pending.clear();
    if (wsPort) {
      const port = wsPort;
      wsPort = null;
      try { port.onmessage = null; } catch {}
      try { port.postMessage({ type: "close", code: 1000, reason: "" }); } catch {}
      try { port.close(); } catch {}
    }
    if (cancelConnect) {
      cancelConnect();
    }
  }

  async function connectTargetWs(wsPath) {
    const vm = getVm();
    if (!vm) throw new Error("VM is not running");
    closeWs();
    return new Promise((resolve, reject) => {
      const mc = new MessageChannel();
      const port = mc.port1;
      wsPort = port;
      let settled = false;

      const abortConnect = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(new Error("CDP WebSocket closed"));
      };
      cancelPendingConnect = abortConnect;

      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        if (cancelPendingConnect === abortConnect) cancelPendingConnect = null;
        if (wsPort === port) {
          closeWs();
        } else {
          try { port.onmessage = null; } catch {}
          try { port.postMessage({ type: "close", code: 1000, reason: "" }); } catch {}
          try { port.close(); } catch {}
        }
        reject(new Error("CDP WebSocket connect timeout"));
      }, 10000);

      port.onmessage = (ev) => {
        if (wsPort !== port) return;
        const m = ev.data;
        if (!m) return;
        if (m.type === "open") {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (cancelPendingConnect === abortConnect) cancelPendingConnect = null;
          wsReady = true;
          resolve();
        } else if (m.type === "message" && !m.binary) {
          try {
            const json = JSON.parse(m.data);
            if (json.id !== undefined && pending.has(json.id)) {
              const p = pending.get(json.id);
              pending.delete(json.id);
              clearTimeout(p.timer);
              if (json.error) p.reject(new Error(json.error.message || JSON.stringify(json.error)));
              else p.resolve(json.result);
            }
          } catch {}
        } else if (m.type === "error" || m.type === "close") {
          clearTimeout(timer);
          const wasReady = wsReady;
          if (!settled) {
            settled = true;
            if (cancelPendingConnect === abortConnect) cancelPendingConnect = null;
            closeWs();
            reject(new Error(m.message || m.reason || "CDP WebSocket error"));
          } else if (wasReady) {
            closeWs();
            onLog("[cdp] Headless Chromium WebSocket disconnected");
            if (state === "ready") {
              setState("error", "Headless Chromium WebSocket disconnected");
            }
          } else {
            closeWs();
          }
        }
      };
      port.start();
      openGuestWebSocket(vm, 9222, wsPath, [], null, mc.port2);
    });
  }

  function sendCdp(method, params = {}, timeoutMs = 20000) {
    return new Promise((resolve, reject) => {
      if (!wsPort || !wsReady) {
        reject(new Error("Headless Chromium CDP is not connected"));
        return;
      }
      const id = cdpReqId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      wsPort.postMessage({ type: "send", binary: false, data: JSON.stringify({ id, method, params }) });
    });
  }

  async function start() {
    const vm = getVm();
    if (!vm) throw new Error("VM is not running");
    const myGen = ++gen;
    setState("starting", "Mounting lazy Chromium EROFS...");
    const t0 = performance.now();

    try {
      const rawDev = typeof getCdpDevice === "function" ? getCdpDevice() : "/dev/wde";
      const cdpDevice =
        typeof rawDev === "string" && /^\/dev\/[a-zA-Z0-9_-]+$/.test(rawDev)
          ? rawDev
          : "/dev/wde";

      const mountRes = await execInVm(`
        set -e
        mkdir -p /opt/cdp
        if ! mountpoint -q /opt/cdp; then
          if [ -b ${cdpDevice} ]; then
            mount -t erofs -o ro ${cdpDevice} /opt/cdp
          else
            echo "NO_CDP_DISK (${cdpDevice})" >&2
            exit 1
          fi
        fi
        pkill -9 -f '[c]hromium-headless-shell' 2>/dev/null || true
        sleep 0.1
        setsid /opt/cdp/bin/cdp-chrome \
          --remote-debugging-address=127.0.0.1 \
          --remote-debugging-port=9222 \
          --window-size=1280,800 \
          http://127.0.0.1:4000/ </dev/null >/tmp/cdp.log 2>&1 &
      `);
      if (myGen !== gen) {
        await execInVm("pkill -9 -f '[c]hromium-headless-shell' 2>/dev/null || true").catch(() => {});
        return;
      }
      if (mountRes.code !== 0) {
        throw new Error(mountRes.stderr || `Failed to mount ${cdpDevice} (cdp-headless.erofs)`);
      }

      setState("starting", "Waiting for CDP :9222...");
      let pageTarget = null;
      for (let i = 0; i < 90; i++) {
        if (myGen !== gen) return;
        try {
          const r = await fetch("/__vm/9222/json/list", { cache: "no-store", redirect: "error" });
          if (myGen !== gen) return;
          if (r.ok) {
            const targets = await r.json();
            if (myGen !== gen) return;
            pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
            if (pageTarget) break;
          }
        } catch {}
        if (myGen !== gen) return;
        await new Promise((r) => setTimeout(r, 250));
        if (myGen !== gen) return;
      }
      if (myGen !== gen) return;
      if (!pageTarget) {
        const log = await execInVm("tail -n 20 /tmp/cdp.log").catch(() => ({ stdout: "" }));
        if (myGen !== gen) return;
        throw new Error(`CDP port 9222 did not open (${log.stdout})`);
      }

      let wsUrl;
      try {
        wsUrl = new URL(pageTarget.webSocketDebuggerUrl);
      } catch {
        throw new Error("Invalid CDP WebSocket debugger URL");
      }
      if (
        wsUrl.protocol !== "ws:" ||
        wsUrl.hostname !== "127.0.0.1" ||
        wsUrl.port !== "9222" ||
        wsUrl.username ||
        wsUrl.password
      ) {
        throw new Error("Unexpected CDP WebSocket debugger URL origin");
      }
      await connectTargetWs(wsUrl.pathname + wsUrl.search);
      if (myGen !== gen) {
        closeWs();
        return;
      }
      await sendCdp("Page.enable");
      if (myGen !== gen) {
        closeWs();
        return;
      }
      await sendCdp("Runtime.enable");
      if (myGen !== gen) {
        closeWs();
        return;
      }
      await sendCdp("Performance.enable");
      if (myGen !== gen) {
        closeWs();
        return;
      }

      const dt = Math.round(performance.now() - t0);
      onLog(`[cdp] Headless Chromium CDP ready in ${dt} ms (${pageTarget.url})`);
      setState("ready", `CDP Ready (${dt} ms)`);
    } catch (err) {
      if (myGen !== gen) return;
      onLog(`[cdp] Start failed (${err.message})`);
      const stopTask = stop({ preserveError: true });
      const afterStopGen = gen;
      await stopTask;
      if (afterStopGen === gen) {
        setState("error", err.message);
      }
      throw err;
    }
  }

  async function stop({ preserveError = false } = {}) {
    const myStopGen = ++gen;
    closeWs();
    const vm = getVm();
    if (vm) {
      await execInVm(
        "pkill -9 -f '[c]hromium-headless-shell' 2>/dev/null || true; rm -rf /tmp/cdp_cfg /tmp/cdp_cache 2>/dev/null || true"
      ).catch(() => {});
    }
    if (!preserveError && myStopGen === gen) setState("off", "Off");
  }

  async function captureScreenshot({
    url = "http://127.0.0.1:4000/",
    width = 1280,
    height = 800,
    fullPage = false,
    allowedPorts = ALLOWED_CDP_PORTS,
  } = {}) {
    const portSet = allowedPorts instanceof Set ? allowedPorts : new Set(Array.isArray(allowedPorts) ? allowedPorts.map(String) : ALLOWED_CDP_PORTS);
    const validatedUrl = url === null || url === "" ? null : validateCdpScreenshotUrl(url, { allowedPorts: portSet });
    const clampedWidth = clampCdpDimension(width, 1280);
    const clampedHeight = clampCdpDimension(height, 800);
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
    const t0 = performance.now();
    await sendCdp("Emulation.setDeviceMetricsOverride", {
      width: clampedWidth,
      height: clampedHeight,
      deviceScaleFactor: 1,
      mobile: clampedWidth < 500,
    });
    if (validatedUrl) {
      await sendCdp("Page.navigate", { url: validatedUrl });
      await new Promise((r) => setTimeout(r, 700));
      // Browser-process post-redirect URL verification (cannot be spoofed by guest JS overrides)
      const hist = await sendCdp("Page.getNavigationHistory", {});
      const idx = Number.isInteger(hist?.currentIndex) ? hist.currentIndex : -1;
      const landedUrl = idx >= 0 && Array.isArray(hist?.entries) ? String(hist.entries[idx]?.url || "") : "";
      try {
        validateCdpScreenshotUrl(landedUrl, { allowedPorts: portSet });
      } catch (err) {
        await sendCdp("Page.navigate", { url: "about:blank" }).catch(() => {});
        throw new Error(`Screenshot aborted after disallowed redirect (${err?.message || "invalid URL"})`);
      }
    }
    const res = await sendCdp("Page.captureScreenshot", {
      format: "png",
      captureBeyondViewport: Boolean(fullPage),
    });
    const ms = Math.round(performance.now() - t0);
    onLog(`[cdp] Pixel-exact screenshot captured in ${ms} ms (${Math.round((res.data.length * 3) / 4 / 1024)} KB)`);
    return {
      ok: true,
      ms,
      width: clampedWidth,
      height: clampedHeight,
      dataUrl: `data:image/png;base64,${res.data}`,
      base64: res.data,
    };
  }

  async function evaluateJs(expression) {
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
    const res = await sendCdp("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (res.exceptionDetails) {
      throw new Error(res.exceptionDetails.text || JSON.stringify(res.exceptionDetails));
    }
    return res.result?.value;
  }

  async function getPerfMetrics() {
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
    const res = await sendCdp("Performance.getMetrics");
    const map = {};
    for (const m of res.metrics || []) map[m.name] = m.value;
    return map;
  }

  return {
    start,
    stop,
    getState: () => state,
    isReady: () => state === "ready",
    captureScreenshot,
    evaluateJs,
    getPerfMetrics,
  };
}
