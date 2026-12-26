// ============================================================================
// Babysitter-Smooth Lazy Headless Chromium CDP Controller (port 9222 inside VM)
//
// Design:
//   - cdp-headless.erofs is mapped to lazy HTTP read-only disk /dev/wde and
//     stays UNMOUNTED (0 bytes fetched, 0 MiB RAM) until the user enables CDP.
//   - On first enable: mounts /dev/wde -> /opt/cdp and spawns cdp-chrome
//     (--remote-debugging-port=9222) in ~300 ms with ZERO VM reboot.
//   - Connects to the Chromium browser WebSocket (/json/version) and uses
//     flat-session CDP multiplexing:
//       * Default shared target for human/IDE/in-browser agent calls
//       * Lazy per-mcpSessionId isolated BrowserContext + Target for external
//         multi-agent MCP concurrency (independent viewports, DOM, cookies)
//       * Hard RAM cap (3 contexts <= 1024 MiB, 6 contexts > 1024 MiB),
//         LRU idle eviction, idle TTL auto-disposal, and instant disposal
//         on MCP session close/cancel/revoke.
//   - On disable: kills chromium processes & reclaims 100% (~185 MiB) RAM.
// ============================================================================

import { openGuestWebSocket } from "./bridge.js";
import { decodePathConvergent } from "./__phx/shared/path_decode.js";

const ALLOWED_CDP_PORTS = new Set(["4000", "4007"]);
const MIN_CDP_DIM = 240;
const MAX_CDP_DIM = 2560;
const DEFAULT_IDLE_TTL_MS = 60_000;
const MAX_IDLE_SWEEP_INTERVAL_MS = 15_000;
const ROOT_EVENT_KEY = "__root__";

function clampCdpDimension(value, fallback) {
  if (value === null || value === undefined || value === "") return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(MAX_CDP_DIM, Math.max(MIN_CDP_DIM, Math.round(num)));
}

function normalizeSessionId(mcpSessionId) {
  if (typeof mcpSessionId !== "string") return "";
  return mcpSessionId.trim();
}

function validateCdpWsUrl(rawUrl) {
  let wsUrl;
  try {
    wsUrl = new URL(rawUrl);
  } catch {
    throw new Error("Invalid CDP WebSocket debugger URL");
  }
  if (
    wsUrl.protocol !== "ws:" ||
    wsUrl.hostname !== "127.0.0.1" ||
    wsUrl.port !== "9222" ||
    wsUrl.username ||
    wsUrl.password ||
    !wsUrl.pathname.startsWith("/devtools/")
  ) {
    throw new Error("Unexpected CDP WebSocket debugger URL origin");
  }
  return wsUrl;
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
  getMemoryMiB = () => 1024,
  idleTtlMs = DEFAULT_IDLE_TTL_MS,
  idleSweepIntervalMs = null,
  fetchImpl = null,
  openWebSocket = openGuestWebSocket,
  now = () => Date.now(),
  onStateChange = () => {},
  onLog = () => {},
}) {
  let state = "off"; // "off" | "starting" | "ready" | "error"
  let gen = 0;
  let wsPort = null;
  let wsReady = false;
  let cancelPendingConnect = null;
  let cdpReqId = 1;
  let browserEndpointMode = false;
  let defaultTargetId = null;
  let defaultCdpSessionId = null;
  let defaultQueueTail = Promise.resolve();
  let allocTail = Promise.resolve();
  let idleSweepTimer = null;

  const pending = new Map(); // id -> { resolve, reject, timer, cdpSessionId }
  const sessionEventListeners = new Map(); // (cdpSessionId || ROOT_EVENT_KEY) -> Set<fn>
  const sessionContexts = new Map(); // mcpSessionId -> SessionContextEntry
  const cdpSessionIdToMcpSession = new Map(); // cdpSessionId -> mcpSessionId

  const effectiveIdleTtlMs = Number.isFinite(Number(idleTtlMs)) && Number(idleTtlMs) > 0
    ? Number(idleTtlMs)
    : DEFAULT_IDLE_TTL_MS;
  const effectiveSweepIntervalMs =
    Number.isFinite(Number(idleSweepIntervalMs)) && Number(idleSweepIntervalMs) > 0
      ? Number(idleSweepIntervalMs)
      : Math.max(10, Math.min(MAX_IDLE_SWEEP_INTERVAL_MS, Math.floor(effectiveIdleTtlMs / 2)));

  function computeMaxContexts() {
    const raw = typeof getMemoryMiB === "function" ? Number(getMemoryMiB()) : 1024;
    const memMiB = Number.isFinite(raw) && raw > 0 ? raw : 1024;
    return memMiB <= 1024 ? 3 : 6;
  }

  function eventKeyFor(cdpSessionId) {
    return typeof cdpSessionId === "string" && cdpSessionId ? cdpSessionId : ROOT_EVENT_KEY;
  }

  function addSessionEventListener(cdpSessionId, fn) {
    const key = eventKeyFor(cdpSessionId);
    let set = sessionEventListeners.get(key);
    if (!set) {
      set = new Set();
      sessionEventListeners.set(key, set);
    }
    set.add(fn);
  }

  function removeSessionEventListener(cdpSessionId, fn) {
    const key = eventKeyFor(cdpSessionId);
    const set = sessionEventListeners.get(key);
    if (!set) return;
    set.delete(fn);
    if (set.size === 0) sessionEventListeners.delete(key);
  }

  function notifySessionListeners(cdpSessionId, method, params) {
    const set = sessionEventListeners.get(eventKeyFor(cdpSessionId));
    if (!set) return;
    for (const fn of Array.from(set)) {
      try { fn(method, params); } catch {}
    }
  }

  function rejectPendingForSession(cdpSessionId, err) {
    if (!cdpSessionId) return;
    for (const [id, p] of Array.from(pending.entries())) {
      if (p.cdpSessionId === cdpSessionId) {
        pending.delete(id);
        clearTimeout(p.timer);
        p.reject(err);
      }
    }
  }

  function stopIdleSweep() {
    if (idleSweepTimer) {
      clearInterval(idleSweepTimer);
      idleSweepTimer = null;
    }
  }

  function sweepIdleSessions() {
    if (!wsReady || state !== "ready" || sessionContexts.size === 0) return;
    const curNow = now();
    for (const entry of Array.from(sessionContexts.values())) {
      if (entry.disposed) continue;
      if (entry.inFlightCount > 0) continue;
      if (curNow - entry.lastUsedAt > effectiveIdleTtlMs) {
        void disposeContextResources(entry, "CDP session idle timeout")
          .then(() => {
            onLog(
              `[cdp] Auto-disposed idle context for session ${entry.mcpSessionId.slice(0, 12)} (${sessionContexts.size}/${computeMaxContexts()})`
            );
          })
          .catch(() => {});
      }
    }
  }

  function startIdleSweep() {
    stopIdleSweep();
    idleSweepTimer = setInterval(sweepIdleSessions, effectiveSweepIntervalMs);
    idleSweepTimer.unref?.();
  }

  function setState(next, msg = "") {
    state = next;
    onStateChange({ state, message: msg });
  }

  function closeWs() {
    wsReady = false;
    browserEndpointMode = false;
    defaultTargetId = null;
    defaultCdpSessionId = null;
    stopIdleSweep();

    const cancelConnect = cancelPendingConnect;
    cancelPendingConnect = null;

    for (const entry of sessionContexts.values()) {
      entry.disposed = true;
    }
    sessionContexts.clear();
    cdpSessionIdToMcpSession.clear();

    for (const set of Array.from(sessionEventListeners.values())) {
      for (const fn of Array.from(set)) {
        try { fn("__ws_closed__", {}); } catch {}
      }
    }
    sessionEventListeners.clear();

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

  function handleTargetDetached(params) {
    const detachedSid = typeof params?.sessionId === "string" ? params.sessionId : "";
    if (!detachedSid) return;
    const mcpSid = cdpSessionIdToMcpSession.get(detachedSid);
    if (mcpSid) {
      const entry = sessionContexts.get(mcpSid);
      cdpSessionIdToMcpSession.delete(detachedSid);
      if (entry && entry.cdpSessionId === detachedSid) {
        entry.disposed = true;
        sessionContexts.delete(mcpSid);
        if (entry.browserContextId && wsReady) {
          sendCdp("Target.disposeBrowserContext", { browserContextId: entry.browserContextId }, 5000).catch(() => {});
        }
      }
    } else if (detachedSid === defaultCdpSessionId) {
      defaultCdpSessionId = null;
    }
    notifySessionListeners(detachedSid, "__session_detached__", params || { sessionId: detachedSid });
    sessionEventListeners.delete(detachedSid);
    rejectPendingForSession(detachedSid, new Error("CDP target session detached"));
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
            } else if (typeof json.method === "string") {
              const eventSessionId = typeof json.sessionId === "string" && json.sessionId ? json.sessionId : null;
              if (json.method === "Target.detachedFromTarget") {
                handleTargetDetached(json.params || {});
              }
              notifySessionListeners(eventSessionId, json.method, json.params || {});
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
      openWebSocket(vm, 9222, wsPath, [], null, mc.port2);
    });
  }

  function sendCdp(method, params = {}, timeoutMs = 20000, cdpSessionId = null) {
    return new Promise((resolve, reject) => {
      if (!wsPort || !wsReady) {
        reject(new Error("Headless Chromium CDP is not connected"));
        return;
      }
      const id = cdpReqId++;
      const sid = typeof cdpSessionId === "string" && cdpSessionId ? cdpSessionId : null;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP ${method} timed out`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer, cdpSessionId: sid });
      const payload = sid ? { id, method, params, sessionId: sid } : { id, method, params };
      wsPort.postMessage({ type: "send", binary: false, data: JSON.stringify(payload) });
    });
  }

  async function enableTargetDomains(cdpSessionId = null) {
    await sendCdp("Page.enable", {}, 20000, cdpSessionId);
    await sendCdp("Runtime.enable", {}, 20000, cdpSessionId);
    await sendCdp("Performance.enable", {}, 20000, cdpSessionId);
  }

  async function disposeContextResources(entry, reason = "CDP session disposed") {
    if (!entry) return false;
    if (entry.disposingPromise) return entry.disposingPromise;
    entry.disposed = true;
    if (sessionContexts.get(entry.mcpSessionId) === entry) {
      sessionContexts.delete(entry.mcpSessionId);
    }
    const sid = entry.cdpSessionId;
    if (sid) {
      cdpSessionIdToMcpSession.delete(sid);
      notifySessionListeners(sid, "__session_detached__", { sessionId: sid, reason });
      sessionEventListeners.delete(sid);
      rejectPendingForSession(sid, new Error(reason));
    }
    entry.disposingPromise = (async () => {
      if (!wsReady) return true;
      if (entry.browserContextId) {
        await sendCdp("Target.disposeBrowserContext", { browserContextId: entry.browserContextId }, 5000).catch(() => {});
      } else if (entry.targetId) {
        await sendCdp("Target.closeTarget", { targetId: entry.targetId }, 5000).catch(() => {});
      }
      return true;
    })();
    return entry.disposingPromise;
  }

  async function initSessionContext(entry, expectedGen) {
    try {
      const ctxRes = await sendCdp("Target.createBrowserContext", { disposeOnDetach: true });
      const browserContextId = ctxRes?.browserContextId;
      if (!browserContextId) {
        throw new Error("CDP Target.createBrowserContext did not return browserContextId");
      }
      entry.browserContextId = browserContextId;
      if (entry.disposed || expectedGen !== gen || state !== "ready") {
        await sendCdp("Target.disposeBrowserContext", { browserContextId }, 5000).catch(() => {});
        throw new Error("CDP session disposed during initialization");
      }

      const targetRes = await sendCdp("Target.createTarget", {
        url: "about:blank",
        browserContextId,
      });
      const targetId = targetRes?.targetId;
      if (!targetId) {
        throw new Error("CDP Target.createTarget did not return targetId");
      }
      entry.targetId = targetId;
      if (entry.disposed || expectedGen !== gen || state !== "ready") {
        await sendCdp("Target.disposeBrowserContext", { browserContextId }, 5000).catch(() => {});
        throw new Error("CDP session disposed during initialization");
      }

      const attachRes = await sendCdp("Target.attachToTarget", {
        targetId,
        flatten: true,
      });
      const cdpSessionId = attachRes?.sessionId;
      if (!cdpSessionId) {
        throw new Error("CDP Target.attachToTarget did not return sessionId");
      }
      entry.cdpSessionId = cdpSessionId;
      cdpSessionIdToMcpSession.set(cdpSessionId, entry.mcpSessionId);
      if (entry.disposed || expectedGen !== gen || state !== "ready") {
        cdpSessionIdToMcpSession.delete(cdpSessionId);
        await sendCdp("Target.disposeBrowserContext", { browserContextId }, 5000).catch(() => {});
        throw new Error("CDP session disposed during initialization");
      }

      await enableTargetDomains(cdpSessionId);
      if (entry.disposed || expectedGen !== gen || state !== "ready") {
        cdpSessionIdToMcpSession.delete(cdpSessionId);
        await sendCdp("Target.disposeBrowserContext", { browserContextId }, 5000).catch(() => {});
        throw new Error("CDP session disposed during initialization");
      }

      onLog(
        `[cdp] Isolated context ready for session ${entry.mcpSessionId.slice(0, 12)} (${sessionContexts.size}/${computeMaxContexts()})`
      );
      return entry;
    } catch (err) {
      entry.disposed = true;
      if (sessionContexts.get(entry.mcpSessionId) === entry) {
        sessionContexts.delete(entry.mcpSessionId);
      }
      if (entry.cdpSessionId) {
        cdpSessionIdToMcpSession.delete(entry.cdpSessionId);
      }
      if (entry.browserContextId && wsReady) {
        sendCdp("Target.disposeBrowserContext", { browserContextId: entry.browserContextId }, 5000).catch(() => {});
      }
      throw err;
    }
  }

  function runAllocExclusive(fn) {
    const next = allocTail.then(fn, fn);
    allocTail = next.then(() => {}, () => {});
    return next;
  }

  async function acquireSessionEntry(mcpSessionId) {
    const existing = sessionContexts.get(mcpSessionId);
    if (existing && !existing.disposed) {
      existing.inFlightCount += 1;
      existing.lastUsedAt = now();
      try {
        await existing.readyPromise;
        if (existing.disposed) throw new Error("CDP session was disposed");
        return existing;
      } catch (err) {
        existing.inFlightCount = Math.max(0, existing.inFlightCount - 1);
        throw err;
      }
    }

    const expectedGen = gen;
    const entry = await runAllocExclusive(async () => {
      if (state !== "ready" || !wsReady || expectedGen !== gen) {
        throw new Error("Enable Headless Chromium CDP first");
      }
      const raced = sessionContexts.get(mcpSessionId);
      if (raced && !raced.disposed) {
        raced.inFlightCount += 1;
        raced.lastUsedAt = now();
        return raced;
      }

      const maxCtx = computeMaxContexts();
      while (sessionContexts.size >= maxCtx) {
        let lruVictim = null;
        for (const candidate of sessionContexts.values()) {
          if (candidate.disposed || candidate.inFlightCount > 0) continue;
          if (!lruVictim || candidate.lastUsedAt < lruVictim.lastUsedAt) {
            lruVictim = candidate;
          }
        }
        if (!lruVictim) {
          throw new Error(
            `Headless Chromium CDP session limit reached (${maxCtx} active sessions in flight). Retry shortly or close an idle MCP session.`
          );
        }
        onLog(
          `[cdp] Evicting LRU idle context ${lruVictim.mcpSessionId.slice(0, 12)} to stay within ${maxCtx} context cap`
        );
        await disposeContextResources(lruVictim, "CDP session evicted by LRU cap");
      }

      const created = {
        mcpSessionId,
        browserContextId: null,
        targetId: null,
        cdpSessionId: null,
        readyPromise: null,
        queueTail: Promise.resolve(),
        inFlightCount: 1,
        lastUsedAt: now(),
        disposed: false,
        disposingPromise: null,
      };
      sessionContexts.set(mcpSessionId, created);
      created.readyPromise = initSessionContext(created, expectedGen);
      created.readyPromise.catch(() => {});
      return created;
    });

    try {
      await entry.readyPromise;
      if (entry.disposed) throw new Error("CDP session was disposed");
      return entry;
    } catch (err) {
      entry.inFlightCount = Math.max(0, entry.inFlightCount - 1);
      throw err;
    }
  }

  async function ensureDefaultSessionId() {
    if (!browserEndpointMode) return null;
    if (defaultCdpSessionId) return defaultCdpSessionId;
    if (!wsReady || state !== "ready") throw new Error("Headless Chromium CDP is not connected");
    let tid = defaultTargetId;
    if (!tid) {
      const created = await sendCdp("Target.createTarget", { url: "http://127.0.0.1:4000/" });
      tid = created?.targetId || null;
      defaultTargetId = tid;
    }
    if (!tid) throw new Error("CDP default page target is unavailable");
    const attached = await sendCdp("Target.attachToTarget", { targetId: tid, flatten: true });
    defaultCdpSessionId = attached?.sessionId || null;
    if (!defaultCdpSessionId) throw new Error("CDP failed to attach to default page target");
    await enableTargetDomains(defaultCdpSessionId);
    return defaultCdpSessionId;
  }

  function enqueueOnDefault(task) {
    const run = defaultQueueTail.then(
      async () => {
        if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
        const cdpSessionId = await ensureDefaultSessionId();
        return task(cdpSessionId);
      },
      async () => {
        if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
        const cdpSessionId = await ensureDefaultSessionId();
        return task(cdpSessionId);
      }
    );
    defaultQueueTail = run.then(() => {}, () => {});
    return run;
  }

  async function runInSession(mcpSessionId, task) {
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
    const sid = normalizeSessionId(mcpSessionId);
    if (!sid || !browserEndpointMode) {
      return enqueueOnDefault(task);
    }

    const entry = await acquireSessionEntry(sid);
    const run = entry.queueTail.then(
      async () => {
        try {
          if (entry.disposed || state !== "ready" || !wsReady) {
            throw new Error("CDP session was disposed");
          }
          entry.lastUsedAt = now();
          return await task(entry.cdpSessionId);
        } finally {
          entry.lastUsedAt = now();
          entry.inFlightCount = Math.max(0, entry.inFlightCount - 1);
        }
      },
      async () => {
        try {
          if (entry.disposed || state !== "ready" || !wsReady) {
            throw new Error("CDP session was disposed");
          }
          entry.lastUsedAt = now();
          return await task(entry.cdpSessionId);
        } finally {
          entry.lastUsedAt = now();
          entry.inFlightCount = Math.max(0, entry.inFlightCount - 1);
        }
      }
    );
    entry.queueTail = run.then(() => {}, () => {});
    return run;
  }

  async function disposeSession(mcpSessionId) {
    const sid = normalizeSessionId(mcpSessionId);
    if (!sid) return false;
    const entry = sessionContexts.get(sid);
    if (!entry) return false;
    await disposeContextResources(entry, `CDP session ${sid.slice(0, 12)} disposed`);
    onLog(
      `[cdp] Disposed isolated context for session ${sid.slice(0, 12)} (${sessionContexts.size}/${computeMaxContexts()})`
    );
    return true;
  }

  async function disposeAllSessions() {
    const entries = Array.from(sessionContexts.values());
    if (entries.length === 0) return 0;
    await Promise.all(
      entries.map((entry) => disposeContextResources(entry, "All CDP sessions disposed").catch(() => {}))
    );
    return entries.length;
  }

  function getSessionStats() {
    const sessionIds = [];
    for (const [sid, entry] of sessionContexts.entries()) {
      if (!entry.disposed) sessionIds.push(sid);
    }
    return {
      activeContexts: sessionIds.length,
      maxContexts: computeMaxContexts(),
      sessionIds,
    };
  }

  async function fetchJsonVersion() {
    const r = fetchImpl
      ? await fetchImpl("/__vm/9222/json/version", { cache: "no-store", redirect: "error" })
      : await fetch("/__vm/9222/json/version", { cache: "no-store", redirect: "error" });
    if (!r.ok) return null;
    return r.json();
  }

  async function fetchJsonList() {
    const r = fetchImpl
      ? await fetchImpl("/__vm/9222/json/list", { cache: "no-store", redirect: "error" })
      : await fetch("/__vm/9222/json/list", { cache: "no-store", redirect: "error" });
    if (!r.ok) return null;
    return r.json();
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
      let versionInfo = null;
      let pageTarget = null;
      for (let i = 0; i < 90; i++) {
        if (myGen !== gen) return;
        if (!versionInfo) {
          try {
            const v = await fetchJsonVersion();
            if (myGen !== gen) return;
            if (v && typeof v === "object") versionInfo = v;
          } catch {}
        }
        try {
          const targets = await fetchJsonList();
          if (myGen !== gen) return;
          if (Array.isArray(targets)) {
            pageTarget = targets.find((t) => t.type === "page" && (t.webSocketDebuggerUrl || t.id));
            if (pageTarget) break;
          }
        } catch {}
        if (myGen !== gen) return;
        await new Promise((r) => setTimeout(r, 250));
        if (myGen !== gen) return;
      }
      if (myGen !== gen) return;
      if (pageTarget && !versionInfo) {
        try {
          const v = await fetchJsonVersion();
          if (myGen !== gen) return;
          if (v && typeof v === "object") versionInfo = v;
        } catch {}
      }
      if (!pageTarget && !versionInfo?.webSocketDebuggerUrl) {
        const log = await execInVm("tail -n 20 /tmp/cdp.log").catch(() => ({ stdout: "" }));
        if (myGen !== gen) return;
        throw new Error(`CDP port 9222 did not open (${log.stdout})`);
      }

      const rawBrowserWs = typeof versionInfo?.webSocketDebuggerUrl === "string"
        ? versionInfo.webSocketDebuggerUrl
        : "";
      let connectedBrowserMode = false;

      if (rawBrowserWs) {
        const browserWsUrl = validateCdpWsUrl(rawBrowserWs);
        await connectTargetWs(browserWsUrl.pathname + browserWsUrl.search);
        if (myGen !== gen) {
          closeWs();
          return;
        }
        let targetId = pageTarget?.id || null;
        if (!targetId) {
          const created = await sendCdp("Target.createTarget", { url: "http://127.0.0.1:4000/" });
          targetId = created?.targetId || null;
        }
        if (myGen !== gen) {
          closeWs();
          return;
        }
        if (targetId) {
          const attachRes = await sendCdp("Target.attachToTarget", { targetId, flatten: true });
          if (myGen !== gen) {
            closeWs();
            return;
          }
          if (attachRes?.sessionId) {
            browserEndpointMode = true;
            defaultTargetId = targetId;
            defaultCdpSessionId = attachRes.sessionId;
            await enableTargetDomains(defaultCdpSessionId);
            if (myGen !== gen) {
              closeWs();
              return;
            }
            connectedBrowserMode = true;
          }
        }
      }

      if (!connectedBrowserMode) {
        if (!pageTarget?.webSocketDebuggerUrl) {
          throw new Error("CDP target WebSocket URL unavailable");
        }
        const pageWsUrl = validateCdpWsUrl(pageTarget.webSocketDebuggerUrl);
        await connectTargetWs(pageWsUrl.pathname + pageWsUrl.search);
        if (myGen !== gen) {
          closeWs();
          return;
        }
        browserEndpointMode = false;
        defaultTargetId = pageTarget.id || null;
        defaultCdpSessionId = null;
        await enableTargetDomains(null);
        if (myGen !== gen) {
          closeWs();
          return;
        }
      }

      startIdleSweep();
      const dt = Math.round(performance.now() - t0);
      const modeTag = browserEndpointMode ? `browser-mux max=${computeMaxContexts()}` : "single-target";
      onLog(`[cdp] Headless Chromium CDP ready in ${dt} ms (${pageTarget?.url || "about:blank"}, ${modeTag})`);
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

  async function assertSessionLandedUrlAllowed(portSet, cdpSessionId = null) {
    const hist = await sendCdp("Page.getNavigationHistory", {}, 20000, cdpSessionId);
    const idx = Number.isInteger(hist?.currentIndex) ? hist.currentIndex : -1;
    const landedUrl = idx >= 0 && Array.isArray(hist?.entries) ? String(hist.entries[idx]?.url || "") : "";
    try {
      validateCdpScreenshotUrl(landedUrl, { allowedPorts: portSet });
    } catch (err) {
      await sendCdp("Page.navigate", { url: "about:blank" }, 20000, cdpSessionId).catch(() => {});
      throw new Error(`Screenshot aborted after disallowed redirect (${err?.message || "invalid URL"})`);
    }
  }

  async function waitForPagePaintReady({ budgetMs = 4500, cdpSessionId = null } = {}) {
    const cap = Math.max(500, Math.min(8000, Math.trunc(Number(budgetMs) || 4500)));
    const expr = `(async () => {
      const deadline = Date.now() + ${cap};
      const waitMs = (ms) => new Promise((r) => setTimeout(r, ms));
      const raf = () => new Promise((r) => requestAnimationFrame(() => r()));

      while (document.readyState !== "complete" && Date.now() < deadline) {
        await waitMs(25);
      }

      if (document.fonts && document.fonts.ready) {
        await Promise.race([document.fonts.ready.catch(() => {}), waitMs(Math.min(1200, Math.max(50, deadline - Date.now())))]);
      }

      // If Phoenix LiveView root is present, wait briefly for WebSocket mount and first live render
      const phxRoot = document.querySelector("[data-phx-main]");
      if (phxRoot) {
        const lvDeadline = Math.min(deadline, Date.now() + 2500);
        while (Date.now() < lvDeadline) {
          const connected = phxRoot.classList.contains("phx-connected");
          const loading = phxRoot.classList.contains("phx-loading");
          if (connected && !loading) break;
          await waitMs(30);
        }
      }

      // Wait for non-empty body layout when still painting, then commit 2 compositor frames
      while (Date.now() < deadline) {
        const b = document.body;
        if (b && b.childElementCount > 0 && b.getBoundingClientRect().height > 0) break;
        await waitMs(25);
      }
      await raf();
      await raf();
      return { readyState: document.readyState, bodyHeight: document.body ? Math.round(document.body.getBoundingClientRect().height) : 0 };
    })()`;
    try {
      await sendCdp(
        "Runtime.evaluate",
        { expression: expr, awaitPromise: true, returnByValue: true },
        cap + 2000,
        cdpSessionId
      );
    } catch {}
  }

  async function navigateAndWaitForLoad(validatedUrl, timeoutMs = 6000, cdpSessionId = null) {
    let navFrameId = null;
    let navLoaderId = null;
    let navCommitted = false;
    let settled = false;
    let abortedReason = null;
    const buffered = [];
    let resolveLoad;
    const loadPromise = new Promise((res) => { resolveLoad = res; });

    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      removeSessionEventListener(cdpSessionId, onEvent);
      resolveLoad();
    };

    const inspectEvent = (method, params) => {
      if (method === "__ws_closed__" || method === "__session_detached__") {
        abortedReason = params?.reason || "CDP session closed";
        done();
        return;
      }
      if (method === "Page.frameNavigated") {
        const f = params?.frame;
        if (f && (!navFrameId || f.id === navFrameId) && (!navLoaderId || f.loaderId === navLoaderId)) {
          navCommitted = true;
        }
        return;
      }
      if (!navCommitted) return;
      if (method === "Page.frameStoppedLoading" && (!navFrameId || params?.frameId === navFrameId)) {
        done();
      } else if (method === "Page.loadEventFired") {
        done();
      }
    };

    const onEvent = (method, params) => {
      if (navFrameId === null && method !== "__ws_closed__" && method !== "__session_detached__") {
        buffered.push([method, params]);
        return;
      }
      inspectEvent(method, params);
    };

    const timer = setTimeout(done, timeoutMs);
    addSessionEventListener(cdpSessionId, onEvent);
    try {
      const navRes = await sendCdp("Page.navigate", { url: validatedUrl }, 20000, cdpSessionId);
      if (navRes?.errorText) {
        done();
        throw new Error(`CDP navigation failed (${navRes.errorText})`);
      }
      navFrameId = navRes?.frameId || "";
      navLoaderId = navRes?.loaderId || "";
      if (!navLoaderId) {
        // Same-document or hash-only navigation has no new loaderId
        done();
        return;
      }
      for (const [m, p] of buffered) {
        if (settled) break;
        inspectEvent(m, p);
      }
      await loadPromise;
      if (abortedReason) {
        throw new Error(abortedReason);
      }
    } finally {
      done();
    }
  }

  async function captureScreenshot({
    url = "http://127.0.0.1:4000/",
    width = 1280,
    height = 800,
    fullPage = false,
    allowedPorts = ALLOWED_CDP_PORTS,
    mcpSessionId = "",
  } = {}) {
    const portSet = allowedPorts instanceof Set
      ? allowedPorts
      : new Set(Array.isArray(allowedPorts) ? allowedPorts.map(String) : ALLOWED_CDP_PORTS);
    const validatedUrl = url === null || url === "" ? null : validateCdpScreenshotUrl(url, { allowedPorts: portSet });
    const clampedWidth = clampCdpDimension(width, 1280);
    const clampedHeight = clampCdpDimension(height, 800);
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");

    return runInSession(mcpSessionId, async (cdpSessionId) => {
      const assertLandedUrlAllowed = (ps) => assertSessionLandedUrlAllowed(ps, cdpSessionId);
      const t0 = performance.now();
      await sendCdp(
        "Emulation.setDeviceMetricsOverride",
        {
          width: clampedWidth,
          height: clampedHeight,
          deviceScaleFactor: 1,
          mobile: clampedWidth < 500,
        },
        20000,
        cdpSessionId
      );
      if (validatedUrl) {
        await navigateAndWaitForLoad(validatedUrl, 6000, cdpSessionId);
        // Verify landed URL BEFORE executing any readiness check inside the guest document
        await assertLandedUrlAllowed(portSet);
        await waitForPagePaintReady({ budgetMs: 4500, cdpSessionId });
        // Re-verify immediately prior to capture in case guest JS redirected during paint
        await assertLandedUrlAllowed(portSet);
      } else {
        await waitForPagePaintReady({ budgetMs: 1000, cdpSessionId });
      }
      const res = await sendCdp(
        "Page.captureScreenshot",
        {
          format: "png",
          captureBeyondViewport: Boolean(fullPage),
        },
        20000,
        cdpSessionId
      );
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
    });
  }

  async function evaluateJs(expression, { mcpSessionId = "" } = {}) {
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
    return runInSession(mcpSessionId, async (cdpSessionId) => {
      const res = await sendCdp(
        "Runtime.evaluate",
        {
          expression,
          returnByValue: true,
          awaitPromise: true,
        },
        20000,
        cdpSessionId
      );
      if (res.exceptionDetails) {
        throw new Error(res.exceptionDetails.text || JSON.stringify(res.exceptionDetails));
      }
      return res.result?.value;
    });
  }

  async function getPerfMetrics({ mcpSessionId = "" } = {}) {
    if (state !== "ready") throw new Error("Enable Headless Chromium CDP first");
    return runInSession(mcpSessionId, async (cdpSessionId) => {
      const res = await sendCdp("Performance.getMetrics", {}, 20000, cdpSessionId);
      const map = {};
      for (const m of res.metrics || []) map[m.name] = m.value;
      return map;
    });
  }

  return {
    start,
    stop,
    getState: () => state,
    isReady: () => state === "ready",
    captureScreenshot,
    evaluateJs,
    getPerfMetrics,
    disposeSession,
    disposeAllSessions,
    getSessionStats,
  };
}
