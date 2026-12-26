import test from "node:test";
import assert from "node:assert/strict";

import { createHeadlessCdpManager } from "../../public/cdp_client.js";
import { createMcpToolExecutor } from "../../public/__phx/mcp/mcp_tools.js";
import { createMcpDispatcher } from "../../public/__phx/mcp/mcp_dispatcher.js";

function makePngWithDimensions(width, height) {
  // Minimal PNG header + IHDR chunk carrying exact big-endian width & height
  const buf = Buffer.alloc(33);
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  buf[24] = 8; // bit depth
  buf[25] = 6; // color type RGBA
  return buf.toString("base64");
}

function readPngDimensions(base64) {
  const buf = Buffer.from(base64, "base64");
  const magic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.ok(buf.length >= 24 && buf.subarray(0, 8).equals(magic), "Invalid PNG magic");
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function createFakeChromiumCdpHarness({
  exposeBrowserVersion = true,
  versionWsUrl = "ws://127.0.0.1:9222/devtools/browser/fake-browser-001",
  navDelayMs = () => 15,
  redirectMap = new Map(),
} = {}) {
  let ctxSeq = 1;
  let targetSeq = 1;
  let sessionSeq = 1;
  let loaderSeq = 1;

  const browserContexts = new Map(); // bcId -> { id, targets: Set<targetId> }
  const targets = new Map(); // targetId -> targetState
  const sessions = new Map(); // cdpSessionId -> targetId
  const commandsLog = [];
  const disposedContexts = [];
  let maxObservedLiveContexts = 0;
  let activePort = null;
  let connectedWsPath = null;
  let navBlocker = null; // optional () => Promise<void> hook for testing mid-flight concurrency

  const defaultTargetId = "target-default-1";
  targets.set(defaultTargetId, {
    targetId: defaultTargetId,
    browserContextId: null,
    url: "http://127.0.0.1:4000/",
    viewport: { width: 1280, height: 800, mobile: false },
    frameId: "frame-default-1",
    navHistory: [{ url: "http://127.0.0.1:4000/" }],
    enabledDomains: new Set(),
    activeInFlightNavs: 0,
  });

  function sendToClient(obj) {
    if (!activePort) return;
    activePort.postMessage({ type: "message", binary: false, data: JSON.stringify(obj) });
  }

  function resolveTargetForSession(sessionId, isPageEndpoint) {
    if (isPageEndpoint && !sessionId) return targets.get(defaultTargetId) || null;
    if (!sessionId) return null;
    const tid = sessions.get(sessionId);
    return tid ? targets.get(tid) || null : null;
  }

  async function handleCommand(msg, isPageEndpoint) {
    const { id, method, params = {}, sessionId = null } = msg;
    commandsLog.push({ method, params, sessionId, ts: Date.now() });

    try {
      if (method === "Target.createBrowserContext") {
        const bcId = `bc_${ctxSeq++}`;
        browserContexts.set(bcId, { id: bcId, disposeOnDetach: Boolean(params.disposeOnDetach), targets: new Set() });
        if (browserContexts.size > maxObservedLiveContexts) {
          maxObservedLiveContexts = browserContexts.size;
        }
        sendToClient({ id, result: { browserContextId: bcId } });
        return;
      }

      if (method === "Target.disposeBrowserContext") {
        const bcId = params.browserContextId;
        const bc = browserContexts.get(bcId);
        if (!bc) {
          sendToClient({ id, error: { code: -32000, message: `Unknown browserContextId ${bcId}` } });
          return;
        }
        browserContexts.delete(bcId);
        disposedContexts.push(bcId);
        for (const tid of bc.targets) {
          targets.delete(tid);
          for (const [sid, mappedTid] of Array.from(sessions.entries())) {
            if (mappedTid === tid) {
              sessions.delete(sid);
              sendToClient({ method: "Target.detachedFromTarget", params: { sessionId: sid, targetId: tid } });
            }
          }
        }
        sendToClient({ id, result: {} });
        return;
      }

      if (method === "Target.createTarget") {
        const bcId = params.browserContextId || null;
        if (bcId && !browserContexts.has(bcId)) {
          sendToClient({ id, error: { code: -32000, message: `Missing browserContext ${bcId}` } });
          return;
        }
        const tid = `target_${targetSeq++}`;
        const url = params.url || "about:blank";
        targets.set(tid, {
          targetId: tid,
          browserContextId: bcId,
          url,
          viewport: { width: 1280, height: 800, mobile: false },
          frameId: `frame_${tid}`,
          navHistory: [{ url }],
          enabledDomains: new Set(),
          activeInFlightNavs: 0,
        });
        if (bcId) browserContexts.get(bcId).targets.add(tid);
        sendToClient({ id, result: { targetId: tid } });
        return;
      }

      if (method === "Target.attachToTarget") {
        const tid = params.targetId;
        if (!targets.has(tid)) {
          sendToClient({ id, error: { code: -32000, message: `Unknown target ${tid}` } });
          return;
        }
        const sid = `cdp_sess_${sessionSeq++}`;
        sessions.set(sid, tid);
        sendToClient({ id, result: { sessionId: sid } });
        return;
      }

      const target = resolveTargetForSession(sessionId, isPageEndpoint);
      if (!target) {
        sendToClient({ id, error: { code: -32001, message: `Session ${sessionId} not found` } });
        return;
      }

      if (method === "Page.enable" || method === "Runtime.enable" || method === "Performance.enable") {
        target.enabledDomains.add(method.split(".")[0]);
        sendToClient({ id, result: {} });
        return;
      }

      if (method === "Emulation.setDeviceMetricsOverride") {
        target.viewport = {
          width: params.width,
          height: params.height,
          mobile: Boolean(params.mobile),
        };
        sendToClient({ id, result: {} });
        return;
      }

      if (method === "Page.navigate") {
        const reqUrl = String(params.url || "about:blank");
        const landedUrl = redirectMap.has(reqUrl) ? redirectMap.get(reqUrl) : reqUrl;
        const loaderId = `loader_${loaderSeq++}`;
        target.activeInFlightNavs += 1;
        sendToClient({ id, result: { frameId: target.frameId, loaderId } });

        const delay = typeof navDelayMs === "function" ? navDelayMs(reqUrl, sessionId) : Number(navDelayMs || 10);
        void (async () => {
          try {
            if (navBlocker) await navBlocker({ url: reqUrl, sessionId, target });
            if (delay > 0) await new Promise((r) => setTimeout(r, delay));
            if (!targets.has(target.targetId)) return;
            target.url = landedUrl;
            target.navHistory.push({ url: landedUrl });
            const baseEv = isPageEndpoint && !sessionId ? {} : { sessionId };
            sendToClient({
              ...baseEv,
              method: "Page.frameNavigated",
              params: { frame: { id: target.frameId, loaderId, url: landedUrl } },
            });
            sendToClient({
              ...baseEv,
              method: "Page.frameStoppedLoading",
              params: { frameId: target.frameId },
            });
            sendToClient({
              ...baseEv,
              method: "Page.loadEventFired",
              params: { timestamp: Date.now() / 1000 },
            });
          } finally {
            target.activeInFlightNavs = Math.max(0, target.activeInFlightNavs - 1);
          }
        })();
        return;
      }

      if (method === "Page.getNavigationHistory") {
        sendToClient({
          id,
          result: {
            currentIndex: target.navHistory.length - 1,
            entries: target.navHistory.map((e, i) => ({ id: i + 1, url: e.url })),
          },
        });
        return;
      }

      if (method === "Runtime.evaluate") {
        const expr = String(params.expression || "");
        let value = null;
        if (expr.includes("document.readyState") && expr.includes("requestAnimationFrame")) {
          value = { readyState: "complete", bodyHeight: target.viewport.height };
        } else if (expr === "window.location.search") {
          try {
            value = new URL(target.url).search;
          } catch {
            value = "";
          }
        } else if (expr === "window.location.href") {
          value = target.url;
        } else if (expr === "viewport") {
          value = `${target.viewport.width}x${target.viewport.height}`;
        } else {
          value = { url: target.url, viewport: target.viewport, targetId: target.targetId };
        }
        sendToClient({ id, result: { result: { type: "object", value } } });
        return;
      }

      if (method === "Page.captureScreenshot") {
        const data = makePngWithDimensions(target.viewport.width, target.viewport.height);
        sendToClient({ id, result: { data } });
        return;
      }

      if (method === "Performance.getMetrics") {
        sendToClient({
          id,
          result: {
            metrics: [
              { name: "TargetWidth", value: target.viewport.width },
              { name: "Nodes", value: 100 + target.viewport.width },
            ],
          },
        });
        return;
      }

      sendToClient({ id, error: { code: -32601, message: `Unsupported fake CDP method ${method}` } });
    } catch (err) {
      sendToClient({ id, error: { code: -32000, message: err?.message || String(err) } });
    }
  }

  const fetchImpl = async (url, init) => {
    assert.equal(init?.redirect, "error", "CDP discovery fetch must enforce redirect: error");
    if (url === "/__vm/9222/json/version") {
      if (!exposeBrowserVersion) {
        return { ok: false, status: 404, json: async () => ({}) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          Browser: "HeadlessChrome/133.0.0.0",
          webSocketDebuggerUrl: versionWsUrl,
        }),
      };
    }
    if (url === "/__vm/9222/json/list") {
      return {
        ok: true,
        status: 200,
        json: async () => [
          {
            id: defaultTargetId,
            type: "page",
            url: "http://127.0.0.1:4000/",
            webSocketDebuggerUrl: `ws://127.0.0.1:9222/devtools/page/${defaultTargetId}`,
          },
        ],
      };
    }
    throw new Error(`Unexpected CDP fetch URL ${url}`);
  };

  const openWebSocket = (_vm, port, wsPath, _protos, _jar, serverPort) => {
    assert.equal(port, 9222);
    connectedWsPath = wsPath;
    activePort = serverPort;
    const isPageEndpoint = wsPath.startsWith("/devtools/page/");
    serverPort.onmessage = (ev) => {
      const m = ev.data;
      if (!m) return;
      if (m.type === "send" && !m.binary) {
        void handleCommand(JSON.parse(m.data), isPageEndpoint);
      } else if (m.type === "close") {
        activePort = null;
      }
    };
    serverPort.start();
    queueMicrotask(() => {
      if (activePort === serverPort) {
        serverPort.postMessage({ type: "open", protocol: "" });
      }
    });
  };

  return {
    fetchImpl,
    openWebSocket,
    browserContexts,
    targets,
    sessions,
    commandsLog,
    disposedContexts,
    getMaxObservedLiveContexts: () => maxObservedLiveContexts,
    getConnectedWsPath: () => connectedWsPath,
    setNavBlocker: (fn) => { navBlocker = fn; },
  };
}

test("CDP browser WS connects via /json/version, rejects untrusted WS origin, and falls back safely when /json/version is absent", async () => {
  // 1. Untrusted browser WS origin MUST fail closed
  const evilHarness = createFakeChromiumCdpHarness({
    versionWsUrl: "ws://evil.example.com:9222/devtools/browser/bad",
  });
  const evilMgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    fetchImpl: evilHarness.fetchImpl,
    openWebSocket: evilHarness.openWebSocket,
  });
  await assert.rejects(() => evilMgr.start(), /Unexpected CDP WebSocket debugger URL origin/);
  assert.equal(evilMgr.getState(), "error");

  // 2. Clean fallback to /devtools/page/... when /json/version returns 404
  const fallbackHarness = createFakeChromiumCdpHarness({ exposeBrowserVersion: false });
  const fallbackMgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    fetchImpl: fallbackHarness.fetchImpl,
    openWebSocket: fallbackHarness.openWebSocket,
  });
  await fallbackMgr.start();
  assert.equal(fallbackMgr.isReady(), true);
  assert.equal(fallbackHarness.getConnectedWsPath(), "/devtools/page/target-default-1");
  const shot = await fallbackMgr.captureScreenshot({
    url: "http://127.0.0.1:4000/?fallback=1",
    width: 640,
    height: 480,
    mcpSessionId: "sess-fallback",
  });
  assert.deepEqual(readPngDimensions(shot.base64), { width: 640, height: 480 });
  assert.equal(fallbackMgr.getSessionStats().activeContexts, 0);
  await fallbackMgr.stop();
});

test("Two concurrent mcpSessionIds navigate and screenshot different URLs & viewports across 8 pairs with zero cross-talk", async () => {
  const harness = createFakeChromiumCdpHarness({
    // Deliberately stagger delays in opposite order so Agent A and Agent B interleave heavily
    navDelayMs: (url) => (url.includes("agent=A") ? 28 : 12),
  });
  const mgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    getMemoryMiB: () => 1024,
    fetchImpl: harness.fetchImpl,
    openWebSocket: harness.openWebSocket,
  });
  await mgr.start();
  assert.equal(harness.getConnectedWsPath(), "/devtools/browser/fake-browser-001");
  assert.deepEqual(mgr.getSessionStats(), { activeContexts: 0, maxContexts: 3, sessionIds: [] });

  // Verify genuine concurrent execution across distinct sessions AND strict per-session serialization
  let concurrentNavCount = 0;
  let peakConcurrentNavs = 0;
  const origNavBlocker = async () => {
    concurrentNavCount += 1;
    if (concurrentNavCount > peakConcurrentNavs) peakConcurrentNavs = concurrentNavCount;
    await new Promise((r) => setTimeout(r, 25));
    concurrentNavCount -= 1;
  };
  harness.setNavBlocker(origNavBlocker);

  const [sA0, sB0, sDefault0] = await Promise.all([
    mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?agent=A&p=0", width: 400, height: 700, mcpSessionId: "sess-A" }),
    mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?agent=B&p=0", width: 1280, height: 800, mcpSessionId: "sess-B" }),
    mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?human=1", width: 1024, height: 768 }),
  ]);
  assert.ok(peakConcurrentNavs >= 2, `Expected concurrent execution across sessions, got peak=${peakConcurrentNavs}`);
  assert.deepEqual(readPngDimensions(sA0.base64), { width: 400, height: 700 });
  assert.deepEqual(readPngDimensions(sB0.base64), { width: 1280, height: 800 });
  assert.deepEqual(readPngDimensions(sDefault0.base64), { width: 1024, height: 768 });

  harness.setNavBlocker(null);

  // Run 8 concurrent pairs verifying PNG IHDR width/height + window.location.search + viewport isolation
  let collisions = 0;
  for (let i = 1; i <= 8; i += 1) {
    const [resA, resB] = await Promise.all([
      (async () => {
        const shot = await mgr.captureScreenshot({
          url: `http://127.0.0.1:4000/?agent=A&pair=${i}`,
          width: 400,
          height: 700,
          mcpSessionId: "sess-A",
        });
        const search = await mgr.evaluateJs("window.location.search", { mcpSessionId: "sess-A" });
        return { dims: readPngDimensions(shot.base64), search };
      })(),
      (async () => {
        const shot = await mgr.captureScreenshot({
          url: `http://127.0.0.1:4000/?agent=B&pair=${i}`,
          width: 1280,
          height: 800,
          mcpSessionId: "sess-B",
        });
        const search = await mgr.evaluateJs("window.location.search", { mcpSessionId: "sess-B" });
        return { dims: readPngDimensions(shot.base64), search };
      })(),
    ]);

    if (resA.dims.width !== 400 || resA.dims.height !== 700 || resA.search !== `?agent=A&pair=${i}`) collisions += 1;
    if (resB.dims.width !== 1280 || resB.dims.height !== 800 || resB.search !== `?agent=B&pair=${i}`) collisions += 1;
  }
  assert.equal(collisions, 0, "Expected 0 viewport/URL collisions across 8 concurrent pairs");

  // Same-session concurrent calls serialize cleanly without clobbering each other
  const [same1, same2] = await Promise.all([
    mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?same=1", width: 500, height: 500, mcpSessionId: "sess-A" }),
    mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?same=2", width: 900, height: 600, mcpSessionId: "sess-A" }),
  ]);
  assert.deepEqual(readPngDimensions(same1.base64), { width: 500, height: 500 });
  assert.deepEqual(readPngDimensions(same2.base64), { width: 900, height: 600 });
  assert.equal(await mgr.evaluateJs("window.location.search", { mcpSessionId: "sess-A" }), "?same=2");

  const stats = mgr.getSessionStats();
  assert.equal(stats.activeContexts, 2);
  assert.equal(stats.maxContexts, 3);
  assert.deepEqual(stats.sessionIds.sort(), ["sess-A", "sess-B"]);

  // Verify default shared target stayed completely isolated at ?human=1
  assert.equal(await mgr.evaluateJs("window.location.search"), "?human=1");
  await mgr.stop();
});

test("Hard RAM cap enforces maxContexts=3 on <=1024 MiB with LRU eviction before create, retryable busy error, and maxContexts=6 on >1024 MiB", async () => {
  let fakeNow = 1000;
  let vmMemMiB = 1024;
  const harness = createFakeChromiumCdpHarness({ navDelayMs: () => 5 });
  const mgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    getMemoryMiB: () => vmMemMiB,
    now: () => fakeNow,
    fetchImpl: harness.fetchImpl,
    openWebSocket: harness.openWebSocket,
  });
  await mgr.start();

  // Allocate 3 contexts at t=1000, t=2000, t=3000
  fakeNow = 1000;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "s1" });
  fakeNow = 2000;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "s2" });
  fakeNow = 3000;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "s3" });
  assert.equal(mgr.getSessionStats().activeContexts, 3);
  assert.equal(harness.browserContexts.size, 3);

  // Touch s1 at t=4000 -> s2 is now least recently used!
  fakeNow = 4000;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "s1" });

  // Creating s4 at t=5000 must evict s2 BEFORE creating s4's BrowserContext (peak never > 3!)
  fakeNow = 5000;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "s4" });
  const statsAfterEvict = mgr.getSessionStats();
  assert.equal(statsAfterEvict.activeContexts, 3);
  assert.deepEqual(statsAfterEvict.sessionIds.sort(), ["s1", "s3", "s4"]);
  assert.equal(harness.disposedContexts.length, 1, "Expected exactly 1 LRU eviction disposal");
  assert.equal(harness.getMaxObservedLiveContexts(), 3, "Peak live BrowserContexts in Chromium must NEVER exceed 3");

  // Hold all 3 sessions actively in-flight simultaneously -> 4th session gets clear retryable error!
  let releaseNavs;
  const holdPromise = new Promise((r) => { releaseNavs = r; });
  harness.setNavBlocker(() => holdPromise);

  const p1 = mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?k=1", mcpSessionId: "s1" });
  const p3 = mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?k=3", mcpSessionId: "s3" });
  const p4 = mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?k=4", mcpSessionId: "s4" });
  // Give microtasks a tick to enter in-flight state
  await new Promise((r) => setTimeout(r, 20));

  await assert.rejects(
    () => mgr.captureScreenshot({ url: "http://127.0.0.1:4000/?k=5", mcpSessionId: "s5" }),
    /session limit reached \(3 active sessions in flight\)/
  );
  assert.equal(harness.getMaxObservedLiveContexts(), 3);

  releaseNavs();
  await Promise.all([p1, p3, p4]);
  harness.setNavBlocker(null);

  // Upgrade VM memory to 2048 MiB -> maxContexts increases to 6
  vmMemMiB = 2048;
  assert.equal(mgr.getSessionStats().maxContexts, 6);
  for (const sid of ["s5", "s6", "s7"]) {
    fakeNow += 1000;
    await mgr.evaluateJs("window.location.href", { mcpSessionId: sid });
  }
  assert.equal(mgr.getSessionStats().activeContexts, 6);
  assert.equal(harness.getMaxObservedLiveContexts(), 6);

  // 7th session on 2048 MiB triggers LRU eviction and keeps cap at 6
  fakeNow += 1000;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "s8" });
  assert.equal(mgr.getSessionStats().activeContexts, 6);
  assert.equal(harness.getMaxObservedLiveContexts(), 6);

  await mgr.stop();
});

test("Idle TTL sweep automatically disposes stale contexts while preserving recently used ones", async () => {
  let fakeNow = 10_000;
  const harness = createFakeChromiumCdpHarness({ navDelayMs: () => 5 });
  const mgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    idleTtlMs: 50,
    idleSweepIntervalMs: 15,
    now: () => fakeNow,
    fetchImpl: harness.fetchImpl,
    openWebSocket: harness.openWebSocket,
  });
  await mgr.start();

  await mgr.evaluateJs("window.location.href", { mcpSessionId: "idle-old" });
  fakeNow += 40;
  await mgr.evaluateJs("window.location.href", { mcpSessionId: "idle-fresh" });
  assert.equal(mgr.getSessionStats().activeContexts, 2);

  // Advance clock by 20ms: idle-old is 60ms idle (>50ms), idle-fresh is 20ms idle (<=50ms)
  fakeNow += 20;
  await new Promise((r) => setTimeout(r, 45));

  const midStats = mgr.getSessionStats();
  assert.equal(midStats.activeContexts, 1);
  assert.deepEqual(midStats.sessionIds, ["idle-fresh"]);
  assert.equal(harness.disposedContexts.length, 1);

  // Advance clock past TTL for idle-fresh too
  fakeNow += 60;
  await new Promise((r) => setTimeout(r, 45));

  const endStats = mgr.getSessionStats();
  assert.equal(endStats.activeContexts, 0);
  assert.equal(harness.browserContexts.size, 0);
  assert.equal(harness.disposedContexts.length, 2);

  await mgr.stop();
});

test("End-to-end MCP dispatcher cancelSession and resetSession immediately dispose per-session BrowserContexts", async () => {
  const harness = createFakeChromiumCdpHarness({ navDelayMs: () => 5 });
  const cdpMgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    getMemoryMiB: () => 1024,
    fetchImpl: harness.fetchImpl,
    openWebSocket: harness.openWebSocket,
  });
  await cdpMgr.start();

  const mockCtx = {
    doc: { visibilityState: "visible" },
    state: {
      vm: { exec: async () => ({ exitCode: 0, stdout: "", stderr: "" }) },
      phoenixServerState: "ready",
      cdpManagerInstance: cdpMgr,
    },
    stores: { dbStore: { getSnapshot: () => ({ activeDbEngine: "sqlite" }) } },
    actions: {},
    modules: {},
  };

  const executor = createMcpToolExecutor({
    ctx: mockCtx,
    getInflightCount: () => 0,
    getEventLoopLagMs: () => 0,
  });
  const dispatcher = createMcpDispatcher({
    executor,
    getTrustState: () => ({ isSandboxOrigin: false, isSessionTainted: false }),
    getClusterSnapshot: () => ({}),
  });
  dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });

  // Two distinct MCP sessions call cdp_screenshot + cdp_eval concurrently
  const [rAlpha, rBeta] = await Promise.all([
    dispatcher.dispatchPayload(
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "cdp_screenshot", arguments: { url: "/?who=alpha", width: 420, height: 680 } } },
      { callId: "c1", mcpSessionId: "mcp-alpha" }
    ),
    dispatcher.dispatchPayload(
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "cdp_screenshot", arguments: { url: "/?who=beta", width: 1200, height: 760 } } },
      { callId: "c2", mcpSessionId: "mcp-beta" }
    ),
  ]);
  assert.equal(rAlpha.result.isError, undefined);
  assert.equal(rBeta.result.isError, undefined);
  assert.deepEqual(readPngDimensions(rAlpha.result.content[0].data), { width: 420, height: 680 });
  assert.deepEqual(readPngDimensions(rBeta.result.content[0].data), { width: 1200, height: 760 });
  assert.equal(cdpMgr.getSessionStats().activeContexts, 2);

  // Cancel ONLY mcp-alpha via dispatcher.cancelSession -> immediately disposes mcp-alpha's BrowserContext
  dispatcher.cancelSession("mcp-alpha", "Client session closed");
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(cdpMgr.getSessionStats().sessionIds, ["mcp-beta"]);
  assert.equal(harness.browserContexts.size, 1);
  assert.equal(harness.disposedContexts.length, 1);

  // mcp-beta is still alive and retains its exact navigated URL + isolated perf metrics
  const evalBeta = await dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "cdp_eval", arguments: { expression: "window.location.search" } } },
    { callId: "c3", mcpSessionId: "mcp-beta" }
  );
  assert.match(evalBeta.result.content[0].text, /\?who=beta/);

  const perfBeta = await dispatcher.dispatchPayload(
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "cdp_perf_metrics", arguments: {} } },
    { callId: "c4", mcpSessionId: "mcp-beta" }
  );
  assert.match(perfBeta.result.content[0].text, /"TargetWidth": 1200/);

  // Cancelling a session mid-navigation aborts cleanly without hanging
  let releaseStuck;
  harness.setNavBlocker(() => new Promise((r) => { releaseStuck = r; }));
  const stuckPromise = cdpMgr.captureScreenshot({
    url: "http://127.0.0.1:4000/?stuck=1",
    mcpSessionId: "mcp-gamma",
  });
  const stuckAssertion = assert.rejects(() => stuckPromise, /disposed|closed|detached/i);
  await new Promise((r) => setTimeout(r, 20));
  await cdpMgr.disposeSession("mcp-gamma");
  await stuckAssertion;
  releaseStuck?.();
  harness.setNavBlocker(null);

  // resetSession (e.g., revoke / disconnect) disposes all remaining contexts
  dispatcher.resetSession();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(cdpMgr.getSessionStats().activeContexts, 0);
  assert.equal(harness.browserContexts.size, 0);

  await cdpMgr.stop();
});

test("Security boundary: disallowed redirect aborts ONLY that session and navigates ONLY that session to about:blank", async () => {
  const harness = createFakeChromiumCdpHarness({
    navDelayMs: () => 15,
    redirectMap: new Map([
      ["http://127.0.0.1:4000/jump-tidewave", "http://127.0.0.1:4000/tidewave/mcp"],
      ["http://127.0.0.1:4000/jump-external", "https://evil.example.com/steal"],
    ]),
  });
  const mgr = createHeadlessCdpManager({
    getVm: () => ({ id: "vm" }),
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    fetchImpl: harness.fetchImpl,
    openWebSocket: harness.openWebSocket,
  });
  await mgr.start();

  // Direct disallowed URL is rejected BEFORE allocating any isolated context
  await assert.rejects(
    () => mgr.captureScreenshot({ url: "http://127.0.0.1:4000/tidewave/mcp", mcpSessionId: "sess-blocked" }),
    /Disallowed CDP screenshot URL/
  );
  await assert.rejects(
    () => mgr.captureScreenshot({ url: "http://127.0.0.1:4007/", allowedPorts: new Set(["4000"]), mcpSessionId: "sess-port4007" }),
    /disallowed loopback port/
  );
  assert.equal(mgr.getSessionStats().activeContexts, 0, "Rejected pre-validation URLs must not allocate contexts");

  // Concurrent disallowed redirect in sess-evil while sess-good captures normally
  const [evilResult, goodResult] = await Promise.allSettled([
    mgr.captureScreenshot({
      url: "http://127.0.0.1:4000/jump-tidewave",
      width: 800,
      height: 600,
      mcpSessionId: "sess-evil",
    }),
    mgr.captureScreenshot({
      url: "http://127.0.0.1:4000/?agent=good",
      width: 640,
      height: 480,
      mcpSessionId: "sess-good",
    }),
  ]);

  assert.equal(evilResult.status, "rejected");
  assert.match(evilResult.reason.message, /Screenshot aborted after disallowed redirect/);

  assert.equal(goodResult.status, "fulfilled");
  assert.deepEqual(readPngDimensions(goodResult.value.base64), { width: 640, height: 480 });

  // Wait a tick for sess-evil's cleanup navigate("about:blank") to complete
  await new Promise((r) => setTimeout(r, 30));

  // Verify ONLY sess-evil landed on about:blank while sess-good remained untouched at /?agent=good
  assert.equal(await mgr.evaluateJs("window.location.href", { mcpSessionId: "sess-evil" }), "about:blank");
  assert.equal(
    await mgr.evaluateJs("window.location.href", { mcpSessionId: "sess-good" }),
    "http://127.0.0.1:4000/?agent=good"
  );

  // Also test external origin redirect isolation
  await assert.rejects(
    () => mgr.captureScreenshot({ url: "http://127.0.0.1:4000/jump-external", mcpSessionId: "sess-evil" }),
    /Screenshot aborted after disallowed redirect/
  );
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(await mgr.evaluateJs("window.location.href", { mcpSessionId: "sess-evil" }), "about:blank");
  assert.equal(
    await mgr.evaluateJs("window.location.href", { mcpSessionId: "sess-good" }),
    "http://127.0.0.1:4000/?agent=good"
  );

  await mgr.stop();
});
