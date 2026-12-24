import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath, pathToFileURL } from "node:url";

import { createMultiPortBridge, guestHttpRequest } from "../../public/bridge.js";
import { TidewaveMcpClient } from "../../public/agent.js";
import { createWorkspaceDbController } from "../../public/workspace_db.js";
import { getCachedSnapPath } from "../../public/opfs_snap_cache.js";
import { createDbMcpClient } from "../../public/__phx/ide/db/elixir_queries.js";
import { hasPathTraversal } from "../../public/__phx/ide/shared/url_ssrf.js";
import { createPreviewNavController } from "../../public/__phx/ide/ui/preview_nav_controller.js";
import { createOpfsHandoffHelpers } from "../../public/__phx/ide/vm/opfs_handoff.js";
import { createServicesAndBridgesController } from "../../public/__phx/ide/ui/services_and_bridges.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;
const DOM_SINK_RE = /\b(?:innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval|new Function)\b/;

function walkJsFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkJsFiles(full, out);
    else if (entry.isFile() && /\.(?:m?js)$/.test(entry.name)) out.push(full);
  }
  return out.sort();
}

function createSwHarness() {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const listeners = new Map();
  const clientMap = new Map();

  let claimCalls = 0;
  const selfObj = {
    location: new URL("https://phx.page/sw.js"),
    skipWaiting: async () => {},
    clients: {
      claim: async () => {
        claimCalls += 1;
      },
      get: async (id) => clientMap.get(id) || undefined,
      matchAll: async () => Array.from(clientMap.values()),
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
  };

  const sandbox = {
    self: selfObj,
    URL,
    URLSearchParams,
    Headers,
    Response,
    Request,
    ReadableStream,
    MessageChannel,
    TextDecoder,
    TextEncoder,
    Uint8Array,
    ArrayBuffer,
    Map,
    Set,
    Promise,
    Date,
    Number,
    String,
    Boolean,
    Array,
    Object,
    RegExp,
    Error,
    setTimeout,
    clearTimeout,
    console,
    fetch: async () => new Response("fallback-network", { status: 200 }),
  };

  vm.runInNewContext(swSrc, sandbox, { filename: "public/sw.js" });

  const dispatchMessage = async (data, { source, ports = [] } = {}) => {
    const waited = [];
    const ev = {
      data,
      source,
      ports,
      waitUntil: (p) => waited.push(Promise.resolve(p)),
    };
    for (const fn of listeners.get("message") || []) {
      fn(ev);
    }
    await Promise.all(waited);
  };

  const dispatchFetch = async (request, { clientId = "", resultingClientId = "" } = {}) => {
    let respPromise = null;
    const waited = [];
    const ev = {
      request,
      clientId,
      resultingClientId,
      respondWith: (p) => {
        respPromise = Promise.resolve(p);
      },
      waitUntil: (p) => waited.push(Promise.resolve(p)),
    };
    for (const fn of listeners.get("fetch") || []) {
      fn(ev);
    }
    const resp = respPromise ? await respPromise : null;
    await Promise.all(waited);
    return resp;
  };

  return { clientMap, dispatchMessage, dispatchFetch, getClaimCalls: () => claimCalls };
}

function createWsShimHarness({
  port = 4000,
  isTopLevel = false,
  href = "https://phx.page/?__vm=4000&__host=host-tok-shim01",
  hostToken = "host-tok-shim01",
  debuggerToken = "",
  baseURI = "",
  baseTarget = null,
  exposeHtmlFormElement = false,
} = {}) {
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const docListeners = [];
  const winListeners = [];
  const locUrl = new URL(href);

  class FakeElement extends EventTarget {
    constructor(tagName, attrs = {}) {
      super();
      this._tagName = String(tagName || "DIV").toUpperCase();
      this._attrs = new Map();
      for (const [k, v] of Object.entries(attrs)) {
        if (v !== undefined && v !== null) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
      }
    }
    get tagName() {
      return this._tagName;
    }
    getAttribute(name) {
      const k = String(name).toLowerCase();
      return this._attrs.has(k) ? this._attrs.get(k) : null;
    }
    setAttribute(name, val) {
      this._attrs.set(String(name).toLowerCase(), String(val));
    }
    hasAttribute(name) {
      return this._attrs.has(String(name).toLowerCase());
    }
    removeAttribute(name) {
      this._attrs.delete(String(name).toLowerCase());
    }
  }

  class FakeFormElement extends FakeElement {
    constructor(attrs = {}) {
      super("form", attrs);
    }
  }

  class FakeFormData {
    constructor(entries = []) {
      this._entries = entries.map(([k, v]) => [String(k), String(v)]);
    }
    has(name) {
      const k = String(name);
      return this._entries.some(([ek]) => ek === k);
    }
    get(name) {
      const k = String(name);
      const found = this._entries.find(([ek]) => ek === k);
      return found ? found[1] : null;
    }
    getAll(name) {
      const k = String(name);
      return this._entries.filter(([ek]) => ek === k).map(([, v]) => v);
    }
    set(name, val) {
      const k = String(name);
      const v = String(val);
      const idx = this._entries.findIndex(([ek]) => ek === k);
      if (idx >= 0) {
        this._entries[idx] = [k, v];
        this._entries = this._entries.filter(([ek], i) => i === idx || ek !== k);
      } else {
        this._entries.push([k, v]);
      }
    }
  }

  const baseTargetEl = baseTarget !== null ? new FakeElement("base", { target: baseTarget }) : null;

  const scriptEl = {
    dataset: {
      targetPort: String(port),
      ...(debuggerToken ? { debuggerToken } : {}),
    },
    removeAttribute(name) {
      if (name === "data-debugger-token") delete this.dataset.debuggerToken;
      if (name === "data-host-token") delete this.dataset.hostToken;
    },
  };

  const docObj = {
    currentScript: scriptEl,
    readyState: "complete",
    title: "Demo",
    baseURI: baseURI || locUrl.href,
    head: null,
    documentElement: null,
    visibilityState: "visible",
    querySelector(sel) {
      if (sel === "base[target]") return baseTargetEl;
      return null;
    },
    addEventListener(type, fn, opts) {
      const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
      docListeners.push({ type, fn, capture });
    },
  };

  const parentWin = {
    __PHX_HOST_TOKEN__: hostToken,
    postMessage() {},
  };

  const winObj = {
    location: {
      href: locUrl.href,
      origin: locUrl.origin,
      host: locUrl.host,
      search: locUrl.search,
      pathname: locUrl.pathname,
    },
    WebSocket: class FakeNativeWs {},
    addEventListener(type, fn, opts) {
      const capture = typeof opts === "boolean" ? opts : Boolean(opts && opts.capture);
      winListeners.push({ type, fn, capture });
    },
  };
  winObj.parent = isTopLevel ? winObj : parentWin;

  const sandbox = {
    window: winObj,
    document: docObj,
    navigator: { serviceWorker: null },
    Element: FakeElement,
    ...(exposeHtmlFormElement ? { HTMLFormElement: FakeFormElement } : {}),
    EventTarget,
    Event,
    MessageEvent,
    CloseEvent: typeof CloseEvent !== "undefined" ? CloseEvent : Event,
    DOMException,
    MessageChannel,
    URL,
    URLSearchParams,
    Set,
    Map,
    Array,
    Object,
    String,
    Number,
    Boolean,
    RegExp,
    Date,
    ArrayBuffer,
    Blob,
    setTimeout,
    clearTimeout,
    console,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(shimSrc, sandbox, { filename: "public/ws_shim.js" });

  const docSubmitListeners = docListeners.filter((l) => l.type === "submit");
  const submitListeners = winListeners.filter((l) => l.type === "submit");
  const dispatchSubmit = (form, { submitter = null, defaultPrevented = false } = {}) => {
    const ev = {
      type: "submit",
      target: form,
      submitter,
      defaultPrevented,
      preventDefault() {
        this.defaultPrevented = true;
      },
    };
    // Simulate DOM bubble order (document listeners run before window bubble listeners)
    for (const l of docListeners.filter((x) => x.type === "submit")) {
      l.fn(ev);
    }
    for (const l of winListeners.filter((x) => x.type === "submit")) {
      l.fn(ev);
    }
    return ev;
  };
  const dispatchFormData = (form, initialEntries = [], { omitFormData = false } = {}) => {
    const fd = omitFormData ? undefined : new FakeFormData(initialEntries);
    const ev = new Event("formdata");
    ev.formData = fd;
    EventTarget.prototype.dispatchEvent.call(form, ev);
    return fd;
  };

  return {
    FakeElement,
    FakeFormElement,
    FakeFormData,
    docObj,
    docSubmitListeners,
    submitListeners,
    dispatchSubmit,
    dispatchFormData,
  };
}

// ============================================================================
// 1. Static Shell Paths & Vendored xterm Assets
// ============================================================================

test("sw.js isStaticShellPath includes all new workstation paths", () => {
  const sw = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  for (const p of [
    'pathname === "/terminal_panel.js"',
    'pathname === "/hex_picker.js"',
    'pathname === "/workspace_db.js"',
    'pathname === "/pkg_proxy.js"',
    'pathname === "/env_panel.js"',
    'pathname.startsWith("/vendor/")',
  ]) {
    assert.ok(sw.includes(p), `Missing in sw.js isStaticShellPath: ${p}`);
  }
});

test("Vendored xterm assets exist in public/vendor/", () => {
  for (const name of ["xterm.min.js", "addon-fit.min.js", "xterm.min.css"]) {
    const full = path.join(ROOT, "public", "vendor", name);
    const stat = fs.statSync(full);
    assert.ok(stat.size > 500, `Expected non-empty vendor file: ${name}`);
  }
});

// ============================================================================
// 2. Round 9, 10, 11 & Subagent A Hardening
// ============================================================================

test("Round 9 MEDIUM-1/2/4 & LOW-2: SW Referer tags navigations, LSP/CDP use teardownVm, PG teardown has direct pg-stop fallback, llm_bridge checks decode convergence", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const refIdx = swSrc.indexOf('const ref = !isTopLevelDocNav ? event.request.referrer || "" : "";');
  assert.ok(refIdx > 0, "SW Referer fallback block must exist");
  const refSlice = swSrc.slice(refIdx, refIdx + 650);
  assert.ok(
    refSlice.includes('tagClient: event.request.mode === "navigate"'),
    'SW Referer fallback must set tagClient: event.request.mode === "navigate" so guest popups cannot register as hostClientIds'
  );
  assert.ok(!refSlice.includes("tagClient: false"), "SW Referer fallback must NOT hardcode tagClient: false");

  const fileOpsSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "vm", "vm_file_ops.js"),
    "utf8"
  );
  assert.ok(
    fileOpsSrc.includes("async function execInVmOrTeardown(cmd)") &&
      fileOpsSrc.includes("const targetVm = ctx.state.vm || ctx.state.teardownVm;"),
    "vm_file_ops.js must define execInVmOrTeardown using ctx.state.vm || ctx.state.teardownVm"
  );

  const registrySrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "core", "module_registry.js"),
    "utf8"
  );
  const teardownWiringMatches =
    registrySrc.match(
      /getVm:\s*\(\)\s*=>\s*ctx\.state\.vm\s*\|\|\s*ctx\.state\.teardownVm,\s*execInVm:\s*\(cmd\)\s*=>\s*ctx\.actions\.execInVmOrTeardown\(cmd\)/g
    ) || [];
  assert.equal(
    teardownWiringMatches.length,
    2,
    `Both Expert LSP and Headless CDP in module_registry.js must use teardown-aware vm getter and execInVmOrTeardown (found ${teardownWiringMatches.length})`
  );

  const teardownSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "vm", "vm_teardown.js"),
    "utf8"
  );
  assert.ok(
    teardownSrc.includes("/opt/postgres/bin/pg-stop") &&
      teardownSrc.includes("/data/databases/postgres/17/main") &&
      teardownSrc.includes("pkill -TERM postgres"),
    "vm_teardown.js preset teardown must fall back to direct pg-stop / pg_ctl on /data/databases/postgres/17/main + pkill when opQueue-queued stopPostgres times out"
  );

  for (const rel of [
    "public/__phx/ide/shared/url_ssrf.js",
    "public/__phx/ide/vm/llm_vsock_proxy.js",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const hptIdx = src.indexOf("function hasPathTraversal(");
    assert.ok(hptIdx >= 0, `${rel} must define hasPathTraversal`);
    const hptSlice = src.slice(hptIdx, hptIdx + 450);
    assert.ok(
      hptSlice.includes("decodePathConvergent(") &&
        hptSlice.includes("onUnconverged: true") &&
        hptSlice.includes("extraConvergenceProbe: false"),
      `${rel} hasPathTraversal must fail closed on 5+x non-converging percent-encoding via decodePathConvergent`
    );
  }
  assert.equal(
    hasPathTraversal("/%252525252561"),
    true,
    "hasPathTraversal must fail closed on 5x+ nested percent-encoding"
  );
  assert.equal(hasPathTraversal("/v1/chat/completions"), false);
});

test("Round 10 MEDIUM-1 & LOW-1: SW blocks /__vm/* navigations and enforces isEligibleHostClient; CDP rejects 5x encoding and ; matrix params", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(swSrc.includes("function isEligibleHostClient(client)"), "sw.js must define isEligibleHostClient");
  assert.ok(swSrc.includes('if (parsed.searchParams.has("__vm")) return false;'), "isEligibleHostClient must reject ?__vm= URLs");
  assert.ok(swSrc.includes('if (parsed.pathname.startsWith("/__vm/")) return false;'), "isEligibleHostClient must reject /__vm/ URLs");
  assert.ok(
    swSrc.includes(
      'if (event.request.mode === "navigate") {\n      return { forbidden: true, reason: "navigation to internal VM proxy path is not allowed" };'
    ),
    "sw.js resolveTarget must forbid direct document navigations to /__vm/:port/*"
  );
  const matches = swSrc.match(/isEligibleHostClient\(/g) || [];
  assert.ok(matches.length >= 6, `Expected >= 6 references to isEligibleHostClient (def + 5 call sites), got ${matches.length}`);

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(cdpSrc.includes('seg.split(";")[0] === "tidewave"'), "cdp_client must strip ; matrix params before checking tidewave");
  assert.ok(cdpSrc.includes("excessive percent-encoding in pathname"), "cdp_client must fail closed on non-converging 5x percent-encoding");
});

test("Round 11 MEDIUM-1: SW blocks top-level document guest navigations, prevents dual clientToHost/hostClientIds membership, and enforces host.id === clientId self-routing", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(
    swSrc.includes('if (client.type !== "window") return false;') &&
      (swSrc.includes('if (client.frameType !== "top-level") return false;') ||
        (swSrc.includes("function isTopLevelWindowFrameType(ft)") &&
          swSrc.includes('return ft === "top-level" || ft === "auxiliary";') &&
          swSrc.includes("if (!isTopLevelWindowFrameType(client.frameType)) return false;"))) &&
      swSrc.includes("if (clientToPort.has(client.id) || clientToHost.has(client.id)) return false;"),
    "isEligibleHostClient must fail closed on missing/non-window type, missing/non-top-level/auxiliary frameType, and clients already in clientToHost"
  );
  assert.ok(
    swSrc.includes('if (isTopLevelDocNav) {\n      return { forbidden: true, reason: "top-level navigation to guest VM route is not allowed" };') ||
      (swSrc.includes('if (isTopLevelDocNav && (url.searchParams.has("__vm") || url.searchParams.has("__dbg"))) {') &&
        swSrc.includes("blockedTopLevel: true,") &&
        swSrc.includes('reason: "top-level navigation to guest VM route is not allowed"')),
    "resolveTarget must forbid top-level document navigations to ?__vm=4000|4007 (and any ?__vm / ?__dbg)"
  );
  assert.ok(
    swSrc.includes("if (!isTopLevelDocNav && event.clientId && clientToPort.has(event.clientId))") &&
      swSrc.includes('const ref = !isTopLevelDocNav ? event.request.referrer || "" : "";'),
    "inherited clientToPort and Referer fallback must never proxy top-level document navigations"
  );
  assert.ok(
    swSrc.includes("if (\n    target.hostOnly &&") &&
      swSrc.includes("host.id !== event.clientId") &&
      swSrc.includes('event.request.mode === "navigate"') &&
      swSrc.includes('event.request.destination === "iframe"') &&
      swSrc.includes("if (hostOnlyWs && (!isHost || !host || host.id !== srcId))"),
    "hostOnly HTTP and WS gates must strictly enforce self-routing and reject iframe/navigate requests"
  );
  assert.ok(
    swSrc.indexOf("if (hostClientIds.has(preferredClientId))") <
      swSrc.indexOf("const mappedHostId = clientToHost.get(preferredClientId)"),
    "getHostClient must check hostClientIds before clientToHost"
  );
});

test("Subagent A: SW multi-host fail-closed, port 4007 isolation, /tidewave redirect block, 16 MiB cap, bridge frame binding & CookieJar, llm_bridge strict head, browser_fs self-rename, cdp ws check, worker headers", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(swSrc.includes("MAX_PROXY_REQUEST_BODY_BYTES = 16 * 1024 * 1024"), "sw.js must cap proxy request body at 16 MiB");
  assert.ok(swSrc.includes("async function setHostTokenMapping("), "sw.js must guard hostTokenToClientId overwrites");
  assert.ok(swSrc.includes("async function bindClientToSoleHostIfUnambiguous("), "sw.js must check sole eligible host before tokenless bind");
  assert.ok(swSrc.includes("eligible.length > 1"), "sw.js getHostClient must fail closed when >1 eligible host exists without hostToken");
  assert.ok(swSrc.includes("port4007Scoped"), "sw.js must isolate port 4007 from port 4000 guests");
  assert.ok(swSrc.includes("isTidewavePath(safePathname)"), "sw.js must reject redirects targeting /tidewave");

  const bridgeSrc = fs.readFileSync(path.join(ROOT, "public", "bridge.js"), "utf8");
  assert.ok(bridgeSrc.includes("getPreviewFrame = null") && bridgeSrc.includes("getDebuggerFrame = null"), "bridge.js must support strict iframe-to-port binding");
  assert.ok(bridgeSrc.includes("getHostToken: () => hostToken"), "bridge.js must expose getHostToken()");
  assert.ok(bridgeSrc.includes("MAX_COOKIES") && bridgeSrc.includes("expires"), "bridge.js CookieJar must cap size and parse Expires");

  const llmVsockSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "vm", "llm_vsock_proxy.js"),
    "utf8"
  );
  assert.ok(
    llmVsockSrc.includes("HTTP_HEADER_NAME_RE") && llmVsockSrc.includes("sanitizeUpstreamErrorMessage"),
    "llm_vsock_proxy.js must enforce strict RFC 9110 header parsing & redact 502 errors"
  );

  const bfsSrc = fs.readFileSync(path.join(ROOT, "public", "browser_fs.js"), "utf8");
  assert.ok(bfsSrc.includes('if (s === "..")') && bfsSrc.includes("isSameEntry"), "browser_fs.js must reject '..' segments and guard self/case-only rename");

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(cdpSrc.includes('wsUrl.hostname !== "127.0.0.1"') && cdpSrc.includes('wsUrl.port !== "9222"'), "cdp_client.js must assert ws://127.0.0.1:9222 on target debugger URL");

  const liveWrangler = fs.readFileSync(path.join(ROOT, "infra", "site", "wrangler.live-staging.jsonc"), "utf8");
  assert.ok(liveWrangler.includes('"/share.html"'), "wrangler.live-staging.jsonc must include /share.html in run_worker_first");

  const buildDist = fs.readFileSync(path.join(ROOT, "infra", "site", "build_dist.mjs"), "utf8");
  assert.ok(buildDist.includes("X-Frame-Options: SAMEORIGIN") && buildDist.includes("frame-ancestors 'self'"), "site headers must include SAMEORIGIN + frame-ancestors 'self'");

  const imgWorker = fs.readFileSync(path.join(ROOT, "infra", "images-worker", "src", "index.js"), "utf8");
  assert.ok(imgWorker.includes('"X-Content-Type-Options": "nosniff"'), "images-worker must send nosniff");
});

// ============================================================================
// 3. Final Unified Sign-Off Fixes (16.1, 16.2, 16.4, 16.8, 16.9)
// ============================================================================

test("16.1 Neon BLOCKER-1 + Fable LOW: private debuggerToken isolates port 4007 end-to-end and guestHttpRequest enforces timeout without leaking slots", async () => {
  // A. bridge.js exposes distinct hostToken and debuggerToken, never puts debuggerToken on window
  const bridge = createMultiPortBridge({ getVm: () => null });
  const hTok = bridge.getHostToken();
  const dTok = bridge.getDebuggerToken();
  assert.ok(typeof hTok === "string" && hTok.length >= 8, "bridge must mint hostToken");
  assert.ok(typeof dTok === "string" && dTok.length >= 8, "bridge must mint debuggerToken");
  assert.notEqual(hTok, dTok, "debuggerToken must be distinct from hostToken");
  assert.match(dTok, /^[A-Za-z0-9_-]+$/, "debuggerToken must match strict safe token format");

  const bridgeSrc = fs.readFileSync(path.join(ROOT, "public", "bridge.js"), "utf8");
  assert.ok(!bridgeSrc.includes("__PHX_DEBUGGER_TOKEN__"), "debuggerToken must NEVER be exposed on window");
  assert.ok(
    bridgeSrc.includes("GUEST_HTTP_TIMEOUT_MS = 35000"),
    "bridge.js must bound guestHttpRequestOnce with a 35s timeout"
  );

  // B. Fable LOW: hung guest HTTP response times out and releases concurrency slot
  const hungVm = {
    async connect() {
      return {
        writable: new WritableStream({ write() {}, close() {} }),
        readable: new ReadableStream({ start() {} }),
        close() {},
      };
    },
  };
  await assert.rejects(
    () => guestHttpRequest(hungVm, 4000, { method: "GET", path: "/", timeoutMs: 35 }),
    /timed out/i
  );

  const okVm = {
    async connect() {
      const respBytes = new TextEncoder().encode(
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      );
      return {
        writable: new WritableStream({ write() {}, close() {} }),
        readable: new ReadableStream({
          start(c) {
            c.enqueue(respBytes);
            c.close();
          },
        }),
        close() {},
      };
    },
  };
  // Fire 10 requests (> MAX_CONCURRENT_GUEST_HTTP=8) after 9 timed-out ones to prove zero slot leak
  await Promise.all(
    Array.from({ length: 9 }, () =>
      guestHttpRequest(hungVm, 4000, { method: "GET", path: "/", timeoutMs: 25 }).catch(() => {})
    )
  );
  const okResults = await Promise.all(
    Array.from({ length: 10 }, () =>
      guestHttpRequest(okVm, 4000, { method: "GET", path: "/", timeoutMs: 500 })
    )
  );
  assert.equal(okResults.length, 10);
  assert.ok(okResults.every((r) => r.status === 200), "All 10 requests must succeed with zero leaked slots");

  // B2. Chromium net::HttpServer (:9222) regression: early TCP FIN half-close aborts response before headers
  let earlyFin = false;
  const chromiumHttpServerVm = {
    async connect() {
      let readCtrl;
      const respBytes = new TextEncoder().encode(
        'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n[]'
      );
      return {
        writable: new WritableStream({
          write() {
            setTimeout(() => {
              if (!earlyFin) {
                readCtrl.enqueue(respBytes);
                readCtrl.close();
              }
            }, 15);
          },
          close() {
            // Simulate Chromium net::HttpServer closing immediately on premature client FIN
            earlyFin = true;
            try { readCtrl.close(); } catch {}
          },
        }),
        readable: new ReadableStream({ start(c) { readCtrl = c; } }),
        close() {},
      };
    },
  };
  const cdpHttpRes = await guestHttpRequest(chromiumHttpServerVm, 9222, { method: "GET", path: "/json/list", timeoutMs: 500 });
  assert.equal(earlyFin, false, "guestHttpRequest must NOT half-close writable before receiving HTTP response");
  assert.equal(cdpHttpRes.status, 200);
  assert.equal(new TextDecoder().decode(cdpHttpRes.body), "[]");

  // C. Live SW harness: private debuggerToken enforcement on HTTP, WS, and phx-client-port
  const sw = createSwHarness();
  const forwardedHttp = [];
  const forwardedWs = [];
  const hostClient = {
    id: "host-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        forwardedHttp.push(msg);
        const replyPort = transfer[0];
        const html = new TextEncoder().encode("<html><head></head><body>ok</body></html>").buffer;
        replyPort.postMessage(
          {
            status: 200,
            statusText: "OK",
            headers: [["Content-Type", "text/html; charset=utf-8"]],
            body: html,
          },
          [html]
        );
      } else if (msg.type === "phx-ws-open") {
        forwardedWs.push(msg);
        const wsPort = transfer[0];
        wsPort.postMessage({ type: "open", protocol: "" });
        wsPort.close();
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-1", debuggerToken: "dbg-tok-1" },
    { source: hostClient }
  );

  // 1. srcdoc/blob child (empty clientId) without __dbg is BLOCKED with 403
  const srcdocNoDbg = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-1"),
    { clientId: "", resultingClientId: "evil-srcdoc-child" }
  );
  assert.equal(srcdocNoDbg.status, 403, "srcdoc/blob navigation to ?__vm=4007 without __dbg must return 403");

  // 2. Wrong __dbg token is BLOCKED with 403
  const wrongDbg = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-1&__dbg=wrong-token"),
    { clientId: "host-1", resultingClientId: "bad-dbg-frame" }
  );
  assert.equal(wrongDbg.status, 403, "Wrong __dbg token must return 403");

  // 3. Legitimate host navigation with valid __dbg succeeds and injects data-debugger-token ONLY for 4007
  const ok4007 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-1&__dbg=dbg-tok-1"),
    { clientId: "host-1", resultingClientId: "dbg-frame-1" }
  );
  assert.equal(ok4007.status, 200, "Authenticated ?__vm=4007&__dbg=... must succeed");
  const ok4007Html = await ok4007.text();
  assert.ok(
    ok4007Html.includes('data-target-port="4007"') && ok4007Html.includes('data-debugger-token="dbg-tok-1"'),
    "Port 4007 HTML must inject data-debugger-token"
  );

  // 4. Port 4000 navigation NEVER receives data-debugger-token
  const ok4000 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-1"),
    { clientId: "host-1", resultingClientId: "app-frame-1" }
  );
  assert.equal(ok4000.status, 200);
  const ok4000Html = await ok4000.text();
  assert.ok(ok4000Html.includes('data-target-port="4000"'));
  assert.ok(!ok4000Html.includes("data-debugger-token") && !ok4000Html.includes("dbg-tok-1"), "Port 4000 HTML must NEVER leak debuggerToken");

  // 5. Port 4000 guest cannot fetch /__vm/4007/* or self-declare port 4007
  const appClient = { id: "app-frame-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(appClient.id, appClient);
  const crossPortFetch = await sw.dispatchFetch(
    new Request("https://phx.page/__vm/4007/processes"),
    { clientId: "app-frame-1" }
  );
  assert.equal(crossPortFetch.status, 403, "Port 4000 client fetching /__vm/4007/* must get 403");

  // 6. Untagged guest cannot self-declare port 4007 via phx-client-port without valid debuggerToken
  const rogueGuest = { id: "rogue-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(rogueGuest.id, rogueGuest);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4007, hostToken: "host-tok-1" },
    { source: rogueGuest }
  );
  const rogue4007Fetch = await sw.dispatchFetch(
    new Request("https://phx.page/__vm/4007/processes"),
    { clientId: "rogue-1" }
  );
  assert.equal(rogue4007Fetch.status, 403, "Unauthenticated phx-client-port 4007 must not grant port 4007 access");

  // 7. Rogue guest phx-ws-open to 4007 without valid debuggerToken is rejected with 1008
  const mcBadWs = new MessageChannel();
  const badWsClose = new Promise((resolve) => {
    mcBadWs.port1.onmessage = (e) => resolve(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4007, path: "/live/websocket", hostToken: "host-tok-1" },
    { source: rogueGuest, ports: [mcBadWs.port2] }
  );
  const badWsMsg = await badWsClose;
  mcBadWs.port1.close();
  assert.equal(badWsMsg.type, "close");
  assert.equal(badWsMsg.code, 1008, "Unauthenticated port 4007 WS must close with 1008");

  // 8. Untagged port 4007 client presenting valid debuggerToken on phx-ws-open (SW restart recovery) succeeds
  const recoveredDbg = { id: "dbg-recovered-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(recoveredDbg.id, recoveredDbg);
  const mcOkWs = new MessageChannel();
  const okWsOpen = new Promise((resolve) => {
    mcOkWs.port1.onmessage = (e) => resolve(e.data);
  });
  await sw.dispatchMessage(
    {
      type: "phx-ws-open",
      port: 4007,
      path: "/live/websocket",
      hostToken: "host-tok-1",
      debuggerToken: "dbg-tok-1",
    },
    { source: recoveredDbg, ports: [mcOkWs.port2] }
  );
  const okWsMsg = await okWsOpen;
  mcOkWs.port1.close();
  assert.equal(okWsMsg.type, "open", "Authenticated debuggerToken WS on port 4007 must succeed");

  // D. ws_shim.js and preview_nav_controller.js static + behavioral wiring checks
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  assert.ok(
    shimSrc.includes("scriptEl.dataset.debuggerToken") &&
      shimSrc.includes('.get("__dbg")') &&
      shimSrc.includes("if (TARGET_PORT !== 4007) return null;"),
    "ws_shim.js must read debuggerToken only when TARGET_PORT === 4007"
  );
  const previewNavSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "ui", "preview_nav_controller.js"),
    "utf8"
  );
  assert.ok(
    previewNavSrc.includes("if (Number(port) === 4007)") &&
      previewNavSrc.includes('params.set("__dbg", debuggerToken)'),
    "preview_nav_controller.js buildGuestFrameUrl must append __dbg strictly when port === 4007"
  );

  // Live behavioral check on createPreviewNavController
  const navActions = {};
  const navCtrl = createPreviewNavController({
    doc: null,
    win: { location: { href: "https://phx.page/ide.html", origin: "https://phx.page" } },
    nav: null,
    $: () => null,
    state: {
      bridge: {
        getHostToken: () => "host-tok-live",
        getDebuggerToken: () => "dbg-tok-live",
      },
    },
    actions: navActions,
    register(api) {
      Object.assign(navActions, api);
    },
  });
  const url4000 = navCtrl.buildGuestFrameUrl(4000);
  const url4007 = navCtrl.buildGuestFrameUrl(4007);
  assert.ok(url4000.includes("__vm=4000") && url4000.includes("__host=host-tok-live"));
  assert.equal(url4000.includes("__dbg"), false, "Port 4000 guest URL must never carry __dbg");
  assert.ok(
    url4007.includes("__vm=4007") &&
      url4007.includes("__host=host-tok-live") &&
      url4007.includes("__dbg=dbg-tok-live"),
    "Port 4007 guest URL must include __dbg"
  );
});

test("16.2 Neon MEDIUM-2 + Helium MEDIUM-2: SW blocks cross-port & /__vm/* 302 redirects and host fetches pass redirect manual/error", async () => {
  const sw = createSwHarness();
  let nextRedirectLoc = "/tasks";
  const hostClient = {
    id: "host-redir",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        const replyPort = transfer[0];
        const body = new ArrayBuffer(0);
        replyPort.postMessage(
          {
            status: 302,
            statusText: "Found",
            headers: [["Location", nextRedirectLoc]],
            body,
          },
          [body]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-r1", debuggerToken: "dbg-tok-r1" },
    { source: hostClient }
  );

  for (const blockedLoc of [
    "/tidewave/mcp",
    "/__vm/9222/json/list",
    "/%5f%5fvm/4007/processes",
    "/other?__vm=4007",
    "/other?__host=wrong-host-token",
    "/other?__dbg=leaked-token",
  ]) {
    nextRedirectLoc = blockedLoc;
    const res = await sw.dispatchFetch(
      new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
      { clientId: "host-redir", resultingClientId: "app-r1" }
    );
    assert.equal(res.status, 403, `302 Location "${blockedLoc}" from port 4000 must be blocked with 403`);
  }

  // Same-port normal redirect on 4000 succeeds and emits absolute same-origin URL preserving __vm=4000&__host=host-tok-r1
  nextRedirectLoc = "/tasks";
  const okRedir4000 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
    { clientId: "host-redir", resultingClientId: "app-r1" }
  );
  assert.equal(okRedir4000.status, 302);
  assert.equal(okRedir4000.headers.get("Location"), "https://phx.page/tasks?__vm=4000&__host=host-tok-r1");

  // Dot-segment protocol-relative trick /.//evil.com stays strictly same-origin
  nextRedirectLoc = "/.//evil.com/exfil";
  const safeDotRedir = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
    { clientId: "host-redir", resultingClientId: "app-r1" }
  );
  assert.equal(safeDotRedir.status, 302);
  assert.equal(safeDotRedir.headers.get("Location"), "https://phx.page/evil.com/exfil?__vm=4000&__host=host-tok-r1");

  // blob: same-origin protocol confusion targeting /__vm/9222/json/list is blocked with 403
  nextRedirectLoc = "blob:https://phx.page/__vm/9222/json/list";
  const blobRedir = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4000&__host=host-tok-r1"),
    { clientId: "host-redir", resultingClientId: "app-r1" }
  );
  assert.equal(blobRedir.status, 403, "blob: same-origin redirect must be rejected with 403");

  // Same-port redirect on 4007 preserves __vm=4007&__host=host-tok-r1&__dbg=dbg-tok-r1
  nextRedirectLoc = "/processes";
  const okRedir4007 = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-tok-r1&__dbg=dbg-tok-r1"),
    { clientId: "host-redir", resultingClientId: "dbg-r1-frame" }
  );
  assert.equal(okRedir4007.status, 302);
  assert.equal(
    okRedir4007.headers.get("Location"),
    "https://phx.page/processes?__vm=4007&__host=host-tok-r1&__dbg=dbg-tok-r1"
  );

  // Host fetch redirect hardening across all extracted IDE modules targeting /__vm/4000/
  const vm4000FetchRe = /\bfetch(?:WithEnv|Fn)?\(\s*["']\/__vm\/4000\/["'][^)]*\)/g;
  const expectedFiles = [
    ["public/__phx/ide/vm/vm_file_ops.js", 3],
    ["public/__phx/ide/vm/vm_upload_ops.js", 1],
    ["public/__phx/ide/vm/post_boot_hydrate.js", 1],
    ["public/__phx/ide/share/cluster_code_sync_adapter.js", 1],
  ];
  let totalVm4000Calls = 0;
  for (const [rel, expectedCount] of expectedFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const calls = src.match(vm4000FetchRe) || [];
    assert.equal(
      calls.length,
      expectedCount,
      `Expected ${expectedCount} host fetch("/__vm/4000/") calls in ${rel}, got ${calls.length}`
    );
    for (const call of calls) {
      assert.ok(
        call.includes('redirect: "manual"') || call.includes('redirect: "error"'),
        `Host fetch in ${rel} must set redirect manual/error: ${call}`
      );
    }
    totalVm4000Calls += calls.length;
  }
  assert.equal(totalVm4000Calls, 6, `Expected 6 total host fetch("/__vm/4000/") calls across IDE modules, got ${totalVm4000Calls}`);

  // Also ensure no other IDE module under public/__phx/ide/ issues an unguarded fetch("/__vm/4000/")
  for (const fullPath of walkJsFiles(path.join(ROOT, "public", "__phx", "ide"))) {
    const src = fs.readFileSync(fullPath, "utf8");
    const calls = src.match(vm4000FetchRe) || [];
    for (const call of calls) {
      assert.ok(
        call.includes('redirect: "manual"') || call.includes('redirect: "error"'),
        `Unguarded fetch("/__vm/4000/") in ${path.relative(ROOT, fullPath)}: ${call}`
      );
    }
  }

  // Live check: TidewaveMcpClient.rpc passes redirect: "error"
  const origFetch = globalThis.fetch;
  let seenAgentInit = null;
  globalThis.fetch = async (_url, init) => {
    seenAgentInit = init;
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [] } }),
    };
  };
  try {
    const mcpClient = new TidewaveMcpClient("/__vm/4000/tidewave/mcp");
    await mcpClient.rpc("tools/list", {});
    assert.equal(seenAgentInit?.redirect, "error", "TidewaveMcpClient.rpc must pass redirect: 'error'");
  } finally {
    globalThis.fetch = origFetch;
  }

  // Live check: workspace_db.js postMcpRpc passes redirect: "error"
  let seenWdbInit = null;
  const wdbCtrl = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    fetchImpl: async (_url, init) => {
      seenWdbInit = init;
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text: "{}" }] } }),
      };
    },
  });
  await wdbCtrl.pauseDemoRepo().catch(() => {});
  assert.equal(seenWdbInit?.redirect, "error", "workspace_db.js postMcpRpc must pass redirect: 'error'");
  wdbCtrl.dispose();
});

test("16.4 Helium MEDIUM-4: sw.js enforces streaming incremental 16 MiB body cap without buffering full oversized stream", async () => {
  const sw = createSwHarness();
  const hostReceivedBodies = [];
  const hostClient = {
    id: "host-stream",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        hostReceivedBodies.push(msg.body ? new Uint8Array(msg.body) : null);
        const replyPort = transfer[0];
        const body = new TextEncoder().encode("ok").buffer;
        replyPort.postMessage(
          { status: 200, statusText: "OK", headers: [["Content-Type", "text/plain"]], body },
          [body]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-s1", debuggerToken: "dbg-tok-s1" },
    { source: hostClient }
  );

  // Oversized stream (no Content-Length header): 1 MiB chunks, must cancel on chunk #17 and return 413
  let pulls = 0;
  let cancelled = false;
  const bigStream = new ReadableStream({
    pull(controller) {
      pulls += 1;
      if (pulls > 30) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(1024 * 1024));
    },
    cancel() {
      cancelled = true;
    },
  });
  const fakeBigReq = {
    url: "https://phx.page/__vm/4000/upload",
    method: "POST",
    mode: "cors",
    destination: "",
    referrer: "",
    headers: new Headers({ "Content-Type": "application/octet-stream" }),
    body: bigStream,
    arrayBuffer: async () => {
      throw new Error("Should not fall back to req.arrayBuffer() when req.body stream exists");
    },
  };
  const bigRes = await sw.dispatchFetch(fakeBigReq, { clientId: "host-stream" });
  assert.equal(bigRes.status, 413, "Oversized streaming POST must return 413");
  assert.equal(cancelled, true, "Oversized streaming POST must cancel stream reader immediately");
  assert.ok(pulls <= 18, `Streaming cap must stop reading immediately after >16 MiB (pulled ${pulls} MiB)`);
  assert.equal(hostReceivedBodies.length, 0, "Oversized stream must never be forwarded to VM host");

  // Normal multi-chunk streaming body is concatenated and forwarded intact
  const smallStream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("hello "));
      controller.enqueue(new TextEncoder().encode("world"));
      controller.close();
    },
  });
  const fakeSmallReq = {
    url: "https://phx.page/__vm/4000/upload",
    method: "POST",
    mode: "cors",
    destination: "",
    referrer: "",
    headers: new Headers({ "Content-Type": "text/plain" }),
    body: smallStream,
    arrayBuffer: async () => {
      throw new Error("Should read from stream");
    },
  };
  const smallRes = await sw.dispatchFetch(fakeSmallReq, { clientId: "host-stream" });
  assert.equal(smallRes.status, 200);
  assert.equal(hostReceivedBodies.length, 1);
  assert.equal(new TextDecoder().decode(hostReceivedBodies[0]), "hello world");
});

test("16.8 Final Security R2: sw.js resolves Location against event.request.url with getAll/getHostTokenForHost/403 catch, and db_viewer/cdp_client enforce redirect error", async () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(swSrc.includes("function getHostTokenForHost(hostClientId)"), "sw.js must define getHostTokenForHost");
  assert.ok(swSrc.includes("const lu = new URL(loc, event.request.url);"), "sw.js must resolve Location relative to event.request.url");
  assert.ok(swSrc.includes('lu.searchParams.getAll("__vm")') && swSrc.includes('lu.searchParams.getAll("__host")'), "sw.js must check getAll for duplicate __vm/__host params");
  assert.ok(swSrc.includes("Forbidden (invalid redirect location)"), "sw.js must fail closed with 403 on unparseable Location");

  const sharedMcpSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "shared", "tidewave_mcp.js"),
    "utf8"
  );
  assert.ok(sharedMcpSrc.includes('redirect: "error",'), "shared/tidewave_mcp.js MCP RPC fetch used by db_viewer must enforce redirect: error");

  // Live behavioral verification that db_viewer's MCP client sends redirect: "error"
  const seenInits = [];
  const dbMcp = createDbMcpClient({
    fetchImpl: async (_url, init) => {
      seenInits.push(init);
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "db-r2" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true, engine: "sqlite", tables: [] }) }] },
          }),
      };
    },
  });
  await dbMcp.fetchOverview();
  assert.ok(seenInits.length >= 2);
  assert.ok(seenInits.every((i) => i.redirect === "error"), "createDbMcpClient must pass redirect: 'error' on every RPC");

  const cdpSrc = fs.readFileSync(path.join(ROOT, "public", "cdp_client.js"), "utf8");
  assert.ok(
    cdpSrc.includes('fetch("/__vm/9222/json/list", { cache: "no-store", redirect: "error" })'),
    "cdp_client.js discovery fetch must enforce redirect: error"
  );
});

test("16.9 Final Security R3: sw.js Location blocks non-http(s) schemes (blob:/javascript:/data:) and collapses dot-segment leading // before emitting absolute same-origin URL", () => {
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  assert.ok(
    swSrc.includes('if (lu.protocol !== "http:" && lu.protocol !== "https:")'),
    "sw.js Location handler must reject non-http(s) schemes like blob:, javascript:, data:"
  );
  assert.ok(
    swSrc.includes('const safePathname = "/" + lu.pathname.replace(/^\\/+/, "");') &&
      swSrc.includes("isTidewavePath(safePathname)") &&
      swSrc.includes("isInternalVmProxyPath(safePathname)") &&
      swSrc.includes("loc = lu.origin + safePathname + lu.search + lu.hash;"),
    "sw.js Location handler must collapse leading slashes after URL normalization and emit absolute same-origin URL"
  );

  // Verify WHATWG URL behavior directly on every attack vector
  const origin = "https://staging.phx.page";
  const reqUrl = "https://staging.phx.page/a/b";
  for (const badScheme of [
    "blob:https://staging.phx.page/__vm/9222/json/list",
    "javascript:alert(1)",
    "data:text/html,<h1>x</h1>",
  ]) {
    const lu = new URL(badScheme, reqUrl);
    assert.ok(lu.protocol !== "http:" && lu.protocol !== "https:", `Expected non-http(s) rejection for ${badScheme}`);
  }
  for (const trickyLoc of [
    "/.//attacker.example/exfil",
    "/a/..//attacker.example/exfil",
    "https://staging.phx.page//attacker.example/exfil",
    "https://staging.phx.page/\\attacker.example/exfil",
  ]) {
    const lu = new URL(trickyLoc, reqUrl);
    assert.equal(lu.origin, origin);
    const safePathname = "/" + lu.pathname.replace(/^\/+/, "");
    assert.ok(safePathname.startsWith("/") && !safePathname.startsWith("//"), `safePathname must not be protocol-relative for ${trickyLoc}`);
    const emitted = lu.origin + safePathname + "?__vm=4007&__host=tok&__dbg=dbg";
    assert.equal(new URL(emitted, reqUrl).origin, origin, `Emitted redirect must stay strictly same-origin for ${trickyLoc}`);
  }
});

// ============================================================================
// 4. IPC & Cross-Context Authentication Hardening (19.1 - 19.4, 19.6 - 19.7)
// ============================================================================

test("19.1 BLOCKER-1: All 4 navigator.serviceWorker message listeners enforce isTrusted, ServiceWorker source, and same-origin", async () => {
  // Static check across all 4 listeners (including extracted opfs_handoff.js)
  const bridgeSrc = fs.readFileSync(path.join(ROOT, "public", "bridge.js"), "utf8");
  const shareSrc = fs.readFileSync(path.join(ROOT, "public", "__phx", "share", "sw_bridge.js"), "utf8");
  const opfsHandoffSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "vm", "opfs_handoff.js"),
    "utf8"
  );
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");

  for (const [name, src, varName, originExpr] of [
    ["bridge.js", bridgeSrc, "event", "window.location.origin"],
    ["public/__phx/share/sw_bridge.js", shareSrc, "event", "window.location.origin"],
    ["public/__phx/ide/vm/opfs_handoff.js", opfsHandoffSrc, "ev", "ctx.win?.location?.origin"],
    ["ws_shim.js", shimSrc, "ev", "window.location.origin"],
  ]) {
    assert.ok(
      src.includes(`if (${varName}?.isTrusted !== true) return;`) &&
        src.includes(`if (typeof ServiceWorker !== "undefined" && !(${varName}.source instanceof ServiceWorker)) return;`) &&
        src.includes(`if (${varName}.origin && ${varName}.origin !== ${originExpr}) return;`),
      `${name} SW message listener must enforce isTrusted, ServiceWorker source, and same-origin`
    );
  }

  // Live behavioral test on createMultiPortBridge().start() and createOpfsHandoffHelpers()
  class FakeServiceWorker {}
  const swListeners = new Map();
  const winListeners = new Map();
  const prevWindow = globalThis.window;
  const prevNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const prevSwCtor = globalThis.ServiceWorker;

  const fakeController = new FakeServiceWorker();
  fakeController.postMessage = () => {};

  const fakeWin = {
    location: { origin: "https://phx.page", href: "https://phx.page/ide.html" },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type) || [];
      winListeners.set(type, list.filter((f) => f !== fn));
    },
  };
  const fakeNav = {
    serviceWorker: {
      controller: fakeController,
      register: async () => ({ update: async () => {}, active: fakeController }),
      ready: Promise.resolve({ active: fakeController }),
      addEventListener(type, fn) {
        if (!swListeners.has(type)) swListeners.set(type, []);
        swListeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const list = swListeners.get(type) || [];
        swListeners.set(type, list.filter((f) => f !== fn));
      },
      startMessages() {},
    },
  };

  Object.defineProperty(globalThis, "window", { value: fakeWin, configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: fakeNav, configurable: true, writable: true });
  Object.defineProperty(globalThis, "ServiceWorker", { value: FakeServiceWorker, configurable: true, writable: true });

  const bridge = createMultiPortBridge({ getVm: () => null });
  try {
    await bridge.start();
    const onSwMsg = (swListeners.get("message") || [])[0];
    assert.equal(typeof onSwMsg, "function", "bridge.start must attach navigator.serviceWorker message listener");

    // 1. Synthetic untrusted event -> ignored
    const replies1 = [];
    await onSwMsg({
      isTrusted: false,
      source: fakeController,
      origin: "https://phx.page",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies1.push(d), close() {} }],
    });
    assert.equal(replies1.length, 0, "Synthetic isTrusted=false SW message must be dropped");

    // 2. Non-ServiceWorker source -> ignored
    const replies2 = [];
    await onSwMsg({
      isTrusted: true,
      source: { notSw: true },
      origin: "https://phx.page",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies2.push(d), close() {} }],
    });
    assert.equal(replies2.length, 0, "Non-ServiceWorker event.source must be dropped");

    // 3. Cross-origin event -> ignored
    const replies3 = [];
    await onSwMsg({
      isTrusted: true,
      source: fakeController,
      origin: "https://evil.example",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies3.push(d), close() {} }],
    });
    assert.equal(replies3.length, 0, "Cross-origin SW message must be dropped");

    // 4. Legitimate Safari-style empty origin ("") + ServiceWorker + isTrusted=true -> accepted
    const replies4 = [];
    await onSwMsg({
      isTrusted: true,
      source: fakeController,
      origin: "",
      data: { type: "phx-bridge-probe" },
      ports: [{ postMessage: (d) => replies4.push(d), close() {} }],
    });
    assert.equal(replies4.length, 1, "Legitimate trusted ServiceWorker message with empty origin must succeed");
    assert.equal(replies4[0].hostToken, bridge.getHostToken());
    assert.equal(replies4[0].debuggerToken, bridge.getDebuggerToken());

    // 5. Live behavioral check on opfs_handoff.js listener
    const opfsSwListeners = [];
    const postedOpfs = [];
    const opfsHelpers = createOpfsHandoffHelpers(
      {
        tabInstanceId: "tab-self",
        win: fakeWin,
        nav: {
          serviceWorker: {
            addEventListener(type, fn) {
              if (type === "message") opfsSwListeners.push(fn);
            },
            startMessages() {},
          },
        },
        $: () => null,
        state: { bootGen: 1, pgActionInFlightGen: 0, dbActionInFlightGen: 0, templateSwitchInFlightGen: 0 },
        actions: {},
        stores: {
          storageStore: {
            getState: () => ({ opfsLockOwned: false, opfsHandoffInProgress: false }),
            patch() {},
          },
          trustStore: { isSandboxLocked: () => false },
          dbStore: { updateLastDbInfo() {} },
          fileBus: { clearCaches() {} },
          runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: false },
        },
      },
      {
        getActiveOpfsSwController: () => fakeController,
        postSwOpfsMessage: (m) => {
          postedOpfs.push(m);
          return true;
        },
        waitForVmStopBounded: async () => true,
        showTempStorageBanner() {},
        hideTempStorageBanner() {},
        releaseOpfsLock() {},
        tryAcquireOpfsLock: async () => ({ acquired: false, supported: true }),
      }
    );
    opfsHelpers.initOpfsHandoffListener();
    assert.equal(opfsSwListeners.length, 1);
    const onOpfsSw = opfsSwListeners[0];

    // Untrusted, non-SW source, and cross-origin handoff requests are all dropped
    onOpfsSw({ isTrusted: false, source: fakeController, origin: "https://phx.page", data: { type: "phx-opfs-handoff-request", requesterId: "other-tab" } });
    onOpfsSw({ isTrusted: true, source: { notSw: true }, origin: "https://phx.page", data: { type: "phx-opfs-handoff-request", requesterId: "other-tab" } });
    onOpfsSw({ isTrusted: true, source: fakeController, origin: "https://evil.example", data: { type: "phx-opfs-handoff-request", requesterId: "other-tab" } });
    assert.equal(postedOpfs.length, 0, "opfs_handoff must drop untrusted, non-SW, and cross-origin messages");

    // Trusted ServiceWorker empty-origin message is processed (emits owner-release when not owned)
    onOpfsSw({ isTrusted: true, source: fakeController, origin: "", data: { type: "phx-opfs-handoff-request", requesterId: "other-tab" } });
    assert.equal(postedOpfs.length, 1);
    assert.equal(postedOpfs[0].type, "phx-opfs-owner-release");
  } finally {
    bridge.destroy();
    if (prevWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, "window", { value: prevWindow, configurable: true, writable: true });
    if (prevNavigator) Object.defineProperty(globalThis, "navigator", prevNavigator);
    else delete globalThis.navigator;
    if (prevSwCtor === undefined) delete globalThis.ServiceWorker;
    else Object.defineProperty(globalThis, "ServiceWorker", { value: prevSwCtor, configurable: true, writable: true });
  }
});

test("19.2 BLOCKER-2: All 4 window message listeners enforce isTrusted, mandatory hostToken/debuggerToken, fail-closed share_viewer, and ld_bridge token stripping + validation", async () => {
  // A. Behavioral test on bridge.js onWindowMessage
  class FakeServiceWorker {}
  const winListeners = new Map();
  const prevWindow = globalThis.window;
  const prevNavigator = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const fakeController = new FakeServiceWorker();
  fakeController.postMessage = () => {};

  const previewWin = { name: "preview" };
  const debuggerWin = { name: "debugger" };
  const fakeWin = {
    location: { origin: "https://phx.page", href: "https://phx.page/ide.html" },
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type) || [];
      winListeners.set(type, list.filter((f) => f !== fn));
    },
  };
  const fakeNav = {
    serviceWorker: {
      controller: fakeController,
      register: async () => ({ update: async () => {}, active: fakeController }),
      ready: Promise.resolve({ active: fakeController }),
      addEventListener() {},
      removeEventListener() {},
      startMessages() {},
    },
  };
  Object.defineProperty(globalThis, "window", { value: fakeWin, configurable: true, writable: true });
  Object.defineProperty(globalThis, "navigator", { value: fakeNav, configurable: true, writable: true });

  const connectedPorts = [];
  const bridge = createMultiPortBridge({
    getVm: () => ({
      async connect(port) {
        connectedPorts.push(port);
        throw new Error("stop-after-auth");
      },
    }),
    getPreviewFrame: () => ({ contentWindow: previewWin }),
    getDebuggerFrame: () => ({ contentWindow: debuggerWin }),
  });

  try {
    await bridge.start();
    const onWinMsg = (winListeners.get("message") || [])[0];
    assert.equal(typeof onWinMsg, "function");

    // 1. Untrusted synthetic MessageEvent ignored completely
    const untrustedMsgs = [];
    onWinMsg({
      isTrusted: false,
      origin: "https://phx.page",
      source: previewWin,
      data: { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: bridge.getHostToken() },
      ports: [{ postMessage: (d) => untrustedMsgs.push(d), close() {} }],
    });
    assert.equal(untrustedMsgs.length, 0, "Untrusted window message must be dropped before touching port");

    // 2. Missing hostToken rejected with 1008
    const noHostTokMsgs = [];
    onWinMsg({
      isTrusted: true,
      origin: "https://phx.page",
      source: previewWin,
      data: { type: "phx-ws-open", port: 4000, path: "/live/websocket" },
      ports: [{ postMessage: (d) => noHostTokMsgs.push(d), close() {} }],
    });
    assert.equal(noHostTokMsgs.find((m) => m.type === "close")?.code, 1008, "Missing hostToken must be rejected with 1008");

    // 3. Port 4007 without debuggerToken rejected with 1008
    const noDbgTokMsgs = [];
    onWinMsg({
      isTrusted: true,
      origin: "https://phx.page",
      source: debuggerWin,
      data: { type: "phx-ws-open", port: 4007, path: "/live/websocket", hostToken: bridge.getHostToken() },
      ports: [{ postMessage: (d) => noDbgTokMsgs.push(d), close() {} }],
    });
    assert.equal(noDbgTokMsgs.find((m) => m.type === "close")?.code, 1008, "Port 4007 without debuggerToken must be rejected with 1008");

    // 4. Port 4007 WITH valid hostToken + debuggerToken from debuggerWin passes auth gate
    const okMsgs = [];
    onWinMsg({
      isTrusted: true,
      origin: "https://phx.page",
      source: debuggerWin,
      data: {
        type: "phx-ws-open",
        port: 4007,
        path: "/live/websocket",
        hostToken: bridge.getHostToken(),
        debuggerToken: bridge.getDebuggerToken(),
      },
      ports: [{ postMessage: (d) => okMsgs.push(d), close() {} }],
    });
    assert.deepEqual(connectedPorts, [4007], "Authenticated port 4007 WS must reach vm.connect(4007)");
  } finally {
    bridge.destroy();
    if (prevWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, "window", { value: prevWindow, configurable: true, writable: true });
    if (prevNavigator) Object.defineProperty(globalThis, "navigator", prevNavigator);
    else delete globalThis.navigator;
  }

  // B. Live SW harness: port 4007 HTML injects data-debugger-token on BOTH ws_shim.js AND ld_bridge.js
  const sw = createSwHarness();
  const hostClient = {
    id: "host-ld-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        const replyPort = transfer[0];
        const html = new TextEncoder().encode("<html><head></head><body>ld</body></html>").buffer;
        replyPort.postMessage(
          { status: 200, statusText: "OK", headers: [["Content-Type", "text/html"]], body: html },
          [html]
        );
      }
    },
  };
  sw.clientMap.set(hostClient.id, hostClient);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-ld-tok1", debuggerToken: "dbg-ld-tok1" },
    { source: hostClient }
  );
  const ldRes = await sw.dispatchFetch(
    new Request("https://phx.page/?__vm=4007&__host=host-ld-tok1&__dbg=dbg-ld-tok1"),
    { clientId: "host-ld-1", resultingClientId: "ld-frame-1" }
  );
  const ldHtml = await ldRes.text();
  assert.ok(
    ldHtml.includes('<script src="/ld_bridge.js" data-debugger-token="dbg-ld-tok1"></script>'),
    "sw.js must inject data-debugger-token onto /ld_bridge.js as well as /ws_shim.js"
  );

  // C. Static verification of ws_shim.js, ld_bridge.js, services_and_bridges.js, and share sw_bridge.js
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  assert.ok(
    shimSrc.includes('removeAttribute?.("data-debugger-token")') &&
      shimSrc.includes('removeAttribute?.("data-host-token")'),
    "ws_shim.js must immediately strip data-debugger-token and data-host-token attributes"
  );

  const ldSrc = fs.readFileSync(path.join(ROOT, "public", "ld_bridge.js"), "utf8");
  assert.ok(
    ldSrc.includes("scriptEl.dataset?.debuggerToken") &&
      ldSrc.includes('removeAttribute?.("data-debugger-token")') &&
      ldSrc.includes('type: "ld-send-to-ai"') &&
      ldSrc.includes('type: "ld-jump-to-source"') &&
      (ldSrc.match(/\.\.\.\(debuggerToken \? \{ debuggerToken \} : \{\}\)/g) || []).length >= 2,
    "ld_bridge.js must strip data-debugger-token and include debuggerToken in both ld-send-to-ai and ld-jump-to-source"
  );

  const servicesSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "ui", "services_and_bridges.js"),
    "utf8"
  );
  assert.ok(
    (servicesSrc.match(/if \(event\?\.isTrusted !== true\) return;/g) || []).length >= 2,
    "Both services_and_bridges.js window message listeners must check event?.isTrusted !== true"
  );
  assert.ok(
    servicesSrc.includes("const activeDbgToken = ctx.state.bridge?.getDebuggerToken?.();") &&
      servicesSrc.includes("msg.debuggerToken !== activeDbgToken") &&
      servicesSrc.includes("ALLOWED_LD_KINDS") &&
      servicesSrc.includes("MAX_LD_CONTEXTS = 20") &&
      servicesSrc.includes('msg.file.includes("..")') &&
      servicesSrc.includes("Number.isSafeInteger(line) || line < 1"),
    "services_and_bridges.js LiveDebugger listener must require debuggerToken and strictly validate file, line, kind, pid, key, and ldContexts cap"
  );

  // D. Live behavioral verification on createServicesAndBridgesController
  const sbListeners = [];
  const sbPreviewWin = { name: "sb-preview" };
  const sbDebuggerWin = { name: "sb-debugger" };
  const sbDoc = { title: "Initial" };
  const revealed = [];
  const sbCtrl = createServicesAndBridgesController({
    doc: sbDoc,
    win: {
      location: { origin: "https://phx.page" },
      addEventListener(t, fn) {
        if (t === "message") sbListeners.push(fn);
      },
      removeEventListener() {},
    },
    $: (id) => {
      if (id === "preview-frame") return { contentWindow: sbPreviewWin };
      if (id === "debugger-frame") return { contentWindow: sbDebuggerWin };
      return null;
    },
    stores: { runtimeEnv: null, modalManager: null },
    state: {
      bridge: {
        getHostToken: () => "sb-host-tok",
        getDebuggerToken: () => "sb-dbg-tok",
      },
      ldContexts: [],
      nextLdCtxId: 1,
    },
    modules: {
      getWorkbench: async () => ({
        revealLocation: (file, line) => revealed.push({ file, line }),
      }),
    },
    actions: {},
    register() {},
  });
  assert.equal(sbListeners.length, 2, "services_and_bridges must register both title and LiveDebugger window message listeners");
  const dispatchSb = async (ev) => {
    for (const fn of sbListeners) await fn(ev);
  };

  // Untrusted / wrong-origin / missing hostToken title change -> ignored
  await dispatchSb({ isTrusted: false, origin: "https://phx.page", source: sbPreviewWin, data: { type: "phx-title-change", port: 4000, title: "Spoof", hostToken: "sb-host-tok" } });
  await dispatchSb({ isTrusted: true, origin: "https://evil.example", source: sbPreviewWin, data: { type: "phx-title-change", port: 4000, title: "Spoof", hostToken: "sb-host-tok" } });
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbPreviewWin, data: { type: "phx-title-change", port: 4000, title: "Spoof" } });
  assert.equal(sbDoc.title, "Initial");

  // Valid trusted title change updates doc.title with fixed prefix
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbPreviewWin, data: { type: "phx-title-change", port: 4000, title: "Tasks", hostToken: "sb-host-tok" } });
  assert.equal(sbDoc.title, "phx.page | Tasks");

  // LiveDebugger jump: missing debuggerToken, wrong source, path traversal, bad line -> all rejected
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbDebuggerWin, data: { type: "ld-jump-to-source", file: "lib/a.ex", line: 10 } });
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbPreviewWin, data: { type: "ld-jump-to-source", file: "lib/a.ex", line: 10, debuggerToken: "sb-dbg-tok" } });
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbDebuggerWin, data: { type: "ld-jump-to-source", file: "../etc/passwd", line: 1, debuggerToken: "sb-dbg-tok" } });
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbDebuggerWin, data: { type: "ld-jump-to-source", file: "lib/a.ex", line: 0, debuggerToken: "sb-dbg-tok" } });
  assert.equal(revealed.length, 0);

  // Valid trusted LiveDebugger jump succeeds
  await dispatchSb({ isTrusted: true, origin: "https://phx.page", source: sbDebuggerWin, data: { type: "ld-jump-to-source", file: "lib/demo_web/live/home_live.ex", line: 42, debuggerToken: "sb-dbg-tok" } });
  assert.deepEqual(revealed, [{ file: "lib/demo_web/live/home_live.ex", line: 42 }]);
  sbCtrl.destroy();

  const shareSrc = fs.readFileSync(path.join(ROOT, "public", "__phx", "share", "sw_bridge.js"), "utf8");
  assert.ok(
    shareSrc.includes("const onWindowMessage = (event) => {\n    if (event?.isTrusted !== true) return;") &&
      shareSrc.includes("viewerFrame?.contentWindow && event.source === viewerFrame.contentWindow") &&
      !shareSrc.includes("!viewerFrame.contentWindow || event.source === viewerFrame.contentWindow") &&
      shareSrc.includes("if (!hasValidHostToken) return;") &&
      shareSrc.includes('rejectWsClientPort(clientPort, "Missing or mismatched hostToken", 1008)'),
    "share sw_bridge.js onWindowMessage must enforce isTrusted, fail closed when viewerFrame.contentWindow is missing, and mandate hostToken on both phx-title-change and phx-ws-open"
  );
});

test("19.3 MEDIUM-1: SW authoritative opfsOwnerClientId + no canSteal, opfs_lock/opfs_handoff lock-steal teardown, and opfs_snap_cache.js exclusive corrupt removal", async () => {
  // A. Live SW harness: opfsOwnerClientId tracking, gating, pruning, and no canSteal
  const sw = createSwHarness();
  const tab1Msgs = [];
  const tab2Msgs = [];
  const tab1 = {
    id: "ide-tab-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage: (m) => tab1Msgs.push(m),
  };
  const tab2 = {
    id: "ide-tab-2",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/",
    postMessage: (m) => tab2Msgs.push(m),
  };
  const guestIframe = {
    id: "guest-opfs-1",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/",
    postMessage: () => {},
  };
  sw.clientMap.set(tab1.id, tab1);
  sw.clientMap.set(tab2.id, tab2);
  sw.clientMap.set(guestIframe.id, guestIframe);

  // Guest iframe cannot claim OPFS ownership or issue handoff requests
  await sw.dispatchMessage({ type: "phx-opfs-owner-claim" }, { source: guestIframe });
  await sw.dispatchMessage({ type: "phx-opfs-handoff-request", requesterId: "evil-req" }, { source: guestIframe });
  assert.equal(tab1Msgs.length, 0, "Guest iframe handoff request must be ignored");
  assert.equal(tab2Msgs.length, 0, "Guest iframe handoff request must be ignored");

  // Tab 1 claims OPFS; Tab 2 requests handoff -> relayed to Tab 1, NO canSteal reply
  await sw.dispatchMessage({ type: "phx-opfs-owner-claim" }, { source: tab1 });
  await sw.dispatchMessage({ type: "phx-opfs-handoff-request", requesterId: "req-tab-2" }, { source: tab2 });
  assert.equal(tab1Msgs.length, 1);
  assert.equal(tab1Msgs[0].type, "phx-opfs-handoff-request");
  assert.equal(tab1Msgs[0].requesterId, "req-tab-2");
  assert.equal(tab2Msgs.length, 0, "Must NOT emit phx-opfs-handoff-no-peer while live peer IDE tab exists");

  // Tab 1 closes/vanishes -> SW prunes stale opfsOwnerClientId via clients.get() and replies no-peer (never granting lock steal)
  sw.clientMap.delete(tab1.id);
  await sw.dispatchMessage({ type: "phx-opfs-handoff-request", requesterId: "req-tab-2-solo" }, { source: tab2 });
  assert.equal(tab2Msgs.length, 1);
  assert.deepEqual({ ...tab2Msgs[0] }, {
    type: "phx-opfs-handoff-no-peer",
    requesterId: "req-tab-2-solo",
  });
  assert.equal("canSteal" in tab2Msgs[0], false, "phx-opfs-handoff-no-peer must not emit canSteal");

  // B. Live behavioral test on opfs_snap_cache.js getCachedSnapPath: never removeEntry under shared lock
  const prevNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const lockLog = [];
  let activeLockMode = null;
  let removedDuringShared = false;
  let removedDuringExclusive = false;

  const corruptBytes = new Uint8Array(128).fill(0x41); // bad magic (not "KWSN")
  const fakeDir = {
    async getFileHandle() {
      return {
        async getFile() {
          return {
            size: corruptBytes.byteLength,
            slice: (a, b) => ({ arrayBuffer: async () => corruptBytes.slice(a, b).buffer }),
          };
        },
      };
    },
    async removeEntry() {
      if (activeLockMode === "shared") removedDuringShared = true;
      if (activeLockMode === "exclusive") removedDuringExclusive = true;
    },
  };
  Object.defineProperty(globalThis, "navigator", {
    value: {
      storage: {
        getDirectory: async () => ({
          getDirectoryHandle: async () => fakeDir,
        }),
      },
      locks: {
        async request(name, opts, cb) {
          lockLog.push({ name, mode: opts.mode, ifAvailable: opts.ifAvailable });
          activeLockMode = opts.mode;
          try {
            return await cb({ name, mode: opts.mode });
          } finally {
            activeLockMode = null;
          }
        },
      },
    },
    configurable: true,
    writable: true,
  });
  try {
    const sha = "a".repeat(64);
    const hit = await getCachedSnapPath("4c-1g", sha);
    assert.equal(hit, null, "Corrupt snapshot must return null");
    assert.equal(removedDuringShared, false, "getCachedSnapPath must NEVER call dir.removeEntry inside mode: 'shared' lock");
    assert.equal(removedDuringExclusive, true, "Corrupt snapshot must be removed after exiting shared lock via exclusive lock");
    assert.deepEqual(
      lockLog.map((l) => l.mode),
      ["shared", "exclusive"],
      "Lock sequence must be shared read check followed by exclusive removal"
    );
  } finally {
    if (prevNav) Object.defineProperty(globalThis, "navigator", prevNav);
    else delete globalThis.navigator;
  }

  // C. Static verification of extracted opfs_lock.js and opfs_handoff.js
  const opfsLockSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "vm", "opfs_lock.js"),
    "utf8"
  );
  const opfsHandoffSrc = fs.readFileSync(
    path.join(ROOT, "public", "__phx", "ide", "vm", "opfs_handoff.js"),
    "utf8"
  );
  assert.ok(
    opfsLockSrc.includes("function handleOpfsLockExternallyStolen()") &&
      opfsLockSrc.includes("function tryAcquireOpfsLock()") &&
      opfsLockSrc.includes("let lockWasGranted = false;") &&
      opfsLockSrc.includes('{ mode: "exclusive", ifAvailable: true }') &&
      opfsLockSrc.includes('postSwOpfsMessage({ type: "phx-opfs-owner-claim" })') &&
      opfsLockSrc.includes('postSwOpfsMessage({ type: "phx-opfs-owner-release" })') &&
      !opfsLockSrc.includes("steal: true") &&
      !opfsLockSrc.includes("canSteal") &&
      opfsLockSrc.includes('showTempStorageBanner("handoff-lost")'),
    "opfs_lock.js must implement Web Lock external-steal teardown, SW owner claim/release, and never use steal: true / canSteal"
  );
  assert.ok(
    opfsHandoffSrc.includes('postSwOpfsMessage({ type: "phx-opfs-owner-claim" })') &&
      opfsHandoffSrc.includes('postSwOpfsMessage({ type: "phx-opfs-owner-release" })') &&
      opfsHandoffSrc.includes('showTempStorageBanner("handoff-lost")') &&
      !opfsHandoffSrc.includes("steal: true") &&
      !opfsHandoffSrc.includes("canSteal"),
    "opfs_handoff.js must coordinate non-stealing OPFS handoff without steal: true / canSteal"
  );
});

test("19.4 MEDIUM-2: isEligibleHostClient in sw.js fails closed when client.type or client.frameType is missing", async () => {
  const sw = createSwHarness();
  const missingType = { id: "no-type", frameType: "top-level", url: "https://phx.page/ide.html" };
  const missingFrameType = { id: "no-frame", type: "window", url: "https://phx.page/ide.html" };
  const workerClient = { id: "worker-1", type: "worker", frameType: "top-level", url: "https://phx.page/ide.html" };
  const nestedClient = { id: "nested-1", type: "window", frameType: "nested", url: "https://phx.page/ide.html" };

  for (const bad of [missingType, missingFrameType, workerClient, nestedClient]) {
    sw.clientMap.set(bad.id, bad);
    const mc = new MessageChannel();
    const replyP = new Promise((r) => {
      mc.port1.onmessage = (e) => r(e.data);
    });
    await sw.dispatchMessage({ type: "phx-claim" }, { source: bad, ports: [mc.port2] });
    const reply = await replyP;
    mc.port1.close();
    assert.deepEqual(reply, { ok: false, error: "Unauthorized" }, `Client ${bad.id} must be rejected by fail-closed isEligibleHostClient`);
  }
  assert.equal(sw.getClaimCalls(), 0, "clients.claim() must never run for ineligible clients");
});

test("19.6 LOW-1/2/3: SW phx-claim gating, phx-ws-open non-null srcId/port pinning/host self-routing, phx-client-port guards, and token regex + prior-token eviction", async () => {
  const sw = createSwHarness();
  const host1 = {
    id: "host-low-1",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-ws-open") {
        transfer[0].postMessage({ type: "open", protocol: "" });
        transfer[0].close();
      }
    },
  };
  const host2 = {
    id: "host-low-2",
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-ws-open") {
        transfer[0].postMessage({ type: "open", protocol: "host2" });
        transfer[0].close();
      }
    },
  };
  sw.clientMap.set(host1.id, host1);
  sw.clientMap.set(host2.id, host2);

  // 1. Eligible host succeeds on phx-claim
  const mcClaim = new MessageChannel();
  const claimReplyP = new Promise((r) => {
    mcClaim.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage({ type: "phx-claim" }, { source: host1, ports: [mcClaim.port2] });
  const claimReply = await claimReplyP;
  mcClaim.port1.close();
  assert.deepEqual(claimReply, { ok: true });
  assert.equal(sw.getClaimCalls(), 1);

  // 2. Short tokens (<8 chars) rejected; token rotation evicts prior token for same clientId
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "short", debuggerToken: "short" },
    { source: host1 }
  );
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host1-old-tok", debuggerToken: "dbg1-old-tok" },
    { source: host1 }
  );
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host1-new-tok", debuggerToken: "dbg1-new-tok" },
    { source: host1 }
  );
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host2-tok-123", debuggerToken: "dbg2-tok-123" },
    { source: host2 }
  );

  // Old debugger token must be evicted and rejected on 4007 WS
  const guestDbg = { id: "guest-dbg-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(guestDbg.id, guestDbg);
  const mcOldDbg = new MessageChannel();
  const oldDbgResP = new Promise((r) => {
    mcOldDbg.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4007, path: "/live/websocket", hostToken: "host1-new-tok", debuggerToken: "dbg1-old-tok" },
    { source: guestDbg, ports: [mcOldDbg.port2] }
  );
  const oldDbgRes = await oldDbgResP;
  mcOldDbg.port1.close();
  assert.equal(oldDbgRes.code, 1008, "Evicted prior debuggerToken must be rejected with 1008");

  // 3. phx-ws-open with null/missing source is rejected with 1008
  const mcNullSrc = new MessageChannel();
  const nullSrcResP = new Promise((r) => {
    mcNullSrc.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host1-new-tok" },
    { source: null, ports: [mcNullSrc.port2] }
  );
  const nullSrcRes = await nullSrcResP;
  mcNullSrc.port1.close();
  assert.equal(nullSrcRes.code, 1008, "phx-ws-open without event.source.id must be rejected with 1008");

  // 4. Host tab 1 sending phx-ws-open with Host tab 2's hostToken is blocked (cross-tab host self-routing)
  const mcCrossHost = new MessageChannel();
  const crossHostResP = new Promise((r) => {
    mcCrossHost.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host2-tok-123" },
    { source: host1, ports: [mcCrossHost.port2] }
  );
  const crossHostRes = await crossHostResP;
  mcCrossHost.port1.close();
  assert.equal(crossHostRes.code, 1008, "Host tab must not route port 4000 WS to another host tab");

  // 5. Symmetric port pinning: port 4007 client cannot open port 4000 WS
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4007, hostToken: "host1-new-tok", debuggerToken: "dbg1-new-tok" },
    { source: guestDbg }
  );
  const mcSymPin = new MessageChannel();
  const symPinResP = new Promise((r) => {
    mcSymPin.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host1-new-tok" },
    { source: guestDbg, ports: [mcSymPin.port2] }
  );
  const symPinRes = await symPinResP;
  mcSymPin.port1.close();
  assert.equal(symPinRes.code, 1008, "Port 4007 guest must not open port 4000 WS");

  // 6. phx-client-port rejects top-level clients AND never overwrites an existing live clientToHost mapping
  const topUnreg = { id: "top-unreg-1", type: "window", frameType: "top-level", url: "https://phx.page/other" };
  sw.clientMap.set(topUnreg.id, topUnreg);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host1-new-tok" },
    { source: topUnreg }
  );
  const topFetch = await sw.dispatchFetch(new Request("https://phx.page/some-asset.js"), { clientId: topUnreg.id });
  assert.equal(await topFetch.text(), "fallback-network", "Top-level client must not be tagged via phx-client-port");

  // Guest bound to live host1 via phx-client-port cannot rebind clientToHost to host2
  const guest4000 = { id: "guest-pin-1", type: "window", frameType: "nested", url: "https://phx.page/" };
  sw.clientMap.set(guest4000.id, guest4000);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host1-new-tok" },
    { source: guest4000 }
  );
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host2-tok-123" },
    { source: guest4000 }
  );
  const mcHostCheck = new MessageChannel();
  const hostCheckP = new Promise((r) => {
    mcHostCheck.port1.onmessage = (e) => r(e.data);
  });
  await sw.dispatchMessage(
    { type: "phx-ws-open", port: 4000, path: "/live/websocket", hostToken: "host2-tok-123" },
    { source: guest4000, ports: [mcHostCheck.port2] }
  );
  const hostCheck = await hostCheckP;
  mcHostCheck.port1.close();
  assert.equal(hostCheck.type, "open");
  assert.equal(hostCheck.protocol, "", "Guest bound to live host1 must stay routed to host1 (not overwritten to host2)");
});

test("19.7 IPC Hardening Guard: zero forbidden DOM sinks, #llm-key type=text intact, zero banned UI punctuation", () => {
  const touched = [
    "public/sw.js",
    "public/bridge.js",
    "public/ws_shim.js",
    "public/ld_bridge.js",
    "public/app.js",
    "public/share_viewer.js",
    "public/__phx/share/sw_bridge.js",
    "public/__phx/ide/vm/opfs_handoff.js",
    "public/__phx/ide/vm/opfs_lock.js",
    "public/__phx/ide/ui/services_and_bridges.js",
    "public/opfs_snap_cache.js",
    "public/llm_bridge.js",
    "infra/signal-worker/src/protocol.js",
  ];
  for (const rel of touched) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const sink = DOM_SINK_RE.exec(src);
    assert.equal(sink, null, `Forbidden DOM/eval sink "${sink?.[0]}" in ${rel}`);
  }
  const ideHtml = fs.readFileSync(path.join(ROOT, "public", "ide.html"), "utf8");
  assert.match(ideHtml, /<input[^>]*id="llm-key"[^>]*type="text"|<input[^>]*type="text"[^>]*id="llm-key"/);
  assert.equal(BANNED_PUNCT_RE.test(ideHtml), false, "ide.html must have zero banned UI punctuation");
});

// ============================================================================
// 5. Plug.Debugger Form Submit Tagging & SW 300/302/Referrer Hardening (25.1, 25.2)
// ============================================================================

test("25.1 ws_shim.js handles POST restore, GET formdata injection, DOM clobbering, base target, and window bubble ordering safely", async () => {
  const h4000 = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
  });
  assert.equal(h4000.docSubmitListeners.length, 0, "Submit listener must NOT attach on document");
  assert.equal(h4000.submitListeners.length, 1, "Port 4000 nested iframe must register exactly one window submit listener");
  assert.equal(h4000.submitListeners[0].capture, false, "Window submit listener must run in bubble phase");

  // 1. Native Plug.Debugger POST form gets tagged synchronously and restores action on macrotask
  const migForm = new h4000.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  const plainBtn = new h4000.FakeElement("button", { type: "submit" });
  plainBtn.formAction = "https://phx.page/?__vm=4000&__host=host-tok-shim01";
  h4000.dispatchSubmit(migForm, { submitter: plainBtn });
  assert.equal(
    migForm.getAttribute("action"),
    "https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-shim01",
    "Plug.Debugger action form must receive __vm=4000 and validated __host synchronously"
  );
  assert.equal(plainBtn.hasAttribute("formaction"), false, "Plain submitter without formaction must not be mutated");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(
    migForm.getAttribute("action"),
    "/__plug__/debugger/action",
    "POST form action must be restored cleanly after macrotask"
  );

  // 1b. POST form without action attribute on clean URL tags action then removes it on macrotask
  const hClean = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/tasks",
    hostToken: "host-tok-shim01",
  });
  const noActionPost = new hClean.FakeElement("form", { method: "POST" });
  hClean.dispatchSubmit(noActionPost);
  assert.equal(
    noActionPost.getAttribute("action"),
    "https://phx.page/tasks?__vm=4000&__host=host-tok-shim01",
    "Actionless POST form must get tagged synchronously"
  );
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(
    noActionPost.hasAttribute("action"),
    false,
    "Actionless POST form must remove injected action attribute after macrotask"
  );

  // 1c. POST form whose action is changed by app JS before macrotask is NOT clobbered by restore
  const mutForm = new h4000.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  h4000.dispatchSubmit(mutForm);
  mutForm.setAttribute("action", "/user-updated");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(mutForm.getAttribute("action"), "/user-updated", "Restore timer must skip if action changed");

  // 2. GET and default-method forms NEVER mutate action/formaction and inject via one-shot formdata event
  const getForm = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(getForm);
  assert.equal(getForm.getAttribute("action"), "/search", "GET form action attribute must never be mutated");
  const getFd = h4000.dispatchFormData(getForm, [["q", "phoenix"]]);
  assert.equal(getFd.get("q"), "phoenix");
  assert.equal(getFd.get("__vm"), "4000", "GET formdata must inject __vm=4000");
  assert.equal(getFd.get("__host"), "host-tok-shim01", "GET formdata must inject validated __host");

  // One-shot check ensuring second formdata event without another submit does not inject
  const secondFd = h4000.dispatchFormData(getForm, [["q", "again"]]);
  assert.equal(secondFd.has("__vm"), false, "One-shot formdata listener must not fire twice");

  // Default omitted method with omitted action on tagged port-4000 page still injects via formdata
  const implicitGetForm = new h4000.FakeElement("form");
  h4000.dispatchSubmit(implicitGetForm);
  assert.equal(implicitGetForm.hasAttribute("action"), false, "Implicit GET form must not gain an action attribute");
  const implicitFd = h4000.dispatchFormData(implicitGetForm, [["filter", "open"]]);
  assert.equal(implicitFd.get("__vm"), "4000");
  assert.equal(implicitFd.get("__host"), "host-tok-shim01");

  // GET formdata skips injection if formData already contains __vm, __dbg, or mismatched __host
  for (const [k, v] of [["__vm", "4007"], ["__dbg", "secret12345"], ["__host", "wrong-host-token"]]) {
    const f = new h4000.FakeElement("form", { action: "/search", method: "GET" });
    h4000.dispatchSubmit(f);
    const fd = h4000.dispatchFormData(f, [[k, v]]);
    assert.equal(fd.get(k), v, `Existing ${k} in FormData must not be overwritten`);
    if (k !== "__vm") {
      assert.equal(fd.has("__vm"), false, `FormData with ${k} must not receive injected __vm`);
    }
  }

  // GET formdata allows matching __host and guards missing fe.formData
  const matchHostGet = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(matchHostGet);
  const matchFd = h4000.dispatchFormData(matchHostGet, [["__host", "host-tok-shim01"]]);
  assert.equal(matchFd.get("__vm"), "4000");
  assert.equal(matchFd.get("__host"), "host-tok-shim01");

  const missingFdGet = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(missingFdGet);
  assert.doesNotThrow(() => h4000.dispatchFormData(missingFdGet, [], { omitFormData: true }));

  // Canceled/unfired GET formdata listener cleans up after macrotask
  const orphanGet = new h4000.FakeElement("form", { action: "/search", method: "GET" });
  h4000.dispatchSubmit(orphanGet);
  await new Promise((r) => setTimeout(r, 10));
  const lateFd = h4000.dispatchFormData(orphanGet, [["q", "late"]]);
  assert.equal(lateFd.has("__vm"), false, "Stale formdata listener must be cleaned up on macrotask");

  // 3. DOM clobbering resilience (<input name="tagName">, <input name="action">, <input name="addEventListener">)
  const clobberedForm = new h4000.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  clobberedForm.action = new h4000.FakeElement("input", { name: "action", value: "migrate" });
  Object.defineProperty(clobberedForm, "tagName", {
    value: new h4000.FakeElement("input", { name: "tagName" }),
    configurable: true,
  });
  h4000.dispatchSubmit(clobberedForm);
  assert.equal(
    clobberedForm.getAttribute("action"),
    "https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-shim01",
    "Clobbered form.tagName and form.action must not defeat prototype-based form detection or tagging"
  );

  // Also verify HTMLFormElement instanceof branch when HTMLFormElement exists
  const hDomForm = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
    exposeHtmlFormElement: true,
  });
  const realForm = new hDomForm.FakeFormElement({ action: "/search", method: "GET" });
  Object.defineProperty(realForm, "tagName", { value: "NOT_A_FORM", configurable: true });
  Object.defineProperty(realForm, "addEventListener", { value: "clobbered", configurable: true });
  hDomForm.dispatchSubmit(realForm);
  const realFormFd = hDomForm.dispatchFormData(realForm, [["q", "ok"]]);
  assert.equal(realFormFd.get("__vm"), "4000", "HTMLFormElement check and EventTarget listener must resist clobbering");
  const fakeDivWithFormTag = new hDomForm.FakeElement("form", { action: "/tasks", method: "POST" });
  hDomForm.dispatchSubmit(fakeDivWithFormTag);
  assert.equal(
    fakeDivWithFormTag.getAttribute("action"),
    "/tasks",
    "Non-HTMLFormElement instance must be rejected when HTMLFormElement is defined"
  );

  // 4. Submitter with formaction mutates submitter formaction ONLY and restores it after macrotask
  const overrideForm = new h4000.FakeElement("form", { action: "/fallback", method: "POST" });
  const overrideBtn = new h4000.FakeElement("button", { formaction: "/custom/run?step=1" });
  h4000.dispatchSubmit(overrideForm, { submitter: overrideBtn });
  assert.equal(overrideForm.getAttribute("action"), "/fallback", "Form action must stay untouched when submitter overrides formaction");
  assert.equal(
    overrideBtn.getAttribute("formaction"),
    "https://phx.page/custom/run?step=1&__vm=4000&__host=host-tok-shim01",
    "Submitter formaction must preserve existing query params and append __vm and __host"
  );
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(overrideBtn.getAttribute("formaction"), "/custom/run?step=1", "Submitter formaction must restore after macrotask");

  // 5. Window bubble ordering where a document listener calling preventDefault() prevents tagging
  const hBubble = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
  });
  hBubble.docObj.addEventListener("submit", (e) => e.preventDefault(), false);
  const docPreventedForm = new hBubble.FakeElement("form", { action: "/tasks", method: "POST" });
  hBubble.dispatchSubmit(docPreventedForm);
  assert.equal(
    docPreventedForm.getAttribute("action"),
    "/tasks",
    "Document bubble listener calling preventDefault must run before window listener and prevent mutation"
  );

  // 6. Prevented submit events and LiveView phx-submit forms are NEVER mutated
  const preventedForm = new h4000.FakeElement("form", { action: "/tasks", method: "POST" });
  h4000.dispatchSubmit(preventedForm, { defaultPrevented: true });
  assert.equal(preventedForm.getAttribute("action"), "/tasks", "defaultPrevented submit must never be touched");

  const lvForm = new h4000.FakeElement("form", { action: "/tasks", method: "POST", "phx-submit": "add_task" });
  h4000.dispatchSubmit(lvForm);
  assert.equal(lvForm.getAttribute("action"), "/tasks", "LiveView phx-submit form must never be touched");

  // 7. Cross-origin, non-http(s), credentialed, IDE shell, /__vm/*, /tidewave/*, share shell, and already-tagged forms stay untouched
  const rejectedActions = [
    "https://evil.example/steal",
    "//evil.example/steal",
    "/.//evil.example/steal",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "mailto:test@example.com",
    "https://user:pass@phx.page/tasks",
    "/__vm/4007/processes",
    "/%5f%5fvm/4000/tidewave/mcp",
    "/tidewave/mcp",
    "/ide.html",
    "/sw.js",
    "/s/AbCdEfGhIjKlMnOpQr",
    "/tasks?__vm=4000",
    "/tasks?__dbg=secret12345",
    "/tasks?__host=wrong-host-token",
  ];
  for (const act of rejectedActions) {
    const fPost = new h4000.FakeElement("form", { action: act, method: "POST" });
    h4000.dispatchSubmit(fPost);
    assert.equal(fPost.getAttribute("action"), act, `Disallowed POST form action "${act}" must never be rewritten`);

    const fGet = new h4000.FakeElement("form", { action: act, method: "GET" });
    h4000.dispatchSubmit(fGet);
    const fd = h4000.dispatchFormData(fGet, [["q", "1"]]);
    assert.equal(fd.has("__vm"), false, `Disallowed GET form action "${act}" must never attach formdata injector`);
  }

  // 8. Non-self targets, <base target="_top">, and dialog method forms stay untouched
  const blankTargetForm = new h4000.FakeElement("form", { action: "/tasks", method: "POST", target: "_blank" });
  h4000.dispatchSubmit(blankTargetForm);
  assert.equal(blankTargetForm.getAttribute("action"), "/tasks", "target=_blank form must never be tagged");

  const dialogForm = new h4000.FakeElement("form", { action: "/tasks", method: "dialog" });
  h4000.dispatchSubmit(dialogForm);
  assert.equal(dialogForm.getAttribute("action"), "/tasks", "method=dialog form must never be tagged");

  const hBaseTop = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4000&__host=host-tok-shim01",
    hostToken: "host-tok-shim01",
    baseTarget: "_top",
  });
  const baseTopPost = new hBaseTop.FakeElement("form", { action: "/tasks", method: "POST" });
  hBaseTop.dispatchSubmit(baseTopPost);
  assert.equal(baseTopPost.getAttribute("action"), "/tasks", "Form inheriting <base target=_top> must not be tagged");

  const baseTopSelfOverride = new hBaseTop.FakeElement("form", {
    action: "/tasks",
    method: "POST",
    target: "_self",
  });
  hBaseTop.dispatchSubmit(baseTopSelfOverride);
  assert.equal(
    baseTopSelfOverride.getAttribute("action"),
    "https://phx.page/tasks?__vm=4000&__host=host-tok-shim01",
    "Explicit form target=_self must override <base target=_top>"
  );

  // 9. Malformed hostToken (fails SAFE_TOKEN_RE) appends ONLY __vm=4000 without leaking invalid __host
  const hBadTok = createWsShimHarness({
    port: 4000,
    isTopLevel: false,
    href: "https://phx.page/",
    hostToken: "bad token!@#",
  });
  const badTokForm = new hBadTok.FakeElement("form", { action: "/__plug__/debugger/action", method: "POST" });
  hBadTok.dispatchSubmit(badTokForm);
  assert.equal(
    badTokForm.getAttribute("action"),
    "https://phx.page/__plug__/debugger/action?__vm=4000",
    "Invalid hostToken must be omitted while still appending __vm=4000"
  );

  // 10. Port 4007 (LiveDebugger) and top-level host windows NEVER attach submit tagging or leak debuggerToken
  const h4007 = createWsShimHarness({
    port: 4007,
    isTopLevel: false,
    href: "https://phx.page/?__vm=4007&__host=host-tok-shim01&__dbg=dbg-secret-tok99",
    hostToken: "host-tok-shim01",
    debuggerToken: "dbg-secret-tok99",
  });
  assert.equal(h4007.submitListeners.length, 0, "Port 4007 LiveDebugger must NEVER attach form submit tagger");

  const hTop = createWsShimHarness({
    port: 4000,
    isTopLevel: true,
    href: "https://phx.page/ide.html",
    hostToken: "host-tok-shim01",
  });
  assert.equal(hTop.submitListeners.length, 0, "Top-level host page must NEVER attach form submit tagger");

  // 11. Parity check between sw.js static shell exact paths and ws_shim.js blocked form paths
  const swSrc = fs.readFileSync(path.join(ROOT, "public", "sw.js"), "utf8");
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const swShellMatches = [...swSrc.matchAll(/pathname === "(\/[^"]+)"/g)].map((m) => m[1]);
  for (const shellPath of swShellMatches) {
    assert.ok(
      shimSrc.includes(`"${shellPath}"`),
      `ws_shim.js BLOCKED_FORM_EXACT_PATHS must stay in parity with sw.js static shell path ${shellPath}`
    );
  }
});

test("25.2 sw.js preserves 300 body vs 302 null body and enforces mutually exclusive bare-origin referrer routing", async () => {
  const sw = createSwHarness();
  const forwarded = [];
  let nextResp = {
    status: 302,
    statusText: "Found",
    headers: [["Location", "/"]],
    body: new ArrayBuffer(0),
  };

  const makeHost = (id) => ({
    id,
    type: "window",
    frameType: "top-level",
    url: "https://phx.page/ide.html",
    postMessage(msg, transfer = []) {
      if (msg.type === "phx-http-request") {
        forwarded.push({ hostId: id, port: msg.port, method: msg.method, path: msg.path });
        const replyPort = transfer[0];
        const copyBuf = nextResp.body ? nextResp.body.slice(0) : new ArrayBuffer(0);
        replyPort.postMessage(
          {
            status: nextResp.status,
            statusText: nextResp.statusText,
            headers: nextResp.headers,
            body: copyBuf,
          },
          [copyBuf]
        );
      }
    },
  });

  const host1 = makeHost("host-plug-1");
  sw.clientMap.set(host1.id, host1);
  await sw.dispatchMessage(
    { type: "phx-bridge-register", hostToken: "host-tok-plug1", debuggerToken: "dbg-tok-plug1" },
    { source: host1 }
  );

  // Tag one port-4000 preview frame and one port-4007 LiveDebugger frame under host-1
  const appClient = {
    id: "app-plug-1",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/?__vm=4000&__host=host-tok-plug1&_t=12345",
  };
  const dbgClient = {
    id: "dbg-plug-1",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/?__vm=4007&__host=host-tok-plug1&__dbg=dbg-tok-plug1",
  };
  sw.clientMap.set(appClient.id, appClient);
  sw.clientMap.set(dbgClient.id, dbgClient);

  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host-tok-plug1" },
    { source: appClient }
  );
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4007, hostToken: "host-tok-plug1", debuggerToken: "dbg-tok-plug1" },
    { source: dbgClient }
  );

  const makeNavReq = (urlStr, { method = "POST", referrer = "https://phx.page/", destination = "iframe" } = {}) => ({
    url: urlStr,
    method,
    mode: "navigate",
    destination,
    referrer,
    cache: "default",
    headers: new Headers({ "Content-Type": "application/x-www-form-urlencoded" }),
    body: null,
    arrayBuffer: async () => new TextEncoder().encode("action=migrate").buffer,
  });

  // 1. Explicit tagged POST /__plug__/debugger/action?__vm=4000&__host=... -> 302 null-body + COEP require-corp
  forwarded.length = 0;
  const taggedRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-plug1"),
    { clientId: "", resultingClientId: "nav-res-1" }
  );
  assert.equal(taggedRes.status, 302);
  assert.equal(taggedRes.body, null, "302 redirect with Location must have null body instead of empty ArrayBuffer");
  assert.equal(taggedRes.headers.get("Location"), "https://phx.page/?__vm=4000&__host=host-tok-plug1");
  assert.equal(
    taggedRes.headers.get("Cross-Origin-Embedder-Policy"),
    "require-corp",
    "Navigate response must include Cross-Origin-Embedder-Policy require-corp"
  );
  assert.equal(taggedRes.headers.get("Cross-Origin-Resource-Policy"), "same-origin");
  assert.equal(forwarded.length, 1);
  assert.deepEqual(forwarded[0], {
    hostId: "host-plug-1",
    port: 4000,
    method: "POST",
    path: "/__plug__/debugger/action",
  });

  // 2. 302 with text/html content-type still returns null body, while 300 Multiple Choices preserves body
  nextResp = {
    status: 302,
    statusText: "Found",
    headers: [
      ["Location", "/"],
      ["Content-Type", "text/html; charset=utf-8"],
    ],
    body: new TextEncoder().encode("<html><body>redirecting</body></html>").buffer,
  };
  const htmlRedirRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__vm=4000&__host=host-tok-plug1"),
    { clientId: "", resultingClientId: "nav-res-2" }
  );
  assert.equal(htmlRedirRes.status, 302);
  assert.equal(htmlRedirRes.body, null, "302 with Location and HTML content-type must still return null body");
  assert.equal(htmlRedirRes.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");

  nextResp = {
    status: 300,
    statusText: "Multiple Choices",
    headers: [
      ["Location", "/choice-a"],
      ["Content-Type", "application/json"],
    ],
    body: new TextEncoder().encode('{"choices":["/choice-a","/choice-b"]}').buffer,
  };
  const choicesRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/choices?__vm=4000&__host=host-tok-plug1", { method: "GET" }),
    { clientId: "", resultingClientId: "nav-res-300" }
  );
  assert.equal(choicesRes.status, 300);
  assert.equal(
    await choicesRes.text(),
    '{"choices":["/choice-a","/choice-b"]}',
    "300 Multiple Choices with Location must preserve its response body"
  );

  // 3. Bare "/" referrer fallback on nested POST /__plug__/debugger/action routes strictly to sole-host port 4000
  nextResp = {
    status: 302,
    statusText: "Found",
    headers: [["Location", "/"]],
    body: new ArrayBuffer(0),
  };
  forwarded.length = 0;
  const barePostRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-3" }
  );
  assert.equal(barePostRes.status, 302, "Bare-referrer nested POST /__plug__/debugger/action must route to port 4000");
  assert.equal(barePostRes.body, null);
  assert.equal(barePostRes.headers.get("Cross-Origin-Embedder-Policy"), "require-corp");
  assert.equal(forwarded.length, 1);
  assert.equal(forwarded[0].port, 4000);
  assert.equal(forwarded[0].hostId, "host-plug-1");

  // 3b. LiveDebugger (4007) at bare "/" URL must NOT break #preview-frame bare-referrer POST /__plug__/debugger/action
  dbgClient.url = "https://phx.page/";
  forwarded.length = 0;
  const dbgAtRootRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-3b" }
  );
  assert.equal(
    dbgAtRootRes.status,
    302,
    "LiveDebugger 4007 at bare root URL must not cause exact-URL mismatch on bare-origin POST /__plug__/debugger/action"
  );
  assert.equal(forwarded.length, 1);
  assert.equal(forwarded[0].port, 4000);
  dbgClient.url = "https://phx.page/?__vm=4007&__host=host-tok-plug1&__dbg=dbg-tok-plug1";

  // 4. Bare "/" referrer on GET, other POST path, __dbg query, or invalid __vm query fails closed
  forwarded.length = 0;
  const bareGetRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "GET", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-4" }
  );
  assert.equal(await bareGetRes.text(), "fallback-network", "GET with bare / referrer must not proxy");
  assert.equal(forwarded.length, 0);

  const bareOtherPost = await sw.dispatchFetch(
    makeNavReq("https://phx.page/tasks", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-5" }
  );
  assert.equal(await bareOtherPost.text(), "fallback-network", "Non-debugger POST with bare / referrer must not proxy");
  assert.equal(forwarded.length, 0);

  const bareWithDbgQuery = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__dbg=fake1234", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-dbgq" }
  );
  assert.equal(await bareWithDbgQuery.text(), "fallback-network", "POST with __dbg query on bare referrer must fail closed");
  assert.equal(forwarded.length, 0);

  const bareWithVmQuery = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action?__vm=9999", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-vmq" }
  );
  assert.equal(await bareWithVmQuery.text(), "fallback-network", "POST with __vm query on bare referrer must fail closed");
  assert.equal(forwarded.length, 0);

  // 5. Multi-tab isolation fails closed when a second host tab exists
  const host2 = makeHost("host-plug-2");
  sw.clientMap.set(host2.id, host2);
  forwarded.length = 0;
  const multiTabRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-6" }
  );
  assert.equal(await multiTabRes.text(), "fallback-network", "Multi-tab bare-referrer POST must fail closed");
  assert.equal(forwarded.length, 0);
  sw.clientMap.delete(host2.id);

  // 6. Bare-origin ambiguity fails closed even when primary preview frame is at bare "/" and a second nested frame exists
  const prevAppUrl = appClient.url;
  appClient.url = "https://phx.page/";
  const appClient2 = {
    id: "app-plug-2",
    type: "window",
    frameType: "nested",
    url: "https://phx.page/other",
  };
  sw.clientMap.set(appClient2.id, appClient2);
  await sw.dispatchMessage(
    { type: "phx-client-port", port: 4000, hostToken: "host-tok-plug1" },
    { source: appClient2 }
  );
  forwarded.length = 0;
  const twoAppRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-two-app" }
  );
  assert.equal(
    await twoAppRes.text(),
    "fallback-network",
    "Bare-origin POST must fail closed when two port-4000 nested frames exist even if one is at bare root"
  );
  assert.equal(forwarded.length, 0);
  sw.clientMap.delete(appClient2.id);

  // 6b. Untagged same-origin nested iframe causes fail-closed even when preview frame is at bare "/"
  const rogueNested = { id: "rogue-nested-1", type: "window", frameType: "nested", url: "https://phx.page/other" };
  sw.clientMap.set(rogueNested.id, rogueNested);
  const rogueRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-7" }
  );
  assert.equal(await rogueRes.text(), "fallback-network", "Untagged same-origin nested client must force fail-closed");
  assert.equal(forwarded.length, 0);
  sw.clientMap.delete(rogueNested.id);
  appClient.url = prevAppUrl;

  // 7. Zero port-4007 escalation when only LiveDebugger (4007) exists and no port-4000 frame is present
  sw.clientMap.delete(appClient.id);
  const onlyDbgRes = await sw.dispatchFetch(
    makeNavReq("https://phx.page/__plug__/debugger/action", { method: "POST", referrer: "https://phx.page/" }),
    { clientId: "", resultingClientId: "nav-res-8" }
  );
  assert.equal(await onlyDbgRes.text(), "fallback-network", "Must never route bare-referrer POST to port 4007");
  assert.equal(forwarded.length, 0);
});

// ============================================================================
// 6. Wildcard phx.direct Subdomain Hardening (26.2)
// ============================================================================

test("26.2 Wildcard phx.direct subdomain hardening, ws_shim host-only cookie enforcement, and prod runtime_config", async () => {
  // 1. ws_shim.js strips Domain attribute from document.cookie and CookieStore.prototype.set in guest frames
  const shimSrc = fs.readFileSync(path.join(ROOT, "public", "ws_shim.js"), "utf8");
  const writtenCookies = [];
  const writtenStoreCalls = [];

  class FakeDocument {}
  Object.defineProperty(FakeDocument.prototype, "cookie", {
    configurable: true,
    enumerable: true,
    get() {
      return writtenCookies.join("; ");
    },
    set(v) {
      writtenCookies.push(v);
    },
  });
  class FakeCookieStore {}
  FakeCookieStore.prototype.set = function set(opts) {
    writtenStoreCalls.push(opts);
    return Promise.resolve();
  };
  const fakeDoc = Object.create(FakeDocument.prototype);
  fakeDoc.currentScript = { dataset: { targetPort: "4000" }, removeAttribute() {} };
  fakeDoc.readyState = "complete";
  fakeDoc.title = "Guest App";
  fakeDoc.head = null;
  fakeDoc.documentElement = null;
  fakeDoc.addEventListener = () => {};

  const fakeStore = Object.create(FakeCookieStore.prototype);
  const fakeWin = {
    location: new URL("https://abcdef234567abcdef234567ab.phx.direct/?__vm=4000&__host=tok12345678"),
    parent: { __PHX_HOST_TOKEN__: "tok12345678", postMessage() {} },
    WebSocket: class {},
    cookieStore: fakeStore,
    addEventListener() {},
  };

  const sandbox = {
    window: fakeWin,
    document: fakeDoc,
    Document: FakeDocument,
    CookieStore: FakeCookieStore,
    navigator: { serviceWorker: null },
    URL,
    URLSearchParams,
    EventTarget,
    Event,
    MessageEvent: class {},
    CloseEvent: class {},
    DOMException,
    MessageChannel,
    Set,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Date,
    setTimeout,
    clearTimeout,
    console,
  };
  vm.runInNewContext(shimSrc, sandbox, { filename: "public/ws_shim.js" });

  fakeDoc.cookie = "sid=abc; Domain=phx.direct; Path=/; HttpOnly; SameSite=Lax";
  fakeDoc.cookie = "sid2=def; Path=/; domain=.phx.direct";
  fakeDoc.cookie = "domain=keep; DOMAIN = .PHX.DIRECT ; Path=/; Domain=phx.direct; Secure";
  assert.deepEqual(writtenCookies, [
    "sid=abc; Path=/; HttpOnly; SameSite=Lax",
    "sid2=def; Path=/",
    "domain=keep; Path=/; Secure",
  ]);
  assert.equal(Object.getOwnPropertyDescriptor(FakeDocument.prototype, "cookie").configurable, false);

  await fakeStore.set({ name: "sid", value: "abc", domain: "phx.direct", path: "/" });
  assert.deepEqual(JSON.parse(JSON.stringify(writtenStoreCalls)), [{ name: "sid", value: "abc", path: "/" }]);

  // 2. Prod build script and configs wire phx.direct while staging stays path-based
  const { ENVIRONMENTS, renderSiteRuntimeConfig, renderShareRuntimeConfig } = await import(
    pathToFileURL(path.join(ROOT, "infra/site/build_dist.mjs")).href
  );
  const liveProdWrangler = fs.readFileSync(path.join(ROOT, "infra/site/wrangler.live-prod.jsonc"), "utf8");
  const signalProdWrangler = fs.readFileSync(path.join(ROOT, "infra/signal-worker/wrangler.prod.jsonc"), "utf8");

  assert.equal(ENVIRONMENTS.prod.clusterShareBaseHost, "phx.direct");
  assert.ok(renderSiteRuntimeConfig(ENVIRONMENTS.prod).includes('clusterShareBaseHost: "phx.direct"'));
  assert.ok(renderShareRuntimeConfig(ENVIRONMENTS.prod).includes('clusterShareBaseHost: "phx.direct"'));
  assert.equal(renderSiteRuntimeConfig(ENVIRONMENTS.staging).includes("clusterShareBaseHost"), false);
  assert.equal(renderShareRuntimeConfig(ENVIRONMENTS.staging).includes("clusterShareBaseHost"), false);
  assert.ok(liveProdWrangler.includes('"CLUSTER_SUBDOMAIN_BASE_HOST": "phx.direct"'));
  assert.ok(liveProdWrangler.includes('"pattern": "phx.direct/*"'));
  assert.ok(liveProdWrangler.includes('"pattern": "*.phx.direct/*"'));
  assert.ok(liveProdWrangler.includes('"run_worker_first": true'));
  assert.ok(signalProdWrangler.includes('"CLUSTER_SUBDOMAIN_BASE_HOST": "phx.direct"'));

  // 3. Hygiene check on all edited files (zero DOM XSS sinks)
  for (const rel of [
    "infra/signal-worker/src/protocol.js",
    "infra/site/share-worker.js",
    "infra/site/build_dist.mjs",
    "infra/site/module_graph.mjs",
    "public/cluster_crypto.js",
    "public/cluster_manager.js",
    "public/share_viewer.js",
    "public/sw.js",
    "public/ws_shim.js",
  ]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(DOM_SINK_RE.test(src), false, `Forbidden DOM sink in ${rel}`);
  }
});
