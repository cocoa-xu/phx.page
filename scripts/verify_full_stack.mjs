#!/usr/bin/env node
// ============================================================================
// Full-Stack Live Verification of Wave 2 KWSNAP3 Preboot Snapshots (1c-1g, 4c-1g, 8c-2g)
//
// Verifies LIVE on freshly restored snapshots:
//   0. Lean manifest (< 1.8 KiB), standalone Wasm binaries (SMP & UP), N3 lazyOpen
//      metadata (size + canonical DistroDisk identity) -> 0 HTTP requests during openDisks()
//   1. KWSNAP3 (4 KiB pages) direct streaming restore (`restore: Uint8Array` AND
//      `restore: { kind: "url", url, sha256 }` over HTTP Content-Encoding: zstd) +
//      N3 HTTP lazyOpen on all 4 EROFS disks (0 bytes from cdp-headless.erofs until enabled!)
//   2. LiveDebugger TracingManager dbg_pid ALREADY alive immediately on restore
//      (0 false-positive "Tracer Crashed"), update_checks?: false, ELIXIR_EDITOR="true"
//      and live :4007 HTML open-in-editor button rendering
//   3. Guest-to-host vsock:4099 relay (127.0.0.1:4099 & llm.phx.local:4099)
//      survives snapshot restore cleanly across multiple requests, RST/abort/half-close/FD checks
//   4. Expert LSP (/opt/phx/bin/start-expert-ide) on restored 4c-1g:
//      initialize, textDocument/hover (Tasks.list_tasks & assign),
//      textDocument/definition (Tasks.list_tasks -> tasks.ex:6),
//      MemAvailable before/during/after PGID kill (<500ms, 0 lingering LSP procs)
//   5. Lazy mount of cdp-headless.erofs (/dev/wde -> /opt/cdp) on restored 4c-1g,
//      boot cdp-chrome :9222, navigate to live http://127.0.0.1:4000/,
//      capture real PNG > 20 KB, measure timing + RAM delta, clean kill,
//      and 3-round hot-reload + post-hot-reload LiveDebugger tracing
// ============================================================================
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const DIST_DIR = path.join(POC_DIR, "dist");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");
const GiB = 1024 * 1024 * 1024;
const DATA_GIB = 8;

const {
  createKernel,
  decodeSnapshot,
  parseSnapshotHeader,
  openDistroDisk,
  HttpBase,
  BaseDisk,
} = await import(pathToFileURL(UNKERNEL_NODE).href);

const manifestPath = path.join(DIST_DIR, "manifest.json");
if (!fs.existsSync(manifestPath)) {
  throw new Error(`Missing manifest: ${manifestPath}`);
}
const manifestRaw = fs.readFileSync(manifestPath, "utf8");
const manifestBytes = Buffer.byteLength(manifestRaw, "utf8");
const manifest = JSON.parse(manifestRaw);

const benchLastPath = path.join(DIST_DIR, "bench-last.json");
const benchLast = fs.existsSync(benchLastPath)
  ? JSON.parse(fs.readFileSync(benchLastPath, "utf8"))
  : null;

const debPath = path.join(DISTRO_DIR, "debian.erofs");
const rtPath = path.join(DISTRO_DIR, "livemd-runtime.erofs");
const phxPath = path.join(DIST_DIR, "phx-poc.erofs");
const cdpPath = path.join(DIST_DIR, "cdp-headless.erofs");
const pgPath = path.join(DIST_DIR, "postgres.erofs");
const cdpDevice = manifest.images?.cdpHeadless?.device || "/dev/wde";

function sha256Buf(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha256File(filePath) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(4 * 1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

function verifyManifestLeanAndKernels() {
  const hasPgPresets = Object.values(manifest.presets || {}).some((p) => Boolean(p?.postgres));
  const maxManifestBytes = hasPgPresets ? 3072 : 1843;
  if (manifestBytes >= maxManifestBytes) {
    throw new Error(`dist/manifest.json is ${manifestBytes} bytes (expected < ${maxManifestBytes} bytes)`);
  }
  if ("benchmark" in manifest) {
    throw new Error("dist/manifest.json must omit the bloated benchmark block (write to dist/bench-last.json)");
  }
  const imagePaths = {
    debian: debPath,
    livemdRuntime: rtPath,
    phxPoc: phxPath,
    cdpHeadless: cdpPath,
    ...(manifest.images?.postgres ? { postgres: pgPath } : {}),
  };
  for (const [key, filePath] of Object.entries(imagePaths)) {
    const img = manifest.images?.[key];
    if (!img) throw new Error(`dist/manifest.json missing images.${key}`);
    const actualBytes = fs.statSync(filePath).size;
    if (img.bytes !== actualBytes || img.bytes % 512 !== 0) {
      throw new Error(`dist/manifest.json images.${key}.bytes=${img.bytes} != disk ${actualBytes}`);
    }
    if (!/^[0-9a-f]{64}$/i.test(String(img.sha256 || ""))) {
      throw new Error(`dist/manifest.json images.${key}.sha256 invalid: ${img.sha256}`);
    }
  }
  const debIdent = manifest.images?.debian?.identity || "";
  if (!debIdent.startsWith("distro erofs ") || !debIdent.includes(`size=${manifest.images.debian.bytes}`)) {
    throw new Error(`dist/manifest.json images.debian.identity missing or invalid: ${debIdent}`);
  }
  const kernelCheck = {};
  for (const variant of ["smp", "up"]) {
    const kPath = path.join(DIST_DIR, `unkernel-${variant}.wasm`);
    if (fs.existsSync(kPath)) {
      const entry = manifest.kernels?.[variant];
      if (!entry) {
        throw new Error(`dist/manifest.json missing kernels.${variant} although ${kPath} exists`);
      }
      const actualBytes = fs.statSync(kPath).size;
      const actualSha = sha256File(kPath);
      if (entry.url !== `/dist/unkernel-${variant}.wasm` || entry.bytes !== actualBytes || entry.sha256 !== actualSha) {
        throw new Error(`dist/manifest.json kernels.${variant} mismatch vs disk: ${JSON.stringify(entry)}`);
      }
      kernelCheck[variant] = { bytes: actualBytes, sha256: actualSha.slice(0, 12) + "..." };
    }
  }
  console.log(
    `[manifest] Lean + N3 metadata check PASS: ${manifestBytes} bytes (< ${maxManifestBytes}), debian.identity="${debIdent}", kernels=${JSON.stringify(kernelCheck)}`
  );
  return {
    manifestBytes,
    debianIdentity: debIdent,
    kernels: kernelCheck,
    hasBenchLast: Boolean(benchLast),
  };
}

const standaloneWasmModules = new Map();
async function getStandaloneKernelModule(cpus) {
  const variant = cpus > 1 ? "smp" : "up";
  if (standaloneWasmModules.has(variant)) return standaloneWasmModules.get(variant);
  const wasmPath = path.join(DIST_DIR, `unkernel-${variant}.wasm`);
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`Missing standalone kernel Wasm: ${wasmPath}`);
  }
  const mod = await WebAssembly.compile(fs.readFileSync(wasmPath));
  standaloneWasmModules.set(variant, mod);
  return mod;
}

async function startInstrumentedHttpServer() {
  const fileRoutes = new Map([
    ["/distros/debian.erofs", debPath],
    ["/distros/livemd-runtime.erofs", rtPath],
    ["/dist/phx-poc.erofs", phxPath],
    ["/dist/cdp-headless.erofs", cdpPath],
    ...(fs.existsSync(pgPath) ? [["/dist/postgres.erofs", pgPath]] : []),
  ]);
  const stats = new Map();
  const bump = (key, bytes, extra = {}) => {
    let entry = stats.get(key);
    if (!entry) {
      entry = { requests: 0, bytes: 0, encodings: [] };
      stats.set(key, entry);
    }
    entry.requests++;
    entry.bytes += bytes;
    if (extra.encoding) entry.encodings.push(extra.encoding);
  };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = url.pathname;

    // Virtual snapshot route matching dev_server.mjs (/dist/<name>.kwsnap -> .zst / .br Content-Encoding)
    if (pathname.startsWith("/dist/") && pathname.endsWith(".kwsnap")) {
      const basePath = path.join(DIST_DIR, path.basename(pathname));
      const zstPath = `${basePath}.zst`;
      const brPath = `${basePath}.br`;
      const acceptEnc = String(req.headers["accept-encoding"] || "").toLowerCase();
      let chosen = null;
      let enc = null;
      if (acceptEnc.includes("zstd") && fs.existsSync(zstPath)) {
        chosen = zstPath;
        enc = "zstd";
      } else if (acceptEnc.includes("br") && fs.existsSync(brPath)) {
        chosen = brPath;
        enc = "br";
      } else if (fs.existsSync(zstPath)) {
        chosen = zstPath;
      }
      if (!chosen) {
        res.writeHead(404);
        res.end("Not Found");
        return;
      }
      const st = fs.statSync(chosen);
      bump(pathname, req.method === "HEAD" ? 0 : st.size, { encoding: enc || "raw" });
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": st.size,
        ...(enc ? { "Content-Encoding": enc } : {}),
        "ETag": `W/"${st.size.toString(16)}-${Math.trunc(st.mtimeMs).toString(16)}-${enc || "raw"}"`,
      });
      if (req.method === "HEAD") {
        res.end();
        return;
      }
      fs.createReadStream(chosen).pipe(res);
      return;
    }

    const filePath = fileRoutes.get(pathname);
    if (!filePath || !fs.existsSync(filePath)) {
      res.writeHead(404);
      res.end("Not Found");
      return;
    }
    const st = fs.statSync(filePath);
    const etag = `W/"${st.size.toString(16)}-${Math.trunc(st.mtimeMs).toString(16)}"`;
    const range = req.headers.range;
    if (range) {
      const m = /^bytes=(\d*)-(\d*)$/.exec(range);
      if (!m || (!m[1] && !m[2])) {
        res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
        res.end();
        return;
      }
      let start = m[1] ? Number(m[1]) : Math.max(0, st.size - Number(m[2]));
      let end = m[2] && m[1] ? Number(m[2]) : st.size - 1;
      end = Math.min(end, st.size - 1);
      if (start > end || start >= st.size) {
        res.writeHead(416, { "Content-Range": `bytes */${st.size}` });
        res.end();
        return;
      }
      const len = end - start + 1;
      bump(pathname, req.method === "HEAD" ? 0 : len);
      res.writeHead(206, {
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
        "Content-Range": `bytes ${start}-${end}/${st.size}`,
        "Content-Length": len,
        "ETag": etag,
      });
      if (req.method === "HEAD") {
        res.end();
        return;
      }
      fs.createReadStream(filePath, { start, end }).pipe(res);
      return;
    }

    bump(pathname, req.method === "HEAD" ? 0 : st.size);
    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Accept-Ranges": "bytes",
      "Content-Length": st.size,
      "ETag": etag,
    });
    if (req.method === "HEAD") {
      res.end();
      return;
    }
    fs.createReadStream(filePath).pipe(res);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;
  const getStat = (p) => stats.get(p) || { requests: 0, bytes: 0, encodings: [] };
  const snapshotStats = () => ({
    debian: { ...getStat("/distros/debian.erofs") },
    livemdRuntime: { ...getStat("/distros/livemd-runtime.erofs") },
    phxPoc: { ...getStat("/dist/phx-poc.erofs") },
    cdpHeadless: { ...getStat("/dist/cdp-headless.erofs") },
    postgres: { ...getStat("/dist/postgres.erofs") },
    snap4c1g: { ...getStat("/dist/phx-preboot-4c-1g.kwsnap") },
  });
  const resetStats = () => stats.clear();
  return { server, baseUrl, snapshotStats, resetStats, getStat };
}

async function verifyN3LazyOpenZeroProbes(httpSrv) {
  httpSrv.resetStats();
  const imgs = manifest.images;
  const t0 = performance.now();
  const distroDisk = await openDistroDisk(`${httpSrv.baseUrl}${imgs.debian.url}`, {
    size: imgs.debian.bytes,
    sha256: imgs.debian.sha256,
    identity: imgs.debian.identity,
    lazyOpen: true,
  });
  const rtBase = await HttpBase.open(`${httpSrv.baseUrl}${imgs.livemdRuntime.url}`, {
    size: imgs.livemdRuntime.bytes,
    sha256: imgs.livemdRuntime.sha256,
    lazyOpen: true,
    strict: true,
  });
  const rtDisk = new BaseDisk(rtBase, { sha256: imgs.livemdRuntime.sha256 });
  const phxBase = await HttpBase.open(`${httpSrv.baseUrl}${imgs.phxPoc.url}`, {
    size: imgs.phxPoc.bytes,
    sha256: imgs.phxPoc.sha256,
    lazyOpen: true,
    strict: true,
  });
  const phxDisk = new BaseDisk(phxBase, { sha256: imgs.phxPoc.sha256 });
  const cdpBase = await HttpBase.open(`${httpSrv.baseUrl}${imgs.cdpHeadless.url}`, {
    size: imgs.cdpHeadless.bytes,
    sha256: imgs.cdpHeadless.sha256,
    lazyOpen: true,
    strict: true,
  });
  const cdpDisk = new BaseDisk(cdpBase, { sha256: imgs.cdpHeadless.sha256 });
  const openDisksMs = Math.round(performance.now() - t0);

  const serverCounts = httpSrv.snapshotStats();
  const totalServerReqs =
    serverCounts.debian.requests +
    serverCounts.livemdRuntime.requests +
    serverCounts.phxPoc.requests +
    serverCounts.cdpHeadless.requests;
  const totalServerBytes =
    serverCounts.debian.bytes +
    serverCounts.livemdRuntime.bytes +
    serverCounts.phxPoc.bytes +
    serverCounts.cdpHeadless.bytes;

  const clientReqs =
    (distroDisk.stats?.requests ?? 0) +
    rtBase.stats.requests +
    phxBase.stats.requests +
    cdpBase.stats.requests;

  if (totalServerReqs !== 0 || totalServerBytes !== 0 || clientReqs !== 0) {
    throw new Error(
      `N3 lazyOpen violated 0-request openDisks()! server=${JSON.stringify(serverCounts)}, clientReqs=${clientReqs}`
    );
  }
  const debState = distroDisk.snapshotState();
  if (debState.identity !== imgs.debian.identity || debState.stamp !== `sha256=${imgs.debian.sha256}`) {
    throw new Error(`N3 DistroDisk lazyOpen snapshotState mismatch: ${JSON.stringify(debState)}`);
  }
  const rtState = rtDisk.snapshotState();
  const phxState = phxDisk.snapshotState();
  const cdpState = cdpDisk.snapshotState();
  if (
    rtState.stamp !== `sha256=${imgs.livemdRuntime.sha256}` ||
    phxState.stamp !== `sha256=${imgs.phxPoc.sha256}` ||
    cdpState.stamp !== `sha256=${imgs.cdpHeadless.sha256}`
  ) {
    throw new Error(`N3 BaseDisk lazyOpen snapshotState stamp mismatch!`);
  }
  console.log(
    `[N3 lazyOpen] openDisks() on all 4 EROFS HTTP URLs PASS in ${openDisksMs} ms: 0 HTTP requests, 0 bytes fetched!`
  );
  return {
    openDisksMs,
    serverRequests: totalServerReqs,
    serverBytes: totalServerBytes,
    clientRequests: clientReqs,
    perDisk: {
      debian: serverCounts.debian,
      livemdRuntime: serverCounts.livemdRuntime,
      phxPoc: serverCounts.phxPoc,
      cdpHeadless: serverCounts.cdpHeadless,
    },
  };
}

function parseJsonFromMcp(raw) {
  const trimmed = String(raw || "").trim();
  try {
    const first = JSON.parse(trimmed);
    return typeof first === "string" ? JSON.parse(first) : first;
  } catch {
    const m = /\{[\s\S]*\}/.exec(trimmed);
    if (m) {
      try {
        return JSON.parse(m[0]);
      } catch {
        return JSON.parse(m[0].replace(/\\"/g, '"'));
      }
    }
    throw new Error(`Failed to parse JSON from Tidewave output: ${trimmed}`);
  }
}

function createSparseFile(filePath, bytes) {
  const fd = fs.openSync(filePath, "w");
  try {
    fs.ftruncateSync(fd, bytes);
  } finally {
    fs.closeSync(fd);
  }
}

function parseMemInfo(text) {
  const out = {};
  for (const line of String(text || "").split("\n")) {
    const m = /^(\w+):\s+(\d+)\s+kB/.exec(line);
    if (m) out[m[1]] = Number(m[2]);
  }
  return out;
}

async function readMemInfo(vm) {
  const r = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  return parseMemInfo(r.stdout || "");
}

async function waitForHttp(vm, url, timeoutMs = 15000) {
  const t0 = performance.now();
  while (performance.now() - t0 < timeoutMs) {
    try {
      const r = await vm.fetch(url);
      if (r.status >= 200 && r.status < 500) {
        return { ms: Math.round(performance.now() - t0), status: r.status, text: await r.text() };
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Timeout waiting for ${url}`);
}

async function tidewaveRpc(vm, id, method, params, sessionId = null) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (sessionId) headers["mcp-session-id"] = sessionId;
  const resp = await vm.fetch("http://127.0.0.1:4000/tidewave/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await resp.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return {
    status: resp.status,
    sessionId: resp.headers?.get?.("mcp-session-id") || sessionId,
    text,
    json,
  };
}

function extractMcpText(res) {
  const parts = res?.json?.result?.content;
  if (Array.isArray(parts)) return parts.map((p) => p?.text || "").join("\n");
  return res?.text || "";
}

async function checkLiveDebuggerImmediate(vm) {
  const t0 = performance.now();
  const init = await tidewaveRpc(vm, 1, "initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "verify-full-stack", version: "0.2" },
  });
  if (init.status !== 200) throw new Error(`Tidewave init HTTP ${init.status}`);

  // Single immediate call with 3000ms timeout (identical to LiveDebugger TracerStatus!)
  const ev = await tidewaveRpc(
    vm,
    2,
    "tools/call",
    {
      name: "project_eval",
      arguments: {
        code: `
          state = GenServer.call(LiveDebugger.Services.CallbackTracer.GenServers.TracingManager, :get_state, 3_000)
          dbg_pid = is_map(state) and Map.get(state, :dbg_pid)
          alive = is_pid(dbg_pid) and Process.alive?(dbg_pid)
          %{
            tracer_alive: alive,
            dbg_pid: inspect(dbg_pid),
            api_module: inspect(Application.get_env(:live_debugger, :api_module)),
            loaded_modules_count: length(:code.all_loaded()),
            update_checks: Application.get_env(:live_debugger, :update_checks?),
            elixir_editor_env: System.get_env("ELIXIR_EDITOR"),
            detected_editor: LiveDebugger.App.Debugger.Utils.Editor.detect_editor()
          }
          |> Jason.encode!()
        `,
      },
    },
    init.sessionId
  );
  const ms = Math.round(performance.now() - t0);
  const raw = extractMcpText(ev).trim();
  let parsed = null;
  try {
    const first = JSON.parse(raw);
    parsed = typeof first === "string" ? JSON.parse(first) : first;
  } catch {
    const m = /\{[\s\S]*\}/.exec(raw);
    if (m) {
      try {
        parsed = JSON.parse(m[0]);
      } catch {
        parsed = JSON.parse(m[0].replace(/\\"/g, '"'));
      }
    }
  }
  if (!parsed || typeof parsed !== "object") {
    throw new Error(`Failed to parse LiveDebugger state JSON from Tidewave: ${raw}`);
  }
  return { ms, sessionId: init.sessionId, ...parsed };
}

async function readRelayStats(vm) {
  const res = await vm.exec(
    "sh",
    [
      "-c",
      `
      PID=$(pgrep -x llm-vsock-relay | head -n 1)
      if [ -z "$PID" ]; then echo "MISSING"; exit 0; fi
      VM_RSS=$(awk '/^VmRSS:/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)
      RSS_ANON=$(awk '/^RssAnon:/{print $2}' /proc/$PID/status 2>/dev/null || echo 0)
      PSS=$(awk '/^Pss:/{print $2}' /proc/$PID/smaps_rollup 2>/dev/null || echo 0)
      PRIV_DIRTY=$(awk '/^Private_Dirty:/{print $2}' /proc/$PID/smaps_rollup 2>/dev/null || echo 0)
      FD_COUNT=$(ls /proc/$PID/fd 2>/dev/null | wc -l)
      PY_COUNT=$(ps -eo comm= 2>/dev/null | grep -c '^python' || true)
      echo "$PID $VM_RSS $RSS_ANON $PSS $PRIV_DIRTY $FD_COUNT $PY_COUNT"
      `,
    ],
    { user: "root" }
  );
  const out = (res.stdout || "").trim();
  if (!out || out === "MISSING") throw new Error("llm-vsock-relay process not running!");
  const [pid, vmRssKiB, rssAnonKiB, pssKiB, privateDirtyKiB, fdCount, pythonCount] = out.split(/\s+/).map(Number);
  return { pid, vmRssKiB, rssAnonKiB, pssKiB, privateDirtyKiB, fdCount, pythonCount };
}

async function verifyVsockRelay(vm, { thorough = false, tidewaveSessionId = null } = {}) {
  const statsBefore = await readRelayStats(vm);
  if (statsBefore.pythonCount !== 0) {
    throw new Error(`Expected 0 python3 processes, found ${statsBefore.pythonCount}`);
  }

  let reqCount = 0;
  const abortEvents = {
    activeArmedAt: null,
    activeClosedAt: null,
    activeClosedResolve: null,
    activeClosedPromise: null,
    halfCloseEofAt: null,
    halfCloseClosedAt: null,
    halfCloseClosedResolve: null,
    halfCloseClosedPromise: null,
    midstreamResetSentAt: null,
  };
  abortEvents.activeClosedPromise = new Promise((r) => {
    abortEvents.activeClosedResolve = r;
  });
  abortEvents.halfCloseClosedPromise = new Promise((r) => {
    abortEvents.halfCloseClosedResolve = r;
  });

  const listener = vm.vsock.listen(4099, (conn) => {
    (async () => {
      const reader = conn.readable.getReader();
      const writer = conn.writable.getWriter();
      const chunks = [];
      let totalLen = 0;
      let didReset = false;
      const concatAll = () => Buffer.concat(chunks, totalLen);

      try {
        // Read initial chunk(s) to distinguish raw HALFCLOSE: vs HTTP request
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value && value.byteLength > 0) {
            chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
            totalLen += value.byteLength;
          }
          const buf = concatAll();
          if (buf.subarray(0, 10).toString("ascii") === "HALFCLOSE:") {
            // Keep reading until peer sends FIN (shutdown SHUT_WR)
            continue;
          }
          const hdrEnd = buf.indexOf("\r\n\r\n");
          if (hdrEnd !== -1) {
            const hdrText = buf.subarray(0, hdrEnd).toString("latin1");
            const firstLine = hdrText.split("\r\n")[0] || "";

            // Hold open until guest sends SHUT_WR (EOF) for half-close tests
            if (firstLine.startsWith("GET /http10-halfclose ") || firstLine.startsWith("GET /slow-abort-hc ")) {
              continue;
            }

            const clMatch = /^Content-Length:\s*(\d+)/im.exec(hdrText);
            const contentLen = clMatch ? Number(clMatch[1]) : 0;
            if (buf.length >= hdrEnd + 4 + contentLen) {
              reqCount++;
              const hostHdr = (hdrText.match(/^Host:\s*(.+)$/im) || [])[1]?.trim() || "";
              const reqBody = buf.subarray(hdrEnd + 4, hdrEnd + 4 + contentLen);

              if (firstLine.startsWith("GET /slow-abort ")) {
                await writer.write(Buffer.from("ARMED\n", "ascii"));
                abortEvents.activeArmedAt = performance.now();
                await Promise.race([
                  conn.closed.then(() => {
                    abortEvents.activeClosedAt = performance.now();
                    abortEvents.activeClosedResolve(abortEvents.activeClosedAt);
                  }),
                  new Promise((r) => setTimeout(r, 5000)),
                ]);
                return;
              } else if (firstLine.startsWith("GET /midstream-reset ")) {
                const partial =
                  "HTTP/1.1 200 OK\r\n" +
                  "Transfer-Encoding: chunked\r\n" +
                  "Connection: close\r\n\r\n" +
                  "5\r\nhello\r\n";
                await writer.write(Buffer.from(partial, "latin1"));
                await new Promise((r) => setTimeout(r, 120));
                abortEvents.midstreamResetSentAt = performance.now();
                didReset = true;
                conn.reset();
                return;
              } else if (firstLine.startsWith("POST /echo ")) {
                const reqSha = sha256Buf(reqBody);
                const respHdr =
                  `HTTP/1.1 200 OK\r\n` +
                  `Content-Type: application/octet-stream\r\n` +
                  `Content-Length: ${reqBody.length}\r\n` +
                  `X-Echo-Sha256: ${reqSha}\r\n` +
                  `Connection: close\r\n\r\n`;
                await writer.write(Buffer.from(respHdr, "latin1"));
                // Write response in 16 KiB chunks to exercise bidirectional backpressure
                for (let off = 0; off < reqBody.length; off += 16384) {
                  await writer.write(reqBody.subarray(off, Math.min(off + 16384, reqBody.length)));
                }
                await writer.close();
              } else {
                const body = JSON.stringify({
                  ok: true,
                  bridge: "host-vsock-4099",
                  reqCount,
                  requestLine: firstLine,
                  host: hostHdr,
                });
                const resp =
                  `HTTP/1.1 200 OK\r\n` +
                  `Content-Type: application/json\r\n` +
                  `Content-Length: ${Buffer.byteLength(body)}\r\n` +
                  `Connection: close\r\n\r\n` +
                  body;
                await writer.write(resp);
                await writer.close();
              }
              return;
            }
          }
        }

        // EOF received from client! Handle raw HALFCLOSE:, HTTP/1.0 half-close, and half-closed abort
        const full = concatAll();
        if (full.subarray(0, 10).toString("ascii") === "HALFCLOSE:") {
          reqCount++;
          const digest = sha256Buf(full);
          await writer.write(`HALFCLOSE_OK:${full.length}:${digest}\n`);
          await writer.close();
        } else {
          const headStr = full.toString("latin1");
          if (headStr.startsWith("GET /http10-halfclose ")) {
            reqCount++;
            const body = JSON.stringify({ ok: true, http10_halfclose_ok: true });
            const resp =
              `HTTP/1.0 200 OK\r\n` +
              `Content-Type: application/json\r\n` +
              `Content-Length: ${Buffer.byteLength(body)}\r\n` +
              `Connection: close\r\n\r\n` +
              body;
            await writer.write(resp);
            await writer.close();
          } else if (headStr.startsWith("GET /slow-abort-hc ")) {
            reqCount++;
            abortEvents.halfCloseEofAt = performance.now();
            await Promise.race([
              conn.closed.then(() => {
                abortEvents.halfCloseClosedAt = performance.now();
                abortEvents.halfCloseClosedResolve(abortEvents.halfCloseClosedAt);
              }),
              new Promise((r) => setTimeout(r, 5000)),
            ]);
          }
        }
      } catch {} finally {
        try { reader.releaseLock(); } catch {}
        try { writer.releaseLock(); } catch {}
        if (!didReset) {
          try { conn.close(); } catch {}
        }
      }
    })();
  });

  try {
    const t0 = performance.now();
    const r1 = await vm.exec("curl", ["-sS", "--max-time", "5", "http://127.0.0.1:4099/ping"], { user: "root" });
    const ms1 = Math.round(performance.now() - t0);
    if ((r1.exitCode ?? r1.code) !== 0) {
      throw new Error(`curl 127.0.0.1:4099/ping failed: ${r1.stderr || r1.stdout}`);
    }
    const j1 = JSON.parse(r1.stdout);

    const t1 = performance.now();
    const r2 = await vm.exec("curl", ["-sS", "--max-time", "5", "http://llm.phx.local:4099/ping"], { user: "root" });
    const ms2 = Math.round(performance.now() - t1);
    if ((r2.exitCode ?? r2.code) !== 0) {
      throw new Error(`curl llm.phx.local:4099/ping failed: ${r2.stderr || r2.stdout}`);
    }
    const j2 = JSON.parse(r2.stdout);

    if (!j1.ok || !j2.ok || j1.bridge !== "host-vsock-4099" || j2.reqCount !== 2) {
      throw new Error(`Unexpected vsock relay responses: ${r1.stdout} / ${r2.stdout}`);
    }

    let concurrentOk = null;
    let largeBodyOk = null;
    let largeBodyBytes = null;
    let halfCloseOk = null;
    let http10HalfCloseOk = null;
    let activeAbortCloseMs = null;
    let halfCloseAbortTotalMs = null;
    let halfCloseAbortAfterRstMs = null;
    let midstreamReset = null;

    if (thorough) {
      // 1. 8 concurrent parallel requests
      const concRes = await vm.exec(
        "sh",
        [
          "-c",
          `
          set -e
          rm -rf /tmp/vsock_conc && mkdir -p /tmp/vsock_conc
          for i in 1 2 3 4 5 6 7 8; do
            curl -sS --max-time 8 "http://127.0.0.1:4099/concurrent/$i" > "/tmp/vsock_conc/$i.json" &
          done
          wait
          for i in 1 2 3 4 5 6 7 8; do
            grep -q "/concurrent/$i" "/tmp/vsock_conc/$i.json"
          done
          rm -rf /tmp/vsock_conc
          echo "CONCURRENT_8_OK"
          `,
        ],
        { user: "root", timeout: 20000 }
      );
      if ((concRes.exitCode ?? concRes.code) !== 0 || !(concRes.stdout || "").includes("CONCURRENT_8_OK")) {
        throw new Error(`Concurrent vsock relay test failed: ${concRes.stderr || concRes.stdout}`);
      }
      concurrentOk = true;

      // 2. Large 128 KiB request + 128 KiB response body (8x BUF_SIZE=16384!)
      const largeRes = await vm.exec(
        "sh",
        [
          "-c",
          `
          set -e
          dd if=/dev/urandom of=/tmp/vsock_in.bin bs=1024 count=128 2>/dev/null
          IN_SHA=$(sha256sum /tmp/vsock_in.bin | awk '{print $1}')
          curl -sS --max-time 15 -X POST --data-binary @/tmp/vsock_in.bin \
            -H "Expect:" -o /tmp/vsock_out.bin -D /tmp/vsock_hdr.txt \
            http://llm.phx.local:4099/echo
          OUT_SHA=$(sha256sum /tmp/vsock_out.bin | awk '{print $1}')
          OUT_SZ=$(wc -c < /tmp/vsock_out.bin)
          HDR_SHA=$(awk -F': ' 'tolower($1)=="x-echo-sha256"{print $2}' /tmp/vsock_hdr.txt | tr -d '\\r\\n')
          rm -f /tmp/vsock_in.bin /tmp/vsock_out.bin /tmp/vsock_hdr.txt
          if [ "$IN_SHA" != "$OUT_SHA" ] || [ "$IN_SHA" != "$HDR_SHA" ] || [ "$OUT_SZ" -ne 131072 ]; then
            echo "MISMATCH in=$IN_SHA out=$OUT_SHA hdr=$HDR_SHA sz=$OUT_SZ" >&2
            exit 1
          fi
          echo "LARGE_OK:$OUT_SZ:$OUT_SHA"
          `,
        ],
        { user: "root", timeout: 30000 }
      );
      if ((largeRes.exitCode ?? largeRes.code) !== 0 || !(largeRes.stdout || "").includes("LARGE_OK:131072:")) {
        throw new Error(`Large body vsock relay test failed: ${largeRes.stderr || largeRes.stdout}`);
      }
      largeBodyOk = true;
      largeBodyBytes = 131072;

      // 3. Explicit TCP half-close (client sends 32 KiB + shutdown(SHUT_WR), awaits response until EOF)
      const hcEval = await tidewaveRpc(
        vm,
        40,
        "tools/call",
        {
          name: "project_eval",
          arguments: {
            code: `
              payload = "HALFCLOSE:" <> :binary.copy("Z", 32768)
              expected = "HALFCLOSE_OK:#{byte_size(payload)}:#{:crypto.hash(:sha256, payload) |> Base.encode16(case: :lower)}\\n"
              {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", 4099, [:binary, active: false, packet: :raw], 5000)
              :ok = :gen_tcp.send(sock, payload)
              :ok = :gen_tcp.shutdown(sock, :write)
              read_all = fn read_all, acc ->
                case :gen_tcp.recv(sock, 0, 5000) do
                  {:ok, chunk} -> read_all.(read_all, [chunk | acc])
                  {:error, :closed} -> acc |> Enum.reverse() |> IO.iodata_to_binary()
                end
              end
              got = read_all.(read_all, [])
              :gen_tcp.close(sock)
              if got == expected, do: "HALFCLOSE_PASS", else: "HALFCLOSE_FAIL got=#{inspect(got)} expected=#{inspect(expected)}"
            `,
          },
        },
        tidewaveSessionId
      );
      const hcText = extractMcpText(hcEval);
      if (!hcText.includes("HALFCLOSE_PASS")) {
        throw new Error(`Half-close vsock relay test failed: ${hcText}`);
      }
      halfCloseOk = true;

      // 4. Clean HTTP/1.0 SHUT_WR half-close still completes response normally
      const h10Eval = await tidewaveRpc(
        vm,
        41,
        "tools/call",
        {
          name: "project_eval",
          arguments: {
            code: `
              {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", 4099, [:binary, active: false, packet: :raw], 5000)
              :ok = :gen_tcp.send(sock, "GET /http10-halfclose HTTP/1.0\\r\\nHost: llm.phx.local\\r\\n\\r\\n")
              :ok = :gen_tcp.shutdown(sock, :write)
              read_all = fn read_all, acc ->
                case :gen_tcp.recv(sock, 0, 5000) do
                  {:ok, chunk} -> read_all.(read_all, [chunk | acc])
                  {:error, :closed} -> acc |> Enum.reverse() |> IO.iodata_to_binary()
                end
              end
              got = read_all.(read_all, [])
              :gen_tcp.close(sock)
              if String.contains?(got, "HTTP/1.0 200 OK") and String.contains?(got, "\\"http10_halfclose_ok\\":true"),
                do: "HTTP10_HC_PASS",
                else: "HTTP10_HC_FAIL got=#{inspect(got)}"
            `,
          },
        },
        tidewaveSessionId
      );
      const h10Text = extractMcpText(h10Eval);
      if (!h10Text.includes("HTTP10_HC_PASS")) {
        throw new Error(`HTTP/1.0 SHUT_WR half-close test failed: ${h10Text}`);
      }
      http10HalfCloseOk = true;

      // 5. Guest TCP abort/RST (SO_LINGER {1,0}) on active connection immediately closes host vsock conn.closed (<500ms)
      const abortActiveEval = await tidewaveRpc(
        vm,
        42,
        "tools/call",
        {
          name: "project_eval",
          arguments: {
            code: `
              {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", 4099, [:binary, active: false, packet: :raw], 5000)
              :ok = :gen_tcp.send(sock, "GET /slow-abort HTTP/1.1\\r\\nHost: llm.phx.local\\r\\n\\r\\n")
              {:ok, "ARMED\\n"} = :gen_tcp.recv(sock, 6, 5000)
              :ok = :inet.setopts(sock, [{:linger, {true, 0}}])
              :ok = :gen_tcp.close(sock)
              "ACTIVE_ABORT_SENT"
            `,
          },
        },
        tidewaveSessionId
      );
      if (!extractMcpText(abortActiveEval).includes("ACTIVE_ABORT_SENT")) {
        throw new Error(`Active TCP RST test setup failed: ${extractMcpText(abortActiveEval)}`);
      }
      const activeClosedAt = await Promise.race([
        abortEvents.activeClosedPromise,
        new Promise((r) => setTimeout(() => r(null), 2000)),
      ]);
      if (activeClosedAt === null || abortEvents.activeArmedAt === null) {
        throw new Error("Host vsock conn.closed did not resolve after guest active TCP RST (SO_LINGER {1,0})!");
      }
      activeAbortCloseMs = Math.max(0, Math.round(activeClosedAt - abortEvents.activeArmedAt));
      if (activeAbortCloseMs >= 500) {
        throw new Error(`Host vsock conn.closed took ${activeAbortCloseMs}ms after active TCP RST (expected < 500ms)`);
      }

      // 6. Guest TCP abort/RST (SO_LINGER {1,0}) AFTER SHUT_WR (tcp_eof && v2t.len==0 -> events==0 in pfds!)
      const abortHcEval = await tidewaveRpc(
        vm,
        43,
        "tools/call",
        {
          name: "project_eval",
          arguments: {
            code: `
              {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", 4099, [:binary, active: false, packet: :raw], 5000)
              :ok = :gen_tcp.send(sock, "GET /slow-abort-hc HTTP/1.0\\r\\nHost: llm.phx.local\\r\\n\\r\\n")
              :ok = :gen_tcp.shutdown(sock, :write)
              Process.sleep(150)
              :ok = :inet.setopts(sock, [{:linger, {true, 0}}])
              :ok = :gen_tcp.close(sock)
              "HC_ABORT_SENT"
            `,
          },
        },
        tidewaveSessionId
      );
      if (!extractMcpText(abortHcEval).includes("HC_ABORT_SENT")) {
        throw new Error(`Half-closed TCP RST test setup failed: ${extractMcpText(abortHcEval)}`);
      }
      const hcClosedAt = await Promise.race([
        abortEvents.halfCloseClosedPromise,
        new Promise((r) => setTimeout(() => r(null), 2000)),
      ]);
      if (hcClosedAt === null || abortEvents.halfCloseEofAt === null) {
        throw new Error("Host vsock conn.closed did not resolve after half-closed guest TCP RST!");
      }
      halfCloseAbortTotalMs = Math.max(0, Math.round(hcClosedAt - abortEvents.halfCloseEofAt));
      halfCloseAbortAfterRstMs = Math.max(0, halfCloseAbortTotalMs - 150);
      if (halfCloseAbortTotalMs < 80) {
        throw new Error(`Host vsock closed prematurely on clean SHUT_WR (${halfCloseAbortTotalMs}ms before RST)`);
      }
      if (halfCloseAbortAfterRstMs >= 500) {
        throw new Error(
          `Host vsock conn.closed took ${halfCloseAbortAfterRstMs}ms after half-closed TCP RST (expected < 500ms)`
        );
      }

      // 7. Host conn.reset() mid-stream propagates cleanly to guest TCP client without hanging or leaking FDs
      const resetEval = await tidewaveRpc(
        vm,
        44,
        "tools/call",
        {
          name: "project_eval",
          arguments: {
            code: `
              t0 = System.monotonic_time(:millisecond)
              {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", 4099, [:binary, active: false, packet: :raw], 5000)
              :ok = :gen_tcp.send(sock, "GET /midstream-reset HTTP/1.1\\r\\nHost: llm.phx.local\\r\\n\\r\\n")
              read_loop = fn read_loop, acc ->
                case :gen_tcp.recv(sock, 0, 5000) do
                  {:ok, chunk} -> read_loop.(read_loop, [chunk | acc])
                  {:error, reason} -> {acc |> Enum.reverse() |> IO.iodata_to_binary(), reason}
                end
              end
              {body, reason} = read_loop.(read_loop, [])
              elapsed_ms = System.monotonic_time(:millisecond) - t0
              :gen_tcp.close(sock)
              Jason.encode!(%{
                reason: Atom.to_string(reason),
                elapsed_ms: elapsed_ms,
                got_partial: String.contains?(body, "5\\r\\nhello\\r\\n"),
                got_zero_chunk: String.contains?(body, "0\\r\\n\\r\\n"),
                bytes: byte_size(body)
              })
            `,
          },
        },
        tidewaveSessionId
      );
      midstreamReset = parseJsonFromMcp(extractMcpText(resetEval));
      if (
        !midstreamReset.got_partial ||
        midstreamReset.got_zero_chunk ||
        (midstreamReset.reason !== "econnreset" && midstreamReset.reason !== "closed") ||
        midstreamReset.elapsed_ms >= 2000
      ) {
        throw new Error(`Host mid-stream conn.reset() verification failed: ${JSON.stringify(midstreamReset)}`);
      }
    }

    await new Promise((r) => setTimeout(r, 200));
    const statsAfter = await readRelayStats(vm);
    if (statsAfter.fdCount !== statsBefore.fdCount) {
      throw new Error(`Relay fd leak detected: before=${statsBefore.fdCount}, after=${statsAfter.fdCount}`);
    }

    return {
      ok: true,
      ipPingMs: ms1,
      hostPingMs: ms2,
      reqCount,
      concurrentOk,
      largeBodyOk,
      largeBodyBytes,
      halfCloseOk,
      http10HalfCloseOk,
      activeAbortCloseMs,
      halfCloseAbortTotalMs,
      halfCloseAbortAfterRstMs,
      midstreamReset,
      statsBefore,
      statsAfter,
      ipResponse: j1,
      hostResponse: j2,
    };
  } finally {
    listener.close();
  }
}

async function restorePreset(
  presetKey,
  tmpDir,
  { mode = "bytes", httpSrv = null, verifyDecodeCompat = false } = {}
) {
  const preset = manifest.presets[presetKey];
  if (!preset) throw new Error(`Preset ${presetKey} missing in manifest.json`);
  const zstPath = path.join(POC_DIR, preset.url.replace(/^\/+/, ""));
  if (!fs.existsSync(zstPath)) throw new Error(`Missing snapshot: ${zstPath}`);
  const zstBytes = fs.statSync(zstPath).size;

  const brRelUrl = preset.brUrl || preset.url.replace(/\.zst$/, ".br");
  const brPath = path.join(POC_DIR, brRelUrl.replace(/^\/+/, ""));
  if (!fs.existsSync(brPath)) throw new Error(`Missing brotli snapshot: ${brPath}`);
  const brBytes = fs.statSync(brPath).size;

  const tDec0 = performance.now();
  const rawBuf = execFileSync("zstd", ["-dc", zstPath], { maxBuffer: 2 * GiB });
  const zstdDecompressMs = Math.round(performance.now() - tDec0);
  const rawBytes = rawBuf.byteLength;
  const rawSha = sha256Buf(rawBuf);
  const expectedRawSha = preset.rawSha256 || benchLast?.presets?.[presetKey]?.rawSha256 || null;
  if (expectedRawSha && rawSha !== expectedRawSha) {
    throw new Error(`[${presetKey}] zstd raw sha256 mismatch: ${rawSha} != ${expectedRawSha}`);
  }

  // Verify KWSNAP3 header (version 3, 4 KiB pages, compression none)
  const rawView = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
  const hdr = parseSnapshotHeader(rawView);
  if (hdr.version !== 3 || hdr.pageSize !== 4096 || hdr.compression !== "none") {
    throw new Error(
      `[${presetKey}] Expected KWSNAP3 raw header, got version=${hdr.version}, pageSize=${hdr.pageSize}, compression=${hdr.compression}`
    );
  }

  // Verify .kwsnap.br decompresses byte-for-byte identically to .kwsnap.zst!
  const tBrDec0 = performance.now();
  const brRawBuf = zlib.brotliDecompressSync(fs.readFileSync(brPath));
  const brDecompressMs = Math.round(performance.now() - tBrDec0);
  const brRawSha = sha256Buf(brRawBuf);
  if (brRawSha !== rawSha || brRawBuf.byteLength !== rawBytes) {
    throw new Error(`[${presetKey}] brotli raw mismatch vs zstd!`);
  }

  let decodeCompatOk = null;
  if (verifyDecodeCompat) {
    const dec = decodeSnapshot(rawView);
    if (dec.cpus !== preset.cpus || dec.memory.byteLength !== preset.memoryMiB * 1024 * 1024) {
      throw new Error(`[${presetKey}] decodeSnapshot(KWSNAP3) compatibility check failed!`);
    }
    decodeCompatOk = true;
  }

  const slot = path.join(tmpDir, `slot_${presetKey}_${mode}.img`);
  createSparseFile(slot, DATA_GIB * GiB);
  const kernelMod = await getStandaloneKernelModule(preset.cpus);

  let distroSpec;
  let diskSpecs;
  let restoreSpec;

  if (mode === "url-lazy-http") {
    if (!httpSrv) throw new Error("httpSrv required for mode=url-lazy-http");
    httpSrv.resetStats();
    const imgs = manifest.images;
    distroSpec = {
      kind: "http",
      url: `${httpSrv.baseUrl}${imgs.debian.url}`,
      readOnly: true,
      size: imgs.debian.bytes,
      sha256: imgs.debian.sha256,
      identity: imgs.debian.identity,
      lazyOpen: true,
    };
    diskSpecs = [
      {
        kind: "http",
        url: `${httpSrv.baseUrl}${imgs.livemdRuntime.url}`,
        readOnly: true,
        size: imgs.livemdRuntime.bytes,
        sha256: imgs.livemdRuntime.sha256,
        lazyOpen: true,
      },
      {
        kind: "http",
        url: `${httpSrv.baseUrl}${imgs.phxPoc.url}`,
        readOnly: true,
        size: imgs.phxPoc.bytes,
        sha256: imgs.phxPoc.sha256,
        lazyOpen: true,
      },
      { kind: "file", path: slot },
      {
        kind: "http",
        url: `${httpSrv.baseUrl}${imgs.cdpHeadless.url}`,
        readOnly: true,
        size: imgs.cdpHeadless.bytes,
        sha256: imgs.cdpHeadless.sha256,
        lazyOpen: true,
      },
      ...(imgs.postgres
        ? [
            {
              kind: "http",
              url: `${httpSrv.baseUrl}${imgs.postgres.url}`,
              readOnly: true,
              size: imgs.postgres.bytes,
              sha256: imgs.postgres.sha256,
              lazyOpen: true,
            },
          ]
        : []),
    ];
    restoreSpec = {
      kind: "url",
      url: `${httpSrv.baseUrl}/dist/phx-preboot-${presetKey}.kwsnap`,
      sha256: rawSha,
      headers: { "Accept-Encoding": "zstd, br" },
    };
  } else {
    distroSpec = {
      kind: "file",
      path: debPath,
      readOnly: true,
      sha256: manifest.images.debian.sha256,
      identity: manifest.images.debian.identity,
      lazyOpen: true,
    };
    diskSpecs = [
      { kind: "file", path: rtPath, readOnly: true, sha256: manifest.images.livemdRuntime.sha256 },
      { kind: "file", path: phxPath, readOnly: true, sha256: manifest.images.phxPoc.sha256 },
      { kind: "file", path: slot },
      { kind: "file", path: cdpPath, readOnly: true, sha256: manifest.images.cdpHeadless.sha256 },
      ...(manifest.images?.postgres
        ? [{ kind: "file", path: pgPath, readOnly: true, sha256: manifest.images.postgres.sha256 }]
        : []),
    ];
    // Direct Wave 2 streaming restore from raw KWSNAP3 bytes (0 second full-RAM buffer!)
    restoreSpec = rawView;
  }

  const tRes0 = performance.now();
  const vm = await createKernel({
    kernel: kernelMod,
    distro: distroSpec,
    disks: diskSpecs,
    cpus: preset.cpus,
    memoryMiB: preset.memoryMiB,
    shm: preset.shm,
    restore: restoreSpec,
  });
  const vmRestoreMs = Math.round(performance.now() - tRes0);

  const r4000 = await waitForHttp(vm, "http://127.0.0.1:4000/", 15000);
  const r4007 = await waitForHttp(vm, "http://127.0.0.1:4007/", 15000);
  const totalRestoreMs = Math.round(performance.now() - tRes0);

  let httpStatsAfterRestore = null;
  if (mode === "url-lazy-http" && httpSrv) {
    httpStatsAfterRestore = httpSrv.snapshotStats();
    const snapStat = httpSrv.getStat(`/dist/phx-preboot-${presetKey}.kwsnap`);
    if (snapStat.requests !== 1 || !snapStat.encodings.includes("zstd")) {
      throw new Error(
        `[${presetKey}] Expected 1 HTTP zstd streaming restore fetch, got ${JSON.stringify(snapStat)}`
      );
    }
    if (httpStatsAfterRestore.cdpHeadless.requests !== 0 || httpStatsAfterRestore.cdpHeadless.bytes !== 0) {
      throw new Error(
        `[${presetKey}] N3 violation: cdp-headless.erofs fetched ${JSON.stringify(httpStatsAfterRestore.cdpHeadless)} before CDP enable!`
      );
    }
  }

  return {
    vm,
    stats: {
      presetKey,
      restoreMode: mode,
      snapshotFormat: "kwsnap3",
      snapshotPageSize: hdr.pageSize,
      snapshotPages: hdr.units,
      decodeCompatOk,
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      rawBytes,
      rawMiB: +(rawBytes / 1048576).toFixed(2),
      zstBytes,
      zstMiB: +(zstBytes / 1048576).toFixed(2),
      brBytes,
      brMiB: +(brBytes / 1048576).toFixed(2),
      brVerifiedIdentical: true,
      zstdDecompressMs,
      brDecompressMs,
      vmRestoreMs,
      http4000Ms: r4000.ms,
      http4007Ms: r4007.ms,
      totalRestoreMs,
      http4000Status: r4000.status,
      http4007Status: r4007.status,
      updateChecksDisabledHtml: r4007.text.includes("const checkForUpdate = false;"),
      ...(httpStatsAfterRestore ? { httpStatsAfterRestore } : {}),
    },
  };
}

// ---- Expert LSP Live Client (identical framing/protocol to public/expert_lsp.js) ----
function concatBytes(a, b) {
  if (!a.length) return b;
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function findHeaderEnd(buf) {
  for (let i = 0; i <= buf.length - 4; i++) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) return i;
  }
  return -1;
}

function formatHover(contents) {
  if (!contents) return "";
  if (typeof contents === "string") return contents;
  if (Array.isArray(contents)) return contents.map(formatHover).filter(Boolean).join("\n\n");
  if (typeof contents === "object" && typeof contents.value === "string") return contents.value;
  return "";
}

async function assertExpertUnmountedOnRestore(vm, label) {
  const chk = await vm.exec(
    "sh",
    [
      "-c",
      `
      set -e
      if mountpoint -q /workspace/app/.expert; then echo "ERROR: /workspace/app/.expert pre-mounted!" >&2; exit 1; fi
      if mountpoint -q /opt/expert_cache; then echo "ERROR: /opt/expert_cache pre-mounted!" >&2; exit 1; fi
      echo "EXPERT_UNMOUNTED_OK"
      `,
    ],
    { user: "root" }
  );
  if ((chk.exitCode ?? chk.code) !== 0 || !(chk.stdout || "").includes("EXPERT_UNMOUNTED_OK")) {
    throw new Error(`[${label}] Expert overlays must be UNMOUNTED on restore: ${chk.stderr || chk.stdout}`);
  }
}

async function verifyExpertLsp(vm) {
  console.log("\n[4c-1g] --- Verifying Expert LSP (/opt/phx/bin/start-expert-ide) ---");

  // 1. Assert /workspace/app/.expert & /opt/expert_cache are NOT pre-mounted on /tmp on restore!
  await assertExpertUnmountedOnRestore(vm, "4c-1g");

  // 2. Mount simulated OPFS /data (ext4 on adoptable /dev/wdd, fallback tmpfs /data) and mount Expert overlays onto /data!
  const dataMountRes = await vm.exec(
    "sh",
    [
      "-c",
      `
      set -e
      mkdir -p /data
      DATA_FS="tmpfs"
      if command -v mke2fs >/dev/null 2>&1 && [ -b /dev/wdd ]; then
        mke2fs -t ext4 -q -F -m 0 -E nodiscard /dev/wdd 64M
        mount -t ext4 /dev/wdd /data
        DATA_FS="ext4:/dev/wdd"
      else
        mount -t tmpfs -o size=256m tmpfs /data
        DATA_FS="tmpfs:/data"
      fi
      mountpoint -q /data
      mkdir -p /workspace/app/.expert /opt/expert_cache \
        /data/expert_ws/upper /data/expert_ws/work \
        /data/expert_cache/upper /data/expert_cache/work
      mount -t overlay overlay -o "lowerdir=/opt/phx/expert_workspace,upperdir=/data/expert_ws/upper,workdir=/data/expert_ws/work" /workspace/app/.expert
      mount -t overlay overlay -o "lowerdir=/opt/phx/expert_cache,upperdir=/data/expert_cache/upper,workdir=/data/expert_cache/work" /opt/expert_cache
      grep -q " /workspace/app/.expert overlay .*upperdir=/data/expert_ws/upper" /proc/mounts
      grep -q " /opt/expert_cache overlay .*upperdir=/data/expert_cache/upper" /proc/mounts
      echo "DATA_EXPERT_MOUNT_OK:$DATA_FS"
      `,
    ],
    { user: "root", timeout: 30000 }
  );
  if ((dataMountRes.exitCode ?? dataMountRes.code) !== 0 || !(dataMountRes.stdout || "").includes("DATA_EXPERT_MOUNT_OK:")) {
    throw new Error(`Mounting Expert overlays onto /data failed: ${dataMountRes.stderr || dataMountRes.stdout}`);
  }
  const dataMountFs = ((dataMountRes.stdout || "").match(/DATA_EXPERT_MOUNT_OK:(\S+)/) || [])[1] || "unknown";
  console.log(`[expert] Verified /workspace/app/.expert & /opt/expert_cache unmounted on restore, mounted cleanly on /data (${dataMountFs})`);

  const memBefore = await readMemInfo(vm);

  // Record Phoenix BEAM PIDs before starting Expert so we can assert 0 lingering LSP procs after PGID kill
  const phxPidsRes = await vm.exec("sh", ["-c", "pgrep -f 'mix phx.server|beam.smp' | tr '\n' ' '"], { user: "root" });
  const initialBeamPids = new Set(
    (phxPidsRes.stdout || "")
      .trim()
      .split(/\s+/)
      .filter((s) => /^\d+$/.test(s))
  );

  // Read live home_live.ex and tasks.ex from VM for exact positions
  const homeRes = await vm.exec("cat", ["/workspace/app/lib/demo_web/live/home_live.ex"], { user: "root" });
  const homeText = homeRes.stdout || "";
  const homeUri = "file:///workspace/app/lib/demo_web/live/home_live.ex";
  const lines = homeText.split("\n");
  const targetLine = lines.findIndex((l) => l.includes("Tasks.list_tasks()"));
  if (targetLine < 0) throw new Error("Could not find Tasks.list_tasks() in home_live.ex");
  const listTasksCol = lines[targetLine].indexOf("list_tasks") + 2;
  const assignLine = lines.findIndex((l) => /\bassign\(/.test(l));
  if (assignLine < 0) throw new Error("Could not find assign( in home_live.ex");
  const assignCol = lines[assignLine].search(/\bassign\(/) + 2;

  const tasksRes = await vm.exec("cat", ["/workspace/app/lib/demo/tasks.ex"], { user: "root" });
  const tasksText =
    (tasksRes.stdout || "") ||
    fs.readFileSync(path.join(POC_DIR, "app", "lib", "demo", "tasks.ex"), "utf8");
  const expectedListTasksLine =
    tasksText.split("\n").findIndex((l) => /^\s*def\s+list_tasks\b/.test(l)) + 1;
  if (expectedListTasksLine < 1) {
    throw new Error("Could not find def list_tasks in app/lib/demo/tasks.ex");
  }

  const tStart = performance.now();
  // Note: unkernel vm.spawn() already calls setsid() so pid==pgid==sid; do NOT wrap in bare `setsid` (which forks & closes stdio).
  const proc = await vm.spawn("nice", ["-n", "10", "/opt/phx/bin/start-expert-ide"], {
    pty: false,
    cwd: "/workspace/app",
    user: "root",
    env: {
      HOME: "/root",
      XDG_CACHE_HOME: "/opt/expert_cache",
      EXPERT_ENGINE_SCHEDULERS: "1:1",
      LANG: "C.UTF-8",
    },
  });

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const stdinWriter = proc.stdin.getWriter();
  let nextId = 1;
  const pending = new Map();
  const stderrTail = [];
  const activeProgress = new Set();
  let closed = false;

  function sendRaw(obj) {
    const payload = enc.encode(JSON.stringify(obj));
    const header = enc.encode(`Content-Length: ${payload.byteLength}\r\n\r\n`);
    stdinWriter.write(concatBytes(header, payload)).catch(() => {});
  }

  function sendReq(method, params, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`LSP ${method} timeout (${timeoutMs}ms)`));
      }, timeoutMs);
      pending.set(id, { resolve, reject, timer });
      sendRaw({ jsonrpc: "2.0", id, method, params });
    });
  }

  const stdoutReader = proc.stdout.getReader();
  const stderrReader = proc.stderr.getReader();

  (async () => {
    let buf = new Uint8Array(0);
    try {
      while (!closed) {
        const { value, done } = await stdoutReader.read();
        if (done) break;
        if (!value?.length) continue;
        buf = concatBytes(buf, value);
        while (true) {
          const hdrEnd = findHeaderEnd(buf);
          if (hdrEnd === -1) break;
          const hdrText = dec.decode(buf.subarray(0, hdrEnd));
          const m = /content-length:\s*(\d+)/i.exec(hdrText);
          if (!m) {
            buf = buf.subarray(hdrEnd + 4);
            continue;
          }
          const len = Number(m[1]);
          const total = hdrEnd + 4 + len;
          if (buf.length < total) break;
          const body = dec.decode(buf.subarray(hdrEnd + 4, total));
          buf = buf.subarray(total);
          const msg = JSON.parse(body);

          if (msg.method && msg.id !== undefined) {
            if (msg.method === "workspace/configuration") {
              const items = msg.params?.items || [];
              sendRaw({ jsonrpc: "2.0", id: msg.id, result: items.map(() => ({})) });
            } else {
              sendRaw({ jsonrpc: "2.0", id: msg.id, result: null });
            }
          } else if (msg.id !== undefined && pending.has(msg.id)) {
            const p = pending.get(msg.id);
            pending.delete(msg.id);
            clearTimeout(p.timer);
            if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
            else p.resolve(msg.result);
          } else if (msg.method === "$/progress") {
            const tok = String(msg.params?.token ?? "");
            const kind = msg.params?.value?.kind;
            if (kind === "begin") activeProgress.add(tok);
            else if (kind === "end") activeProgress.delete(tok);
          }
        }
      }
    } catch {}
  })();

  (async () => {
    let rem = "";
    try {
      while (!closed) {
        const { value, done } = await stderrReader.read();
        if (done) break;
        if (!value?.length) continue;
        rem += dec.decode(value, { stream: true });
        const parts = rem.split("\n");
        rem = parts.pop() || "";
        for (const l of parts) {
          const t = l.trim();
          if (t) {
            stderrTail.push(t);
            if (stderrTail.length > 40) stderrTail.shift();
          }
        }
      }
    } catch {}
  })();

  let hoverTasksText = "";
  let hoverAssignText = "";
  let defTarget = null;
  let initializeMs = 0;
  let hoverTasksReadyMs = 0;
  let hoverAssignReadyMs = 0;
  let defReadyMs = 0;
  let hoverTasksCallMs = 0;
  let hoverAssignCallMs = 0;
  let defCallMs = 0;

  try {
    await sendReq(
      "initialize",
      {
        processId: null,
        rootUri: "file:///workspace/app",
        workspaceFolders: [{ uri: "file:///workspace/app", name: "app" }],
        capabilities: {
          window: { workDoneProgress: true },
          textDocument: {
            synchronization: { didSave: true },
            hover: { contentFormat: ["markdown", "plaintext"] },
            definition: { linkSupport: true },
            publishDiagnostics: {},
          },
        },
      },
      30000
    );
    initializeMs = Math.round(performance.now() - tStart);
    console.log(`[expert] initialize OK in ${initializeMs} ms`);

    sendRaw({ jsonrpc: "2.0", method: "initialized", params: {} });
    sendRaw({
      jsonrpc: "2.0",
      method: "workspace/didChangeConfiguration",
      params: {
        settings: {
          elixirExecutablePath: "/opt/phx/bin/expert-elixir-wrapper",
          erlangExecutablePath: "/opt/livemd/erlang/bin/erl",
          autoFetchDependencies: false,
          compileOnType: false,
          logLevel: "warning",
          fileLogLevel: "error",
        },
      },
    });
    sendRaw({
      jsonrpc: "2.0",
      method: "textDocument/didOpen",
      params: {
        textDocument: { uri: homeUri, languageId: "elixir", version: 1, text: homeText },
      },
    });

    // Wait for Expert engine to answer hover(Tasks.list_tasks), hover(assign), definition(Tasks.list_tasks)
    const deadline = performance.now() + 60000;
    while (performance.now() < deadline && !(hoverTasksText && hoverAssignText && defTarget)) {
      if (!hoverTasksText) {
        const tc0 = performance.now();
        const res = await sendReq(
          "textDocument/hover",
          { textDocument: { uri: homeUri }, position: { line: targetLine, character: listTasksCol } },
          15000
        ).catch(() => null);
        const txt = formatHover(res?.contents).trim();
        if (txt) {
          hoverTasksText = txt;
          hoverTasksCallMs = Math.round(performance.now() - tc0);
          hoverTasksReadyMs = Math.round(performance.now() - tStart);
          console.log(`[expert] hover(Tasks.list_tasks) OK at +${hoverTasksReadyMs}ms (rpc ${hoverTasksCallMs}ms): ${txt.slice(0, 120).replace(/\n/g, " | ")}`);
        }
      }
      if (!hoverAssignText) {
        const tc0 = performance.now();
        const res = await sendReq(
          "textDocument/hover",
          { textDocument: { uri: homeUri }, position: { line: assignLine, character: assignCol } },
          15000
        ).catch(() => null);
        const txt = formatHover(res?.contents).trim();
        if (txt) {
          hoverAssignText = txt;
          hoverAssignCallMs = Math.round(performance.now() - tc0);
          hoverAssignReadyMs = Math.round(performance.now() - tStart);
          console.log(`[expert] hover(assign) OK at +${hoverAssignReadyMs}ms (rpc ${hoverAssignCallMs}ms): ${txt.slice(0, 120).replace(/\n/g, " | ")}`);
        }
      }
      if (!defTarget) {
        const tc0 = performance.now();
        const res = await sendReq(
          "textDocument/definition",
          { textDocument: { uri: homeUri }, position: { line: targetLine, character: listTasksCol } },
          15000
        ).catch(() => null);
        const first = Array.isArray(res) ? res[0] : res;
        if (first && (first.targetUri || first.uri)) {
          const uri = first.targetUri || first.uri;
          const range = first.targetSelectionRange || first.targetRange || first.range;
          const line1 = (range?.start?.line ?? 0) + 1;
          defTarget = { uri, line: line1 };
          defCallMs = Math.round(performance.now() - tc0);
          defReadyMs = Math.round(performance.now() - tStart);
          console.log(`[expert] definition(Tasks.list_tasks) OK at +${defReadyMs}ms (rpc ${defCallMs}ms): ${uri}:${line1}`);
        }
      }
      if (!(hoverTasksText && hoverAssignText && defTarget)) {
        await new Promise((r) => setTimeout(r, 400));
      }
    }

    if (!hoverTasksText || !hoverAssignText || !defTarget) {
      throw new Error(
        `Expert LSP incomplete: hoverTasks=${!!hoverTasksText}, hoverAssign=${!!hoverAssignText}, def=${JSON.stringify(defTarget)}\nstderr:\n${stderrTail.join("\n")}`
      );
    }
    if (!defTarget.uri.endsWith("/lib/demo/tasks.ex") || defTarget.line !== expectedListTasksLine) {
      throw new Error(
        `Expected definition at tasks.ex line ${expectedListTasksLine}, got ${defTarget.uri} line ${defTarget.line}`
      );
    }

    // Measure memory DURING Expert LSP running
    const memDuring = await readMemInfo(vm);
    const pgidRes = await vm.exec("cat", ["/run/expert.pgid"], { user: "root" });
    const pgid = (pgidRes.stdout || "").trim();
    const lspProcsDuring = await vm.exec(
      "sh",
      ["-c", "ps -eo pid,pgid,rss,args | grep -E 'beam\\.smp|expert' | grep -v grep || true"],
      { user: "root" }
    );
    console.log(`[expert] Running processes (PGID=${pgid}):\n${(lspProcsDuring.stdout || "").trim()}`);

    // Clean PGID kill (kill -TERM -$PGID -> kill -KILL -$PGID) and measure <500ms
    closed = true;
    for (const p of pending.values()) clearTimeout(p.timer);
    pending.clear();
    try {
      stdinWriter.releaseLock();
    } catch {}
    try {
      stdoutReader.cancel().catch(() => {});
    } catch {}
    try {
      stderrReader.cancel().catch(() => {});
    } catch {}

    const tKill0 = performance.now();
    const killOut = await vm.exec(
      "sh",
      [
        "-c",
        `
        PGID=$(cat /run/expert.pgid 2>/dev/null || true)
        if [ -n "$PGID" ]; then
          kill -TERM -"$PGID" 2>/dev/null || true
          sleep 0.2
          kill -KILL -"$PGID" 2>/dev/null || true
        fi
        rm -f /run/expert.pgid
        `,
      ],
      { user: "root" }
    );
    if ((killOut.exitCode ?? killOut.code) !== 0) {
      throw new Error(`PGID kill command error: ${killOut.stderr}`);
    }
    try {
      await proc.close?.();
    } catch {}

    // Check lingering processes immediately
    const afterProcs = await vm.exec(
      "sh",
      ["-c", "ps -eo pid,pgid,comm,args | grep -E 'beam\\.smp|expert|xp_expert' | grep -v grep || true"],
      { user: "root" }
    );
    const killMs = Math.round(performance.now() - tKill0);

    const lingeringLsp = [];
    for (const line of (afterProcs.stdout || "").trim().split("\n").filter(Boolean)) {
      const m = /^\s*(\d+)\s+/.exec(line);
      const pid = m ? m[1] : "";
      if (!initialBeamPids.has(pid)) {
        lingeringLsp.push(line.trim());
      }
    }
    console.log(`[expert] PGID kill completed in ${killMs} ms (lingering LSP procs: ${lingeringLsp.length})`);
    if (lingeringLsp.length > 0) {
      throw new Error(`Lingering Expert LSP processes after PGID kill:\n${lingeringLsp.join("\n")}`);
    }
    if (killMs >= 500) {
      throw new Error(`PGID kill took ${killMs}ms (expected < 500ms)`);
    }

    // Brief settle for memory reclamation, then read MemAvailable + confirm Phoenix still responds 200
    await new Promise((r) => setTimeout(r, 300));
    const memAfter = await readMemInfo(vm);
    const phxCheck = await vm.fetch("http://127.0.0.1:4000/");
    if (phxCheck.status !== 200) throw new Error(`Phoenix unhealthy after Expert kill: HTTP ${phxCheck.status}`);

    return {
      expertUnmountedOnRestore: true,
      expertDataBacking: dataMountFs,
      pgid,
      initializeMs,
      hoverTasksReadyMs,
      hoverTasksCallMs,
      hoverTasksPreview: hoverTasksText.slice(0, 140),
      hoverAssignReadyMs,
      hoverAssignCallMs,
      hoverAssignPreview: hoverAssignText.slice(0, 140),
      defReadyMs,
      defCallMs,
      defTarget: `${defTarget.uri.replace("file:///workspace/app/", "")}:${defTarget.line}`,
      memAvailableBeforeMiB: +(memBefore.MemAvailable / 1024).toFixed(1),
      memAvailableDuringMiB: +(memDuring.MemAvailable / 1024).toFixed(1),
      memAvailableAfterKillMiB: +(memAfter.MemAvailable / 1024).toFixed(1),
      memDeltaDuringMiB: +((memBefore.MemAvailable - memDuring.MemAvailable) / 1024).toFixed(1),
      memReclaimedMiB: +((memAfter.MemAvailable - memDuring.MemAvailable) / 1024).toFixed(1),
      killMs,
      lingeringLspProcs: lingeringLsp.length,
      phoenixAliveAfterKill: phxCheck.status === 200,
    };
  } finally {
    closed = true;
    try {
      await proc.close?.();
    } catch {}
  }
}

// ---- Lazy Headless Chromium CDP Verification ----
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
    vm.connect(guestPort)
      .then(async (g) => {
        guest = g;
        writer = g.writable.getWriter();
        reader = g.readable.getReader();

        sock.on("data", (chunk) => {
          sock.pause();
          writer
            .write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
            .then(() => {
              if (!closed) sock.resume();
            })
            .catch(cleanup);
        });
        sock.on("end", () => {
          writer?.close().catch(() => {});
        });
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
      })
      .catch(cleanup);
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  return { server, port: server.address().port };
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
        reject(new Error(`CDP WebSocket timeout: ${this.url}`));
      }, timeoutMs);
      ws.addEventListener("open", () => {
        clearTimeout(timer);
        resolve();
      });
      ws.addEventListener("error", (ev) => {
        clearTimeout(timer);
        reject(new Error(`CDP WebSocket error: ${ev.message || "failed"}`));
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
          reject(new Error(`Timeout waiting for CDP event ${method}`));
        }, timeoutMs),
      };
      this.eventWaiters.push(w);
    });
  }

  close() {
    try { this.ws?.close(); } catch {}
  }
}

async function verifyLazyCdpAndLiveDebuggerHtml(vm, tidewaveSessionId) {
  console.log(`\n[4c-1g] --- Verifying Lazy Headless Chromium CDP (${cdpDevice} -> /opt/cdp) ---`);

  // Assert /opt/cdp is UNMOUNTED prior to lazy mount
  const preMount = await vm.exec("sh", ["-c", "mountpoint -q /opt/cdp && echo MOUNTED || echo UNMOUNTED"], { user: "root" });
  const wasUnmounted = (preMount.stdout || "").trim() === "UNMOUNTED";
  if (!wasUnmounted) {
    throw new Error("/opt/cdp was already mounted before lazy CDP activation!");
  }

  const memBefore = await readMemInfo(vm);
  const tMount0 = performance.now();
  const mountRes = await vm.exec(
    "sh",
    ["-c", `set -e; mkdir -p /opt/cdp; mount -t erofs -o ro ${cdpDevice} /opt/cdp`],
    { user: "root" }
  );
  if ((mountRes.exitCode ?? mountRes.code) !== 0) {
    throw new Error(`Lazy mount ${cdpDevice} -> /opt/cdp failed: ${mountRes.stderr}`);
  }
  const lazyMountMs = Math.round(performance.now() - tMount0);

  const tBoot0 = performance.now();
  await vm.exec(
    "sh",
    [
      "-c",
      `
      set -e
      setsid /opt/cdp/bin/cdp-chrome \
        --remote-debugging-address=127.0.0.1 \
        --remote-debugging-port=9222 \
        --window-size=1280,800 \
        about:blank </dev/null >/tmp/cdp.log 2>&1 &
      `,
    ],
    { user: "root" }
  );

  let pageTarget = null;
  for (let i = 0; i < 120; i++) {
    try {
      const r = await vm.fetch("http://127.0.0.1:9222/json/list");
      if (r.ok) {
        const targets = await r.json();
        pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (pageTarget) break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  const cdpBootMs = Math.round(performance.now() - tBoot0);
  if (!pageTarget) {
    const log = await vm.exec("sh", ["-c", "cat /tmp/cdp.log 2>/dev/null || true"], { user: "root" });
    throw new Error(`CDP :9222 did not open:\n${log.stdout}`);
  }
  console.log(`[cdp] Mounted (${lazyMountMs}ms) + booted :9222 (${cdpBootMs}ms)`);

  let bridge = null;
  let cdp = null;
  try {
    bridge = await startTcpBridge(vm, 9222);
    const parsedWs = new URL(pageTarget.webSocketDebuggerUrl);
    const localWsUrl = `ws://127.0.0.1:${bridge.port}${parsedWs.pathname}${parsedWs.search}`;

    cdp = new CdpClient(localWsUrl);
    await cdp.connect();
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: 1280,
      height: 800,
      deviceScaleFactor: 1,
      mobile: false,
    });

    const tNav0 = performance.now();
    const loadWait = cdp.waitForEvent("Page.loadEventFired", 20000);
    await cdp.send("Page.navigate", { url: "http://127.0.0.1:4000/" });
    await loadWait;

    // Wait briefly for LiveView WebSocket mount (.phx-connected) so both screenshot & LiveDebugger see live state
    let domInfo = { h1: "", connected: false };
    for (let i = 0; i < 20; i++) {
      const ev = await cdp.send("Runtime.evaluate", {
        expression: `JSON.stringify({
          h1: (document.querySelector('h1')?.textContent || '').trim(),
          connected: !!document.querySelector('.phx-connected'),
          taskCards: document.querySelectorAll('section > div, [id^="card-"]').length
        })`,
        returnByValue: true,
      });
      domInfo = JSON.parse(ev?.result?.value || "{}");
      if (domInfo.connected) break;
      await new Promise((r) => setTimeout(r, 150));
    }

    const shotRes = await cdp.send("Page.captureScreenshot", { format: "png" });
    const navAndShotMs = Math.round(performance.now() - tNav0);

    const pngBuf = Buffer.from(shotRes.data, "base64");
    const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const isValidPng = pngBuf.length >= 24 && pngBuf.subarray(0, 8).equals(pngMagic);
    const pngWidth = isValidPng ? pngBuf.readUInt32BE(16) : 0;
    const pngHeight = isValidPng ? pngBuf.readUInt32BE(20) : 0;

    console.log(
      `[cdp] Live :4000 navigated & captured in ${navAndShotMs}ms: validPng=${isValidPng}, ${pngWidth}x${pngHeight}, ${pngBuf.length} bytes (${(pngBuf.length / 1024).toFixed(1)} KB), h1=${JSON.stringify(domInfo.h1)}, liveViewConnected=${domInfo.connected}`
    );

    if (!isValidPng) throw new Error("CDP screenshot is not a valid PNG!");
    if (pngBuf.length <= 20480) {
      throw new Error(`CDP screenshot too small: ${pngBuf.length} bytes (expected > 20480 bytes / 20 KB)`);
    }
    if (!domInfo.h1.includes("Task Board")) {
      throw new Error(`Unexpected live :4000 h1 text: ${JSON.stringify(domInfo.h1)}`);
    }

    // Click '+' counter button on live :4000 so HomeLive executes handle_event/3 + render/1
    await cdp.send("Runtime.evaluate", {
      expression: `document.querySelector('button[phx-click="inc"]')?.click()`,
      returnByValue: true,
    });
    await new Promise((r) => setTimeout(r, 400));

    // Measure peak RAM while Chromium is rendering live :4000
    const memPeak = await readMemInfo(vm);
    const pssRes = await vm.exec(
      "sh",
      [
        "-c",
        `
        files=""
        for p in $(pgrep -f '[c]hromium-headless-shell'); do
          [ -r "/proc/$p/smaps_rollup" ] && files="$files /proc/$p/smaps_rollup"
        done
        if [ -n "$files" ]; then
          awk '/^Pss:/{p+=$2} /^Private_Dirty:/{d+=$2} END{print p+0, d+0}' $files
        else
          echo "0 0"
        fi
        `,
      ],
      { user: "root" }
    );
    const [chromePssKiB = 0, chromePrivDirtyKiB = 0] = (pssRes.stdout || "0 0").trim().split(/\s+/).map(Number);

    async function inspectHomeLiveTraces(reqId) {
      const ev = await tidewaveRpc(
        vm,
        reqId,
        "tools/call",
        {
          name: "project_eval",
          arguments: {
            code: `
              lv =
                LiveDebugger.API.LiveViewDiscovery.debugged_lv_processes()
                |> Enum.find(fn p -> p.module == DemoWeb.HomeLive end)

              if lv do
                pid_str = lv.pid |> :erlang.pid_to_list() |> to_string() |> String.trim_leading("<") |> String.trim_trailing(">")
                table = LiveDebugger.API.TracesStorage.get_table(lv.pid)
                traces =
                  :ets.tab2list(table)
                  |> Enum.map(fn {_k, v} -> v end)
                  |> Enum.filter(fn v -> is_struct(v, LiveDebugger.Structs.Trace.FunctionTrace) and v.module == DemoWeb.HomeLive end)
                  |> Enum.map(fn v -> "\#{v.function}/\#{v.arity}" end)
                  |> Enum.uniq()
                  |> Enum.sort()
                Jason.encode!(%{pid: pid_str, trace_count: length(:ets.tab2list(table)), home_live_callbacks: traces})
              else
                Jason.encode!(%{pid: nil, trace_count: 0, home_live_callbacks: []})
              end
            `,
          },
        },
        tidewaveSessionId
      );
      const raw = extractMcpText(ev).trim();
      try {
        const first = JSON.parse(raw);
        return typeof first === "string" ? JSON.parse(first) : first;
      } catch {
        const m = /\{[\s\S]*\}/.exec(raw);
        if (m) {
          try { return JSON.parse(m[0]); } catch { return JSON.parse(m[0].replace(/\\"/g, '"')); }
        }
        throw new Error(`Failed to parse trace inspection JSON: ${raw}`);
      }
    }

    // Verify REAL LiveView traces were captured for DemoWeb.HomeLive BEFORE hot-reload!
    const initialTraces = await inspectHomeLiveTraces(50);
    console.log(`[live_debugger] Initial HomeLive traces:`, JSON.stringify(initialTraces));
    if (
      !initialTraces.pid ||
      !initialTraces.home_live_callbacks.includes("mount/3") ||
      !initialTraces.home_live_callbacks.includes("render/1") ||
      !initialTraces.home_live_callbacks.includes("handle_event/3")
    ) {
      throw new Error(`Missing expected initial HomeLive traces: ${JSON.stringify(initialTraces)}`);
    }

    // Live :4007 HTML check while a real LiveView PID is active on :4000!
    let liveDebuggerLivePage = { pidFound: false, openInEditorInHtml: false, tracerCrashedInHtml: false };
    {
      const pidStr = initialTraces.pid;
      const ldUrl = `http://127.0.0.1:4007/pid/${pidStr}`;
      const ldLoad = cdp.waitForEvent("Page.loadEventFired", 15000);
      await cdp.send("Page.navigate", { url: ldUrl });
      await ldLoad;
      await new Promise((r) => setTimeout(r, 1200));
      const ldEval = await cdp.send("Runtime.evaluate", {
        expression: `JSON.stringify({
          hasOpenInEditorBtn: !!document.querySelector('button[phx-click="open-in-editor"][phx-value-file][phx-value-line]'),
          openInEditorFile: document.querySelector('button[phx-click="open-in-editor"]')?.getAttribute('phx-value-file') || null,
          openInEditorLine: document.querySelector('button[phx-click="open-in-editor"]')?.getAttribute('phx-value-line') || null,
          tracerCrashedText: (document.body?.innerText || '').includes('Tracer Crashed')
        })`,
        returnByValue: true,
      });
      const ldDom = JSON.parse(ldEval?.result?.value || "{}");
      liveDebuggerLivePage = {
        pidFound: true,
        pid: pidStr,
        openInEditorInHtml: Boolean(ldDom.hasOpenInEditorBtn),
        openInEditorFile: ldDom.openInEditorFile,
        openInEditorLine: ldDom.openInEditorLine,
        tracerCrashedInHtml: Boolean(ldDom.tracerCrashedText),
      };
      console.log(`[live_debugger] Live :4007/pid/${pidStr} DOM check:`, JSON.stringify(liveDebuggerLivePage));
      if (!liveDebuggerLivePage.openInEditorInHtml) {
        throw new Error(`LiveDebugger :4007/pid/${pidStr} missing open-in-editor button!`);
      }
      if (liveDebuggerLivePage.tracerCrashedInHtml) {
        throw new Error(`LiveDebugger :4007/pid/${pidStr} rendered 'Tracer Crashed'!`);
      }
    }

    // 3 rounds of hot-reload on HomeLive + verify newly recompiled HomeLive STILL gets traced!
    const hotReloadRounds = [];
    for (let round = 1; round <= 3; round++) {
      await new Promise((r) => setTimeout(r, 1100));
      const marker = `HOT_RELOAD_VERIFY_${round}_${"R".repeat(round)}`;
      const tEdit0 = performance.now();
      await vm.exec(
        "sh",
        ["-c", `sed -i 's/Browser Task Board.*/${marker}/; s/Task Board.*/${marker}/; s/HOT_RELOAD_VERIFY_.*/${marker}/' /workspace/app/lib/demo_web/live/home_live.ex`],
        { user: "root" }
      );
      const resp = await vm.fetch("http://127.0.0.1:4000/");
      const html = await resp.text();
      const dt = Math.round(performance.now() - tEdit0);
      const ok = html.includes(marker);
      hotReloadRounds.push({ round, ms: dt, ok });
      console.log(`[4c-1g] Hot-reload round ${round}: ${dt} ms (rendered=${ok})`);
      if (!ok) throw new Error(`Hot-reload round ${round} did not render marker ${marker}!`);
    }
    // Brief pause for inotifywait -> TracingManager -> refresh_tracing/1 on newly compiled beam
    await new Promise((r) => setTimeout(r, 500));

    // Navigate headless Chromium to the newly hot-reloaded HomeLive & click '+' -> verify LiveDebugger STILL traces it!
    const reloadNav = cdp.waitForEvent("Page.loadEventFired", 20000);
    await cdp.send("Page.navigate", { url: "http://127.0.0.1:4000/" });
    await reloadNav;
    let reloadedDom = { h1: "", connected: false };
    for (let i = 0; i < 20; i++) {
      const ev = await cdp.send("Runtime.evaluate", {
        expression: `JSON.stringify({
          h1: (document.querySelector('h1')?.textContent || '').trim(),
          connected: !!document.querySelector('.phx-connected')
        })`,
        returnByValue: true,
      });
      reloadedDom = JSON.parse(ev?.result?.value || "{}");
      if (reloadedDom.connected) break;
      await new Promise((r) => setTimeout(r, 150));
    }
    if (!reloadedDom.connected || !reloadedDom.h1.includes("HOT_RELOAD_VERIFY_3")) {
      throw new Error(`Post-hot-reload Chromium navigation mismatch: ${JSON.stringify(reloadedDom)}`);
    }
    await cdp.send("Runtime.evaluate", {
      expression: `document.querySelector('button[phx-click="inc"]')?.click()`,
      returnByValue: true,
    });
    await new Promise((r) => setTimeout(r, 400));

    const postReloadTraces = await inspectHomeLiveTraces(51);
    console.log(`[live_debugger] Post-hot-reload HomeLive traces:`, JSON.stringify(postReloadTraces));
    if (
      !postReloadTraces.pid ||
      !postReloadTraces.home_live_callbacks.includes("mount/3") ||
      !postReloadTraces.home_live_callbacks.includes("render/1") ||
      !postReloadTraces.home_live_callbacks.includes("handle_event/3")
    ) {
      throw new Error(`Post-hot-reload HomeLive NOT traced by FastLiveDebuggerModuleAPI: ${JSON.stringify(postReloadTraces)}`);
    }

    // Cleanly kill Chromium & verify 0 lingering processes + RAM reclaimed
    cdp.close();
    cdp = null;
    const tKill0 = performance.now();
    const killRes = await vm.exec(
      "sh",
      [
        "-c",
        `
        pkill -TERM -f '[c]hromium-headless-shell' 2>/dev/null || true
        for i in $(seq 1 30); do
          pgrep -f '[c]hromium-headless-shell' >/dev/null 2>&1 || break
          sleep 0.1
        done
        pkill -9 -f '[c]hromium-headless-shell' 2>/dev/null || true
        rm -rf /tmp/cdp_cfg /tmp/cdp_cache
        if pgrep -f '[c]hromium-headless-shell' >/dev/null 2>&1; then
          echo "STILL_RUNNING"
          exit 1
        fi
        echo "CDP_KILLED_OK"
        `,
      ],
      { user: "root" }
    );
    const cdpKillMs = Math.round(performance.now() - tKill0);
    if ((killRes.exitCode ?? killRes.code) !== 0 || !(killRes.stdout || "").includes("CDP_KILLED_OK")) {
      throw new Error(`CDP clean kill failed: ${killRes.stdout || killRes.stderr}`);
    }
    await new Promise((r) => setTimeout(r, 300));
    const memAfter = await readMemInfo(vm);

    return {
      device: cdpDevice,
      wasUnmountedBeforeLazyMount: wasUnmounted,
      lazyMountMs,
      cdpBootMs,
      navAndShotMs,
      totalLazyCdpMs: lazyMountMs + cdpBootMs + navAndShotMs,
      pngBytes: pngBuf.length,
      pngKB: +(pngBuf.length / 1024).toFixed(1),
      pngDimensions: `${pngWidth}x${pngHeight}`,
      domH1: domInfo.h1,
      liveViewConnected: domInfo.connected,
      chromePssMiB: +(chromePssKiB / 1024).toFixed(1),
      chromePrivDirtyMiB: +(chromePrivDirtyKiB / 1024).toFixed(1),
      memAvailableBeforeMiB: +(memBefore.MemAvailable / 1024).toFixed(1),
      memAvailablePeakMiB: +(memPeak.MemAvailable / 1024).toFixed(1),
      memAvailableAfterKillMiB: +(memAfter.MemAvailable / 1024).toFixed(1),
      memDeltaPeakMiB: +((memBefore.MemAvailable - memPeak.MemAvailable) / 1024).toFixed(1),
      memReclaimedMiB: +((memAfter.MemAvailable - memPeak.MemAvailable) / 1024).toFixed(1),
      cdpKillMs,
      lingeringChromeProcs: 0,
      liveDebuggerLivePage,
      initialHomeLiveTraces: initialTraces,
      hotReloadRounds,
      hotReloadAvgMs: Math.round(hotReloadRounds.reduce((s, r) => s + r.ms, 0) / hotReloadRounds.length),
      postReloadHomeLiveTraces: postReloadTraces,
    };
  } finally {
    try { cdp?.close(); } catch {}
    try { bridge?.server.close(); } catch {}
  }
}

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-verify-full-"));
const report = { manifest: null, n3LazyOpen: null, presets: {}, fullStack4c1g: {} };
let httpSrv = null;

try {
  report.manifest = verifyManifestLeanAndKernels();
  httpSrv = await startInstrumentedHttpServer();

  // 0. Explicit N3 lazyOpen zero-probe verification on all 4 EROFS HTTP URLs
  report.n3LazyOpen = await verifyN3LazyOpenZeroProbes(httpSrv);

  // 1. Direct streaming KWSNAP3 (`restore: Uint8Array`) quick restore checks on 1c-1g & 8c-2g
  for (const key of ["1c-1g", "8c-2g"]) {
    console.log(`\n================ QUICK STREAMING RESTORE CHECK: ${key} ================`);
    const { vm, stats } = await restorePreset(key, tmpDir, {
      mode: "bytes",
      verifyDecodeCompat: key === "1c-1g",
    });
    try {
      await assertExpertUnmountedOnRestore(vm, key);
      const ld = await checkLiveDebuggerImmediate(vm);
      if (!ld.tracer_alive) throw new Error(`[${key}] LiveDebugger tracer NOT alive on restore!`);
      if (ld.api_module !== "Demo.FastLiveDebuggerModuleAPI") {
        throw new Error(`[${key}] Unexpected LiveDebugger api_module: ${ld.api_module}`);
      }
      if (ld.update_checks !== false) throw new Error(`[${key}] update_checks? not false!`);
      if (ld.elixir_editor_env !== "true" || ld.detected_editor !== "true") {
        throw new Error(`[${key}] ELIXIR_EDITOR not active: ${JSON.stringify(ld)}`);
      }
      const cdpUnmounted = await vm.exec("sh", ["-c", "mountpoint -q /opt/cdp && echo MOUNTED || echo UNMOUNTED"], { user: "root" });
      if ((cdpUnmounted.stdout || "").trim() !== "UNMOUNTED") {
        throw new Error(`[${key}] /opt/cdp must be UNMOUNTED on restore!`);
      }
      const vsock = await verifyVsockRelay(vm);
      report.presets[key] = {
        ...stats,
        liveDebugger: {
          checkMs: ld.ms,
          tracerAlive: ld.tracer_alive,
          dbgPid: ld.dbg_pid,
          apiModule: ld.api_module,
          loadedModulesCount: ld.loaded_modules_count,
          updateChecks: ld.update_checks,
          elixirEditor: ld.elixir_editor_env,
          detectedEditor: ld.detected_editor,
        },
        cdpUnmountedOnRestore: true,
        expertUnmountedOnRestore: true,
        vsock4099: {
          ok: vsock.ok,
          ipPingMs: vsock.ipPingMs,
          hostPingMs: vsock.hostPingMs,
          relayStatsBefore: vsock.statsBefore,
          relayStatsAfter: vsock.statsAfter,
        },
      };
      console.log(`[${key}] PASS:`, JSON.stringify(report.presets[key]));
    } finally {
      vm.stop();
    }
  }

  // 2a. Benchmark pure RAM streaming restore (`restore: Uint8Array`) on 4c-1g
  console.log(`\n================ DIRECT STREAMING BYTES BENCHMARK: 4c-1g ================`);
  let directBytes4c1g = null;
  {
    const { vm: vmBytes, stats: statsBytes } = await restorePreset("4c-1g", tmpDir, { mode: "bytes" });
    try {
      directBytes4c1g = {
        vmRestoreMs: statsBytes.vmRestoreMs,
        http4000Ms: statsBytes.http4000Ms,
        http4007Ms: statsBytes.http4007Ms,
        totalRestoreMs: statsBytes.totalRestoreMs,
      };
      console.log(`[4c-1g] Direct KWSNAP3 Uint8Array streaming restore PASS:`, JSON.stringify(directBytes4c1g));
    } finally {
      vmBytes.stop();
    }
  }

  // 2b. Full-stack live verification on 4c-1g using Wave 2 `restore: { kind: "url", url, sha256 }`
  //     over HTTP Content-Encoding: zstd + N3 `lazyOpen: true` on ALL 4 EROFS HTTP disks!
  console.log(`\n================ FULL-STACK WAVE 2 STREAMING URL + N3 LAZY-HTTP VERIFICATION: 4c-1g ================`);
  const { vm, stats } = await restorePreset("4c-1g", tmpDir, { mode: "url-lazy-http", httpSrv });
  try {
    const ld = await checkLiveDebuggerImmediate(vm);
    if (!ld.tracer_alive) throw new Error(`[4c-1g] LiveDebugger tracer NOT alive immediately on restore!`);
    if (ld.api_module !== "Demo.FastLiveDebuggerModuleAPI") {
      throw new Error(`[4c-1g] Unexpected LiveDebugger api_module: ${ld.api_module}`);
    }
    if (ld.update_checks !== false || !stats.updateChecksDisabledHtml) {
      throw new Error(`[4c-1g] update_checks? not false!`);
    }
    if (ld.elixir_editor_env !== "true" || ld.detected_editor !== "true") {
      throw new Error(`[4c-1g] ELIXIR_EDITOR not active: ${JSON.stringify(ld)}`);
    }
    console.log(`[4c-1g] LiveDebugger immediate check (${ld.ms}ms): PASS`, JSON.stringify(ld));

    const vsock = await verifyVsockRelay(vm, { thorough: true, tidewaveSessionId: ld.sessionId });
    console.log(`[4c-1g] vsock:4099 relay thorough check: PASS`, JSON.stringify(vsock));

    const expert = await verifyExpertLsp(vm);
    console.log(`[4c-1g] Expert LSP check: PASS`, JSON.stringify(expert));

    // Verify N3 guarantee right BEFORE enabling CDP: cdp-headless.erofs MUST still have 0 requests & 0 bytes!
    const httpStatsBeforeCdp = httpSrv.snapshotStats();
    console.log(`[4c-1g] HTTP disk stats BEFORE enabling CDP:`, JSON.stringify(httpStatsBeforeCdp));
    if (httpStatsBeforeCdp.cdpHeadless.requests !== 0 || httpStatsBeforeCdp.cdpHeadless.bytes !== 0) {
      throw new Error(
        `N3 violation: cdp-headless.erofs had ${JSON.stringify(httpStatsBeforeCdp.cdpHeadless)} before CDP enable!`
      );
    }

    const cdp = await verifyLazyCdpAndLiveDebuggerHtml(vm, ld.sessionId);
    console.log(`[4c-1g] Lazy CDP + Live :4007 + Hot-Reload Trace check: PASS`, JSON.stringify(cdp));

    const httpStatsAfterCdp = httpSrv.snapshotStats();
    console.log(`[4c-1g] HTTP disk stats AFTER enabling CDP:`, JSON.stringify(httpStatsAfterCdp));
    if (httpStatsAfterCdp.cdpHeadless.requests <= 0 || httpStatsAfterCdp.cdpHeadless.bytes <= 0) {
      throw new Error(
        `Expected cdp-headless.erofs to fetch bytes on demand after mount, got ${JSON.stringify(httpStatsAfterCdp.cdpHeadless)}`
      );
    }

    report.presets["4c-1g"] = {
      ...stats,
      directBytesStreamingRestore: directBytes4c1g,
      httpStatsBeforeCdp,
      httpStatsAfterCdp,
      liveDebugger: {
        checkMs: ld.ms,
        tracerAlive: ld.tracer_alive,
        dbgPid: ld.dbg_pid,
        apiModule: ld.api_module,
        loadedModulesCount: ld.loaded_modules_count,
        updateChecks: ld.update_checks,
        elixirEditor: ld.elixir_editor_env,
        detectedEditor: ld.detected_editor,
      },
      cdpUnmountedOnRestore: cdp.wasUnmountedBeforeLazyMount,
      expertUnmountedOnRestore: expert.expertUnmountedOnRestore,
      expertDataBacking: expert.expertDataBacking,
      vsock4099: {
        ok: vsock.ok,
        ipPingMs: vsock.ipPingMs,
        hostPingMs: vsock.hostPingMs,
        concurrentOk: vsock.concurrentOk,
        largeBodyOk: vsock.largeBodyOk,
        halfCloseOk: vsock.halfCloseOk,
        http10HalfCloseOk: vsock.http10HalfCloseOk,
        activeAbortCloseMs: vsock.activeAbortCloseMs,
        halfCloseAbortTotalMs: vsock.halfCloseAbortTotalMs,
        halfCloseAbortAfterRstMs: vsock.halfCloseAbortAfterRstMs,
        midstreamReset: vsock.midstreamReset,
        relayStatsBefore: vsock.statsBefore,
        relayStatsAfter: vsock.statsAfter,
      },
    };
    report.fullStack4c1g = {
      directBytesStreamingRestore: directBytes4c1g,
      httpStatsBeforeCdp,
      httpStatsAfterCdp,
      vsock4099: vsock,
      expertLsp: expert,
      lazyCdp: cdp,
    };
  } finally {
    vm.stop();
  }

  console.log("\n================ FULL-STACK VERIFICATION SUMMARY ================");
  console.log(JSON.stringify(report, null, 2));
} finally {
  try { httpSrv?.server.close(); } catch {}
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
process.exit(0);
