#!/usr/bin/env node
// ============================================================================
// Build THREE public preboot snapshots for Phoenix Browser PoC:
//   - 1c-1g: 1 vCPU, 1024 MiB RAM, shm: false (Embed / No-SAB)
//   - 4c-1g: 4 vCPU, 1024 MiB RAM, shm: true  (Default)
//   - 8c-2g: 8 vCPU, 2048 MiB RAM, shm: true  (Power)
//
// Disk layout (identical across all 3 presets):
//   /dev/wda (index 0): debian.erofs         (read-only)
//   /dev/wdb (index 1): livemd-runtime.erofs (read-only, mounted at /opt/livemd)
//   /dev/wdc (index 2): phx-poc.erofs        (read-only, mounted at /opt/phx)
//   /dev/wdd (index 3): 8 GiB OPFS data slot (adopt: true)
//   /dev/wde (index 4): cdp-headless.erofs   (read-only, UNMOUNTED at snapshot time!)
//   /dev/wdf (index 5): postgres.erofs       (read-only, UNMOUNTED at snapshot time!)
//
// Preboot readiness guarantees before freezing each snapshot:
//   - /root/.mix -> /opt/phx/mix_home & /root/.hex -> /opt/phx/hex_home
//   - /workspace/app/.expert & /opt/expert_cache left UNMOUNTED at snapshot time so
//     public/expert_lsp.js mounts them onto /data (OPFS) instead of guest tmpfs RAM
//   - Demo.FastLiveDebuggerModuleAPI + update_checks?: false + 0.25 GiB tracer/handler heap limits
//   - 127.0.0.1 llm.phx.local in /etc/hosts + dual static C /opt/phx/bin/llm-vsock-relay on :4099 & :4098
//   - Debian APT sources pinned to isolated read-only port :4098 mirror + /etc/profile.d/phx_page.sh
//   - Tuned BEAM allocators (+MBas aobf +MHas aobf ...) via /opt/phx/bin/phx-server-loop
//   - ELIXIR_EDITOR="true" exported for LiveDebugger open-in-editor buttons
//   - LiveDebugger TracingManager dbg_pid verified alive via Tidewave MCP BEFORE snapshot
//   - Full BEAM GC across all processes + vm.snapshot({ dropCaches: true }) right at freeze time
// ============================================================================
import crypto from "node:crypto";
import fs from "node:fs";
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

const { createKernel, encodeSnapshot, parseSnapshotHeader, DistroDisk, FileDisk } = await import(
  pathToFileURL(UNKERNEL_NODE).href
);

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

function createSparseFile(filePath, bytes) {
  const fd = fs.openSync(filePath, "w");
  try {
    fs.ftruncateSync(fd, bytes);
  } finally {
    fs.closeSync(fd);
  }
}

async function waitForHttp(vm, url, timeoutMs = 120000) {
  const t0 = performance.now();
  while (performance.now() - t0 < timeoutMs) {
    try {
      const r = await vm.fetch(url);
      if (r.status >= 200 && r.status < 500) {
        return { ms: Math.round(performance.now() - t0), status: r.status, text: await r.text() };
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 150));
  }
  const log = await vm.exec("tail", ["-n", "60", "/tmp/phoenix.log"], { user: "root" }).catch(() => ({ stdout: "" }));
  throw new Error(`Timeout waiting for ${url}:\n${log.stdout || ""}`);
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
  if (Array.isArray(parts)) {
    return parts.map((p) => p?.text || "").join("\n");
  }
  return res?.text || "";
}

async function waitForLiveDebuggerTracerReady(vm, { callTimeoutMs = 60000, overallTimeoutMs = 90000 } = {}) {
  const t0 = performance.now();
  const init = await tidewaveRpc(vm, 100, "initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "preboot-gate", version: "0.2" },
  });
  if (init.status !== 200) {
    throw new Error(`Tidewave MCP initialize failed: HTTP ${init.status} ${init.text}`);
  }

  let seq = 101;
  let lastText = "";
  const code = `
    case GenServer.whereis(LiveDebugger.Services.CallbackTracer.GenServers.TracingManager) do
      nil ->
        "TRACER_NOT_STARTED"
      _ ->
        state = GenServer.call(LiveDebugger.Services.CallbackTracer.GenServers.TracingManager, :get_state, ${callTimeoutMs})
        dbg_pid = is_map(state) and Map.get(state, :dbg_pid)
        alive = is_pid(dbg_pid) and Process.alive?(dbg_pid)
        update_checks = Application.get_env(:live_debugger, :update_checks?)
        api_module = Application.get_env(:live_debugger, :api_module)
        loaded_mods = length(:code.all_loaded())
        editor = LiveDebugger.App.Debugger.Utils.Editor.detect_editor()
        env_editor = System.get_env("ELIXIR_EDITOR")
        "TRACER_ALIVE=#{alive} DBG_PID=#{inspect(dbg_pid)} UPDATE_CHECKS=#{inspect(update_checks)} API_MODULE=#{inspect(api_module)} LOADED_MODS=#{loaded_mods} EDITOR=#{editor} ENV_EDITOR=#{env_editor}"
    end
  `;

  while (performance.now() - t0 < overallTimeoutMs) {
    try {
      const ev = await tidewaveRpc(
        vm,
        seq++,
        "tools/call",
        { name: "project_eval", arguments: { code } },
        init.sessionId
      );
      lastText = extractMcpText(ev);
      if (lastText.includes("TRACER_ALIVE=true")) {
        return {
          ms: Math.round(performance.now() - t0),
          summary: lastText.trim(),
          sessionId: init.sessionId,
        };
      }
    } catch (err) {
      lastText = String(err?.message || err);
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`LiveDebugger TracingManager dbg_pid not alive within ${overallTimeoutMs}ms! Last result: ${lastText}`);
}

const debPath = path.join(DISTRO_DIR, "debian.erofs");
const rtPath = path.join(DISTRO_DIR, "livemd-runtime.erofs");
const phxPath = path.join(DIST_DIR, "phx-poc.erofs");
const cdpPath = path.join(DIST_DIR, "cdp-headless.erofs");
const pgPath = path.join(DIST_DIR, "postgres.erofs");

for (const p of [debPath, rtPath, phxPath, cdpPath, pgPath]) {
  if (!fs.existsSync(p)) throw new Error(`Missing required image: ${p}`);
}

const debBytes = fs.statSync(debPath).size;
const rtBytes = fs.statSync(rtPath).size;
const phxBytes = fs.statSync(phxPath).size;
const cdpBytes = fs.statSync(cdpPath).size;
const pgBytes = fs.statSync(pgPath).size;

console.log("[preboot] Computing SHA-256 of EROFS images...");
const debSha = sha256File(debPath);
const rtSha = sha256File(rtPath);
const phxSha = sha256File(phxPath);
const cdpSha = sha256File(cdpPath);
const pgSha = sha256File(pgPath);

let debIdentityDisk = null;
const debIdentityFile = new FileDisk(debPath, { readOnly: true });
let debianIdentity;
try {
  debIdentityDisk = await DistroDisk.open(debIdentityFile, { sha256: debSha });
  debianIdentity = debIdentityDisk.info.identity;
} finally {
  if (debIdentityDisk) debIdentityDisk.close();
  else debIdentityFile.close();
}
if (!debianIdentity || !debianIdentity.startsWith("distro erofs ") || !debianIdentity.includes(`size=${debBytes}`)) {
  throw new Error(`Unexpected debian DistroDisk identity: ${debianIdentity}`);
}
console.log(`[preboot] Canonical debian DistroDisk identity: ${debianIdentity}`);

const PRESETS = [
  { key: "1c-1g", cpus: 1, memoryMiB: 1024, shm: false, label: "1 vCPU, 1 GiB (Embed / No-SAB)" },
  { key: "4c-1g", cpus: 4, memoryMiB: 1024, shm: true, label: "4 vCPU, 1 GiB (Default)" },
  { key: "8c-2g", cpus: 8, memoryMiB: 2048, shm: true, label: "8 vCPU, 2 GiB (Power)" },
];
const SMP_CMDLINE = "console=hvc0 rdinit=/init kw_fork_local=0 kw.smp=boot";

const results = {};
const manifestPresets = {};
const fullPresets = {};
let verifiedCdpDevice = null;
let verifiedPgDevice = null;
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-poc-snap-"));

try {
  for (const preset of PRESETS) {
    console.log(`\n============================================================`);
    console.log(`[preset ${preset.key}] Building preboot snapshot (${preset.label}, shm=${preset.shm})`);
    console.log(`============================================================`);

    const slotWdd = path.join(tmpDir, `slot_${preset.key}.img`);
    createSparseFile(slotWdd, DATA_GIB * GiB);

    const tCold0 = performance.now();
    const vm = await createKernel({
      distro: { kind: "file", path: debPath, readOnly: true, sha256: debSha },
      disks: [
        { kind: "file", path: rtPath, readOnly: true, sha256: rtSha },
        { kind: "file", path: phxPath, readOnly: true, sha256: phxSha },
        { kind: "file", path: slotWdd },
        { kind: "file", path: cdpPath, readOnly: true, sha256: cdpSha },
        { kind: "file", path: pgPath, readOnly: true, sha256: pgSha },
      ],
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      ...(preset.cpus > 1 ? { cmdline: SMP_CMDLINE } : {}),
    });

    // Dynamically inspect /dev/wd* to verify exact /dev/wdd, /dev/wde (CDP), /dev/wdf (Postgres) mapping
    const diskProbe = await vm.exec(
      "sh",
      ["-c", 'for d in /dev/wd*; do echo "$d $(blockdev --getsize64 "$d" 2>/dev/null || echo 0)"; done'],
      { user: "root" }
    );
    const diskMap = new Map();
    for (const line of (diskProbe.stdout || "").trim().split("\n").filter(Boolean)) {
      const [dev, sz] = line.trim().split(/\s+/);
      diskMap.set(dev, Number(sz));
    }
    if (diskMap.get("/dev/wdd") !== DATA_GIB * GiB) {
      throw new Error(`Expected /dev/wdd to be ${DATA_GIB * GiB} bytes, got ${diskMap.get("/dev/wdd")} (${diskProbe.stdout})`);
    }
    const cdpDeviceEntry = [...diskMap.entries()].find(([, sz]) => sz === cdpBytes);
    if (!cdpDeviceEntry) {
      throw new Error(`Could not locate cdp-headless.erofs (${cdpBytes} bytes) in /dev/wd*: ${diskProbe.stdout}`);
    }
    const cdpDevice = cdpDeviceEntry[0];
    if (verifiedCdpDevice && verifiedCdpDevice !== cdpDevice) {
      throw new Error(`Inconsistent CDP device across presets: ${verifiedCdpDevice} vs ${cdpDevice}`);
    }
    verifiedCdpDevice = cdpDevice;
    if (cdpDevice !== "/dev/wde") {
      throw new Error(`Expected cdp-headless.erofs at /dev/wde (matching public/cdp_client.js), got ${cdpDevice}`);
    }
    const pgDeviceEntry = [...diskMap.entries()].find(([, sz]) => sz === pgBytes);
    if (!pgDeviceEntry) {
      throw new Error(`Could not locate postgres.erofs (${pgBytes} bytes) in /dev/wd*: ${diskProbe.stdout}`);
    }
    const pgDevice = pgDeviceEntry[0];
    if (verifiedPgDevice && verifiedPgDevice !== pgDevice) {
      throw new Error(`Inconsistent Postgres device across presets: ${verifiedPgDevice} vs ${pgDevice}`);
    }
    verifiedPgDevice = pgDevice;
    if (pgDevice !== "/dev/wdf") {
      throw new Error(`Expected postgres.erofs at /dev/wdf (matching public/workspace_db.js), got ${pgDevice}`);
    }
    console.log(
      `[${preset.key}] Verified block devices: ${JSON.stringify(Object.fromEntries(diskMap))} (cdpHeadless=${cdpDevice}, postgres=${pgDevice})`
    );

    const bootScript = [
      "set -e",
      "mkdir -p /opt/livemd /opt/phx /tmp/ovl/upper /tmp/ovl/work /workspace/app /mnt/local /data /opt/cdp /opt/postgres /opt/expert_cache /etc/profile.d /etc/apt/apt.conf.d",
      "mount -t erofs -o ro /dev/wdb /opt/livemd",
      "mount -t erofs -o ro /dev/wdc /opt/phx",
      "mount -t overlay overlay -o lowerdir=/opt/phx/app,upperdir=/tmp/ovl/upper,workdir=/tmp/ovl/work /workspace/app",

      // Symlinks so Expert finds Hex/Mix archives offline even when Expert.Port scrubs MIX_HOME
      "ln -sfn /opt/phx/mix_home /root/.mix",
      "ln -sfn /opt/phx/hex_home /root/.hex",

      // Leave /opt/cdp, /opt/postgres, /workspace/app/.expert & /opt/expert_cache UNMOUNTED at snapshot time!

      // Add llm.phx.local host entry & start BOTH isolated single-threaded C vsock relays:
      //   - :4099 <-> AF_VSOCK(2, 4099) for BYOK LLM APIs
      //   - :4098 <-> AF_VSOCK(2, 4098) for read-only Hex + Debian APT mirror
      'grep -qE "(^|[[:space:]])llm\\.phx\\.local([[:space:]]|$)" /etc/hosts || printf "\\n127.0.0.1 llm.phx.local\\n" >> /etc/hosts',
      "setsid /opt/phx/bin/llm-vsock-relay 4099 4099 </dev/null >/tmp/llm_vsock_relay.log 2>&1 &",
      "setsid /opt/phx/bin/llm-vsock-relay 4098 4098 </dev/null >/tmp/pkg_vsock_relay.log 2>&1 &",

      // Wait up to 5s for BOTH relays to bind 127.0.0.1:4099 (0100007F:1003) and 127.0.0.1:4098 (0100007F:1002)
      "RELAY_OK=0",
      "for i in $(seq 1 50); do",
      '  if grep -qi "0100007F:1003 " /proc/net/tcp 2>/dev/null && grep -qi "0100007F:1002 " /proc/net/tcp 2>/dev/null; then RELAY_OK=1; break; fi',
      "  sleep 0.1",
      "done",
      'if [ "$RELAY_OK" != "1" ]; then cat /tmp/llm_vsock_relay.log /tmp/pkg_vsock_relay.log 2>/dev/null || true; echo "llm-vsock-relay failed to bind 127.0.0.1:4099 and :4098" >&2; exit 1; fi',

      // Configure Debian APT to use our isolated read-only port 4098 mirror
      "rm -f /etc/apt/sources.list.d/debian.sources",
      "cat > /etc/apt/sources.list <<'APT_SOURCES'",
      "deb http://127.0.0.1:4098/debian trixie main contrib non-free-firmware",
      "deb http://127.0.0.1:4098/debian-security trixie-security main contrib non-free-firmware",
      "APT_SOURCES",
      "cat > /etc/apt/apt.conf.d/99phx-page <<'APT_CONF'",
      'Acquire::Retries "2";',
      'Acquire::http::Pipeline-Depth "0";',
      "APT_CONF",

      // Export runtime environment for login shells & terminal sessions
      "cat > /etc/profile.d/phx_page.sh <<'PROFILE_SH'",
      'export PATH="/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:$PATH"',
      'export LD_LIBRARY_PATH="/opt/phx/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"',
      'export MIX_ENV="dev"',
      'export ELIXIR_EDITOR="true"',
      'export HEX_MIRROR="http://127.0.0.1:4098/hex"',
      'export HEX_HOME="/data/hex"',
      'export MIX_HOME="/data/mix"',
      'export ELIXIR_ERL_OPTIONS="+fnu"',
      "PROFILE_SH",
      "chmod 644 /etc/profile.d/phx_page.sh",

      // Enable 512 MiB zram swap if available so 1 GiB presets have extra safety margin
      'if [ -w /sys/block/zram0/disksize ] && [ "$(cat /sys/block/zram0/disksize 2>/dev/null)" = "0" ]; then',
      '  echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true',
      '  echo 536870912 > /sys/block/zram0/disksize 2>/dev/null && mkswap /dev/zram0 >/dev/null 2>&1 && swapon /dev/zram0 2>/dev/null || true',
      "fi",

      // Start Phoenix via /opt/phx/bin/phx-server-loop supervisor
      "setsid /opt/phx/bin/phx-server-loop </dev/null >/tmp/phoenix.log 2>&1 &",
    ].join("\n");

    const setup = await vm.exec("sh", ["-c", bootScript], { user: "root", timeout: 30000 });
    if ((setup.exitCode ?? setup.code) !== 0) {
      throw new Error(`Setup failed: ${setup.stderr || setup.stdout}`);
    }

    const p4000 = await waitForHttp(vm, "http://127.0.0.1:4000/", 120000);
    const p4007 = await waitForHttp(vm, "http://127.0.0.1:4007/", 60000);
    const coldMs = Math.round(performance.now() - tCold0);
    console.log(`[${preset.key}] Cold boot HTTP ready: total=${coldMs}ms (:4000=${p4000.status}, :4007=${p4007.status})`);

    if (!p4007.text.includes("const checkForUpdate = false;")) {
      throw new Error(`[${preset.key}] Expected :4007 HTML to contain 'const checkForUpdate = false;'`);
    }

    // CRITICAL LiveDebugger Tracer Readiness Gate BEFORE freezing snapshot!
    const tracerGate = await waitForLiveDebuggerTracerReady(vm, { callTimeoutMs: 60000, overallTimeoutMs: 90000 });
    console.log(`[${preset.key}] LiveDebugger Tracer Gate PASSED in ${tracerGate.ms}ms: ${tracerGate.summary}`);
    if (
      !tracerGate.summary.includes("EDITOR=true") ||
      !tracerGate.summary.includes("UPDATE_CHECKS=false") ||
      !tracerGate.summary.includes("API_MODULE=Demo.FastLiveDebuggerModuleAPI")
    ) {
      throw new Error(`[${preset.key}] Unexpected LiveDebugger config: ${tracerGate.summary}`);
    }
    const loadedModsMatch = /LOADED_MODS=(\d+)/.exec(tracerGate.summary);
    const loadedMods = loadedModsMatch ? Number(loadedModsMatch[1]) : null;

    // Assert invariants BEFORE final BEAM GC & snapshot: /opt/cdp, /opt/postgres & Expert overlays UNMOUNTED, BOTH C relays alive
    const preSnapCheck = await vm.exec(
      "sh",
      [
        "-c",
        `
        set -e
        if mountpoint -q /opt/cdp; then echo "ERROR: /opt/cdp must be UNMOUNTED at snapshot time!" >&2; exit 1; fi
        if mountpoint -q /opt/postgres; then echo "ERROR: /opt/postgres must be UNMOUNTED at snapshot time!" >&2; exit 1; fi
        if mountpoint -q /workspace/app/.expert; then echo "ERROR: /workspace/app/.expert must be UNMOUNTED at snapshot time!" >&2; exit 1; fi
        if mountpoint -q /opt/expert_cache; then echo "ERROR: /opt/expert_cache must be UNMOUNTED at snapshot time!" >&2; exit 1; fi
        [ -L /root/.mix ] && [ -L /root/.hex ]
        grep -qi "0100007F:1003 " /proc/net/tcp
        grep -qi "0100007F:1002 " /proc/net/tcp
        [ "$(pgrep -xc llm-vsock-relay)" -eq 2 ]
        [ -s /tmp/phx_supervisor.pid ] && kill -0 "$(cat /tmp/phx_supervisor.pid)"
        [ -s /tmp/phx_server.pid ] && kill -0 "$(cat /tmp/phx_server.pid)"
        [ -f /opt/phx/templates/blank-sqlite/mix.exs ] && [ -f /opt/phx/templates/blank-postgres/mix.exs ]
        [ ! -e /etc/apt/sources.list.d/debian.sources ]
        grep -q "http://127.0.0.1:4098/debian" /etc/apt/sources.list
        [ -f /etc/profile.d/phx_page.sh ]
        if ps -eo comm= | grep -q '^python'; then echo "ERROR: unexpected python process running!" >&2; exit 1; fi
        ${preset.cpus > 1 ? 'grep -q "kw_fork_local=0" /proc/cmdline && grep -q "kw.smp=boot" /proc/cmdline && [ "$(cat /sys/module/kernel/parameters/kw_fork_local)" = "0" ]' : "true"}
        echo "PRE_SNAP_INVARIANTS_OK"
        `,
      ],
      { user: "root" }
    );
    if ((preSnapCheck.exitCode ?? preSnapCheck.code) !== 0 || !(preSnapCheck.stdout || "").includes("PRE_SNAP_INVARIANTS_OK")) {
      throw new Error(`[${preset.key}] Pre-snapshot invariant check failed: ${preSnapCheck.stderr || preSnapCheck.stdout}`);
    }

    // Trigger full BEAM GC across all processes right before freezing; do NOT run free/ps after GC!
    const gcRes = await tidewaveRpc(
      vm,
      900,
      "tools/call",
      {
        name: "project_eval",
        arguments: { code: "Enum.each(Process.list(), &:erlang.garbage_collect/1); :ok" },
      },
      tracerGate.sessionId
    );
    if (gcRes.status !== 200) {
      throw new Error(`[${preset.key}] Pre-snapshot BEAM GC failed: HTTP ${gcRes.status} ${gcRes.text}`);
    }

    console.log(`[${preset.key}] Taking snapshot with { dropCaches: true } (encoding as KWSNAP3 raw)...`);
    const tSnap = performance.now();
    const snap = await vm.snapshot({ dropCaches: true });
    // Mark wdd (index 3: distro=0, wdb=1, wdc=2, wdd=3, wde=4, wdf=5) adoptable so browser OPFS attaches cleanly!
    if (!snap.disks || snap.disks.length !== 6) {
      throw new Error(`[${preset.key}] Expected 6 disks in snapshot header, got ${snap.disks?.length}`);
    }
    snap.disks[3].adopt = true;
    const rawSnap = encodeSnapshot(snap, { format: "kwsnap3", compression: "none" });
    const snapHdr = parseSnapshotHeader(rawSnap);
    if (snapHdr.version !== 3 || snapHdr.pageSize !== 4096 || snapHdr.compression !== "none") {
      throw new Error(
        `[${preset.key}] Unexpected KWSNAP3 header: version=${snapHdr.version}, pageSize=${snapHdr.pageSize}, compression=${snapHdr.compression}`
      );
    }
    const rawPath = path.join(tmpDir, `phx-preboot-${preset.key}.kwsnap`);
    const zstPath = path.join(DIST_DIR, `phx-preboot-${preset.key}.kwsnap.zst`);
    const brPath = path.join(DIST_DIR, `phx-preboot-${preset.key}.kwsnap.br`);
    fs.writeFileSync(rawPath, rawSnap);
    vm.stop();

    execFileSync("zstd", ["-19", "-T0", "--force", rawPath, "-o", zstPath], { stdio: "inherit" });
    const brBuf = zlib.brotliCompressSync(rawSnap, {
      params: {
        [zlib.constants.BROTLI_PARAM_QUALITY]: 6,
        [zlib.constants.BROTLI_PARAM_SIZE_HINT]: rawSnap.byteLength,
      },
    });
    fs.writeFileSync(brPath, brBuf);

    const rawBytes = rawSnap.byteLength;
    const rawMB = +(rawBytes / 1048576).toFixed(2);
    const zstBytes = fs.statSync(zstPath).size;
    const zstMB = +(zstBytes / 1048576).toFixed(2);
    const brBytes = brBuf.byteLength;
    const brMB = +(brBytes / 1048576).toFixed(2);
    const rawSha256 = sha256File(rawPath);
    const zstSha256 = sha256File(zstPath);
    const brSha256 = sha256File(brPath);
    console.log(
      `[${preset.key}] KWSNAP3 saved in ${Math.round(performance.now() - tSnap)} ms (pages=${snapHdr.units}): raw=${rawMB} MB -> zstd-19=${zstMB} MB, brotli-6=${brMB} MB`
    );

    // ---- VERIFY & BENCHMARK DIRECT STREAMING RESTORE + TRACER + HOT-RELOAD + TIDEWAVE + LIVEDEBUGGER ----
    console.log(`[${preset.key}] Benchmarking direct streaming KWSNAP3 restore + Tracer + hot-reload + Tidewave + LiveDebugger...`);
    const tDec = performance.now();
    const restoredRaw = execFileSync("zstd", ["-dc", zstPath], { maxBuffer: 2 * GiB });
    const restoredView = new Uint8Array(restoredRaw.buffer, restoredRaw.byteOffset, restoredRaw.byteLength);
    const decMs = Math.round(performance.now() - tDec);

    const slotVerify = path.join(tmpDir, `verify_${preset.key}.img`);
    createSparseFile(slotVerify, DATA_GIB * GiB);

    const tRes0 = performance.now();
    const vm2 = await createKernel({
      distro: {
        kind: "file",
        path: debPath,
        readOnly: true,
        sha256: debSha,
        identity: debianIdentity,
        lazyOpen: true,
      },
      disks: [
        { kind: "file", path: rtPath, readOnly: true, sha256: rtSha },
        { kind: "file", path: phxPath, readOnly: true, sha256: phxSha },
        { kind: "file", path: slotVerify },
        { kind: "file", path: cdpPath, readOnly: true, sha256: cdpSha },
        { kind: "file", path: pgPath, readOnly: true, sha256: pgSha },
      ],
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      restore: restoredView,
    });
    const vmRestoreMs = Math.round(performance.now() - tRes0);

    const r4000 = await waitForHttp(vm2, "http://127.0.0.1:4000/", 15000);
    const r4007 = await waitForHttp(vm2, "http://127.0.0.1:4007/", 15000);
    const totalRestoreMs = Math.round(performance.now() - tRes0);

    const hasHeexCaller = r4000.text.includes("@caller") || r4000.text.includes("data-phx-loc");
    const updateChecksDisabled = r4007.text.includes("const checkForUpdate = false;");

    // Immediately verify LiveDebugger Tracer is ALREADY alive within 3s timeout (same as TracerStatus!)
    const restoredTracer = await waitForLiveDebuggerTracerReady(vm2, { callTimeoutMs: 3000, overallTimeoutMs: 5000 });
    console.log(`[${preset.key}] Restored Tracer check (${restoredTracer.ms}ms): ${restoredTracer.summary}`);

    // Test Tidewave MCP calls
    const mcpInit = await tidewaveRpc(vm2, 10, "initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "bench", version: "0.2" },
    });
    const mcpToolsRes = await tidewaveRpc(vm2, 11, "tools/list", {}, mcpInit.sessionId);
    const mcpToolNames = (mcpToolsRes.json?.result?.tools || []).map((t) => t.name);

    const mcpEvalRes = await tidewaveRpc(
      vm2,
      12,
      "tools/call",
      { name: "project_eval", arguments: { code: "length(Demo.Tasks.list_tasks())" } },
      mcpInit.sessionId
    );
    const mcpEvalText = extractMcpText(mcpEvalRes);

    // Benchmark 3 rounds of single-file LiveView edit -> Phoenix code_reloader recompile -> HTTP 200
    const reloadTimes = [];
    for (let round = 1; round <= 3; round++) {
      // Advance wall clock > 1s outside timer so Mix's 1-second mtime check sees every edit cleanly
      await new Promise((r) => setTimeout(r, 1100));
      const marker = `BENCH_MARKER_${preset.key}_${round}_${"X".repeat(round)}`;
      const tEdit0 = performance.now();
      await vm2.exec(
        "sh",
        ["-c", `sed -i 's/Browser Task Board.*/${marker}/; s/Task Board.*/${marker}/; s/BENCH_MARKER_.*/${marker}/' /workspace/app/lib/demo_web/live/home_live.ex`],
        { user: "root" }
      );
      const resp = await vm2.fetch("http://127.0.0.1:4000/");
      const html = await resp.text();
      const dt = Math.round(performance.now() - tEdit0);
      const ok = html.includes(marker);
      reloadTimes.push({ round, ms: dt, ok });
      console.log(`[${preset.key}] Hot-reload round ${round}: ${dt} ms (rendered=${ok})`);
    }

    const memAfter = await vm2.exec("sh", ["-c", "free -m | awk 'NR==2{print $3\"/\"$2\" MiB (avail \"$7\" MiB)\"}'"], { user: "root" });
    const rssAfter = await vm2.exec("sh", ["-c", "ps -o rss=,vsz=,comm= -C beam.smp | head -n 1"], { user: "root" });
    const relayRssAfter = await vm2.exec("sh", ["-c", "ps -o rss=,vsz=,comm= -C llm-vsock-relay | head -n 1"], { user: "root" });
    const cmdlineAfter = await vm2.exec(
      "sh",
      ["-c", 'printf "%s|kw_fork_local=%s" "$(cat /proc/cmdline)" "$(cat /sys/module/kernel/parameters/kw_fork_local 2>/dev/null || echo up)"'],
      { user: "root" }
    );
    const restoredCmdline = (cmdlineAfter.stdout || "").trim();
    if (preset.cpus > 1 && (!restoredCmdline.includes("kw_fork_local=0") || !restoredCmdline.includes("kw.smp=boot") || !restoredCmdline.endsWith("|kw_fork_local=0"))) {
      throw new Error(`[${preset.key}] Restored SMP cmdline/kw_fork_local mismatch: ${restoredCmdline}`);
    }

    vm2.stop();

    const avgReloadMs = Math.round(reloadTimes.reduce((s, x) => s + x.ms, 0) / reloadTimes.length);
    results[preset.key] = {
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      label: preset.label,
      snapshotFormat: "kwsnap3",
      snapshotPageSize: snapHdr.pageSize,
      snapshotPages: snapHdr.units,
      coldBootMs: coldMs,
      tracerGateMs: tracerGate.ms,
      loadedMods,
      rawSnapMB: rawMB,
      zstSnapMB: zstMB,
      brSnapMB: brMB,
      zstdDecompressMs: decMs,
      vmRestoreMs,
      http4000Ms: r4000.ms,
      http4007Ms: r4007.ms,
      totalRestoreMs,
      restoredTracerAlive: restoredTracer.summary.includes("TRACER_ALIVE=true"),
      restoredTracerCheckMs: restoredTracer.ms,
      liveDebuggerUpdateChecksDisabled: updateChecksDisabled,
      heexAnnotationsPresent: hasHeexCaller,
      tidewaveHttpStatus: mcpInit.status,
      tidewaveTools: mcpToolNames,
      tidewaveEvalOk: mcpEvalText.includes("3"),
      hotReloadMs: reloadTimes.map((x) => x.ms),
      hotReloadAvgMs: avgReloadMs,
      hotReloadAllOk: reloadTimes.every((x) => x.ok),
      memUsed: memAfter.stdout.trim(),
      beamRssKiB: rssAfter.stdout.trim(),
      relayRssKiB: relayRssAfter.stdout.trim(),
      cmdline: restoredCmdline,
    };

    manifestPresets[preset.key] = {
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      url: `/dist/phx-preboot-${preset.key}.kwsnap.zst`,
      rawBytes,
      rawSha256,
    };

    fullPresets[preset.key] = {
      ...manifestPresets[preset.key],
      format: "kwsnap3",
      pageSize: snapHdr.pageSize,
      pages: snapHdr.units,
      bytes: zstBytes,
      sha256: zstSha256,
      label: preset.label,
      rawUrl: `/dist/phx-preboot-${preset.key}.kwsnap`,
      brUrl: `/dist/phx-preboot-${preset.key}.kwsnap.br`,
      brBytes,
      brSha256,
    };
  }

  const kernels = {};
  for (const variant of ["smp", "up"]) {
    const kPath = path.join(DIST_DIR, `unkernel-${variant}.wasm`);
    if (fs.existsSync(kPath)) {
      kernels[variant] = {
        url: `/dist/unkernel-${variant}.wasm`,
        sha256: sha256File(kPath),
        bytes: fs.statSync(kPath).size,
      };
    }
  }

  const manifest = {
    version: "poc-0.4.0",
    defaultPreset: "4c-1g",
    ...(Object.keys(kernels).length > 0 ? { kernels } : {}),
    images: {
      debian: {
        url: "/distros/debian.erofs",
        bytes: debBytes,
        sha256: debSha,
        identity: debianIdentity,
      },
      livemdRuntime: {
        url: "/distros/livemd-runtime.erofs",
        bytes: rtBytes,
        sha256: rtSha,
      },
      phxPoc: {
        url: "/dist/phx-poc.erofs",
        bytes: phxBytes,
        sha256: phxSha,
      },
      cdpHeadless: {
        url: "/dist/cdp-headless.erofs",
        device: verifiedCdpDevice,
        bytes: cdpBytes,
        sha256: cdpSha,
      },
      postgres: {
        url: "/dist/postgres.erofs",
        device: verifiedPgDevice,
        bytes: pgBytes,
        sha256: pgSha,
      },
    },
    presets: manifestPresets,
  };

  const manifestJson = JSON.stringify(manifest) + "\n";
  const manifestBytes = Buffer.byteLength(manifestJson, "utf8");
  fs.writeFileSync(path.join(DIST_DIR, "manifest.json"), manifestJson);

  const benchReport = {
    version: manifest.version,
    generatedAt: new Date().toISOString(),
    kernels,
    presets: fullPresets,
    benchmark: results,
  };
  fs.writeFileSync(path.join(DIST_DIR, "bench-last.json"), JSON.stringify(benchReport, null, 2) + "\n");

  console.log(`\n[preboot] Wrote dist/manifest.json (${manifestBytes} bytes) & dist/bench-last.json`);
  if (manifestBytes >= 1843) {
    throw new Error(`dist/manifest.json is ${manifestBytes} bytes (expected < 1843 bytes / 1.8 KiB)`);
  }
  console.log("\n================ FINAL BENCHMARK SUMMARY ================");
  console.log(JSON.stringify(results, null, 2));
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
process.exit(0);
