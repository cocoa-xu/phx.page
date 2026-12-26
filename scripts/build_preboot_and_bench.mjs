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
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import {
  importUnkernelNode,
  sha256File,
  createSparseFile,
  waitForHttp,
  tidewaveRpc,
  extractMcpText,
} from "./lib/vm_helpers.mjs";
import {
  GiB,
  DATA_GIB,
  PRESETS,
  SMP_CMDLINE,
  resolveDebianIdentity,
  verifyPrebootDiskMap,
  basePrebootShellCommands,
  waitForLiveDebuggerTracerReady,
  runFullBeamGc,
  saveAndCompressKwsnap3,
  writeJsonAtomic,
  assertManifestByteBudget,
} from "./lib/preboot_common.mjs";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const DIST_DIR = path.join(POC_DIR, "dist");

const { createKernel, encodeSnapshot, parseSnapshotHeader, DistroDisk, FileDisk } =
  await importUnkernelNode(POC_DIR);

const debPath = path.join(DISTRO_DIR, "debian.erofs");
const rtPath = path.join(DISTRO_DIR, "livemd-runtime.erofs");
const phxPath = path.join(DIST_DIR, "phx-poc.erofs");
const cdpPath = path.join(DIST_DIR, "cdp-headless.erofs");
const pg17Path = fs.existsSync(path.join(DIST_DIR, "postgres-17.erofs"))
  ? path.join(DIST_DIR, "postgres-17.erofs")
  : path.join(DIST_DIR, "postgres.erofs");
const pg18Path = path.join(DIST_DIR, "postgres-18.erofs");
const pg19Path = path.join(DIST_DIR, "postgres-19.erofs");

for (const p of [debPath, rtPath, phxPath, cdpPath, pg17Path, pg18Path, pg19Path]) {
  if (!fs.existsSync(p)) throw new Error(`Missing required image: ${p}`);
}

const debBytes = fs.statSync(debPath).size;
const rtBytes = fs.statSync(rtPath).size;
const phxBytes = fs.statSync(phxPath).size;
const cdpBytes = fs.statSync(cdpPath).size;
const pgBytes = fs.statSync(pg17Path).size;
const pg18Bytes = fs.statSync(pg18Path).size;
const pg19Bytes = fs.statSync(pg19Path).size;

console.log("[preboot] Computing SHA-256 of EROFS images...");
const debSha = sha256File(debPath);
const rtSha = sha256File(rtPath);
const phxSha = sha256File(phxPath);
const cdpSha = sha256File(cdpPath);
const pgSha = sha256File(pg17Path);
const pg18Sha = sha256File(pg18Path);
const pg19Sha = sha256File(pg19Path);

const debianIdentity = await resolveDebianIdentity(debPath, debSha, { DistroDisk, FileDisk });
console.log(`[preboot] Canonical debian DistroDisk identity ${debianIdentity}`);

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
        { kind: "file", path: pg17Path, readOnly: true, sha256: pgSha },
        { kind: "file", path: pg18Path, readOnly: true, sha256: pg18Sha },
        { kind: "file", path: pg19Path, readOnly: true, sha256: pg19Sha },
      ],
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      net: { kind: "net", backend: { kind: "offline" } },
      ...(preset.cpus > 1 ? { cmdline: SMP_CMDLINE } : {}),
    });

    const { diskMap, cdpDevice, pgDevice } = await verifyPrebootDiskMap(vm, {
      cdpBytes,
      pgBytes,
      pg18Bytes,
      pg19Bytes,
    });
    if (verifiedCdpDevice && verifiedCdpDevice !== cdpDevice) {
      throw new Error(`Inconsistent CDP device across presets ${verifiedCdpDevice} vs ${cdpDevice}`);
    }
    verifiedCdpDevice = cdpDevice;
    if (verifiedPgDevice && verifiedPgDevice !== pgDevice) {
      throw new Error(`Inconsistent Postgres device across presets ${verifiedPgDevice} vs ${pgDevice}`);
    }
    verifiedPgDevice = pgDevice;
    console.log(
      `[${preset.key}] Verified block devices ${JSON.stringify(Object.fromEntries(diskMap))} (cdpHeadless=${cdpDevice}, postgres=${pgDevice})`
    );

    const bootScript = [
      ...basePrebootShellCommands({ mountPostgres: false }),
      "setsid /opt/phx/bin/phx-server-loop </dev/null >/tmp/phoenix.log 2>&1 &",
    ].join("\n");

    const setup = await vm.exec("sh", ["-c", bootScript], { user: "root", timeout: 30000 });
    if ((setup.exitCode ?? setup.code) !== 0) {
      throw new Error(`Setup failed: ${setup.stderr || setup.stdout}`);
    }

    const p4000 = await waitForHttp(vm, "http://127.0.0.1:4000/", 120000, { tailLogOnTimeout: true });
    const p4007 = await waitForHttp(vm, "http://127.0.0.1:4007/", 60000, { tailLogOnTimeout: true });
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
        ip -4 addr show dev eth0 | grep -q "inet "
        ip route show default | grep -q "eth0"
        grep -q "nameserver" /etc/resolv.conf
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

    await runFullBeamGc(vm, tracerGate.sessionId, preset.key);

    console.log(`[${preset.key}] Taking snapshot with { dropCaches: true } (encoding as KWSNAP3 raw)...`);
    const {
      snapHdr,
      zstPath,
      saveMs,
      rawBytes,
      rawMB,
      zstBytes,
      zstMB,
      brBytes,
      brMB,
      rawSha256,
      zstSha256,
      brSha256,
    } = await saveAndCompressKwsnap3(vm, {
      tmpDir,
      distDir: DIST_DIR,
      baseName: `phx-preboot-${preset.key}`,
      encodeSnapshot,
      parseSnapshotHeader,
      expectedDiskCount: 8,
    });
    console.log(
      `[${preset.key}] KWSNAP3 saved in ${saveMs} ms (pages=${snapHdr.units}) raw=${rawMB} MB -> zstd-19=${zstMB} MB, brotli-6=${brMB} MB`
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
        { kind: "file", path: pg17Path, readOnly: true, sha256: pgSha },
        { kind: "file", path: pg18Path, readOnly: true, sha256: pg18Sha },
        { kind: "file", path: pg19Path, readOnly: true, sha256: pg19Sha },
      ],
      cpus: preset.cpus,
      memoryMiB: preset.memoryMiB,
      shm: preset.shm,
      net: { kind: "net", backend: { kind: "offline" } },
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
      net: true,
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
    defaultPgMajor: 19,
    net: true,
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
        url: "/dist/postgres-17.erofs",
        device: verifiedPgDevice,
        bytes: pgBytes,
        sha256: pgSha,
      },
      postgres18: {
        url: "/dist/postgres-18.erofs",
        device: "/dev/wdg",
        bytes: pg18Bytes,
        sha256: pg18Sha,
      },
      postgres19: {
        url: "/dist/postgres-19.erofs",
        device: "/dev/wdh",
        bytes: pg19Bytes,
        sha256: pg19Sha,
      },
    },
    presets: manifestPresets,
  };

  const manifestBytes = writeJsonAtomic(path.join(DIST_DIR, "manifest.json"), manifest);
  assertManifestByteBudget(manifest, manifestBytes);

  const benchReport = {
    version: manifest.version,
    generatedAt: new Date().toISOString(),
    kernels,
    presets: fullPresets,
    benchmark: results,
  };
  writeJsonAtomic(path.join(DIST_DIR, "bench-last.json"), benchReport, { pretty: true });

  console.log(`\n[preboot] Wrote dist/manifest.json (${manifestBytes} bytes) & dist/bench-last.json`);
  console.log("\n================ FINAL BENCHMARK SUMMARY ================");
  console.log(JSON.stringify(results, null, 2));
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
process.exit(0);
