#!/usr/bin/env node
// ============================================================================
// Build & benchmark PostgreSQL 17 preboot snapshots (KWSNAP3) for all 3 presets:
//   - dist/phx-preboot-pg-1c-1g.kwsnap.{zst,br}
//   - dist/phx-preboot-pg-4c-1g.kwsnap.{zst,br}
//   - dist/phx-preboot-pg-8c-2g.kwsnap.{zst,br}
//
// Pre-warms:
//   - /dev/wdf (postgres.erofs) MOUNTED at /opt/postgres + Debian symlinks + postgres user
//   - Demo.Repo compiled with Ecto.Adapters.Postgres + Postgrex loaded in BEAM
//   - LiveDebugger TracingManager Tracer Gate warmed & verified
//   - Demo.Repo cleanly paused (Supervisor.terminate_child) and temp PG stopped & removed
//     so user's persisted /data PostgreSQL 17 cluster attaches with ZERO BEAM restart!
// ============================================================================
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DIST_DIR = path.join(ROOT, "dist");
const DISTRO_DIR =
  process.env.DISTRO_DIR || path.join(ROOT, "distros");
const UNKERNEL_DIR = process.env.UNKERNEL_DIR || path.resolve(ROOT, "../unkernel");

const {
  createKernel,
  encodeSnapshot,
  parseSnapshotHeader,
  DistroDisk,
  FileDisk,
} = await import(path.join(UNKERNEL_DIR, "dist/node.mjs"));

const {
  patchRepoExAdapter,
  patchDevExsRepoConfig,
  patchTestExsRepoConfig,
  ensureMixDep,
} = await import(path.join(ROOT, "public/workspace_db.js"));

const GiB = 1024 * 1024 * 1024;
const DATA_GIB = 8;
const DEFAULT_PG_DB = "example_task_board_dev";

function sha256File(filePath) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.allocUnsafe(1024 * 1024);
  try {
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

function createSparseFile(filePath, sizeBytes) {
  const fd = fs.openSync(filePath, "w");
  try {
    fs.ftruncateSync(fd, sizeBytes);
  } finally {
    fs.closeSync(fd);
  }
}

async function waitForHttp(vm, url, timeoutMs = 120000) {
  const t0 = performance.now();
  let lastInfo = "no response";
  while (performance.now() - t0 < timeoutMs) {
    try {
      const res = await vm.fetch(url);
      const text = await res.text();
      lastInfo = `HTTP ${res.status} (${text.slice(0, 240).replace(/\s+/g, " ")})`;
      if (res.status >= 200 && res.status < 500) {
        return { status: res.status, text, ms: Math.round(performance.now() - t0) };
      }
    } catch (err) {
      lastInfo = err?.message || String(err);
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for ${url} after ${timeoutMs}ms (last: ${lastInfo})`);
}

function parseSseOrJson(text) {
  const trimmed = (text || "").trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      return JSON.parse(trimmed);
    } catch {}
  }
  let last = null;
  for (const line of trimmed.split(/\r?\n/)) {
    if (line.startsWith("data:")) {
      const payload = line.slice(5).trim();
      if (!payload) continue;
      try {
        last = JSON.parse(payload);
      } catch {}
    }
  }
  return last;
}

async function tidewaveRpc(vm, id, method, params, sessionId = null) {
  const headers = {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (sessionId) headers["mcp-session-id"] = sessionId;
  const res = await vm.fetch("http://127.0.0.1:4000/tidewave/mcp", {
    method: "POST",
    headers,
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  const text = await res.text();
  return {
    status: res.status,
    sessionId: res.headers.get("mcp-session-id") || sessionId,
    text,
    json: parseSseOrJson(text),
  };
}

function extractMcpText(rpcRes) {
  const content = rpcRes?.json?.result?.content;
  if (Array.isArray(content)) {
    return content
      .map((c) => (typeof c?.text === "string" ? c.text : ""))
      .join("\n")
      .trim();
  }
  return rpcRes?.text || "";
}

async function waitForLiveDebuggerTracerReady(vm, { callTimeoutMs = 60000, overallTimeoutMs = 90000 } = {}) {
  const t0 = performance.now();
  const initRes = await tidewaveRpc(vm, 100, "initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: "pg-preboot-gate", version: "1.0" },
  });
  if (initRes.status !== 200) {
    throw new Error(`Tidewave initialize failed: HTTP ${initRes.status} ${initRes.text}`);
  }
  const sessionId = initRes.sessionId;

  const probeCode = `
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
        env_editor = System.get_env("ELIXIR_EDITOR")
        "TRACER_ALIVE=#{alive} DBG_PID=#{inspect(dbg_pid)} UPDATE_CHECKS=#{inspect(update_checks)} API_MODULE=#{inspect(api_module)} LOADED_MODS=#{loaded_mods} ENV_EDITOR=#{env_editor}"
    end
  `;

  let lastText = "";
  let reqId = 101;
  while (performance.now() - t0 < overallTimeoutMs) {
    const res = await tidewaveRpc(
      vm,
      reqId++,
      "tools/call",
      { name: "project_eval", arguments: { code: probeCode } },
      sessionId
    );
    lastText = extractMcpText(res);
    if (res.status === 200 && lastText.includes("TRACER_ALIVE=true")) {
      return { sessionId, ms: Math.round(performance.now() - t0), summary: lastText };
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`LiveDebugger Tracer Gate failed: ${lastText}`);
}

const manifestPath = path.join(DIST_DIR, "manifest.json");
if (!fs.existsSync(manifestPath)) {
  throw new Error(`Missing ${manifestPath}; run build_preboot_and_bench.mjs first`);
}
const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

const debPath = path.join(DISTRO_DIR, "debian.erofs");
const rtPath = path.join(DISTRO_DIR, "livemd-runtime.erofs");
const phxPath = path.join(DIST_DIR, "phx-poc.erofs");
const cdpPath = path.join(DIST_DIR, "cdp-headless.erofs");
const pgPath = path.join(DIST_DIR, "postgres.erofs");

for (const p of [debPath, rtPath, phxPath, cdpPath, pgPath]) {
  if (!fs.existsSync(p)) throw new Error(`Missing required image: ${p}`);
}

const debSha = manifest.images.debian.sha256 || sha256File(debPath);
const rtSha = manifest.images.livemdRuntime.sha256 || sha256File(rtPath);
const phxSha = manifest.images.phxPoc.sha256 || sha256File(phxPath);
const cdpSha = manifest.images.cdpHeadless.sha256 || sha256File(cdpPath);
const pgSha = manifest.images.postgres.sha256 || sha256File(pgPath);
const cdpBytes = fs.statSync(cdpPath).size;
const pgBytes = fs.statSync(pgPath).size;

let debianIdentity = manifest.images.debian.identity;
if (!debianIdentity) {
  const debIdentityFile = new FileDisk(debPath, { readOnly: true });
  const debIdentityDisk = await DistroDisk.open(debIdentityFile, { sha256: debSha });
  debianIdentity = debIdentityDisk.info.identity;
  debIdentityDisk.close();
}

const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
const pgEnvContent = [
  "# Generated by phx.page workspace controller",
  'export HEX_MIRROR="http://127.0.0.1:4098/hex"',
  'if mountpoint -q /data 2>/dev/null || [ ! -d /opt/phx/hex_home ]; then',
  '  export HEX_HOME="/data/hex"',
  "else",
  '  export HEX_HOME="/opt/phx/hex_home"',
  "fi",
  'if mountpoint -q /data 2>/dev/null || [ ! -d /opt/phx/mix_home ]; then',
  '  export MIX_HOME="/data/mix"',
  "else",
  '  export MIX_HOME="/opt/phx/mix_home"',
  "fi",
  "unset PHX_DB_PATH",
  `export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/${DEFAULT_PG_DB}'`,
  'export PGHOST="127.0.0.1"',
  'export PGPORT="5432"',
  'export PGUSER="postgres"',
  'export PGPASSWORD="postgres"',
  `export PGDATABASE='${DEFAULT_PG_DB}'`,
  `export PHX_PG_DATABASE='${DEFAULT_PG_DB}'`,
  'export POSTGRES_HOST="127.0.0.1"',
  'export POSTGRES_PORT="5432"',
  'export POSTGRES_USER="postgres"',
  'export POSTGRES_PASSWORD="postgres"',
  `export POSTGRES_DB='${DEFAULT_PG_DB}'`,
  "",
].join("\n");

const PRESETS = [
  { key: "1c-1g", cpus: 1, memoryMiB: 1024, shm: false, label: "1 vCPU, 1 GiB (PG 17)" },
  { key: "4c-1g", cpus: 4, memoryMiB: 1024, shm: true, label: "4 vCPU, 1 GiB (PG 17)" },
  { key: "8c-2g", cpus: 8, memoryMiB: 2048, shm: true, label: "8 vCPU, 2 GiB (PG 17)" },
];
const SMP_CMDLINE = "console=hvc0 rdinit=/init kw_fork_local=0 kw.smp=boot";

const pgResults = {};
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-pg-snap-"));

try {
  for (const preset of PRESETS) {
    console.log(`\n============================================================`);
    console.log(`[pg-preset ${preset.key}] Building PostgreSQL 17 preboot snapshot (${preset.label})`);
    console.log(`============================================================`);

    const slotWdd = path.join(tmpDir, `slot_pg_${preset.key}.img`);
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

    // Verify /dev/wdd (8 GiB data), /dev/wde (CDP), /dev/wdf (Postgres) mapping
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
      throw new Error(`Expected /dev/wdd to be ${DATA_GIB * GiB} bytes, got ${diskMap.get("/dev/wdd")}`);
    }
    if (diskMap.get("/dev/wde") !== cdpBytes) {
      throw new Error(`Expected /dev/wde to be cdp-headless.erofs (${cdpBytes} bytes), got ${diskMap.get("/dev/wde")}`);
    }
    if (diskMap.get("/dev/wdf") !== pgBytes) {
      throw new Error(`Expected /dev/wdf to be postgres.erofs (${pgBytes} bytes), got ${diskMap.get("/dev/wdf")}`);
    }

    const mountScript = [
      "set -e",
      "mkdir -p /opt/livemd /opt/phx /tmp/ovl/upper /tmp/ovl/work /workspace/app /mnt/local /data /opt/cdp /opt/postgres /opt/expert_cache /etc/profile.d /etc/apt/apt.conf.d",
      "mount -t erofs -o ro /dev/wdb /opt/livemd",
      "mount -t erofs -o ro /dev/wdc /opt/phx",
      "mount -t erofs -o ro /dev/wdf /opt/postgres",
      "mount -t overlay overlay -o lowerdir=/opt/phx/app,upperdir=/tmp/ovl/upper,workdir=/tmp/ovl/work /workspace/app",
      "ln -sfn /opt/phx/mix_home /root/.mix",
      "ln -sfn /opt/phx/hex_home /root/.hex",

      // Start BOTH isolated single-threaded C vsock relays
      'grep -qE "(^|[[:space:]])llm\\.phx\\.local([[:space:]]|$)" /etc/hosts || printf "\\n127.0.0.1 llm.phx.local\\n" >> /etc/hosts',
      "setsid /opt/phx/bin/llm-vsock-relay 4099 4099 </dev/null >/tmp/llm_vsock_relay.log 2>&1 &",
      "setsid /opt/phx/bin/llm-vsock-relay 4098 4098 </dev/null >/tmp/pkg_vsock_relay.log 2>&1 &",
      "RELAY_OK=0",
      "for i in $(seq 1 50); do",
      '  if grep -qi "0100007F:1003 " /proc/net/tcp 2>/dev/null && grep -qi "0100007F:1002 " /proc/net/tcp 2>/dev/null; then RELAY_OK=1; break; fi',
      "  sleep 0.1",
      "done",
      'if [ "$RELAY_OK" != "1" ]; then echo "llm-vsock-relay failed" >&2; exit 1; fi',

      // Configure APT & shell profile
      "rm -f /etc/apt/sources.list.d/debian.sources",
      "cat > /etc/apt/sources.list <<'APT_SOURCES'",
      "deb http://127.0.0.1:4098/debian trixie main contrib non-free-firmware",
      "deb http://127.0.0.1:4098/debian-security trixie-security main contrib non-free-firmware",
      "APT_SOURCES",
      "cat > /etc/apt/apt.conf.d/99phx-page <<'APT_CONF'",
      'Acquire::Retries "2";',
      'Acquire::http::Pipeline-Depth "0";',
      "APT_CONF",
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

      // Enable 512 MiB zram swap if available
      'if [ -w /sys/block/zram0/disksize ] && [ "$(cat /sys/block/zram0/disksize 2>/dev/null)" = "0" ]; then',
      '  echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true',
      '  echo 536870912 > /sys/block/zram0/disksize 2>/dev/null && mkswap /dev/zram0 >/dev/null 2>&1 && swapon /dev/zram0 2>/dev/null || true',
      "fi",
    ].join("\n");

    const mountRes = await vm.exec("sh", ["-c", mountScript], { user: "root", timeout: 60000 });
    if ((mountRes.exitCode ?? mountRes.code) !== 0) {
      throw new Error(`PG mount setup failed: ${mountRes.stderr || mountRes.stdout}`);
    }

    // Read base files DIRECTLY from mounted /opt/phx/app (phx-poc.erofs) and patch with workspace_db.js
    // so the PG preboot snapshot matches SQLite->PG user workspaces 100% byte-for-byte!
    const readGuest = async (p) => {
      const r = await vm.exec("cat", [p], { user: "root" });
      if ((r.exitCode ?? r.code) !== 0) throw new Error(`Failed reading ${p}: ${r.stderr}`);
      return r.stdout;
    };
    const srcMix = await readGuest("/opt/phx/app/mix.exs");
    const srcRepo = await readGuest("/opt/phx/app/lib/demo/repo.ex");
    const srcDev = await readGuest("/opt/phx/app/config/dev.exs");
    const srcTest = await readGuest("/opt/phx/app/config/test.exs");

    const mixPatch = ensureMixDep(srcMix, "postgrex", ">= 0.0.0");
    const repoPatch = patchRepoExAdapter(srcRepo, "postgres");
    const devPatch = patchDevExsRepoConfig(srcDev, {
      otpApp: "demo",
      repoModule: "Demo.Repo",
      targetEngine: "postgres",
      dbName: DEFAULT_PG_DB,
    });
    const testPatch = patchTestExsRepoConfig(srcTest, {
      otpApp: "demo",
      repoModule: "Demo.Repo",
      targetEngine: "postgres",
      dbName: DEFAULT_PG_DB,
    });

    for (const [name, p] of [
      ["mix.exs", mixPatch],
      ["lib/demo/repo.ex", repoPatch],
      ["config/dev.exs", devPatch],
      ["config/test.exs", testPatch],
    ]) {
      if (!p.ok) throw new Error(`Failed to patch ${name} for PG preboot: ${p.reason || "unknown"}`);
    }

    const bootScript = [
      "set -e",
      // Patch /workspace/app to PostgreSQL 17 adapter & config (exact parity with workspace_db.js!)
      `printf '%s' '${b64(mixPatch.content)}' | base64 -d > /workspace/app/mix.exs`,
      `printf '%s' '${b64(repoPatch.content)}' | base64 -d > /workspace/app/lib/demo/repo.ex`,
      `printf '%s' '${b64(devPatch.content)}' | base64 -d > /workspace/app/config/dev.exs`,
      `printf '%s' '${b64(testPatch.content)}' | base64 -d > /workspace/app/config/test.exs`,
      `printf '%s' '${b64(pgEnvContent)}' | base64 -d > /tmp/phx_env.sh && chmod 600 /tmp/phx_env.sh`,

      // Start temporary PostgreSQL 17 cluster on /tmp/pg_preboot_tmp, compile & migrate once
      "rm -rf /tmp/pg_preboot_tmp /workspace/app/_build/dev/lib/demo",
      "/opt/postgres/bin/pg-start /tmp/pg_preboot_tmp",
      `/opt/postgres/bin/pg-ensure-db '${DEFAULT_PG_DB}'`,
      "export PATH='/opt/postgres/bin:/opt/phx/bin:/opt/livemd/elixir/bin:/opt/livemd/erlang/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'",
      "export LD_LIBRARY_PATH='/opt/phx/lib'",
      "export MIX_ENV='dev'",
      "export ELIXIR_EDITOR='true'",
      "export ELIXIR_ERL_OPTIONS='+fnu'",
      "export HEX_HOME='/opt/phx/hex_home'",
      "export MIX_HOME='/opt/phx/mix_home'",
      `export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/${DEFAULT_PG_DB}'`,
      "cd /workspace/app",
      "mix do compile, ecto.create, ecto.migrate, run priv/repo/seeds.exs",

      // Start Phoenix via /opt/phx/bin/phx-server-loop supervisor (--no-compile since already compiled)
      "rm -f /tmp/phx_need_compile /tmp/phx_restarting",
      "setsid /opt/phx/bin/phx-server-loop </dev/null >/tmp/phoenix.log 2>&1 &",
    ].join("\n");

    const setup = await vm.exec("sh", ["-c", bootScript], { user: "root", timeout: 180000 });
    if ((setup.exitCode ?? setup.code) !== 0) {
      throw new Error(`PG setup failed: ${setup.stderr || setup.stdout}`);
    }

    const p4000 = await waitForHttp(vm, "http://127.0.0.1:4000/", 120000);
    const p4007 = await waitForHttp(vm, "http://127.0.0.1:4007/", 60000);
    const coldMs = Math.round(performance.now() - tCold0);
    console.log(`[pg-${preset.key}] Cold PG boot ready in ${coldMs}ms (:4000=${p4000.status}, :4007=${p4007.status})`);

    const tracerGate = await waitForLiveDebuggerTracerReady(vm, { callTimeoutMs: 60000, overallTimeoutMs: 90000 });
    console.log(`[pg-${preset.key}] LiveDebugger Tracer Gate PASSED in ${tracerGate.ms}ms`);

    // Verify PostgreSQL adapter & seeded tasks BEFORE pausing Demo.Repo
    const pgCheckRes = await tidewaveRpc(
      vm,
      200,
      "tools/call",
      {
        name: "project_eval",
        arguments: {
          code: `adapter = Demo.Repo.__adapter__(); count = length(Demo.Tasks.list_tasks()); "ADAPTER=#{inspect(adapter)} COUNT=#{count}"`,
        },
      },
      tracerGate.sessionId
    );
    const pgCheckText = extractMcpText(pgCheckRes);
    if (!pgCheckText.includes("Ecto.Adapters.Postgres") || !pgCheckText.includes("COUNT=3")) {
      throw new Error(`[pg-${preset.key}] Unexpected PG adapter/tasks pre-check: ${pgCheckText}`);
    }
    console.log(`[pg-${preset.key}] Verified preboot PG query: ${pgCheckText}`);

    // Pause Demo.Repo cleanly under Demo.Supervisor BEFORE stopping temporary PG cluster
    const pauseRes = await tidewaveRpc(
      vm,
      201,
      "tools/call",
      {
        name: "project_eval",
        arguments: {
          code: `:ok = Supervisor.terminate_child(Demo.Supervisor, Demo.Repo); is_nil(Process.whereis(Demo.Repo))`,
        },
      },
      tracerGate.sessionId
    );
    const pauseText = extractMcpText(pauseRes);
    if (
      pauseRes.status !== 200 ||
      pauseRes.json?.result?.isError ||
      !pauseText.includes("true")
    ) {
      throw new Error(`[pg-${preset.key}] Failed to pause Demo.Repo before snapshot: HTTP ${pauseRes.status} ${pauseText}`);
    }

    // Stop temporary PG cluster cleanly, delete /tmp/pg_preboot_tmp, verify all invariants
    const cleanupAndCheck = await vm.exec(
      "sh",
      [
        "-c",
        `
        set -e
        /opt/postgres/bin/pg-stop /tmp/pg_preboot_tmp
        rm -rf /tmp/pg_preboot_tmp /tmp/postgres.log /tmp/.s.PGSQL.5432 /tmp/.s.PGSQL.5432.lock
        if [ -e /tmp/pg_preboot_tmp ]; then
          echo "ERROR: /tmp/pg_preboot_tmp still exists at snapshot time!" >&2
          exit 1
        fi
        if pgrep -x postgres >/dev/null 2>&1 || pgrep -x postmaster >/dev/null 2>&1; then
          echo "ERROR: postgres process still running at snapshot time!" >&2
          exit 1
        fi
        if [ -e /tmp/.s.PGSQL.5432 ] || [ -e /tmp/.s.PGSQL.5432.lock ]; then
          echo "ERROR: stale PG socket/lock left in /tmp!" >&2
          exit 1
        fi
        if mountpoint -q /data; then echo "ERROR: /data must be UNMOUNTED!" >&2; exit 1; fi
        if mountpoint -q /opt/cdp; then echo "ERROR: /opt/cdp must be UNMOUNTED!" >&2; exit 1; fi
        if ! mountpoint -q /opt/postgres; then echo "ERROR: /opt/postgres must be MOUNTED!" >&2; exit 1; fi
        if mountpoint -q /workspace/app/.expert; then echo "ERROR: .expert must be UNMOUNTED!" >&2; exit 1; fi
        if mountpoint -q /opt/expert_cache; then echo "ERROR: /opt/expert_cache must be UNMOUNTED!" >&2; exit 1; fi
        [ -L /root/.mix ] && [ -L /root/.hex ]
        [ "$(pgrep -xc llm-vsock-relay)" -eq 2 ]
        [ -s /tmp/phx_supervisor.pid ] && kill -0 "$(cat /tmp/phx_supervisor.pid)"
        [ -s /tmp/phx_server.pid ] && kill -0 "$(cat /tmp/phx_server.pid)"
        ${preset.cpus > 1 ? 'grep -q "kw_fork_local=0" /proc/cmdline && grep -q "kw.smp=boot" /proc/cmdline && [ "$(cat /sys/module/kernel/parameters/kw_fork_local)" = "0" ]' : "true"}
        echo "PG_PRE_SNAP_INVARIANTS_OK"
        `,
      ],
      { user: "root" }
    );
    if ((cleanupAndCheck.exitCode ?? cleanupAndCheck.code) !== 0 || !(cleanupAndCheck.stdout || "").includes("PG_PRE_SNAP_INVARIANTS_OK")) {
      throw new Error(`[pg-${preset.key}] Pre-snap invariant check failed: ${cleanupAndCheck.stderr || cleanupAndCheck.stdout}`);
    }

    // Full BEAM GC right before freezing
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
      throw new Error(`[pg-${preset.key}] Pre-snapshot BEAM GC failed: HTTP ${gcRes.status}`);
    }

    console.log(`[pg-${preset.key}] Taking KWSNAP3 snapshot...`);
    const tSnap = performance.now();
    const snap = await vm.snapshot({ dropCaches: true });
    if (!snap.disks || snap.disks.length !== 6) {
      throw new Error(`[pg-${preset.key}] Expected 6 disks in snapshot header, got ${snap.disks?.length}`);
    }
    snap.disks[3].adopt = true;
    const rawSnap = encodeSnapshot(snap, { format: "kwsnap3", compression: "none" });
    const snapHdr = parseSnapshotHeader(rawSnap);
    if (snapHdr.version !== 3 || snapHdr.pageSize !== 4096 || snapHdr.compression !== "none") {
      throw new Error(`[pg-${preset.key}] Unexpected KWSNAP3 header`);
    }
    const rawPath = path.join(tmpDir, `phx-preboot-pg-${preset.key}.kwsnap`);
    const zstPath = path.join(DIST_DIR, `phx-preboot-pg-${preset.key}.kwsnap.zst`);
    const brPath = path.join(DIST_DIR, `phx-preboot-pg-${preset.key}.kwsnap.br`);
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
    console.log(
      `[pg-${preset.key}] Saved in ${Math.round(performance.now() - tSnap)}ms: raw=${rawMB} MB -> zstd-19=${zstMB} MB, brotli-6=${brMB} MB`
    );

    // ---- LIVE END-TO-END RESTORE VERIFICATION (ZERO BEAM RESTART!) ----
    console.log(`[pg-${preset.key}] Verifying restore + /data PG start + hot Demo.Repo resume (ZERO BEAM restart)...`);
    const restoredRaw = execFileSync("zstd", ["-dc", zstPath], { maxBuffer: 2 * GiB });
    const restoredView = new Uint8Array(restoredRaw.buffer, restoredRaw.byteOffset, restoredRaw.byteLength);

    const slotVerify = path.join(tmpDir, `verify_pg_${preset.key}.img`);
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

    const tPg0 = performance.now();
    const mountAndPg = await vm2.exec(
      "sh",
      [
        "-c",
        `
        set -e
        export PATH="/usr/sbin:/sbin:/usr/bin:/bin"
        mkdir -p /data
        if command -v mke2fs >/dev/null 2>&1 && [ -b /dev/wdd ]; then
          mke2fs -t ext4 -q -F -m 0 -E nodiscard /dev/wdd 256M
          mount -t ext4 -o noatime,commit=1 /dev/wdd /data
        else
          mount -t tmpfs -o size=256m tmpfs /data
        fi
        mkdir -p /data/databases/postgres
        /opt/postgres/bin/pg-start /data/databases/postgres/17/main
        /opt/postgres/bin/pg-ensure-db '${DEFAULT_PG_DB}'
        echo "PG_DATA_READY"
        `,
      ],
      { user: "root", timeout: 60000 }
    );
    if ((mountAndPg.exitCode ?? mountAndPg.code) !== 0 || !(mountAndPg.stdout || "").includes("PG_DATA_READY")) {
      throw new Error(`[pg-${preset.key}] Restore PG start failed: ${mountAndPg.stderr || mountAndPg.stdout}`);
    }
    const pgStartMs = Math.round(performance.now() - tPg0);

    // Hot-resume Demo.Repo inside the ALREADY-RUNNING prebooted BEAM (zero BEAM restart!)
    const tRepo0 = performance.now();
    const mcpInit = await tidewaveRpc(vm2, 300, "initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "pg-verify", version: "1.0" },
    });
    const resumeEval = await tidewaveRpc(
      vm2,
      301,
      "tools/call",
      {
        name: "project_eval",
        arguments: {
          code: `
pg_url = "postgres://postgres:postgres@127.0.0.1:5432/${DEFAULT_PG_DB}"
cfg = Application.get_env(:demo, Demo.Repo, []) |> Keyword.put(:url, pg_url)
Application.put_env(:demo, Demo.Repo, cfg)
{:ok, _} = Supervisor.restart_child(Demo.Supervisor, Demo.Repo)
migrations_dir = Path.join(:code.priv_dir(:demo) |> to_string(), "repo/migrations")
_ = Ecto.Migrator.run(Demo.Repo, migrations_dir, :up, all: true)
{:ok, _} = Demo.Tasks.create_task(%{title: "PG Preboot Verified Task", priority: "high"})
titles = Enum.map(Demo.Tasks.list_tasks(), & &1.title)
"ADAPTER=#{inspect(Demo.Repo.__adapter__())} TITLES=#{inspect(titles)}"
`,
        },
      },
      mcpInit.sessionId
    );
    const resumeText = extractMcpText(resumeEval);
    const repoResumeMs = Math.round(performance.now() - tRepo0);
    if (!resumeText.includes("Ecto.Adapters.Postgres") || !resumeText.includes("PG Preboot Verified Task")) {
      throw new Error(`[pg-${preset.key}] Hot Demo.Repo resume failed: ${resumeText}`);
    }

    const r4000 = await waitForHttp(vm2, "http://127.0.0.1:4000/", 10000);
    const r4007 = await waitForHttp(vm2, "http://127.0.0.1:4007/", 10000);
    if (!r4000.text.includes("PG Preboot Verified Task")) {
      throw new Error(`[pg-${preset.key}] HTTP :4000 did not render PG task after hot resume`);
    }
    const restoredTracer = await waitForLiveDebuggerTracerReady(vm2, { callTimeoutMs: 3000, overallTimeoutMs: 5000 });
    const cmdlineAfter = await vm2.exec(
      "sh",
      ["-c", 'printf "%s|kw_fork_local=%s" "$(cat /proc/cmdline)" "$(cat /sys/module/kernel/parameters/kw_fork_local 2>/dev/null || echo up)"'],
      { user: "root" }
    );
    const restoredCmdline = (cmdlineAfter.stdout || "").trim();
    if (preset.cpus > 1 && (!restoredCmdline.includes("kw_fork_local=0") || !restoredCmdline.includes("kw.smp=boot") || !restoredCmdline.endsWith("|kw_fork_local=0"))) {
      throw new Error(`[pg-${preset.key}] Restored SMP cmdline/kw_fork_local mismatch: ${restoredCmdline}`);
    }
    vm2.stop();

    console.log(
      `[pg-${preset.key}] VERIFIED ZERO-RESTART PG RESTORE! restore=${vmRestoreMs}ms, pgInitAndStart=${pgStartMs}ms, repoResume=${repoResumeMs}ms, :4000=${r4000.ms}ms, tracer=${restoredTracer.ms}ms`
    );

    pgResults[preset.key] = {
      rawMB,
      zstMB,
      brMB,
      rawBytes,
      rawSha256,
      vmRestoreMs,
      pgInitAndStartMs: pgStartMs,
      repoResumeMs,
      http4000Ms: r4000.ms,
      http4007Ms: r4007.ms,
      tracerMs: restoredTracer.ms,
      cmdline: restoredCmdline,
    };

    if (!manifest.presets[preset.key]) {
      throw new Error(`Preset ${preset.key} missing from dist/manifest.json`);
    }
    manifest.presets[preset.key].postgres = {
      url: `/dist/phx-preboot-pg-${preset.key}.kwsnap.zst`,
      rawBytes,
      rawSha256,
    };
  }

  const nextManifestJson = JSON.stringify(manifest) + "\n";
  const manifestTmp = `${manifestPath}.tmp.${process.pid}`;
  fs.writeFileSync(manifestTmp, nextManifestJson);
  fs.renameSync(manifestTmp, manifestPath);
  console.log(`\n[pg-preboot] Updated ${manifestPath} (${Buffer.byteLength(nextManifestJson, "utf8")} bytes)`);
  console.log(JSON.stringify(pgResults, null, 2));
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
process.exit(0);
