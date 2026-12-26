import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { sha256File, tidewaveRpc, extractMcpText } from "./vm_helpers.mjs";

export const GiB = 1024 * 1024 * 1024;
export const DATA_GIB = 8;
export const SMP_CMDLINE = "console=hvc0 rdinit=/init kw_fork_local=0 kw.smp=boot";
export const MAX_MANIFEST_BYTES_SQLITE = 1843;
export const MAX_MANIFEST_BYTES_WITH_PG = 3072;

export const PRESETS = Object.freeze([
  Object.freeze({ key: "1c-1g", cpus: 1, memoryMiB: 1024, shm: false, label: "1 vCPU, 1 GiB (Embed / No-SAB)" }),
  Object.freeze({ key: "4c-1g", cpus: 4, memoryMiB: 1024, shm: true, label: "4 vCPU, 1 GiB (Default)" }),
  Object.freeze({ key: "8c-2g", cpus: 8, memoryMiB: 2048, shm: true, label: "8 vCPU, 2 GiB (Power)" }),
]);

export function writeJsonAtomic(filePath, obj, { pretty = false } = {}) {
  const json = (pretty ? JSON.stringify(obj, null, 2) : JSON.stringify(obj)) + "\n";
  const tmpPath = `${filePath}.tmp.${process.pid}`;
  fs.writeFileSync(tmpPath, json);
  fs.renameSync(tmpPath, filePath);
  return Buffer.byteLength(json, "utf8");
}

export function assertManifestByteBudget(manifest, manifestBytes) {
  const hasPgPresets = Object.values(manifest?.presets || {}).some((p) => Boolean(p?.postgres));
  const hasMultiPgImages = Boolean(manifest?.images?.postgres18 || manifest?.images?.postgres19);
  const limit = hasPgPresets
    ? MAX_MANIFEST_BYTES_WITH_PG
    : hasMultiPgImages
      ? 2560
      : MAX_MANIFEST_BYTES_SQLITE;
  if (manifestBytes >= limit) {
    throw new Error(`dist/manifest.json is ${manifestBytes} bytes (expected < ${limit} bytes)`);
  }
  return limit;
}

export async function resolveDebianIdentity(debPath, debSha, { DistroDisk, FileDisk }) {
  const debBytes = fs.statSync(debPath).size;
  const debIdentityFile = new FileDisk(debPath, { readOnly: true });
  let debIdentityDisk = null;
  let debianIdentity = "";
  try {
    debIdentityDisk = await DistroDisk.open(debIdentityFile, { sha256: debSha });
    debianIdentity = debIdentityDisk.info.identity;
  } finally {
    if (debIdentityDisk) debIdentityDisk.close();
    else debIdentityFile.close();
  }
  if (!debianIdentity || !debianIdentity.startsWith("distro erofs ") || !debianIdentity.includes(`size=${debBytes}`)) {
    throw new Error(`Unexpected debian DistroDisk identity ${debianIdentity}`);
  }
  return debianIdentity;
}

export async function verifyPrebootDiskMap(
  vm,
  { dataBytes = DATA_GIB * GiB, cdpBytes, pgBytes, pg18Bytes = null, pg19Bytes = null }
) {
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
  if (diskMap.get("/dev/wdd") !== dataBytes) {
    throw new Error(`Expected /dev/wdd to be ${dataBytes} bytes, got ${diskMap.get("/dev/wdd")} (${diskProbe.stdout})`);
  }
  if (diskMap.get("/dev/wde") !== cdpBytes) {
    throw new Error(`Expected cdp-headless.erofs (${cdpBytes} bytes) at /dev/wde (${diskProbe.stdout})`);
  }
  if (diskMap.get("/dev/wdf") !== pgBytes) {
    throw new Error(`Expected postgres-17.erofs (${pgBytes} bytes) at /dev/wdf (${diskProbe.stdout})`);
  }
  if (pg18Bytes !== null && diskMap.get("/dev/wdg") !== pg18Bytes) {
    throw new Error(`Expected postgres-18.erofs (${pg18Bytes} bytes) at /dev/wdg (${diskProbe.stdout})`);
  }
  if (pg19Bytes !== null && diskMap.get("/dev/wdh") !== pg19Bytes) {
    throw new Error(`Expected postgres-19.erofs (${pg19Bytes} bytes) at /dev/wdh (${diskProbe.stdout})`);
  }
  return {
    diskMap,
    cdpDevice: "/dev/wde",
    pgDevice: "/dev/wdf",
    ...(pg18Bytes !== null ? { pg18Device: "/dev/wdg" } : {}),
    ...(pg19Bytes !== null ? { pg19Device: "/dev/wdh" } : {}),
  };
}

export function basePrebootShellCommands({ mountPostgres = false } = {}) {
  return [
    "set -e",
    "mkdir -p /opt/livemd /opt/phx /tmp/ovl/upper /tmp/ovl/work /workspace/app /mnt/local /data /opt/cdp /opt/postgres /opt/expert_cache /etc/profile.d /etc/apt/apt.conf.d",
    "mount -t erofs -o ro /dev/wdb /opt/livemd",
    "mount -t erofs -o ro /dev/wdc /opt/phx",
    ...(mountPostgres ? ["mount -t erofs -o ro /dev/wdf /opt/postgres"] : []),
    "mount -t overlay overlay -o lowerdir=/opt/phx/app,upperdir=/tmp/ovl/upper,workdir=/tmp/ovl/work /workspace/app",
    "ln -sfn /opt/phx/mix_home /root/.mix",
    "ln -sfn /opt/phx/hex_home /root/.hex",
    'grep -qE "(^|[[:space:]])llm\\.phx\\.local([[:space:]]|$)" /etc/hosts || printf "\\n127.0.0.1 llm.phx.local\\n" >> /etc/hosts',
    "setsid /opt/phx/bin/llm-vsock-relay 4099 4099 </dev/null >/tmp/llm_vsock_relay.log 2>&1 &",
    "setsid /opt/phx/bin/llm-vsock-relay 4098 4098 </dev/null >/tmp/pkg_vsock_relay.log 2>&1 &",
    "RELAY_OK=0",
    "for i in $(seq 1 50); do",
    '  if grep -qi "0100007F:1003 " /proc/net/tcp 2>/dev/null && grep -qi "0100007F:1002 " /proc/net/tcp 2>/dev/null; then RELAY_OK=1; break; fi',
    "  sleep 0.1",
    "done",
    'if [ "$RELAY_OK" != "1" ]; then cat /tmp/llm_vsock_relay.log /tmp/pkg_vsock_relay.log 2>/dev/null || true; echo "llm-vsock-relay failed to bind 127.0.0.1:4099 and :4098" >&2; exit 1; fi',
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
    'export ERL_COMPILER_OPTIONS="${ERL_COMPILER_OPTIONS:-[no_ssa_opt,no_bool_opt,no_bsm_opt,no_share_opt,no_recv_opt,no_postopt,no_throw_opt]}"',
    "PROFILE_SH",
    "chmod 644 /etc/profile.d/phx_page.sh",
    'if [ -e /sys/class/net/eth0 ]; then',
    '  ip link set eth0 up 2>/dev/null || true',
    '  for _ni in $(seq 1 20); do',
    '    if ip -4 addr show dev eth0 2>/dev/null | grep -q "inet " && grep -q "nameserver" /etc/resolv.conf 2>/dev/null; then break; fi',
    '    sleep 0.1',
    '  done',
    '  if ! grep -q "nameserver" /etc/resolv.conf 2>/dev/null; then printf "nameserver 10.0.2.3\\n" > /etc/resolv.conf; fi',
    'fi',
    'if [ -w /sys/block/zram0/disksize ] && [ "$(cat /sys/block/zram0/disksize 2>/dev/null)" = "0" ]; then',
    '  echo zstd > /sys/block/zram0/comp_algorithm 2>/dev/null || echo lz4 > /sys/block/zram0/comp_algorithm 2>/dev/null || true',
    '  echo 536870912 > /sys/block/zram0/disksize 2>/dev/null && mkswap /dev/zram0 >/dev/null 2>&1 && swapon /dev/zram0 2>/dev/null || true',
    "fi",
  ];
}

export async function waitForLiveDebuggerTracerReady(
  vm,
  { callTimeoutMs = 60000, overallTimeoutMs = 90000, clientName = "preboot-gate" } = {}
) {
  const t0 = performance.now();
  const init = await tidewaveRpc(vm, 100, "initialize", {
    protocolVersion: "2025-03-26",
    capabilities: {},
    clientInfo: { name: clientName, version: "1.0" },
  });
  if (init.status !== 200) {
    throw new Error(`Tidewave MCP initialize failed HTTP ${init.status} ${init.text}`);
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
      lastText = extractMcpText(ev).trim();
      if (ev.status === 200 && lastText.includes("TRACER_ALIVE=true")) {
        return {
          ms: Math.round(performance.now() - t0),
          summary: lastText,
          sessionId: init.sessionId,
        };
      }
    } catch (err) {
      lastText = String(err?.message || err);
    }
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error(`LiveDebugger TracingManager dbg_pid not alive within ${overallTimeoutMs}ms (${lastText})`);
}

export async function runFullBeamGc(vm, sessionId, label) {
  const gcRes = await tidewaveRpc(
    vm,
    900,
    "tools/call",
    {
      name: "project_eval",
      arguments: { code: "Enum.each(Process.list(), &:erlang.garbage_collect/1); :ok" },
    },
    sessionId
  );
  if (gcRes.status !== 200) {
    throw new Error(`[${label}] Pre-snapshot BEAM GC failed HTTP ${gcRes.status} ${gcRes.text}`);
  }
}

export async function saveAndCompressKwsnap3(
  vm,
  { tmpDir, distDir, baseName, encodeSnapshot, parseSnapshotHeader, expectedDiskCount = 6 }
) {
  const tSnap = performance.now();
  const snap = await vm.snapshot({ dropCaches: true });
  if (!snap.disks || snap.disks.length !== expectedDiskCount) {
    throw new Error(`[${baseName}] Expected ${expectedDiskCount} disks in snapshot header, got ${snap.disks?.length}`);
  }
  snap.disks[3].adopt = true;
  const rawSnap = encodeSnapshot(snap, { format: "kwsnap3", compression: "none" });
  const snapHdr = parseSnapshotHeader(rawSnap);
  if (snapHdr.version !== 3 || snapHdr.pageSize !== 4096 || snapHdr.compression !== "none") {
    throw new Error(
      `[${baseName}] Unexpected KWSNAP3 header version=${snapHdr.version} pageSize=${snapHdr.pageSize} compression=${snapHdr.compression}`
    );
  }
  const rawPath = path.join(tmpDir, `${baseName}.kwsnap`);
  const zstPath = path.join(distDir, `${baseName}.kwsnap.zst`);
  const brPath = path.join(distDir, `${baseName}.kwsnap.br`);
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
  const zstBytes = fs.statSync(zstPath).size;
  const brBytes = brBuf.byteLength;
  return {
    snapHdr,
    rawPath,
    zstPath,
    brPath,
    saveMs: Math.round(performance.now() - tSnap),
    rawBytes,
    rawMB: +(rawBytes / 1048576).toFixed(2),
    zstBytes,
    zstMB: +(zstBytes / 1048576).toFixed(2),
    brBytes,
    brMB: +(brBytes / 1048576).toFixed(2),
    rawSha256: sha256File(rawPath),
    zstSha256: sha256File(zstPath),
    brSha256: sha256File(brPath),
  };
}
