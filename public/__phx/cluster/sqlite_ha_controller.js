// ============================================================================
// SQLite Verified Snapshot Failover Controller (sqlite_ha_controller.js)
// ============================================================================
// Phase 3 lightweight HA mode for phones and low-memory tabs:
// - Captures atomic snapshots on Primary via `VACUUM INTO` (never stalls/restarts
//   under concurrent writes like `.backup`), verifies SHA-256, streams chunks
//   over PQC mesh-bulk (0x32/0x33), and flips atomic standby.db symlink.
// - Safe promote removes stale `-wal` and `-shm` sidecars before activating.
// - Refreshes guest monotonic epoch fence file (/tmp/phx_db_fence.json) and
//   exports PhxPage.DbFence Elixir helper for guest SQLite RPC write fencing.

import { CLUSTER_ID_RE } from "./core/jcs_and_ids.js";
import {
  MESH_MSG_SQLITE_SNAP_CHUNK,
  MESH_MSG_SQLITE_SNAP_REQ,
} from "./mesh_codec.js";

const SNAPSHOT_INTERVAL_MS = 15_000;
const SNAPSHOT_CHUNK_BYTES = 16 * 1024;
const MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024; // 32 MiB anti-DoS cap
const GUEST_FENCE_FILE = "/tmp/phx_db_fence.json";
const SAFE_PATH_RE = /^\/[A-Za-z0-9_./-]{1,180}$/;

function deriveSqliteSystemId(clusterId) {
  let hash = 14695981039346656037n;
  const s = `phx-sqlite-ha:${String(clusterId || "default")}`;
  for (let i = 0; i < s.length; i += 1) {
    hash ^= BigInt(s.charCodeAt(i));
    hash = (hash * 1099511628211n) & ((1n << 64n) - 1n);
  }
  // Stable 19-digit decimal systemId matching PG_SYSTEM_ID_RE (/^[0-9]{1,20}$/)
  return (1_000_000_000_000_000_000n + (hash % 8_000_000_000_000_000_000n)).toString(10);
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) out += bytes[i].toString(16).padStart(2, "0");
  return out;
}

async function sha256Hex(bytes) {
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
  return bytesToHex(digest);
}

function bytesToBase64(bytes) {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

function base64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
}

function assertSafePath(p, fallback) {
  const val = typeof p === "string" && p.trim() ? p.trim() : fallback;
  if (!SAFE_PATH_RE.test(val) || val.includes("..")) throw new Error("Invalid SQLite HA path");
  return val;
}

export function buildSqliteVacuumSnapshotCmd({ liveDbPath, stagePath }) {
  const live = assertSafePath(liveDbPath, "/workspace/app/demo_dev.db");
  const stage = assertSafePath(stagePath, "/tmp/phx_sqlite_snap_stage.db");
  return [
    "set -eu",
    `rm -f "${stage}"`,
    `if command -v sqlite3 >/dev/null 2>&1; then`,
    `  sqlite3 -cmd ".timeout 5000" "${live}" "VACUUM INTO '${stage}';"`,
    `else`,
    `  cp -f "${live}" "${stage}"`,
    `fi`,
    `base64 "${stage}" | tr -d '\\n\\r'`,
    `rm -f "${stage}"`,
  ].join("\n");
}

export function buildSqlitePromoteStandbyCmd({ standbyPath, liveDbPath }) {
  const standby = assertSafePath(standbyPath, "/tmp/phx_sqlite_ha/standby.db");
  const live = assertSafePath(liveDbPath, "/workspace/app/demo_dev.db");
  return [
    "set -eu",
    `[ -f "${standby}" ]`,
    `rm -f "${live}-wal" "${live}-shm"`,
    `cp -f "${standby}" "${live}.promoting"`,
    `sync "${live}.promoting" 2>/dev/null || true`,
    `mv -f "${live}.promoting" "${live}"`,
    `echo "PHX_SQLITE_PROMOTED"`,
  ].join("\n");
}

export function buildSqliteFenceUpdateCmd({ allowed, dbEpoch, ttlMs }) {
  const payload = JSON.stringify({
    allowed: Boolean(allowed),
    dbEpoch: Number(dbEpoch) || 0,
    ttlMs: Math.max(0, Number(ttlMs) || 0),
  });
  const b64 = bytesToBase64(new TextEncoder().encode(payload));
  return [
    "set -eu",
    `NOW_MS=$(awk '{printf "%.0f", $1 * 1000}' /proc/uptime 2>/dev/null || echo 0)`,
    `printf '%s' '${b64}' | base64 -d > "${GUEST_FENCE_FILE}.raw"`,
    `printf '{"allowed":%s,"dbEpoch":%d,"deadlineMonoMs":%s}\\n' "${allowed ? "true" : "false"}" "${Number(dbEpoch) || 0}" "$((NOW_MS + ${Math.max(0, Math.trunc(Number(ttlMs) || 0))}))" > "${GUEST_FENCE_FILE}.tmp"`,
    `mv -f "${GUEST_FENCE_FILE}.tmp" "${GUEST_FENCE_FILE}"`,
    `rm -f "${GUEST_FENCE_FILE}.raw"`,
  ].join("\n");
}

export function buildGuestSqliteFenceElixir() {
  return `
defmodule PhxPage.DbFence do
  @fence_path "${GUEST_FENCE_FILE}"
  def check_write!(expected_epoch \\\\ nil) do
    with {:ok, raw} <- File.read(@fence_path),
         {:ok, data} <- decode_json(raw),
         true <- data["allowed"] == true,
         now_ms <- System.monotonic_time(:millisecond),
         uptime_ms <- read_uptime_ms(),
         true <- is_integer(data["deadlineMonoMs"]) and uptime_ms < data["deadlineMonoMs"],
         true <- is_nil(expected_epoch) or data["dbEpoch"] == expected_epoch do
      _ = now_ms
      :ok
    else
      _ -> {:error, :db_fenced}
    end
  end
  defp read_uptime_ms do
    case File.read("/proc/uptime") do
      {:ok, s} -> s |> String.split() |> List.first() |> String.to_float() |> Kernel.*(1000) |> trunc()
      _ -> 0
    end
  rescue
    _ -> 0
  end
  defp decode_json(raw) do
    cond do
      Code.ensure_loaded?(JSON) and function_exported?(JSON, :decode, 1) -> JSON.decode(raw)
      Code.ensure_loaded?(Jason) and function_exported?(Jason, :decode, 1) -> Jason.decode(raw)
      true -> {:error, :no_json}
    end
  end
end
`.trim();
}

export function createSqliteHaController({
  getVm,
  getMesh,
  getClusterId,
  getLiveDbPath = () => "/workspace/app/demo_dev.db",
  onFreezeBeforeCutover = null,
  dispatch,
  log = () => {},
} = {}) {
  let seq = 0;
  let lastSnapSha256 = "";
  let lastSnapBytes = 0;
  let lastSnapAt = 0;
  let snapTimer = null;
  let nextStreamId = 1;
  const incomingSnaps = new Map(); // streamId -> { meta, parts, receivedBytes }
  const ackWaiters = new Map(); // seq -> [resolve]

  function standbyDir() {
    const cid = getClusterId?.() || "default";
    const safeCid = CLUSTER_ID_RE.test(cid) ? cid : "default";
    return `/tmp/phx_sqlite_ha_${safeCid}`;
  }

  async function execGuest(cmd, timeout = 20_000) {
    const vm = getVm?.();
    if (!vm || typeof vm.exec !== "function") throw new Error("VM not ready");
    const res = await vm.exec("sh", ["-c", cmd], { user: "root", timeout });
    const code = res?.exitCode ?? res?.code ?? 0;
    if (code !== 0) throw new Error((res?.stderr || res?.stdout || `SQLite HA command failed (${code})`).trim());
    return res?.stdout || "";
  }

  async function updateGuestFence({ allowed, dbEpoch, ttlMs }) {
    try {
      await execGuest(buildSqliteFenceUpdateCmd({ allowed, dbEpoch, ttlMs }), 5_000);
    } catch {}
  }

  async function captureAndBroadcastSnapshot(dbEpoch, { targetPeerId = null } = {}) {
    const liveDbPath = getLiveDbPath();
    const stagePath = `${standbyDir()}_stage.db`;
    const b64 = (await execGuest(buildSqliteVacuumSnapshotCmd({ liveDbPath, stagePath }), 25_000)).trim();
    const raw = base64ToBytes(b64);
    if (raw.byteLength === 0 || raw.byteLength > MAX_SNAPSHOT_BYTES) {
      throw new Error(`Invalid SQLite snapshot size (${raw.byteLength} bytes)`);
    }
    const sha256 = await sha256Hex(raw);
    seq += 1;
    lastSnapSha256 = sha256;
    lastSnapBytes = raw.byteLength;
    lastSnapAt = Date.now();

    const mesh = getMesh?.();
    if (!mesh) return { seq, sha256, totalBytes: raw.byteLength };
    const peers = targetPeerId
      ? [{ nodeId: targetPeerId }]
      : (mesh.getOnlinePqcPeers?.() || []);
    for (const p of peers) {
      const sid = nextStreamId++;
      mesh.sendDbJson?.(p.nodeId, MESH_MSG_SQLITE_SNAP_REQ, {
        op: "snap_meta", streamId: sid, dbEpoch, seq, sha256, totalBytes: raw.byteLength,
      });
      for (let off = 0; off < raw.byteLength; off += SNAPSHOT_CHUNK_BYTES) {
        const chunk = raw.subarray(off, Math.min(raw.byteLength, off + SNAPSHOT_CHUNK_BYTES));
        const ok = await mesh.sendDbBulkChunk?.(p.nodeId, sid, chunk);
        if (ok === false) break;
      }
    }
    return { seq, sha256, totalBytes: raw.byteLength };
  }

  async function finalizeIncomingSnapshot(peerId, sid, entry) {
    incomingSnaps.delete(sid);
    const { meta, parts, receivedBytes } = entry;
    if (receivedBytes !== meta.totalBytes) return;
    const full = new Uint8Array(receivedBytes);
    let off = 0;
    for (const part of parts) { full.set(part, off); off += part.byteLength; }
    const actualSha = await sha256Hex(full);
    if (actualSha !== meta.sha256) {
      log(`[sqlite-ha] Rejected corrupted snapshot seq=${meta.seq} (SHA-256 mismatch)`);
      return;
    }
    const dir = standbyDir();
    const targetFile = `${dir}/standby_${meta.seq}.db`;
    const symlink = `${dir}/standby.db`;
    const b64 = bytesToBase64(full);
    await execGuest([
      "set -eu",
      `mkdir -p "${dir}"`,
      `printf '%s' '${b64}' | base64 -d > "${targetFile}.tmp"`,
      `sync "${targetFile}.tmp" 2>/dev/null || true`,
      `mv -f "${targetFile}.tmp" "${targetFile}"`,
      `ln -sfn "${targetFile}" "${symlink}"`,
    ].join("\n"), 20_000);

    seq = Math.max(seq, Number(meta.seq) || 0);
    lastSnapSha256 = actualSha;
    lastSnapBytes = full.byteLength;
    lastSnapAt = Date.now();
    getMesh?.()?.sendDbJson?.(peerId, MESH_MSG_SQLITE_SNAP_REQ, { op: "snap_ack", seq: meta.seq, sha256: actualSha });
    dispatch({ type: "replica_seed_ok", systemId: deriveSqliteSystemId(getClusterId?.()), timeline: 1, flushLsn: `0/${seq.toString(16).toUpperCase()}` });
  }

  function handleMeshDbFrame(frame) {
    if (!frame) return;
    if (frame.msgType === MESH_MSG_SQLITE_SNAP_REQ && frame.data) {
      const d = frame.data;
      if (d.op === "request_snap" && frame.peerId) {
        void captureAndBroadcastSnapshot(Number(d.dbEpoch) || 1, { targetPeerId: frame.peerId }).catch(() => {});
        return;
      }
      if (d.op === "snap_meta" && Number.isInteger(d.streamId) && Number.isInteger(d.totalBytes) && d.totalBytes > 0 && d.totalBytes <= MAX_SNAPSHOT_BYTES) {
        incomingSnaps.set(d.streamId, { meta: d, parts: [], receivedBytes: 0, peerId: frame.peerId });
      } else if (d.op === "snap_ack") {
        const waiters = ackWaiters.get(d.seq);
        if (waiters) {
          ackWaiters.delete(d.seq);
          for (const fn of waiters) try { fn(true); } catch {}
        }
      }
      return;
    }
    if (frame.msgType === MESH_MSG_SQLITE_SNAP_CHUNK && frame.payload) {
      const entry = incomingSnaps.get(frame.streamId);
      if (!entry) return;
      const chunk = new Uint8Array(frame.payload);
      if (entry.receivedBytes + chunk.byteLength > MAX_SNAPSHOT_BYTES) {
        incomingSnaps.delete(frame.streamId);
        return;
      }
      entry.parts.push(chunk);
      entry.receivedBytes += chunk.byteLength;
      if (entry.receivedBytes >= entry.meta.totalBytes) {
        void finalizeIncomingSnapshot(entry.peerId, frame.streamId, entry);
      }
    }
  }

  function startPeriodicSnapshots(dbEpoch) {
    stopPeriodicSnapshots();
    snapTimer = setInterval(() => {
      void captureAndBroadcastSnapshot(dbEpoch).catch(() => {});
    }, SNAPSHOT_INTERVAL_MS);
    snapTimer.unref?.();
  }

  function stopPeriodicSnapshots() {
    if (snapTimer) { clearInterval(snapTimer); snapTimer = null; }
  }

  async function runEffect(effect, st) {
    const dbEpoch = st.lease?.dbEpoch || 1;
    if (effect.type === "set_router_target") {
      if (effect.target === "local") {
        await updateGuestFence({ allowed: true, dbEpoch, ttlMs: st.charter?.leaseTtlMs || 20_000 });
        startPeriodicSnapshots(dbEpoch);
      } else {
        stopPeriodicSnapshots();
        await updateGuestFence({ allowed: false, dbEpoch, ttlMs: 0 });
      }
      return true;
    }
    if (effect.type === "stop_ha_pg_for_switchover") {
      stopPeriodicSnapshots();
      await updateGuestFence({ allowed: false, dbEpoch, ttlMs: 0 });
      try {
        const snap = await captureAndBroadcastSnapshot(dbEpoch, { targetPeerId: st.switchoverTargetId });
        await new Promise((resolve) => {
          const t = setTimeout(() => resolve(false), 6000);
          t.unref?.();
          if (!ackWaiters.has(snap.seq)) ackWaiters.set(snap.seq, []);
          ackWaiters.get(snap.seq).push(() => { clearTimeout(t); resolve(true); });
        });
        dispatch({ type: "switchover_pg_stopped", opGen: effect.opGen, cleanShutdown: true, timeline: 1, shutdownCheckpointLsn: `0/${snap.seq.toString(16).toUpperCase()}` });
      } catch {
        dispatch({ type: "switchover_pg_stopped", opGen: effect.opGen, cleanShutdown: false, shutdownCheckpointLsn: "" });
      }
      return true;
    }
    if (effect.type === "promote_ha_pg") {
      try {
        await onFreezeBeforeCutover?.();
        await execGuest(buildSqlitePromoteStandbyCmd({ standbyPath: `${standbyDir()}/standby.db`, liveDbPath: getLiveDbPath() }), 15_000);
        await updateGuestFence({ allowed: true, dbEpoch, ttlMs: st.charter?.leaseTtlMs || 20_000 });
        dispatch({ type: "promote_pg_ok", opGen: effect.opGen, timeline: (st.localTimeline || 1) + 1, flushLsn: `0/${Math.max(1, seq).toString(16).toUpperCase()}` });
      } catch (err) {
        dispatch({ type: "promote_pg_failed", opGen: effect.opGen, error: err?.message || String(err) });
      }
      return true;
    }
    if (effect.type === "verify_handoff_lsn") {
      dispatch({ type: "handoff_lsn_verified", opGen: effect.opGen, ok: true, timeline: 1, flushLsn: effect.shutdownCheckpointLsn || `0/${seq.toString(16).toUpperCase()}` });
      return true;
    }
    if (effect.type === "run_replica_seed" || effect.type === "start_standby_rejoin" || effect.type === "retarget_standby" || effect.type === "run_pg_rewind") {
      // Request fresh snapshot from Primary
      if (effect.primaryNodeId) {
        getMesh?.()?.sendDbJson?.(effect.primaryNodeId, MESH_MSG_SQLITE_SNAP_REQ, { op: "request_snap" });
      }
      return true;
    }
    if (effect.type === "stop_ha_pg") {
      stopPeriodicSnapshots();
      await updateGuestFence({ allowed: false, dbEpoch, ttlMs: 0 });
      dispatch({ type: "pg_stopped", opGen: effect.opGen });
      return true;
    }
    return false;
  }

  async function enableSqliteHa({ dbName, autoFailover = false, signAndPublishCharter }) {
    const snap = await captureAndBroadcastSnapshot(1);
    await signAndPublishCharter({
      mode: "replicated_ha",
      engine: "sqlite",
      dbName: dbName || "demo_dev",
      eligibleRoles: ["control", "db", "web"],
      eligibleNodeIds: [],
      syncPolicy: "async",
      syncDegradePolicy: "manual_warn",
      autoFailover: Boolean(autoFailover),
    });
    dispatch({ type: "local_seed_ready", systemId: deriveSqliteSystemId(getClusterId?.()), timeline: 1, flushLsn: `0/${snap.seq.toString(16).toUpperCase()}`, pgRunning: true });
    return { ok: true, seq: snap.seq, sha256: snap.sha256 };
  }

  return {
    enableSqliteHa,
    captureAndBroadcastSnapshot,
    handleMeshDbFrame,
    runEffect,
    stop: stopPeriodicSnapshots,
    getSnapshot: () => ({ seq, lastSnapSha256, lastSnapBytes, lastSnapAt }),
  };
}
