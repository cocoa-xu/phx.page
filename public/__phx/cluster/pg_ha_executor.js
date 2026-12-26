// ============================================================================
// PostgreSQL HA Guest Executor & Sync Standby Reconciler (pg_ha_executor.js)
// ============================================================================
// Runs isolated version-locked PG 17/18/19 HA guest operations via
// pg_ha_commands.js, manages guest loopback relays (:15432 app, :15434 repl),
// polls replication telemetry, and enforces the 1-member synchronous standby
// guard (PG->DO enter, DO->PG leave).

import {
  DEFAULT_PG_MAJOR,
  SUPPORTED_PG_MAJORS,
  getCharterPgMajor,
} from "./core/db_charter.js";
import {
  PG_HA_REPL_LOCAL_PORT,
  PG_TUNNEL_LOCAL_PORT,
  POSTGRES_HA_REPL_PORT,
} from "./mesh_codec.js";
import { listenGuestVsock } from "./mesh_relay_bridge.js";
import {
  buildBasebackupReplicaCmd,
  buildCheckSwitchoverReadyCmd,
  buildDetectLocalPgMajorCmd,
  buildInitHaPrimaryCmd,
  buildProbeBinariesCmd,
  buildPromoteReplicaCmd,
  buildQueryHaStatusCmd,
  buildReadLineageCmd,
  buildRenameMainDbForCutoverCmd,
  buildRenderHaConfigCmd,
  buildRestoreHaToMainCmd,
  buildRewindReplicaCmd,
  buildRotateAppVerifierCmd,
  buildStartHaPgCmd,
  buildStopHaPgCmd,
  buildWriteLineageCmd,
  normalizeHaPgMajor,
} from "./pg_ha_commands.js";
import { generateRandomSecretHex, generateScramVerifier } from "./pg_wire_scram.js";

const SYNC_DEGRADE_AGE_MS = 10_000;
const VM_EXEC_TIMEOUT_MS = 35_000;

export function parseLastJsonLine(stdout) {
  const lines = String(stdout || "").trim().split(/\r?\n/).filter(Boolean);
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    try { return JSON.parse(lines[i]); } catch {}
  }
  return null;
}

function pgMajorUnavailableError(major) {
  return new Error(`Cluster DB HA is locked to PostgreSQL ${major}, which is unavailable on this node.`);
}

export function createPgHaExecutor({
  getVm,
  getMesh,
  getLiveNodes,
  sendSignal,
  getClusterId,
  getLocalNodeId,
  getReplSecret,
  setAppPassword,
  dispatch,
  onError = null,
  log = () => {},
} = {}) {
  let activePgMajor = 17;
  let haBase = "/data/databases/postgres/17";
  let shmWritable = true;
  let useTmpfs = false;
  let appRelayActive = false;
  let replRelayActive = false;
  let replListener = null;
  let activeSyncStandbyId = "";
  let pendingSyncStandbyId = "";
  let localStatus = {
    running: false, inRecovery: false, systemId: "", timeline: 0,
    lsn: "0/0", receiveLsn: "0/0", replayLsn: "0/0", walReceiverStatus: "", replicas: [],
  };

  function resolveHaBase(major) {
    return useTmpfs ? `/tmp/phx_pg_ha/${major}` : `/data/databases/postgres/${major}`;
  }

  function resolvePgMajor(charterOrMajor) {
    if (typeof charterOrMajor === "number" || typeof charterOrMajor === "string") {
      return normalizeHaPgMajor(charterOrMajor);
    }
    const fromCharter = getCharterPgMajor(charterOrMajor);
    return normalizeHaPgMajor(fromCharter ?? activePgMajor);
  }

  async function execGuest(cmd, timeout = VM_EXEC_TIMEOUT_MS) {
    const vm = getVm?.();
    if (!vm || typeof vm.exec !== "function") throw new Error("VM not ready");
    const res = await vm.exec("sh", ["-c", cmd], { user: "root", timeout });
    const code = res?.exitCode ?? res?.code ?? 0;
    if (code !== 0) {
      throw new Error((res?.stderr || res?.stdout || `Guest command failed (${code})`).trim());
    }
    return res?.stdout || "";
  }

  async function ensureGuestRelay(port) {
    const vm = getVm?.();
    if (!vm || typeof vm.exec !== "function") return;
    const hexPort = port.toString(16).toUpperCase().padStart(4, "0");
    const cmd = [
      `PIDFILE=/tmp/mesh_relay_${port}.pid`,
      `if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null || echo 0)" 2>/dev/null; then exit 0; fi`,
      `setsid /opt/phx/bin/llm-vsock-relay ${port} ${port} </dev/null >/tmp/mesh_relay_${port}.log 2>&1 &`,
      `PID=$!; echo "$PID" > "$PIDFILE"`,
      `for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do`,
      `  grep -q "0100007F:${hexPort} 00000000:0000 0A" /proc/net/tcp 2>/dev/null && exit 0`,
      `  sleep 0.04`,
      `done`,
      `exit 1`,
    ].join("\n");
    await execGuest(cmd, 10_000);
  }

  async function ensureAppRelay() {
    if (appRelayActive) return;
    await ensureGuestRelay(PG_TUNNEL_LOCAL_PORT);
    appRelayActive = true;
  }

  async function ensureReplTunnel(targetPrimaryId, getCurrentPrimaryId) {
    const vm = getVm?.();
    const myId = getLocalNodeId();
    if (!vm || !targetPrimaryId || targetPrimaryId === myId) return false;
    if (!replRelayActive) {
      await ensureGuestRelay(PG_HA_REPL_LOCAL_PORT);
      replRelayActive = true;
    }
    stopReplTunnel();
    replListener = listenGuestVsock(vm, PG_HA_REPL_LOCAL_PORT, (conn) => {
      const curPrim = getCurrentPrimaryId?.() || targetPrimaryId;
      if (!curPrim || curPrim === myId) {
        try { conn.close?.(); } catch {}
        return;
      }
      getMesh?.()?.openOutboundHaStream?.(curPrim, POSTGRES_HA_REPL_PORT, conn);
    });
    return Boolean(replListener);
  }

  function stopReplTunnel() {
    if (replListener) {
      try { replListener.close?.(); } catch {}
      replListener = null;
    }
  }

  async function detectLocalPgMajor() {
    try {
      const out = await execGuest(buildDetectLocalPgMajorCmd(), 5_000);
      const m = /PHX_LOCAL_PG_MAJOR=(\d+)/.exec(String(out || ""));
      if (!m) return null;
      const major = Number(m[1]);
      return Number.isInteger(major) && SUPPORTED_PG_MAJORS.includes(major) ? major : null;
    } catch {
      return null;
    }
  }

  async function probeGuest(pgMajor = activePgMajor) {
    const major = normalizeHaPgMajor(pgMajor);
    let out;
    try {
      out = await execGuest(buildProbeBinariesCmd({ pgMajor: major }), 15_000);
    } catch (err) {
      const msg = err?.message || String(err);
      if (msg === "VM not ready") throw err;
      throw pgMajorUnavailableError(major);
    }
    if (!String(out || "").includes("PHX_HA_PROBE_OK")) {
      throw pgMajorUnavailableError(major);
    }
    const verMatch = /\bpgMajor=(\d+)\b/.exec(String(out || ""));
    if (verMatch && Number(verMatch[1]) !== major) {
      throw pgMajorUnavailableError(major);
    }
    activePgMajor = major;
    shmWritable = out.includes("shm=1");
    const mnt = await execGuest(`mountpoint -q /data 2>/dev/null && echo OPFS || echo TMPFS`, 5_000).catch(() => "TMPFS");
    useTmpfs = !mnt.includes("OPFS");
    haBase = resolveHaBase(major);
    return { pgMajor: major, shmWritable, useTmpfs, haBase };
  }

  async function writeLineage(info, pgMajor = activePgMajor) {
    const cid = getClusterId();
    const nid = getLocalNodeId();
    if (!cid || !nid || !info?.systemId) return;
    const major = normalizeHaPgMajor(pgMajor);
    const base = resolveHaBase(major);
    await execGuest(
      buildWriteLineageCmd({
        clusterId: cid,
        nodeId: nid,
        haBase: base,
        lineage: { ...info, pgMajor: major },
        pgMajor: major,
      }),
      10_000
    ).catch(() => {});
  }

  async function readLineage(pgMajor = activePgMajor) {
    const cid = getClusterId();
    const nid = getLocalNodeId();
    if (!cid || !nid) return null;
    try {
      const major = normalizeHaPgMajor(pgMajor);
      await probeGuest(major);
      const out = await execGuest(
        buildReadLineageCmd({ clusterId: cid, nodeId: nid, haBase: resolveHaBase(major), pgMajor: major }),
        8_000
      );
      return parseLastJsonLine(out);
    } catch {
      return null;
    }
  }

  async function initPrimaryFromMain({ dbName, replSecret, nowWall, pgMajor = DEFAULT_PG_MAJOR }) {
    const cid = getClusterId();
    const major = normalizeHaPgMajor(pgMajor);
    await probeGuest(major);
    const base = resolveHaBase(major);
    const archiveName = `${dbName}_pre_ha_${String(nowWall()).slice(-6)}`;
    let sourceMainDbName = "";
    try {
      await execGuest(buildRenameMainDbForCutoverCmd({ dbName, archiveName, pgMajor: major }), 20_000);
      sourceMainDbName = archiveName;
    } catch {}
    const appPassword = generateRandomSecretHex(20);
    setAppPassword(appPassword);
    const appVerifier = await generateScramVerifier(appPassword);
    const replVerifier = await generateScramVerifier(replSecret);
    const out = await execGuest(
      buildInitHaPrimaryCmd({
        clusterId: cid, dbName, haBase: base, appScramVerifier: appVerifier,
        replScramVerifier: replVerifier, shmWritable, useTmpfs, sourceMainDbName,
        pgMajor: major,
      }),
      60_000
    );
    const info = parseLastJsonLine(out);
    if (!info?.systemId) throw new Error(`Failed initializing isolated HA PostgreSQL ${major} instance`);
    await writeLineage({ systemId: info.systemId, timeline: info.timeline, dbName, dbEpoch: 1 }, major);
    return info;
  }

  async function restorePrimaryToMain(dbName, pgMajor = activePgMajor) {
    const cid = getClusterId();
    const major = normalizeHaPgMajor(pgMajor);
    const base = resolveHaBase(major);
    await execGuest(buildRestoreHaToMainCmd({ clusterId: cid, haBase: base, dbName, pgMajor: major }), 60_000);
    await execGuest(buildStopHaPgCmd({ clusterId: cid, haBase: base, mode: "fast", pgMajor: major }), 20_000).catch(() => {});
  }

  async function executePgEffect(effect, st, getCurrentPrimaryId) {
    const cid = getClusterId();
    const nid = getLocalNodeId();
    const dbName = st.charter?.dbName || "";
    const major = resolvePgMajor(st.charter);
    const opGen = effect.opGen;

    switch (effect.type) {
      case "boot_ha_primary_pg": {
        try {
          await probeGuest(major);
          const base = resolveHaBase(major);
          const appPassword = generateRandomSecretHex(20);
          setAppPassword(appPassword);
          const verifier = await generateScramVerifier(appPassword);
          await execGuest(buildStartHaPgCmd({ clusterId: cid, haBase: base, pgMajor: major }));
          await execGuest(buildRotateAppVerifierCmd({ clusterId: cid, haBase: base, appScramVerifier: verifier, pgMajor: major }));
          const stat = parseLastJsonLine(await execGuest(buildQueryHaStatusCmd({ clusterId: cid, haBase: base, pgMajor: major })));
          if (!stat?.running || stat.inRecovery) throw new Error(`HA PostgreSQL ${major} did not boot as writable primary`);
          localStatus = stat;
          onError?.("");
          await writeLineage({ systemId: stat.systemId, timeline: stat.timeline, dbName, dbEpoch: st.lease?.dbEpoch || 1 }, major);
          dispatch({ type: "primary_boot_ok", opGen, timeline: stat.timeline, flushLsn: stat.lsn });
        } catch (err) {
          const msg = err?.message || String(err);
          onError?.(msg);
          dispatch({ type: "primary_boot_failed", opGen, error: msg });
        }
        return true;
      }

      case "stop_ha_pg":
      case "stop_ha_pg_for_switchover": {
        try {
          const base = resolveHaBase(major);
          const stopInfo = parseLastJsonLine(await execGuest(buildStopHaPgCmd({ clusterId: cid, haBase: base, mode: "fast", pgMajor: major })));
          if (effect.type === "stop_ha_pg_for_switchover") {
            dispatch({
              type: "switchover_pg_stopped",
              opGen,
              cleanShutdown: stopInfo?.state === "shut down",
              timeline: stopInfo?.timeline || st.localTimeline,
              shutdownCheckpointLsn: stopInfo?.checkpointLsn || "",
            });
          } else {
            dispatch({ type: "pg_stopped", opGen });
          }
        } catch {
          if (effect.type === "stop_ha_pg_for_switchover") {
            dispatch({ type: "switchover_pg_stopped", opGen, cleanShutdown: false, shutdownCheckpointLsn: "" });
          } else {
            dispatch({ type: "pg_stopped", opGen });
          }
        }
        return true;
      }

      case "promote_ha_pg": {
        try {
          await probeGuest(major);
          const base = resolveHaBase(major);
          stopReplTunnel();
          const appPassword = generateRandomSecretHex(20);
          setAppPassword(appPassword);
          const verifier = await generateScramVerifier(appPassword);
          const peers = (getLiveNodes?.() || []).map((n) => n.nodeId).filter((id) => id && id !== nid);
          const promoted = parseLastJsonLine(
            await execGuest(
              buildPromoteReplicaCmd({
                clusterId: cid, haBase: base, dbName, shmWritable, useTmpfs,
                appScramVerifier: verifier, peerNodeIds: peers, pgMajor: major,
              }),
              30_000
            )
          );
          if (!promoted?.systemId) throw new Error("Promote returned no systemId");
          onError?.("");
          await writeLineage({ systemId: promoted.systemId, timeline: promoted.timeline, dbName, dbEpoch: st.lease?.dbEpoch || 1 }, major);
          dispatch({ type: "promote_pg_ok", opGen, timeline: promoted.timeline, flushLsn: promoted.flushLsn });
        } catch (err) {
          const msg = err?.message || String(err);
          onError?.(msg);
          dispatch({ type: "promote_pg_failed", opGen, error: msg });
        }
        return true;
      }

      case "verify_handoff_lsn": {
        try {
          const base = resolveHaBase(major);
          const deadline = Date.now() + 10_000;
          let matched = false;
          let lastReplay = st.localFlushLsn;
          while (Date.now() < deadline) {
            const chk = parseLastJsonLine(
              await execGuest(buildCheckSwitchoverReadyCmd({ clusterId: cid, haBase: base, shutdownCheckpointLsn: effect.shutdownCheckpointLsn, pgMajor: major }))
            );
            if (chk?.replayLsn) lastReplay = chk.replayLsn;
            if (chk?.matched) { matched = true; break; }
            await new Promise((r) => setTimeout(r, 250));
          }
          dispatch({ type: "handoff_lsn_verified", opGen, ok: matched, timeline: st.localTimeline, flushLsn: effect.shutdownCheckpointLsn || lastReplay });
        } catch {
          dispatch({ type: "handoff_lsn_verified", opGen, ok: false });
        }
        return true;
      }

      case "run_replica_seed": {
        try {
          await probeGuest(major);
          const base = resolveHaBase(major);
          const replPass = getReplSecret();
          if (!replPass) throw new Error("Waiting for replication secret from primary");
          await ensureReplTunnel(effect.primaryNodeId, getCurrentPrimaryId);
          const out = await execGuest(
            buildBasebackupReplicaCmd({
              clusterId: cid, nodeId: nid, haBase: base, replPort: PG_HA_REPL_LOCAL_PORT,
              replPassword: replPass, expectedSystemId: st.lease?.systemId || "",
              dbName, shmWritable, useTmpfs, pgMajor: major,
            }),
            90_000
          );
          const seeded = parseLastJsonLine(out);
          if (!seeded?.seeded) throw new Error("pg_basebackup verify failed");
          const stat = parseLastJsonLine(await execGuest(buildQueryHaStatusCmd({ clusterId: cid, haBase: base, pgMajor: major })));
          localStatus = stat || localStatus;
          onError?.("");
          await writeLineage({ systemId: seeded.systemId, timeline: stat?.timeline || 1, dbName, dbEpoch: st.lease?.dbEpoch || 1 }, major);
          dispatch({ type: "replica_seed_ok", opGen, systemId: seeded.systemId, timeline: stat?.timeline || 1, flushLsn: stat?.replayLsn || "0/0" });
        } catch (err) {
          const msg = err?.message || String(err);
          onError?.(msg);
          dispatch({ type: "replica_seed_failed", opGen, reason: msg });
        }
        return true;
      }

      case "start_standby_rejoin":
      case "retarget_standby":
      case "run_pg_rewind": {
        try {
          await probeGuest(major);
          const base = resolveHaBase(major);
          const replPass = getReplSecret();
          if (!replPass) throw new Error("Waiting for replication secret from primary");
          await ensureReplTunnel(effect.primaryNodeId, getCurrentPrimaryId);
          if (effect.type === "run_pg_rewind") {
            await execGuest(
              buildRewindReplicaCmd({
                clusterId: cid, nodeId: nid, haBase: base, replPort: PG_HA_REPL_LOCAL_PORT,
                replPassword: replPass, dbName, shmWritable, useTmpfs, pgMajor: major,
              }),
              60_000
            );
          } else {
            const conninfo = `host=127.0.0.1 port=${PG_HA_REPL_LOCAL_PORT} user=phx_repl application_name=rep_${nid} passfile=${base}/ha/${cid}/repl.pgpass`;
            await execGuest(
              buildRenderHaConfigCmd({
                clusterId: cid, haBase: base, dbName, shmWritable, useTmpfs,
                primaryConninfo: conninfo, isStandby: true, replPassword: replPass, reload: true,
                pgMajor: major,
              })
            );
            await execGuest(buildStartHaPgCmd({ clusterId: cid, haBase: base, pgMajor: major }));
          }
          let stat = parseLastJsonLine(await execGuest(buildQueryHaStatusCmd({ clusterId: cid, haBase: base, pgMajor: major })));
          const wantTl = Number(st.lease?.timeline) || 1;
          for (let attempt = 0; attempt < 20 && stat?.inRecovery && (stat?.walReceiverStatus !== "streaming" || (Number(stat?.timeline) || 0) < wantTl); attempt += 1) {
            await new Promise((r) => setTimeout(r, 250));
            stat = parseLastJsonLine(await execGuest(buildQueryHaStatusCmd({ clusterId: cid, haBase: base, pgMajor: major }))) || stat;
          }
          localStatus = stat || localStatus;
          onError?.("");
          dispatch({ type: "replica_streaming_ok", opGen, timeline: stat?.timeline || 1, flushLsn: stat?.replayLsn || stat?.receiveLsn || "0/0" });
        } catch (err) {
          const msg = err?.message || String(err);
          onError?.(msg);
          const failType =
            effect.type === "run_pg_rewind"
              ? "replica_rewind_failed"
              : effect.type === "retarget_standby"
                ? "replica_retarget_diverged"
                : "replica_rejoin_failed";
          dispatch({ type: failType, opGen, reason: msg });
        }
        return true;
      }

      default:
        return false;
    }
  }

  async function reconcileOneMemberSyncStandby(stat, st) {
    if (!st.charter || st.charter.engine !== "postgres" || st.state !== "PRIMARY_ACTIVE") return;
    const cid = getClusterId();
    const major = resolvePgMajor(st.charter);
    const base = resolveHaBase(major);
    const wantSync = st.charter.syncPolicy === "sync";
    const streaming = (Array.isArray(stat.replicas) ? stat.replicas : []).filter(
      (r) => r.state === "streaming" && typeof r.app === "string" && r.app.startsWith("rep_")
    );

    if (!wantSync) {
      if (activeSyncStandbyId || pendingSyncStandbyId) {
        activeSyncStandbyId = "";
        pendingSyncStandbyId = "";
        sendSignal?.({ type: "cluster-db-sync-set", dbEpoch: st.lease?.dbEpoch || 0, syncStandbySet: [], syncEffective: "async" });
        await execGuest(buildRenderHaConfigCmd({ clusterId: cid, haBase: base, dbName: st.charter.dbName, shmWritable, useTmpfs, syncStandbyName: "", isStandby: false, reload: true, pgMajor: major })).catch(() => {});
      }
      return;
    }

    if (activeSyncStandbyId) {
      const match = streaming.find((r) => r.app === `rep_${activeSyncStandbyId}`);
      if ((!match || Number(match.replyAgeMs) > SYNC_DEGRADE_AGE_MS) && st.charter.syncDegradePolicy === "auto_degrade") {
        // Leaving sync: DO first, PG second
        activeSyncStandbyId = "";
        pendingSyncStandbyId = "";
        sendSignal?.({ type: "cluster-db-sync-set", dbEpoch: st.lease?.dbEpoch || 0, syncStandbySet: [], syncEffective: "async" });
        await execGuest(buildRenderHaConfigCmd({ clusterId: cid, haBase: base, dbName: st.charter.dbName, shmWritable, useTmpfs, syncStandbyName: "", isStandby: false, reload: true, pgMajor: major })).catch(() => {});
        log("[db-ha] Sync standby lagged >10s; auto-degraded durability to async");
      }
      return;
    }

    if (pendingSyncStandbyId) {
      const match = streaming.find((r) => r.app === `rep_${pendingSyncStandbyId}` && r.syncState === "sync");
      if (match) {
        activeSyncStandbyId = pendingSyncStandbyId;
        pendingSyncStandbyId = "";
        sendSignal?.({ type: "cluster-db-sync-set", dbEpoch: st.lease?.dbEpoch || 0, syncStandbySet: [activeSyncStandbyId], syncEffective: "sync" });
        log(`[db-ha] Sync standby rep_${activeSyncStandbyId} reached synchronous state`);
      }
      return;
    }

    if (streaming.length > 0) {
      const cand = streaming[0].app.slice(4);
      pendingSyncStandbyId = cand;
      await execGuest(
        buildRenderHaConfigCmd({
          clusterId: cid, haBase: base, dbName: st.charter.dbName, shmWritable, useTmpfs,
          syncStandbyName: `rep_${cand}`, isStandby: false, reload: true, pgMajor: major,
        })
      ).catch(() => { pendingSyncStandbyId = ""; });
    }
  }

  async function pollStatus(st) {
    const cid = getClusterId();
    if (!cid) return null;
    const major = resolvePgMajor(st?.charter);
    const base = resolveHaBase(major);
    const stat = parseLastJsonLine(await execGuest(buildQueryHaStatusCmd({ clusterId: cid, haBase: base, pgMajor: major }), 8_000));
    if (!stat) return null;
    localStatus = stat;
    if (stat.running && !stat.inRecovery) {
      await reconcileOneMemberSyncStandby(stat, st);
    }
    return stat;
  }

  function resetOnVmChange() {
    appRelayActive = false;
    replRelayActive = false;
    stopReplTunnel();
  }

  function resetAll() {
    resetOnVmChange();
    activePgMajor = 17;
    haBase = "/data/databases/postgres/17";
    activeSyncStandbyId = "";
    pendingSyncStandbyId = "";
    localStatus = { running: false, inRecovery: false, systemId: "", timeline: 0, lsn: "0/0", receiveLsn: "0/0", replayLsn: "0/0", walReceiverStatus: "", replicas: [] };
  }

  return {
    ensureAppRelay,
    stopReplTunnel,
    detectLocalPgMajor,
    probeGuest,
    readLineage,
    writeLineage,
    initPrimaryFromMain,
    restorePrimaryToMain,
    executePgEffect,
    pollStatus,
    resetOnVmChange,
    resetAll,
    getActivePgMajor: () => activePgMajor,
    getLocalStatus: () => ({ ...localStatus }),
    getDiskMode: () => (useTmpfs ? "ram" : "opfs"),
    getActiveSyncStandbyId: () => activeSyncStandbyId,
  };
}
