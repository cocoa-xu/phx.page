// ============================================================================
// Database HA Runtime Controller (pg_ha_controller.js)
// ============================================================================
// Orchestrates db_ha_fsm.js mailbox, Signal Worker DO atomic CAS/lease events,
// PQC mesh hooks/telemetry, db_router.js (:15432/:5433/:5434), Web Worker
// lease-renew heartbeat, and operator HA commands (Enable/Disable/Move/Promote).

import { base64UrlToBytes } from "./core/jcs_and_ids.js";
import {
  DEFAULT_PG_MAJOR,
  DB_LEASE_DEFAULT_TTL_MS,
  getCharterPgMajor,
  isNodeEligibleForDbCharter,
} from "./core/db_charter.js";
import { normalizeHaPgMajor } from "./pg_ha_commands.js";
import { verifyDbCharter } from "./crypto_identity.js";
import { signDbCharter } from "./crypto_sign.js";
import {
  createDbHaMailbox,
  createInitialDbHaState,
  isDbLeaseCurrentlyValid,
} from "./db_ha_fsm.js";
import { createDbRouter, createLeaseRenewDriver } from "./db_router.js";
import {
  MESH_MSG_DB_REPL_SECRET,
  MESH_MSG_DB_STATUS,
  PG_TUNNEL_LOCAL_PORT,
  POSTGRES_HA_APP_PORT,
  POSTGRES_HA_REPL_PORT,
  isValidClusterPgDbName,
} from "./mesh_codec.js";
import { createPgHaExecutor } from "./pg_ha_executor.js";
import { createSqliteHaController } from "./sqlite_ha_controller.js";
import { createExternalPgBridge } from "./external_pg_bridge.js";
import { generateRandomSecretHex } from "./pg_wire_scram.js";

const STATUS_POLL_MS = 2000;
const LEASE_RENEW_INTERVAL_MS = 5000;
const CLAIM_TIMEOUT_MS = 6000;

export function createPgHaController({
  getVm,
  getMesh,
  sendSignal,
  getActiveRecord,
  getLiveNodes,
  onRouteChange = null,
  onStateChange = null,
  onFreezeBeforeCutover = null,
  nowWall = () => Date.now(),
  nowMono = () => (typeof performance !== "undefined" ? performance.now() : Date.now()),
  log = () => {},
} = {}) {
  let clusterId = "", localNodeId = "", localRole = "web", expectedRootPubHash = "";
  let mailbox = null, renewDriver = null, statusPollTimer = null;
  let claimTimeoutTimer = null, claimRetryTimer = null, seedBackoffTimer = null;
  let phxAppPassword = "", replSecret = "", busyOp = "", lastError = "", lastErrorCode = "", lastEmittedRouteKey = "";
  let serverClockOffsetMs = 0, releasedEpoch = 0;
  let externalHandler = null, sqliteHandler = null;
  const peerStatuses = new Map();
  const syncServerClock = (serverNow) => { if (Number.isFinite(serverNow)) serverClockOffsetMs = serverNow - nowWall(); };

  const getFsmState = () => mailbox?.getState?.() || null;

  const router = createDbRouter({
    getVm,
    getLocalNodeId: () => localNodeId,
    isLeaseValid: () => {
      const st = getFsmState();
      return st ? isDbLeaseCurrentlyValid(st.leaseAnchor, nowWall(), nowMono()) : false;
    },
    openRemoteAppStream: (peerId, port, conn) => getMesh?.()?.openOutboundHaStream?.(peerId, port, conn) ?? null,
    openExternalStream: (conn) => externalHandler?.handleLocalAppConn?.(conn),
    closeInboundAppMeshStreams: () => getMesh?.()?.closeStreamsForPort?.(POSTGRES_HA_APP_PORT, { direction: "inbound" }),
    log,
  });

  function dispatch(ev) {
    if (!mailbox) return null;
    const res = mailbox.dispatch(ev);
    emitState();
    return res;
  }

  const executor = createPgHaExecutor({
    getVm, getMesh, getLiveNodes, sendSignal,
    getClusterId: () => clusterId, getLocalNodeId: () => localNodeId,
    getReplSecret: () => replSecret, setAppPassword: (pw) => { phxAppPassword = pw; },
    dispatch, onError: (msg) => { lastError = msg || ""; }, log,
  });
  sqliteHandler = createSqliteHaController({
    getVm, getMesh, getClusterId: () => clusterId, onFreezeBeforeCutover, dispatch, log,
  });
  externalHandler = createExternalPgBridge({
    getClusterId: () => clusterId, getCharter: () => getFsmState()?.charter || null,
    getMesh, onStateChange: () => emitState(), log,
  });

  function emitState() {
    try { onStateChange?.(getSnapshot()); } catch {}
  }

  function clearActionTimers() {
    if (claimTimeoutTimer) { clearTimeout(claimTimeoutTimer); claimTimeoutTimer = null; }
    if (claimRetryTimer) { clearTimeout(claimRetryTimer); claimRetryTimer = null; }
    if (seedBackoffTimer) { clearTimeout(seedBackoffTimer); seedBackoffTimer = null; }
  }

  function emitAppRouteIfChanged(routeInfo) {
    const key = routeInfo
      ? `${routeInfo.mode}:${routeInfo.dbName}:${routeInfo.providerNodeId || ""}:${routeInfo.pgMajor || ""}`
      : "local_primary";
    if (key === lastEmittedRouteKey) return;
    lastEmittedRouteKey = key;
    try { onRouteChange?.(routeInfo); } catch {}
  }

  function getHaPortPolicy(peer, targetPort) {
    const st = getFsmState();
    if (!st?.charter || st.charter.mode !== "replicated_ha") {
      return { localHaAppAllowed: false, localHaReplAllowed: false, charterAllowsAppPeer: false, charterAllowsReplPeer: false };
    }
    const isPrim = st.state === "PRIMARY_ACTIVE" && isDbLeaseCurrentlyValid(st.leaseAnchor, nowWall(), nowMono());
    const replOpen =
      st.state === "PRIMARY_ACTIVE" || st.state === "SWITCHOVER_STOPPING" || st.state === "PRIMARY_FENCED";
    const eligible = isNodeEligibleForDbCharter(st.charter, peer?.nodeId || "", peer?.session?.peerCert?.role || "web");
    if (targetPort === POSTGRES_HA_APP_PORT) {
      return { localHaAppAllowed: isPrim, localHaReplAllowed: false, charterAllowsAppPeer: true, charterAllowsReplPeer: false };
    }
    if (targetPort === POSTGRES_HA_REPL_PORT) {
      return { localHaAppAllowed: false, localHaReplAllowed: replOpen, charterAllowsAppPeer: false, charterAllowsReplPeer: eligible };
    }
    return { localHaAppAllowed: false, localHaReplAllowed: false, charterAllowsAppPeer: false, charterAllowsReplPeer: false };
  }

  function syncMeshHooksForMode(mode) {
    const mesh = getMesh?.();
    if (!mesh || typeof mesh.setDbHaHooks !== "function") return;
    const isHaOrExternal = mode === "replicated_ha" || mode === "external";
    mesh.setDbHaHooks({
      disableLegacyPgTunnel: isHaOrExternal,
      getHaPortPolicy,
      onInboundHaStream: (peer, sid, port) => router.handleInboundMeshStream(peer, sid, port),
      onDbFrame: handleMeshDbFrame,
      onPeerPqcReady: handleMeshPeerConnected,
    });
  }

  function broadcastReplSecretToEligiblePeers() {
    if (!replSecret) return;
    const st = getFsmState();
    const mesh = getMesh?.();
    if (!mesh || !st?.charter || st.charter.mode !== "replicated_ha") return;
    for (const p of mesh.getOnlinePqcPeers?.() || []) {
      if (isNodeEligibleForDbCharter(st.charter, p.nodeId, p.role)) {
        mesh.sendDbJson?.(p.nodeId, MESH_MSG_DB_REPL_SECRET, {
          clusterId,
          systemId: st.localSystemId || st.lease?.systemId || "",
          replSecret,
        });
      }
    }
  }

  async function onFsmEffect(effect, st) {
    if (!mailbox) return;
    const dbName = st.charter?.dbName || "";
    if (st.charter?.engine === "sqlite" && sqliteHandler?.runEffect) {
      const handled = await sqliteHandler.runEffect(effect, st);
      if (handled) return;
    }

    switch (effect.type) {
      case "set_router_target": {
        const t = effect.target;
        if (t === "legacy") { router.setRoute({ target: "fenced", allowReplIngress: false }); executor.stopReplTunnel(); emitAppRouteIfChanged(null); }
        else if (t === "fenced") router.setRoute({ target: "fenced", paused: false });
        else if (t === "paused") router.setRoute({ target: "local", paused: true, allowReplIngress: true });
        else if (t === "local") {
          const pgMajor = getCharterPgMajor(st.charter);
          await executor.ensureAppRelay(); router.startLocalListener();
          router.setRoute({ target: "local", dbName, appPassword: phxAppPassword, allowReplIngress: true, paused: false });
          if (dbName) emitAppRouteIfChanged({ active: true, mode: "replicated_ha", host: "127.0.0.1", port: PG_TUNNEL_LOCAL_PORT, dbName, ...(pgMajor ? { pgMajor } : {}), providerNodeId: localNodeId, providerRole: localRole, keepLocalHaPg: true });
          broadcastReplSecretToEligiblePeers();
          void pollTelemetry();
        } else if (t === "remote") {
          const pgMajor = getCharterPgMajor(st.charter);
          await executor.ensureAppRelay(); router.startLocalListener();
          router.setRoute({ target: "remote", remotePrimary: effect.primaryNodeId || "", dbName, allowReplIngress: false, paused: false });
          if (effect.primaryNodeId && dbName) emitAppRouteIfChanged({ active: true, mode: "replicated_ha", host: "127.0.0.1", port: PG_TUNNEL_LOCAL_PORT, dbName, ...(pgMajor ? { pgMajor } : {}), providerNodeId: effect.primaryNodeId, providerRole: "control", keepLocalHaPg: true });
        } else if (t === "external") {
          await executor.ensureAppRelay(); router.startLocalListener();
          router.setRoute({ target: "external", dbName, allowReplIngress: false, paused: false });
          emitAppRouteIfChanged({ active: true, mode: "external", host: "127.0.0.1", port: PG_TUNNEL_LOCAL_PORT, dbName, providerNodeId: "external", providerRole: "external", keepLocalHaPg: false });
        }
        break;
      }
      case "set_serving_acl":
        router.setRoute({ target: effect.allowApp ? "local" : router.getState().routeTarget, allowReplIngress: Boolean(effect.allowRepl) });
        break;
      case "send_do_claim":
        sendSignal?.({ type: "cluster-db-claim", reqId: effect.reqId, expectedEpoch: effect.expectedEpoch, mode: effect.mode || "claim", systemId: effect.systemId || "", timeline: effect.timeline || 1, flushLsn: effect.flushLsn || "0/0", forceDataLoss: Boolean(effect.forceDataLoss) });
        break;
      case "send_do_renew":
        sendSignal?.({ type: "cluster-db-renew", reqId: effect.reqId, dbEpoch: effect.dbEpoch, systemId: effect.systemId || "", timeline: effect.timeline || 1, flushLsn: effect.flushLsn || "0/0" });
        break;
      case "send_do_handoff":
        sendSignal?.({ type: "cluster-db-handoff", expectedEpoch: effect.expectedEpoch, targetNodeId: effect.targetNodeId, systemId: effect.systemId || "", timeline: effect.timeline || 1, shutdownCheckpointLsn: effect.shutdownCheckpointLsn || "" });
        break;
      case "send_do_release":
        sendSignal?.({ type: "cluster-db-release", dbEpoch: effect.dbEpoch });
        break;
      case "arm_claim_timeout":
        if (claimTimeoutTimer) clearTimeout(claimTimeoutTimer);
        claimTimeoutTimer = setTimeout(() => { claimTimeoutTimer = null; dispatch({ type: "claim_timeout" }); }, CLAIM_TIMEOUT_MS);
        claimTimeoutTimer.unref?.();
        break;
      case "arm_claim_retry":
        if (claimRetryTimer) clearTimeout(claimRetryTimer);
        claimRetryTimer = setTimeout(() => { claimRetryTimer = null; dispatch({ type: "claim_retry_fired" }); }, Math.max(250, Number(effect.delayMs) || 1000));
        claimRetryTimer.unref?.();
        break;
      case "arm_seed_backoff":
        if (seedBackoffTimer) clearTimeout(seedBackoffTimer);
        seedBackoffTimer = setTimeout(() => { seedBackoffTimer = null; dispatch({ type: "seed_backoff_fired" }); }, Math.min(8000, 1500 * Math.max(1, Number(effect.attempt) || 1)));
        seedBackoffTimer.unref?.();
        break;
      case "connect_external_db":
        if (externalHandler?.connect) {
          externalHandler.connect(st).then(
            () => dispatch({ type: "external_connect_ok", opGen: effect.opGen }),
            (err) => dispatch({ type: "external_connect_failed", opGen: effect.opGen, error: err?.message || String(err) })
          );
        }
        break;
      default:
        await executor.executePgEffect(effect, st, () => getFsmState()?.lease?.primaryNodeId || "");
        break;
    }
    emitState();
  }

  function startBackgroundDrivers() {
    if (!renewDriver) {
      renewDriver = createLeaseRenewDriver({
        intervalMs: LEASE_RENEW_INTERVAL_MS,
        onTick: () => {
          const st = getFsmState();
          if (!st) return;
          if (st.state === "PRIMARY_ACTIVE") {
            if (!isDbLeaseCurrentlyValid(st.leaseAnchor, nowWall(), nowMono())) {
              dispatch({ type: "lease_expired" });
            } else {
              dispatch({ type: "renew_tick" });
            }
          }
        },
      });
    }
    renewDriver.start();
    if (!statusPollTimer) {
      statusPollTimer = setInterval(() => void pollTelemetry(), STATUS_POLL_MS);
      statusPollTimer.unref?.();
    }
  }

  function stopBackgroundDrivers() {
    renewDriver?.stop();
    if (statusPollTimer) { clearInterval(statusPollTimer); statusPollTimer = null; }
    clearActionTimers();
  }

  async function pollTelemetry() {
    const st = getFsmState();
    if (!st?.charter || st.charter.mode !== "replicated_ha" || st.charter.engine !== "postgres") return;
    const pgMajor = getCharterPgMajor(st.charter);
    const broadcast = (stat) => {
      getMesh?.()?.broadcastDbJson?.(MESH_MSG_DB_STATUS, {
        dbEpoch: st.lease?.dbEpoch || 0, fsmState: st.state, engine: "postgres",
        ...(pgMajor ? { pgMajor } : {}),
        systemId: stat?.systemId || st.localSystemId || "", timeline: stat?.timeline || st.localTimeline || 0,
        receiveLsn: stat?.receiveLsn || "0/0", replayLsn: stat?.replayLsn || stat?.lsn || st.localFlushLsn || "0/0",
        walReceiverStatus: stat?.walReceiverStatus || "", diskMode: executor.getDiskMode(),
        syncReady: Boolean(executor.getActiveSyncStandbyId() === localNodeId), lastError,
      });
    };
    if (st.state === "IDLE" || st.state === "STATELESS_CLIENT" || st.state === "REPLICA_SEEDING" || st.state === "REPLICA_BACKOFF") {
      if (st.state === "REPLICA_BACKOFF" && !replSecret && st.lease?.primaryNodeId) {
        getMesh?.()?.sendDbJson?.(st.lease.primaryNodeId, MESH_MSG_DB_REPL_SECRET, { clusterId, request: true });
      }
      broadcast(null);
      return;
    }
    try {
      const stat = await executor.pollStatus(st);
      if (!stat) return;
      if (st.state === "REPLICA_STREAMING" && stat.running && stat.inRecovery) {
        dispatch({ type: "replica_telemetry", timeline: stat.timeline || st.localTimeline, flushLsn: stat.replayLsn || stat.receiveLsn || st.localFlushLsn });
      }
      broadcast(stat);
      emitState();
    } catch {}
  }

  function handleMeshDbFrame(frame) {
    if (!frame) return;
    if (frame.msgType === MESH_MSG_DB_STATUS && frame.data) {
      peerStatuses.set(frame.peerId, { ...frame.data, updatedAt: nowWall() });
      emitState();
      return;
    }
    if (frame.msgType === MESH_MSG_DB_REPL_SECRET && frame.data) {
      if (frame.data.request && replSecret) {
        const st = getFsmState();
        if (st?.state === "PRIMARY_ACTIVE" && st.charter && isNodeEligibleForDbCharter(st.charter, frame.peerId, frame.peerRole || "web")) {
          getMesh?.()?.sendDbJson?.(frame.peerId, MESH_MSG_DB_REPL_SECRET, { clusterId, systemId: st.localSystemId || "", replSecret });
        }
        return;
      }
      if (frame.data.clusterId === clusterId && typeof frame.data.replSecret === "string") {
        replSecret = frame.data.replSecret;
        if (getFsmState()?.state === "REPLICA_BACKOFF") dispatch({ type: "seed_backoff_fired" });
      }
      return;
    }
    sqliteHandler?.handleMeshDbFrame?.(frame);
    externalHandler?.handleMeshDbFrame?.(frame);
  }

  function applyVerifiedCharter(signedCharter) {
    if (!signedCharter || !mailbox) return false;
    const v = verifyDbCharter(signedCharter, { expectedClusterId: clusterId, expectedRootPubHash });
    if (!v.ok) {
      log(`[db-ha] Rejected invalid dbCharter (${v.error})`);
      return false;
    }
    const prevMajor = getCharterPgMajor(getFsmState()?.charter);
    const nextMajor = getCharterPgMajor(v.payload);
    syncMeshHooksForMode(v.payload.mode);
    dispatch({ type: "charter_updated", charter: v.payload });
    if (v.payload.mode === "replicated_ha" && v.payload.engine === "postgres" && nextMajor && nextMajor !== prevMajor) {
      const cur = getFsmState();
      if (cur?.state === "IDLE" && !cur.localSystemId) {
        void executor.readLineage(nextMajor).then((lin) => {
          if (lin?.systemId && getFsmState()?.state === "IDLE") {
            dispatch({ type: "local_seed_ready", systemId: lin.systemId, timeline: lin.timeline || 1, flushLsn: lin.flushLsn || "0/0", pgRunning: false });
          }
        });
      }
    }
    return true;
  }

  function updatePrimaryPresence() {
    const st = getFsmState();
    if (!st?.lease?.primaryNodeId) return;
    const pid = st.lease.primaryNodeId;
    const online = pid === localNodeId || (getLiveNodes?.() || []).some((n) => n?.nodeId === pid);
    if (online !== st.primaryOnline) dispatch({ type: "primary_presence", online });
  }

  function attachCluster({
    clusterId: cid, nodeId, role = "web", rootPubHash = "",
    replicaEnabled = true, initialCharter = null, initialLease = null,
  }) {
    detachCluster();
    clusterId = cid;
    localNodeId = nodeId;
    localRole = role;
    expectedRootPubHash = rootPubHash;
    lastError = "";
    lastEmittedRouteKey = "";
    serverClockOffsetMs = 0;
    releasedEpoch = 0;
    peerStatuses.clear();

    mailbox = createDbHaMailbox({
      initialState: createInitialDbHaState({ nodeId, nodeRole: role, replicaEnabled, vmReady: Boolean(getVm?.()) }),
      onEffect: (eff, snap) => onFsmEffect(eff, snap),
      onStateChange: () => emitState(),
      nowWall,
      nowMono,
    });
    startBackgroundDrivers();
    dispatch({ type: "ws_connected" });
    if (initialCharter) applyVerifiedCharter(initialCharter);
    if (initialLease) dispatch({ type: "do_lease_update", lease: initialLease });
    updatePrimaryPresence();
    const initialPgMajor = getCharterPgMajor(getFsmState()?.charter) || 17;
    void executor.readLineage(initialPgMajor).then((lin) => {
      if (lin?.systemId && getFsmState()?.state === "IDLE") {
        dispatch({ type: "local_seed_ready", systemId: lin.systemId, timeline: lin.timeline || 1, flushLsn: lin.flushLsn || "0/0", pgRunning: false });
      }
    });
    emitState();
  }

  function handleSignalMessage(msg) {
    if (!mailbox || !msg || typeof msg !== "object") return;
    syncServerClock(msg.serverNow);
    if (msg.dbCharter) applyVerifiedCharter(msg.dbCharter);
    if (msg.dbLease) { dispatch({ type: "do_lease_update", lease: msg.dbLease }); updatePrimaryPresence(); }

    switch (msg.type) {
      case "cluster-db-charter":
      case "cluster-db-charter-ok":
        if (msg.dbCharter) applyVerifiedCharter(msg.dbCharter);
        if (msg.lease) { dispatch({ type: "do_lease_update", lease: msg.lease }); updatePrimaryPresence(); }
        break;
      case "cluster-db-lease":
      case "cluster-db-release-ok":
      case "cluster-db-sync-set-ok":
        if (msg.lease) { dispatch({ type: "do_lease_update", lease: msg.lease }); updatePrimaryPresence(); }
        break;
      case "cluster-db-claim-ok":
        if (claimTimeoutTimer) { clearTimeout(claimTimeoutTimer); claimTimeoutTimer = null; }
        lastError = "";
        lastErrorCode = "";
        dispatch({ type: "do_claim_ok", reqId: msg.reqId, lease: msg.lease });
        break;
      case "cluster-db-claim-rejected":
        if (claimTimeoutTimer) { clearTimeout(claimTimeoutTimer); claimTimeoutTimer = null; }
        lastError = msg.message || msg.code || "Claim rejected";
        lastErrorCode = msg.code || "";
        dispatch({ type: "do_claim_rejected", reqId: msg.reqId, code: msg.code, retryAfterMs: msg.retryAfterMs, lease: msg.lease });
        break;
      case "cluster-db-renew-ok":
        dispatch({ type: "do_renew_ok", reqId: msg.reqId, lease: msg.lease });
        break;
      case "cluster-db-renew-rejected":
        lastError = msg.message || msg.code || "Renew rejected";
        dispatch({ type: "do_renew_rejected", reqId: msg.reqId, code: msg.code, lease: msg.lease });
        break;
      case "cluster-db-handoff":
        if (msg.lease) dispatch({ type: "do_lease_update", lease: msg.lease });
        break;
      case "cluster-db-handoff-rejected":
        lastError = msg.message || msg.code || "Switchover handoff rejected";
        dispatch({ type: "do_handoff_rejected", code: msg.code });
        break;
      case "cluster-db-handoff-expired":
        dispatch({ type: "do_handoff_expired" });
        break;
      case "cluster-db-lease-expired":
        if (msg.lease) dispatch({ type: "do_lease_update", lease: msg.lease });
        dispatch({ type: "lease_expired" });
        break;
      case "cluster-topology":
        updatePrimaryPresence();
        break;
      default:
        break;
    }
    emitState();
  }

  function detachCluster() {
    if (mailbox) dispatch({ type: "cluster_leave" });
    stopBackgroundDrivers();
    router.destroy();
    executor.resetAll();
    sqliteHandler?.stop?.();
    externalHandler?.clear?.();
    mailbox = null;
    clusterId = ""; localNodeId = ""; phxAppPassword = ""; replSecret = "";
    serverClockOffsetMs = 0; releasedEpoch = 0; peerStatuses.clear(); emitState();
  }

  async function signAndPublishCharter(fields) {
    const rec = getActiveRecord?.();
    if (!rec?.isController || !rec?.rootKeypair?.rootSecretKeyB64 || !rec?.rootKeypair?.rootPubKeyB64) {
      throw new Error("Root cluster key is required to change database mode or policy");
    }
    const curEpoch = Number(getFsmState()?.charter?.charterEpoch || 0);
    const signed = signDbCharter(
      base64UrlToBytes(rec.rootKeypair.rootSecretKeyB64),
      base64UrlToBytes(rec.rootKeypair.rootPubKeyB64),
      { clusterId: rec.clusterId, charterEpoch: curEpoch + 1, leaseTtlMs: DB_LEASE_DEFAULT_TTL_MS, updatedAt: nowWall(), ...fields }
    );
    sendSignal?.({ type: "cluster-db-charter-update", dbCharter: signed });
    applyVerifiedCharter(signed);
    return signed;
  }

  async function enableReplicatedHa({ dbName, engine = "postgres", pgMajor = undefined, syncPolicy = "async", syncDegradePolicy = "manual_warn", autoFailover = false } = {}) {
    if (!mailbox || !clusterId) throw new Error("Connect to a cluster before enabling Database HA");
    if (engine === "sqlite" && sqliteHandler?.enableSqliteHa) return await sqliteHandler.enableSqliteHa({ dbName, autoFailover, signAndPublishCharter });
    if (!isValidClusterPgDbName(dbName)) throw new Error("A valid PostgreSQL database name is required for HA");
    busyOp = "enabling_ha"; lastError = ""; emitState();
    try {
      const resolvedPgMajor = pgMajor !== undefined && pgMajor !== null && pgMajor !== ""
        ? normalizeHaPgMajor(pgMajor)
        : (await executor.detectLocalPgMajor().catch(() => null)) || DEFAULT_PG_MAJOR;
      await onFreezeBeforeCutover?.();
      replSecret = generateRandomSecretHex(20);
      const info = await executor.initPrimaryFromMain({ dbName, replSecret, nowWall, pgMajor: resolvedPgMajor });
      await signAndPublishCharter({
        mode: "replicated_ha", engine: "postgres", pgMajor: resolvedPgMajor, dbName,
        eligibleRoles: ["control", "db", "web"], eligibleNodeIds: [],
        syncPolicy, syncDegradePolicy, autoFailover: Boolean(autoFailover),
      });
      dispatch({ type: "local_seed_ready", systemId: info.systemId, timeline: info.timeline, flushLsn: info.flushLsn, pgRunning: true });
      await mailbox?.whenIdle?.();
      log(`[db-ha] Enabled Replicated HA (PostgreSQL ${resolvedPgMajor}) for ${dbName}`);
      return { ok: true, pgMajor: resolvedPgMajor, ...info };
    } catch (err) { lastError = err?.message || String(err); throw err; }
    finally { busyOp = ""; emitState(); }
  }

  async function disableHaToLocal() {
    const st = getFsmState();
    if (!st?.charter || st.charter.mode === "local_primary") return { ok: true };
    busyOp = "disabling_ha"; lastError = ""; lastErrorCode = ""; emitState();
    try {
      const charterPgMajor = getCharterPgMajor(st.charter);
      if (st.charter.mode === "replicated_ha" && st.charter.engine === "postgres") {
        if (st.state !== "PRIMARY_ACTIVE") throw new Error("Switch back to Local from the current Primary node");
        await onFreezeBeforeCutover?.();
        router.setRoute({ target: "fenced", allowReplIngress: false });
        await executor.restorePrimaryToMain(st.charter.dbName, charterPgMajor || 17);
      }
      await signAndPublishCharter({
        mode: "local_primary", engine: st.charter.engine || "postgres", dbName: st.charter.dbName,
        ...(st.charter.pgMajor !== undefined ? { pgMajor: st.charter.pgMajor } : {}),
        eligibleRoles: ["control", "db", "web"], eligibleNodeIds: [],
        syncPolicy: "async", syncDegradePolicy: "manual_warn", autoFailover: false,
      });
      log("[db-ha] Returned database mode to Local Primary");
      return { ok: true };
    } catch (err) { lastError = err?.message || String(err); throw err; }
    finally { busyOp = ""; emitState(); }
  }

  async function updateSettings({ syncPolicy, syncDegradePolicy, autoFailover } = {}) {
    const cur = getFsmState()?.charter;
    if (!cur) throw new Error("No active DB charter");
    return await signAndPublishCharter({
      mode: cur.mode, engine: cur.engine, dbName: cur.dbName,
      ...(cur.pgMajor !== undefined ? { pgMajor: cur.pgMajor } : {}),
      eligibleRoles: cur.eligibleRoles, eligibleNodeIds: cur.eligibleNodeIds,
      syncPolicy: syncPolicy ?? cur.syncPolicy, syncDegradePolicy: syncDegradePolicy ?? cur.syncDegradePolicy,
      autoFailover: autoFailover !== undefined ? Boolean(autoFailover) : cur.autoFailover,
      externalTargetHash: cur.externalTargetHash || null, externalAllowedAuth: cur.externalAllowedAuth || ["scram-sha-256"],
    });
  }

  function getSnapshot() {
    const st = getFsmState();
    const loc = executor.getLocalStatus();
    const peersObj = {};
    for (const [pid, info] of peerStatuses.entries()) peersObj[pid] = { ...info };
    return {
      active: Boolean(clusterId && st), mode: st?.charter?.mode || "local_primary", engine: st?.charter?.engine || "postgres",
      pgMajor: getCharterPgMajor(st?.charter), dbName: st?.charter?.dbName || "", fsmState: st?.state || "IDLE",
      dbEpoch: st?.lease?.dbEpoch || 0, charterEpoch: st?.charter?.charterEpoch || 0,
      primaryNodeId: st?.lease?.primaryNodeId || "", localNodeId,
      isPrimary: Boolean(st && st.state === "PRIMARY_ACTIVE" && st.lease?.primaryNodeId === localNodeId),
      leaseValid: Boolean(st && isDbLeaseCurrentlyValid(st.leaseAnchor, nowWall(), nowMono())), serverClockOffsetMs,
      systemId: st?.localSystemId || st?.lease?.systemId || "",
      timeline: loc.timeline || st?.localTimeline || st?.lease?.timeline || 0,
      flushLsn: loc.lsn || st?.localFlushLsn || st?.lease?.flushLsn || "0/0",
      syncPolicy: st?.charter?.syncPolicy || "async", syncEffective: st?.lease?.syncEffective || "async",
      syncDegradePolicy: st?.charter?.syncDegradePolicy || "manual_warn",
      syncStandbySet: Array.isArray(st?.lease?.syncStandbySet) ? [...st.lease.syncStandbySet] : [],
      autoFailover: Boolean(st?.charter?.autoFailover), replicaEnabled: Boolean(st?.replicaEnabled),
      diskMode: executor.getDiskMode(), busyOp,
      lastError: lastError || st?.lastError || "", lastErrorCode: lastErrorCode || st?.lastError || "",
      localStatus: loc, peers: peersObj, router: router.getState(),
      charter: st?.charter ? { ...st.charter } : null, lease: st?.lease ? { ...st.lease } : null,
      external: externalHandler?.getSnapshot?.() || null, sqlite: sqliteHandler?.getSnapshot?.() || null,
    };
  }

  function handleMeshPeerConnected(peerInfo) {
    const st = getFsmState();
    if (st?.state === "PRIMARY_ACTIVE" && replSecret && st.charter && isNodeEligibleForDbCharter(st.charter, peerInfo?.nodeId, peerInfo?.role)) {
      getMesh?.()?.sendDbJson?.(peerInfo.nodeId, MESH_MSG_DB_REPL_SECRET, { clusterId, systemId: st.localSystemId || st.lease?.systemId || "", replSecret });
    }
    updatePrimaryPresence();
  }

  function handleSignalEvent(ev) {
    if (!ev) return;
    if (ev.type === "ready") {
      const rec = ev.record || getActiveRecord?.();
      const nid = rec?.nodeIdentity?.nodeId || "";
      const role = rec?.nodeCert?.payload?.role || "web";
      const rph = rec?.rootKeypair?.rootPubHash || rec?.nodeCert?.payload?.rootPubHash || "";
      if (ev.clusterId && nid) {
        if (clusterId === ev.clusterId && localNodeId === nid && mailbox) {
          dispatch({ type: "ws_connected" });
          handleSignalMessage({ dbCharter: ev.dbCharter, dbLease: ev.dbLease, serverNow: ev.serverNow });
        } else {
          attachCluster({ clusterId: ev.clusterId, nodeId: nid, role, rootPubHash: rph, replicaEnabled: role !== "worker", initialCharter: ev.dbCharter || null, initialLease: ev.dbLease || null });
          syncServerClock(ev.serverNow);
        }
      }
      return;
    }
    if (ev.type === "unload_release") {
      const st = getFsmState();
      const canRelease = st?.state === "PRIMARY_ACTIVE" || st?.state === "PRIMARY_FENCED" || st?.state === "RECLAIMING";
      if (canRelease && st.lease?.primaryNodeId === localNodeId && st.lease?.dbEpoch && releasedEpoch !== st.lease.dbEpoch) {
        releasedEpoch = st.lease.dbEpoch;
        router.setRoute({ target: "fenced", allowReplIngress: false });
        sqliteHandler?.stop?.();
        sendSignal?.({ type: "cluster-db-release", dbEpoch: st.lease.dbEpoch });
      }
      return;
    }
    if (ev.type === "msg") { handleSignalMessage(ev.msg); return; }
    if (ev.type === "disconnected") { dispatch({ type: "ws_disconnected" }); return; }
    if (ev.type === "leave") { detachCluster(); }
  }

  return {
    attachCluster, detachCluster, handleSignalEvent, handleSignalMessage,
    handleSignalConnectionChange: (connected) => dispatch({ type: connected ? "ws_connected" : "ws_disconnected" }),
    handleMeshDbFrame, handleMeshPeerConnected,
    handleVmChanged: (vm) => {
      executor.resetOnVmChange();
      if (!Boolean(vm ?? getVm?.())) { dispatch({ type: "vm_reboot", vmReady: false }); return; }
      updatePrimaryPresence();
      if (getFsmState()?.state !== "IDLE") dispatch({ type: "vm_reboot", vmReady: false });
      dispatch({ type: "vm_ready", ready: true });
    },
    getHaPortPolicy, handleInboundMeshStream: (peer, sid, port) => router.handleInboundMeshStream(peer, sid, port),
    enableReplicatedHa, disableHaToLocal,
    movePrimary: (targetNodeId) => dispatch({ type: "operator_move_primary", targetNodeId }),
    promoteSelf: ({ forceDataLoss = false } = {}) => dispatch({ type: "operator_promote", forceDataLoss: Boolean(forceDataLoss) }),
    setLocalReplicaEnabled: (enabled) => dispatch({ type: "toggle_replica_enabled", enabled: Boolean(enabled) }),
    retryReplicaSeed: () => dispatch({ type: "operator_retry_seed" }),
    confirmExternalHost: () => { externalHandler?.confirmHost?.(); dispatch({ type: "external_host_confirmed" }); },
    configureExternalDb: async (opts) => { const res = await externalHandler.configureExternalDb({ ...opts, signAndPublishCharter }); dispatch({ type: "external_host_confirmed" }); return res; },
    updateSettings, signAndPublishCharter,
    setExternalHandler: (h) => { externalHandler = h || null; },
    setSqliteHandler: (h) => { sqliteHandler = h || null; },
    getSnapshot, getRouter: () => router,
  };
}
