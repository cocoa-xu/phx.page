// ============================================================================
// Database HA FSM Core Helpers, Dual-Clock Lease Check, and Serial Mailbox
// ============================================================================
// Pure state factories, send-anchored dual-clock lease validation (D1/D4),
// transition helpers, and FIFO single-threaded serial mailbox.

import { DB_LEASE_SAFETY_MARGIN_MS } from "./core/db_charter.js";

export const DB_HA_STATES = Object.freeze([
  "IDLE", "LOCAL_LEGACY", "PRIMARY_BOOTING", "PRIMARY_ACTIVE", "PRIMARY_FENCED",
  "RECLAIMING", "LEAVING_PRIMARY", "SWITCHOVER_STOPPING", "SWITCHOVER_HANDOFF",
  "DEMOTING", "REPLICA_SEEDING", "REPLICA_BACKOFF", "REPLICA_FAILED",
  "REPLICA_REJOINING", "REPLICA_REWINDING", "REPLICA_STREAMING",
  "REPLICA_RETARGETING", "CLAIMING_PRIMARY", "PROMOTING_PG",
  "STATELESS_CLIENT", "EXTERNAL_CONNECTING", "EXTERNAL_ACTIVE", "ERROR_BACKOFF",
]);

export const MAX_REPLICA_SEED_ATTEMPTS = 3;

export function isDbLeaseCurrentlyValid(
  leaseAnchor,
  wallNowMs,
  monoNowMs,
  safetyMarginMs = DB_LEASE_SAFETY_MARGIN_MS
) {
  if (!leaseAnchor || typeof leaseAnchor !== "object") return false;
  const { reqWallMs, reqMonoMs, leaseTtlMs } = leaseAnchor;
  if (
    !Number.isFinite(reqWallMs) || !Number.isFinite(reqMonoMs) ||
    !Number.isFinite(leaseTtlMs) || !Number.isFinite(wallNowMs) || !Number.isFinite(monoNowMs)
  ) return false;
  const usableMs = leaseTtlMs - Math.max(0, Number(safetyMarginMs) || 0);
  if (usableMs <= 0) return false;
  const elapsedWall = wallNowMs - reqWallMs;
  const elapsedMono = monoNowMs - reqMonoMs;
  if (elapsedWall < 0 || elapsedMono < 0) return false;
  return Math.max(elapsedWall, elapsedMono) < usableMs;
}

export function createInitialDbHaState({
  nodeId = "", nodeRole = "web", bootGen = 0, clusterGen = 0, vmReady = true,
  replicaEnabled = false, hasValidLocalData = false, localSystemId = null,
  localTimeline = 0, localFlushLsn = "0/0", localInRecovery = false,
} = {}) {
  return Object.freeze({
    state: "IDLE", nodeId, nodeRole, bootGen, clusterGen, opGen: 0, nextReqSeq: 1,
    wsConnected: false, vmReady: Boolean(vmReady), charter: null, lease: null, leaseAnchor: null,
    pendingReqs: Object.freeze({}), pgRunning: false,
    localInRecovery: Boolean(localInRecovery), replicaEnabled: Boolean(replicaEnabled),
    hasValidLocalData: Boolean(hasValidLocalData), localSystemId, localTimeline, localFlushLsn,
    primaryOnline: false, externalConfirmed: false, seedAttempts: 0,
    switchoverTargetId: null, switchoverShutdownLsn: null,
    claimMode: "claim", claimForceDataLoss: false, promoteDonePendingRenew: false,
    leaveAfterStop: false, lastError: null,
  });
}

export const patchState = (state, patch) => Object.freeze({ ...state, ...patch });

export function allocReq(state, kind, wallNowMs, monoNowMs, extra = {}) {
  const seq = state.nextReqSeq;
  const reqId = `db_${state.clusterGen}_${seq}`;
  const pendingReqs = Object.freeze({
    ...state.pendingReqs,
    [reqId]: Object.freeze({ kind, reqWallMs: wallNowMs, reqMonoMs: monoNowMs, ...extra }),
  });
  return { reqId, nextReqSeq: seq + 1, pendingReqs };
}

export function dropReq(pendingReqs, reqId) {
  if (!reqId || !Object.prototype.hasOwnProperty.call(pendingReqs, reqId)) return pendingReqs;
  const copy = { ...pendingReqs };
  delete copy[reqId];
  return Object.freeze(copy);
}

export function hasValidLineageForLease(state, lease) {
  if (!state.hasValidLocalData) return false;
  return !lease?.systemId || state.localSystemId === lease.systemId;
}

export function routerFenceEffects(fx) {
  fx.push({ type: "set_router_target", target: "fenced" });
  fx.push({ type: "set_serving_acl", allowApp: false, allowRepl: false });
}

export function routeAfterDemoteStopped(state, fx) {
  const charter = state.charter;
  if (!charter) return { state: patchState(state, { state: "IDLE" }), effects: fx };
  if (charter.mode === "local_primary") {
    fx.push({ type: "set_router_target", target: "legacy" });
    return { state: patchState(state, { state: "LOCAL_LEGACY" }), effects: fx };
  }
  if (charter.mode === "external") {
    if (!state.externalConfirmed) return { state: patchState(state, { state: "IDLE" }), effects: fx };
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "connect_external_db", opGen: nextOpGen });
    return { state: patchState(state, { state: "EXTERNAL_CONNECTING", opGen: nextOpGen }), effects: fx };
  }
  const primaryId = state.lease?.primaryNodeId || null;
  if (!state.replicaEnabled) {
    fx.push({ type: "set_router_target", target: primaryId ? "remote" : "fenced", primaryNodeId: primaryId });
    return { state: patchState(state, { state: "STATELESS_CLIENT" }), effects: fx };
  }
  if (!primaryId || !state.primaryOnline) {
    fx.push({ type: "set_router_target", target: "fenced" });
    return { state: patchState(state, { state: "REPLICA_RETARGETING" }), effects: fx };
  }
  const nextOpGen = state.opGen + 1;
  fx.push({ type: "set_router_target", target: "remote", primaryNodeId: primaryId });
  if (hasValidLineageForLease(state, state.lease)) {
    fx.push({ type: "run_pg_rewind", opGen: nextOpGen, primaryNodeId: primaryId });
    return { state: patchState(state, { state: "REPLICA_REWINDING", opGen: nextOpGen }), effects: fx };
  }
  fx.push({ type: "run_replica_seed", opGen: nextOpGen, primaryNodeId: primaryId });
  return { state: patchState(state, { state: "REPLICA_SEEDING", opGen: nextOpGen, seedAttempts: 1 }), effects: fx };
}

export function stopPgAndDemote(state, fx, { leaveAfterStop = false, lastError = null } = {}) {
  const nextOpGen = state.opGen + 1;
  routerFenceEffects(fx);
  fx.push({ type: "cancel_active_op", opGen: state.opGen });
  const cleared = {
    opGen: nextOpGen, leaseAnchor: null, switchoverTargetId: null,
    switchoverShutdownLsn: null, promoteDonePendingRenew: false, lastError,
  };
  if (state.pgRunning) {
    fx.push({ type: "stop_ha_pg", opGen: nextOpGen });
    return { state: patchState(state, { ...cleared, state: "DEMOTING", leaveAfterStop }), effects: fx };
  }
  if (leaveAfterStop || !state.charter || state.charter.mode !== "replicated_ha") {
    return { state: patchState(state, { ...cleared, state: "IDLE", leaveAfterStop: false }), effects: fx };
  }
  return routeAfterDemoteStopped(patchState(state, { ...cleared, leaveAfterStop: false }), fx);
}

export function enterReclaiming(state, wallNowMs, monoNowMs, fx, { lastError = null } = {}) {
  routerFenceEffects(fx);
  if (!state.wsConnected || !state.lease) {
    return {
      state: patchState(state, {
        state: "PRIMARY_FENCED", leaseAnchor: null,
        switchoverTargetId: null, switchoverShutdownLsn: null, lastError,
      }),
      effects: fx,
    };
  }
  const req = allocReq(state, "reclaim", wallNowMs, monoNowMs, { expectedEpoch: state.lease.dbEpoch, mode: "claim" });
  fx.push({
    type: "send_do_claim", reqId: req.reqId, expectedEpoch: state.lease.dbEpoch, mode: "claim",
    systemId: state.localSystemId, timeline: state.localTimeline, flushLsn: state.localFlushLsn, forceDataLoss: false,
  });
  fx.push({ type: "arm_claim_timeout", reqId: req.reqId });
  return {
    state: patchState(state, {
      state: "RECLAIMING", leaseAnchor: null, nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs,
      switchoverTargetId: null, switchoverShutdownLsn: null, lastError,
    }),
    effects: fx,
  };
}

export function enterFromIdle(state, wallNowMs, monoNowMs, fx) {
  const charter = state.charter;
  if (!charter) return { state, effects: fx };
  if (charter.mode === "local_primary") {
    fx.push({ type: "set_router_target", target: "legacy" });
    return { state: patchState(state, { state: "LOCAL_LEGACY" }), effects: fx };
  }
  if (!state.vmReady) return { state, effects: fx };
  if (charter.mode === "external") {
    if (!state.externalConfirmed) return { state, effects: fx };
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "connect_external_db", opGen: nextOpGen });
    return { state: patchState(state, { state: "EXTERNAL_CONNECTING", opGen: nextOpGen }), effects: fx };
  }
  const lease = state.lease;
  if (!lease) return { state, effects: fx };
  if (lease.primaryNodeId === state.nodeId) {
    if (!hasValidLineageForLease(state, lease)) {
      routerFenceEffects(fx);
      return { state: patchState(state, { state: "ERROR_BACKOFF", leaseAnchor: null, lastError: "lineage_mismatch" }), effects: fx };
    }
    return enterReclaiming(state, wallNowMs, monoNowMs, fx);
  }
  if (!state.replicaEnabled) {
    fx.push({ type: "set_router_target", target: lease.primaryNodeId ? "remote" : "fenced", primaryNodeId: lease.primaryNodeId });
    return { state: patchState(state, { state: "STATELESS_CLIENT" }), effects: fx };
  }
  if (hasValidLineageForLease(state, lease)) {
    if (!lease.primaryNodeId || !state.primaryOnline) {
      fx.push({ type: "set_router_target", target: "fenced" });
      return { state: patchState(state, { state: "REPLICA_RETARGETING" }), effects: fx };
    }
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "set_router_target", target: "remote", primaryNodeId: lease.primaryNodeId });
    fx.push({ type: "start_standby_rejoin", opGen: nextOpGen, primaryNodeId: lease.primaryNodeId });
    return { state: patchState(state, { state: "REPLICA_REJOINING", opGen: nextOpGen }), effects: fx };
  }
  if (!lease.primaryNodeId || !state.primaryOnline) {
    fx.push({ type: "set_router_target", target: "fenced" });
    return { state: patchState(state, { state: "REPLICA_BACKOFF" }), effects: fx };
  }
  const nextOpGen = state.opGen + 1;
  fx.push({ type: "set_router_target", target: "remote", primaryNodeId: lease.primaryNodeId });
  fx.push({ type: "run_replica_seed", opGen: nextOpGen, primaryNodeId: lease.primaryNodeId });
  return { state: patchState(state, { state: "REPLICA_SEEDING", opGen: nextOpGen, seedAttempts: 1 }), effects: fx };
}

export function createDbHaMailbox({
  stepFn, initialState, onEffect = null, onStateChange = null,
  nowWall = () => Date.now(),
  nowMono = () => (typeof performance !== "undefined" ? performance.now() : Date.now()),
} = {}) {
  let state = initialState || createInitialDbHaState();
  const queue = [];
  let draining = false;
  let effectChain = Promise.resolve();
  function drain() {
    if (draining) return;
    draining = true;
    try {
      while (queue.length > 0) {
        const ev = queue.shift();
        const prev = state;
        const res = stepFn(state, { wallNowMs: nowWall(), monoNowMs: nowMono(), ...ev });
        state = res.state;
        if (state !== prev) { try { onStateChange?.(state, prev, ev); } catch {} }
        if (res.effects.length > 0 && typeof onEffect === "function") {
          const snap = state;
          for (const eff of res.effects) effectChain = effectChain.catch(() => {}).then(() => onEffect(eff, snap));
        }
      }
    } finally { draining = false; }
  }
  return {
    getState: () => state,
    dispatch(event) { queue.push(event); drain(); return state; },
    whenIdle: () => effectChain,
  };
}
