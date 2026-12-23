// ============================================================================
// Pure Database HA Finite State Machine Transition Function (stepDbHaFsm)
// ============================================================================
// Fenced by (bootGen, clusterGen, charterEpoch, dbEpoch, opGen) with D1-D4
// lease bookkeeping, reclaim without stop, and zero-loss DO-state switchover.

import {
  DB_LEASE_DEFAULT_TTL_MS,
  compareTimelineLsn,
  isNodeEligibleForDbCharter,
} from "./core/db_charter.js";
import {
  DB_HA_STATES,
  MAX_REPLICA_SEED_ATTEMPTS,
  allocReq,
  createDbHaMailbox as createMailboxWithStep,
  createInitialDbHaState,
  dropReq,
  enterFromIdle,
  enterReclaiming,
  hasValidLineageForLease,
  isDbLeaseCurrentlyValid,
  patchState,
  routeAfterDemoteStopped,
  routerFenceEffects,
  stopPgAndDemote,
} from "./db_ha_fsm_core.js";

export { DB_HA_STATES, MAX_REPLICA_SEED_ATTEMPTS, createInitialDbHaState, isDbLeaseCurrentlyValid };

export function createDbHaMailbox(opts = {}) {
  return createMailboxWithStep({ ...opts, stepFn: stepDbHaFsm });
}

const PRIMARY_PREEMPT_STATES = new Set([
  "PRIMARY_ACTIVE", "PRIMARY_BOOTING", "PRIMARY_FENCED", "RECLAIMING",
  "SWITCHOVER_STOPPING", "SWITCHOVER_HANDOFF", "PROMOTING_PG",
]);
const REPLICA_RESUME_STATES = new Set([
  "CLAIMING_PRIMARY", "REPLICA_STREAMING", "REPLICA_RETARGETING", "REPLICA_FAILED",
]);
const LEASE_RECLAIM_STATES = new Set([
  "PRIMARY_ACTIVE", "PROMOTING_PG", "SWITCHOVER_STOPPING", "SWITCHOVER_HANDOFF", "PRIMARY_BOOTING",
]);

function makeAnchor(lease, rec, charter) {
  return Object.freeze({
    dbEpoch: lease.dbEpoch,
    reqWallMs: rec.reqWallMs,
    reqMonoMs: rec.reqMonoMs,
    leaseTtlMs: lease.leaseTtlMs || charter?.leaseTtlMs || DB_LEASE_DEFAULT_TTL_MS,
  });
}

export function stepDbHaFsm(state, event) {
  const noop = { state, effects: [] };
  if (!event || typeof event !== "object" || typeof event.type !== "string") return noop;
  const wallNowMs = Number.isFinite(event.wallNowMs) ? event.wallNowMs : 0;
  const monoNowMs = Number.isFinite(event.monoNowMs) ? event.monoNowMs : 0;
  const { type } = event;
  const fx = [];

  if (type === "vm_reboot" || type === "boot_reset") {
    const nextBootGen = Number.isInteger(event.bootGen) ? event.bootGen : state.bootGen + 1;
    if (nextBootGen <= state.bootGen) return noop;
    routerFenceEffects(fx);
    fx.push({ type: "cancel_active_op", opGen: state.opGen });
    const nextVmReady = event.vmReady !== undefined ? Boolean(event.vmReady) : state.vmReady;
    return {
      state: patchState(state, {
        state: "IDLE", bootGen: nextBootGen, opGen: state.opGen + 1, vmReady: nextVmReady,
        pgRunning: false, leaseAnchor: null, pendingReqs: Object.freeze({}),
        switchoverTargetId: null, switchoverShutdownLsn: null, promoteDonePendingRenew: false,
        leaveAfterStop: false, seedAttempts: 0, lastError: null,
      }),
      effects: fx,
    };
  }
  if (type === "vm_ready") {
    const next = patchState(state, { vmReady: Boolean(event.ready !== false) });
    return next.vmReady && next.state === "IDLE" && next.charter
      ? enterFromIdle(next, wallNowMs, monoNowMs, fx)
      : { state: next, effects: fx };
  }
  if (event.clusterGen !== undefined && event.clusterGen !== state.clusterGen) return noop;
  if (event.opGen !== undefined && event.opGen !== state.opGen) return noop;

  if (type === "cluster_leave") {
    const nextClusterGen = state.clusterGen + 1;
    if (
      (state.state === "PRIMARY_ACTIVE" || state.state === "PRIMARY_FENCED" || state.state === "RECLAIMING") &&
      state.lease?.primaryNodeId === state.nodeId
    ) {
      const nextOpGen = state.opGen + 1;
      routerFenceEffects(fx);
      fx.push({ type: "cancel_active_op", opGen: state.opGen });
      if (state.pgRunning) fx.push({ type: "stop_ha_pg", opGen: nextOpGen });
      else fx.push({ type: "send_do_release", dbEpoch: state.lease.dbEpoch });
      return {
        state: patchState(state, {
          state: state.pgRunning ? "LEAVING_PRIMARY" : "IDLE",
          clusterGen: state.pgRunning ? state.clusterGen : nextClusterGen,
          opGen: nextOpGen, leaseAnchor: null, pendingReqs: Object.freeze({}),
          switchoverTargetId: null, switchoverShutdownLsn: null, promoteDonePendingRenew: false,
        }),
        effects: fx,
      };
    }
    routerFenceEffects(fx);
    fx.push({ type: "cancel_active_op", opGen: state.opGen });
    if (state.pgRunning) fx.push({ type: "stop_ha_pg", opGen: state.opGen + 1 });
    return {
      state: patchState(state, {
        state: "IDLE", clusterGen: nextClusterGen, opGen: state.opGen + 1, pgRunning: false,
        wsConnected: false, charter: null, lease: null, leaseAnchor: null,
        pendingReqs: Object.freeze({}), switchoverTargetId: null, switchoverShutdownLsn: null,
        promoteDonePendingRenew: false, leaveAfterStop: false, lastError: null,
      }),
      effects: fx,
    };
  }
  if (type === "cert_revoked") return stopPgAndDemote(state, fx, { leaveAfterStop: true, lastError: "cert_revoked" });

  if (type === "ws_disconnected") {
    const next = patchState(state, { wsConnected: false, pendingReqs: Object.freeze({}) });
    if (state.state === "RECLAIMING") return { state: patchState(next, { state: "PRIMARY_FENCED" }), effects: fx };
    if (state.state === "CLAIMING_PRIMARY") return { state: patchState(next, { state: "REPLICA_RETARGETING" }), effects: fx };
    return { state: next, effects: fx };
  }
  if (type === "ws_connected") {
    const next = patchState(state, { wsConnected: true });
    if (next.state === "PRIMARY_FENCED" && next.lease?.primaryNodeId === next.nodeId) return enterReclaiming(next, wallNowMs, monoNowMs, fx);
    if (next.state === "IDLE" && next.charter && next.lease) return enterFromIdle(next, wallNowMs, monoNowMs, fx);
    return { state: next, effects: fx };
  }
  if (type === "primary_presence") {
    const primaryOnline = Boolean(event.online);
    const next = patchState(state, { primaryOnline });
    if (
      primaryOnline && (next.state === "REPLICA_BACKOFF" || next.state === "REPLICA_RETARGETING") &&
      next.lease?.primaryNodeId && next.lease.primaryNodeId !== next.nodeId && next.replicaEnabled
    ) {
      const nextOpGen = next.opGen + 1;
      fx.push({ type: "set_router_target", target: "remote", primaryNodeId: next.lease.primaryNodeId });
      if (hasValidLineageForLease(next, next.lease)) {
        fx.push({ type: "start_standby_rejoin", opGen: nextOpGen, primaryNodeId: next.lease.primaryNodeId });
        return { state: patchState(next, { state: "REPLICA_REJOINING", opGen: nextOpGen }), effects: fx };
      }
      if (next.seedAttempts < MAX_REPLICA_SEED_ATTEMPTS) {
        fx.push({ type: "run_replica_seed", opGen: nextOpGen, primaryNodeId: next.lease.primaryNodeId });
        return { state: patchState(next, { state: "REPLICA_SEEDING", opGen: nextOpGen, seedAttempts: next.seedAttempts + 1 }), effects: fx };
      }
    }
    return { state: next, effects: fx };
  }

  if (type === "local_seed_ready") {
    const next = patchState(state, {
      hasValidLocalData: true,
      localSystemId: event.systemId || state.localSystemId,
      localTimeline: Number.isSafeInteger(event.timeline) ? event.timeline : state.localTimeline || 1,
      localFlushLsn: event.flushLsn || state.localFlushLsn || "0/0",
      pgRunning: event.pgRunning !== undefined ? Boolean(event.pgRunning) : state.pgRunning,
      localInRecovery: Boolean(event.localInRecovery),
    });
    if (
      next.charter?.mode === "replicated_ha" &&
      (!next.lease || !next.lease.primaryNodeId || next.lease.primaryNodeId === next.nodeId)
    ) {
      const baseEpoch = next.lease?.dbEpoch || 0;
      const isFreshReenable = Boolean(next.lease && !next.lease.primaryNodeId);
      const targetLease = next.lease || { dbEpoch: baseEpoch, primaryNodeId: next.nodeId, systemId: next.localSystemId };
      if (isFreshReenable && next.wsConnected) {
        const req = allocReq(next, "reclaim", wallNowMs, monoNowMs, { expectedEpoch: baseEpoch, mode: "claim" });
        fx.push({
          type: "send_do_claim", reqId: req.reqId, expectedEpoch: baseEpoch, mode: "claim",
          systemId: next.localSystemId, timeline: next.localTimeline, flushLsn: next.localFlushLsn, forceDataLoss: true,
        });
        fx.push({ type: "arm_claim_timeout", reqId: req.reqId });
        return {
          state: patchState(next, {
            state: "RECLAIMING", lease: targetLease, leaseAnchor: null,
            nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs,
          }),
          effects: fx,
        };
      }
      return enterReclaiming(patchState(next, { lease: targetLease }), wallNowMs, monoNowMs, fx);
    }
    return { state: next, effects: fx };
  }

  if (type === "charter_updated") {
    const incoming = event.charter;
    if (!incoming || typeof incoming !== "object" || incoming.charterEpoch < (state.charter?.charterEpoch || 0)) return noop;
    const modeChanged = Boolean(state.charter && state.charter.mode !== incoming.mode);
    const next = patchState(state, { charter: incoming });
    if (modeChanged) return stopPgAndDemote(next, fx, { leaveAfterStop: false });
    return next.state === "IDLE" ? enterFromIdle(next, wallNowMs, monoNowMs, fx) : { state: next, effects: fx };
  }

  if (type === "do_lease_update") {
    const incoming = event.lease;
    if (!incoming || typeof incoming !== "object") return noop;
    const curEpoch = state.lease?.dbEpoch || 0;
    if (incoming.dbEpoch < curEpoch) return noop;
    const isNewer = incoming.dbEpoch > curEpoch;
    const next = patchState(state, { lease: incoming });

    if (isNewer && incoming.primaryNodeId && incoming.primaryNodeId !== state.nodeId) {
      if (PRIMARY_PREEMPT_STATES.has(state.state)) {
        if (state.state === "SWITCHOVER_HANDOFF" && !state.pgRunning && state.replicaEnabled) {
          const nextOpGen = next.opGen + 1;
          fx.push({ type: "set_router_target", target: "remote", primaryNodeId: incoming.primaryNodeId });
          fx.push({ type: "start_standby_rejoin", opGen: nextOpGen, primaryNodeId: incoming.primaryNodeId });
          return { state: patchState(next, { state: "REPLICA_REJOINING", opGen: nextOpGen, leaseAnchor: null, switchoverTargetId: null, switchoverShutdownLsn: null }), effects: fx };
        }
        return stopPgAndDemote(next, fx);
      }
      if (state.state === "REPLICA_STREAMING" || state.state === "CLAIMING_PRIMARY") {
        const nextOpGen = next.opGen + 1;
        fx.push({ type: "set_router_target", target: "remote", primaryNodeId: incoming.primaryNodeId });
        fx.push({ type: "retarget_standby", opGen: nextOpGen, primaryNodeId: incoming.primaryNodeId });
        return { state: patchState(next, { state: "REPLICA_RETARGETING", opGen: nextOpGen }), effects: fx };
      }
      if (state.state === "STATELESS_CLIENT") {
        fx.push({ type: "set_router_target", target: "remote", primaryNodeId: incoming.primaryNodeId });
        return { state: next, effects: fx };
      }
    }

    if (incoming.primaryNodeId === state.nodeId && REPLICA_RESUME_STATES.has(state.state)) {
      if (!hasValidLineageForLease(next, incoming)) return { state: patchState(next, { state: "ERROR_BACKOFF", lastError: "lineage_mismatch" }), effects: fx };
      const nextOpGen = next.opGen + 1;
      routerFenceEffects(fx);
      fx.push({ type: "promote_ha_pg", opGen: nextOpGen });
      return { state: patchState(next, { state: "PROMOTING_PG", opGen: nextOpGen, leaseAnchor: null, promoteDonePendingRenew: false }), effects: fx };
    }

    if (incoming.handoff?.targetNodeId === state.nodeId && state.state === "REPLICA_STREAMING") {
      const nextOpGen = next.opGen + 1;
      fx.push({ type: "verify_handoff_lsn", opGen: nextOpGen, shutdownCheckpointLsn: incoming.handoff.shutdownCheckpointLsn, expectedEpoch: incoming.dbEpoch });
      return { state: patchState(next, { opGen: nextOpGen }), effects: fx };
    }
    return next.state === "IDLE" && next.charter ? enterFromIdle(next, wallNowMs, monoNowMs, fx) : { state: next, effects: fx };
  }

  if (type === "lease_expired") {
    if (!LEASE_RECLAIM_STATES.has(state.state)) return noop;
    if (state.state !== "PRIMARY_ACTIVE") fx.push({ type: "cancel_active_op", opGen: state.opGen });
    return enterReclaiming(
      patchState(state, { opGen: state.state === "PRIMARY_ACTIVE" ? state.opGen : state.opGen + 1, promoteDonePendingRenew: false }),
      wallNowMs, monoNowMs, fx, { lastError: "lease_expired" }
    );
  }

  if (type === "renew_tick") {
    if (state.state !== "PRIMARY_ACTIVE" || !state.wsConnected || !state.lease) return noop;
    const req = allocReq(state, "renew", wallNowMs, monoNowMs, { expectedEpoch: state.lease.dbEpoch });
    fx.push({ type: "send_do_renew", reqId: req.reqId, dbEpoch: state.lease.dbEpoch, systemId: state.localSystemId, timeline: state.localTimeline, flushLsn: state.localFlushLsn });
    return { state: patchState(state, { nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs }), effects: fx };
  }

  if (type === "do_renew_ok") {
    const rec = state.pendingReqs[event.reqId];
    const pendingReqs = dropReq(state.pendingReqs, event.reqId);
    const lease = event.lease || state.lease;
    if (!rec || !lease || lease.primaryNodeId !== state.nodeId) return { state: patchState(state, { pendingReqs }), effects: fx };
    const leaseAnchor = makeAnchor(lease, rec, state.charter);
    if (!isDbLeaseCurrentlyValid(leaseAnchor, wallNowMs, monoNowMs)) {
      return enterReclaiming(patchState(state, { lease, pendingReqs, leaseAnchor: null }), wallNowMs, monoNowMs, fx, { lastError: "ack_arrived_expired" });
    }
    if (state.state === "PROMOTING_PG" && state.promoteDonePendingRenew) {
      fx.push({ type: "set_router_target", target: "local", leaseAnchor });
      fx.push({ type: "set_serving_acl", allowApp: true, allowRepl: true });
      return { state: patchState(state, { state: "PRIMARY_ACTIVE", lease, leaseAnchor, pendingReqs, pgRunning: true, localInRecovery: false, promoteDonePendingRenew: false, lastError: null }), effects: fx };
    }
    if (state.state === "PRIMARY_ACTIVE") fx.push({ type: "update_router_lease", leaseAnchor });
    return { state: patchState(state, { lease, leaseAnchor, pendingReqs }), effects: fx };
  }

  if (type === "do_renew_rejected") {
    const pendingReqs = dropReq(state.pendingReqs, event.reqId);
    const lease = event.lease || state.lease;
    const next = patchState(state, { pendingReqs, lease });
    if (lease?.primaryNodeId && lease.primaryNodeId !== state.nodeId) return stopPgAndDemote(next, fx, { lastError: event.code || "renew_rejected" });
    if (state.state === "PRIMARY_ACTIVE" || state.state === "PROMOTING_PG") return enterReclaiming(next, wallNowMs, monoNowMs, fx, { lastError: event.code || "renew_rejected" });
    return { state: next, effects: fx };
  }

  if (type === "do_claim_ok") {
    const rec = state.pendingReqs[event.reqId];
    const pendingReqs = dropReq(state.pendingReqs, event.reqId);
    const lease = event.lease;
    if (!lease || lease.primaryNodeId !== state.nodeId) return { state: patchState(state, { pendingReqs }), effects: fx };
    const leaseAnchor = rec ? makeAnchor(lease, rec, state.charter) : null;
    if (!leaseAnchor || !isDbLeaseCurrentlyValid(leaseAnchor, wallNowMs, monoNowMs)) {
      return enterReclaiming(patchState(state, { lease, pendingReqs, leaseAnchor: null }), wallNowMs, monoNowMs, fx, { lastError: "claim_ack_expired" });
    }
    if (state.state === "CLAIMING_PRIMARY" || (state.state === "RECLAIMING" && state.localInRecovery)) {
      const nextOpGen = state.opGen + 1;
      routerFenceEffects(fx);
      fx.push({ type: "promote_ha_pg", opGen: nextOpGen });
      return { state: patchState(state, { state: "PROMOTING_PG", opGen: nextOpGen, lease, leaseAnchor, pendingReqs, promoteDonePendingRenew: false, lastError: null }), effects: fx };
    }
    if (state.state === "RECLAIMING") {
      if (!state.pgRunning) {
        const nextOpGen = state.opGen + 1;
        routerFenceEffects(fx);
        fx.push({ type: "boot_ha_primary_pg", opGen: nextOpGen });
        return { state: patchState(state, { state: "PRIMARY_BOOTING", opGen: nextOpGen, lease, leaseAnchor, pendingReqs, lastError: null }), effects: fx };
      }
      fx.push({ type: "set_router_target", target: "local", leaseAnchor });
      fx.push({ type: "set_serving_acl", allowApp: true, allowRepl: true });
      return { state: patchState(state, { state: "PRIMARY_ACTIVE", lease, leaseAnchor, pendingReqs, lastError: null }), effects: fx };
    }
    return { state: patchState(state, { lease, leaseAnchor, pendingReqs }), effects: fx };
  }

  if (type === "do_claim_rejected") {
    const pendingReqs = dropReq(state.pendingReqs, event.reqId);
    const lease = event.lease || state.lease;
    const next = patchState(state, { pendingReqs, lease, lastError: event.code || "claim_rejected" });
    if (event.code === "lease_held" && state.state === "CLAIMING_PRIMARY") {
      fx.push({ type: "arm_claim_retry", delayMs: Math.max(250, Number(event.retryAfterMs) || 1000) });
      return { state: next, effects: fx };
    }
    if (event.code === "handoff_in_progress" && state.state === "RECLAIMING") {
      fx.push({ type: "arm_claim_retry", delayMs: Math.max(250, Number(event.retryAfterMs) || 1000) });
      return { state: patchState(next, { state: "PRIMARY_FENCED" }), effects: fx };
    }
    if (lease?.primaryNodeId && lease.primaryNodeId !== state.nodeId) {
      if (state.state === "RECLAIMING") return stopPgAndDemote(next, fx, { lastError: event.code });
      if (state.state === "CLAIMING_PRIMARY") {
        fx.push({ type: "set_router_target", target: "remote", primaryNodeId: lease.primaryNodeId });
        return { state: patchState(next, { state: "REPLICA_RETARGETING" }), effects: fx };
      }
    }
    if (state.state === "RECLAIMING") return { state: patchState(next, { state: "PRIMARY_FENCED" }), effects: fx };
    if (state.state === "CLAIMING_PRIMARY") return { state: patchState(next, { state: "REPLICA_RETARGETING" }), effects: fx };
    return { state: next, effects: fx };
  }

  if (type === "claim_timeout" || type === "claim_retry_fired") {
    if (state.state === "RECLAIMING") return { state: patchState(state, { state: "PRIMARY_FENCED", lastError: "claim_timeout" }), effects: fx };
    if (state.state === "PRIMARY_FENCED" && type === "claim_retry_fired" && state.wsConnected) return enterReclaiming(state, wallNowMs, monoNowMs, fx);
    if (state.state === "CLAIMING_PRIMARY") {
      if (type === "claim_retry_fired" && state.wsConnected && state.lease) {
        const req = allocReq(state, "claim", wallNowMs, monoNowMs, { expectedEpoch: state.lease.dbEpoch, mode: state.claimMode });
        fx.push({ type: "send_do_claim", reqId: req.reqId, expectedEpoch: state.lease.dbEpoch, mode: state.claimMode, systemId: state.localSystemId, timeline: state.localTimeline, flushLsn: state.localFlushLsn, forceDataLoss: state.claimForceDataLoss });
        fx.push({ type: "arm_claim_timeout", reqId: req.reqId });
        return { state: patchState(state, { nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs }), effects: fx };
      }
      return { state: patchState(state, { state: "REPLICA_RETARGETING", lastError: "claim_timeout" }), effects: fx };
    }
    return noop;
  }

  if (type === "primary_boot_ok" && state.state === "PRIMARY_BOOTING") {
    if (!isDbLeaseCurrentlyValid(state.leaseAnchor, wallNowMs, monoNowMs)) {
      return enterReclaiming(patchState(state, { pgRunning: true, localInRecovery: false }), wallNowMs, monoNowMs, fx);
    }
    fx.push({ type: "set_router_target", target: "local", leaseAnchor: state.leaseAnchor });
    fx.push({ type: "set_serving_acl", allowApp: true, allowRepl: true });
    return { state: patchState(state, { state: "PRIMARY_ACTIVE", pgRunning: true, localInRecovery: false, localTimeline: event.timeline ?? state.localTimeline, localFlushLsn: event.flushLsn ?? state.localFlushLsn, lastError: null }), effects: fx };
  }
  if (type === "primary_boot_failed" && state.state === "PRIMARY_BOOTING") {
    routerFenceEffects(fx);
    return { state: patchState(state, { state: "ERROR_BACKOFF", pgRunning: false, leaseAnchor: null, lastError: event.error || "boot_failed" }), effects: fx };
  }

  if (type === "promote_pg_ok" && state.state === "PROMOTING_PG") {
    const newTimeline = Number.isSafeInteger(event.timeline) ? event.timeline : state.localTimeline + 1;
    const newLsn = event.flushLsn || state.localFlushLsn;
    const nextBase = patchState(state, { pgRunning: true, localInRecovery: false, localTimeline: newTimeline, localFlushLsn: newLsn, promoteDonePendingRenew: true });
    if (!nextBase.wsConnected || !nextBase.lease) return enterReclaiming(nextBase, wallNowMs, monoNowMs, fx);
    const req = allocReq(nextBase, "promote_renew", wallNowMs, monoNowMs, { expectedEpoch: nextBase.lease.dbEpoch });
    fx.push({ type: "send_do_renew", reqId: req.reqId, dbEpoch: nextBase.lease.dbEpoch, systemId: nextBase.localSystemId, timeline: newTimeline, flushLsn: newLsn });
    return { state: patchState(nextBase, { nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs }), effects: fx };
  }
  if (type === "promote_pg_failed" && state.state === "PROMOTING_PG") {
    return enterReclaiming(state, wallNowMs, monoNowMs, fx, { lastError: event.error || "promote_failed" });
  }

  if (type === "operator_move_primary" && state.state === "PRIMARY_ACTIVE") {
    if (!event.targetNodeId || event.targetNodeId === state.nodeId || !state.lease) return noop;
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "set_router_target", target: "paused" });
    fx.push({ type: "set_serving_acl", allowApp: false, allowRepl: true });
    fx.push({ type: "stop_ha_pg_for_switchover", opGen: nextOpGen });
    return { state: patchState(state, { state: "SWITCHOVER_STOPPING", opGen: nextOpGen, switchoverTargetId: event.targetNodeId, switchoverShutdownLsn: null }), effects: fx };
  }
  if (type === "switchover_pg_stopped" && state.state === "SWITCHOVER_STOPPING") {
    if (!event.cleanShutdown || !event.shutdownCheckpointLsn || !state.lease) {
      return enterReclaiming(patchState(state, { pgRunning: false }), wallNowMs, monoNowMs, fx, { lastError: "switchover_unclean_stop" });
    }
    routerFenceEffects(fx);
    fx.push({ type: "send_do_handoff", expectedEpoch: state.lease.dbEpoch, targetNodeId: state.switchoverTargetId, systemId: state.localSystemId, timeline: event.timeline ?? state.localTimeline, shutdownCheckpointLsn: event.shutdownCheckpointLsn });
    return { state: patchState(state, { state: "SWITCHOVER_HANDOFF", opGen: state.opGen + 1, pgRunning: false, leaseAnchor: null, localTimeline: event.timeline ?? state.localTimeline, localFlushLsn: event.shutdownCheckpointLsn, switchoverShutdownLsn: event.shutdownCheckpointLsn }), effects: fx };
  }
  if ((type === "do_handoff_expired" || type === "do_handoff_rejected") && state.state === "SWITCHOVER_HANDOFF") {
    return enterReclaiming(state, wallNowMs, monoNowMs, fx, { lastError: "switchover_aborted" });
  }

  if (type === "pg_stopped") {
    const next = patchState(state, { pgRunning: false });
    if (state.state === "LEAVING_PRIMARY") {
      if (state.lease?.primaryNodeId === state.nodeId) fx.push({ type: "send_do_release", dbEpoch: state.lease.dbEpoch });
      return { state: patchState(next, { state: "IDLE", clusterGen: state.clusterGen + 1, charter: null, lease: null }), effects: fx };
    }
    if (state.state === "DEMOTING") {
      return state.leaveAfterStop ? { state: patchState(next, { state: "IDLE", leaveAfterStop: false }), effects: fx } : routeAfterDemoteStopped(next, fx);
    }
    return { state: next, effects: fx };
  }

  if (type === "handoff_lsn_verified" && state.state === "REPLICA_STREAMING") {
    if (!event.ok || !state.lease || !state.wsConnected) return noop;
    const req = allocReq(state, "claim", wallNowMs, monoNowMs, { expectedEpoch: state.lease.dbEpoch, mode: "handoff" });
    fx.push({ type: "send_do_claim", reqId: req.reqId, expectedEpoch: state.lease.dbEpoch, mode: "handoff", systemId: state.localSystemId, timeline: event.timeline ?? state.localTimeline, flushLsn: event.flushLsn ?? state.localFlushLsn, forceDataLoss: false });
    fx.push({ type: "arm_claim_timeout", reqId: req.reqId });
    return { state: patchState(state, { state: "CLAIMING_PRIMARY", claimMode: "handoff", claimForceDataLoss: false, nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs }), effects: fx };
  }

  if (type === "operator_promote" || type === "auto_failover_trigger") {
    if (!REPLICA_RESUME_STATES.has(state.state) || state.state === "CLAIMING_PRIMARY" || !state.wsConnected || !state.charter || !state.lease) return noop;
    if (!isNodeEligibleForDbCharter(state.charter, state.nodeId, state.nodeRole)) return noop;
    const forceDataLoss = event.forceDataLoss === true && type === "operator_promote";
    if (!forceDataLoss && !hasValidLineageForLease(state, state.lease)) return noop;
    const req = allocReq(state, "claim", wallNowMs, monoNowMs, { expectedEpoch: state.lease.dbEpoch, mode: "claim" });
    fx.push({ type: "send_do_claim", reqId: req.reqId, expectedEpoch: state.lease.dbEpoch, mode: "claim", systemId: state.localSystemId, timeline: state.localTimeline, flushLsn: state.localFlushLsn, forceDataLoss });
    fx.push({ type: "arm_claim_timeout", reqId: req.reqId });
    return { state: patchState(state, { state: "CLAIMING_PRIMARY", claimMode: "claim", claimForceDataLoss: forceDataLoss, nextReqSeq: req.nextReqSeq, pendingReqs: req.pendingReqs }), effects: fx };
  }

  if (type === "replica_seed_ok" && state.state === "REPLICA_SEEDING") {
    return { state: patchState(state, { state: "REPLICA_STREAMING", pgRunning: true, localInRecovery: true, hasValidLocalData: true, localSystemId: event.systemId || state.localSystemId, localTimeline: event.timeline || state.localTimeline || 1, localFlushLsn: event.flushLsn || state.localFlushLsn, seedAttempts: 0, lastError: null }), effects: fx };
  }
  if (type === "replica_seed_failed" && state.state === "REPLICA_SEEDING") {
    if (event.reason === "disk_budget_exceeded" || state.seedAttempts >= MAX_REPLICA_SEED_ATTEMPTS) {
      return { state: patchState(state, { state: "REPLICA_FAILED", lastError: event.reason || "seed_failed" }), effects: fx };
    }
    fx.push({ type: "arm_seed_backoff", attempt: state.seedAttempts });
    return { state: patchState(state, { state: "REPLICA_BACKOFF", lastError: event.reason || "seed_failed" }), effects: fx };
  }
  if (type === "seed_backoff_fired" && state.state === "REPLICA_BACKOFF") {
    const primaryId = state.lease?.primaryNodeId;
    if (!primaryId || !state.primaryOnline || state.seedAttempts >= MAX_REPLICA_SEED_ATTEMPTS) {
      return state.seedAttempts >= MAX_REPLICA_SEED_ATTEMPTS ? { state: patchState(state, { state: "REPLICA_FAILED" }), effects: fx } : noop;
    }
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "run_replica_seed", opGen: nextOpGen, primaryNodeId: primaryId });
    return { state: patchState(state, { state: "REPLICA_SEEDING", opGen: nextOpGen, seedAttempts: state.seedAttempts + 1 }), effects: fx };
  }
  if (type === "operator_retry_seed" && (state.state === "REPLICA_FAILED" || state.state === "ERROR_BACKOFF")) {
    if (state.state === "ERROR_BACKOFF") return enterFromIdle(patchState(state, { state: "IDLE", lastError: null }), wallNowMs, monoNowMs, fx);
    const primaryId = state.lease?.primaryNodeId;
    if (!primaryId || !state.primaryOnline) return noop;
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "run_replica_seed", opGen: nextOpGen, primaryNodeId: primaryId });
    return { state: patchState(state, { state: "REPLICA_SEEDING", opGen: nextOpGen, seedAttempts: 1, lastError: null }), effects: fx };
  }
  if (type === "replica_streaming_ok" && (state.state === "REPLICA_REJOINING" || state.state === "REPLICA_REWINDING" || state.state === "REPLICA_RETARGETING")) {
    return { state: patchState(state, { state: "REPLICA_STREAMING", pgRunning: true, localInRecovery: true, localTimeline: event.timeline ?? state.localTimeline, localFlushLsn: event.flushLsn ?? state.localFlushLsn, seedAttempts: 0, lastError: null }), effects: fx };
  }
  if (type === "replica_retarget_diverged" && state.state === "REPLICA_RETARGETING") {
    const primaryId = state.lease?.primaryNodeId;
    if (!primaryId) return noop;
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "run_pg_rewind", opGen: nextOpGen, primaryNodeId: primaryId });
    return { state: patchState(state, { state: "REPLICA_REWINDING", opGen: nextOpGen }), effects: fx };
  }
  if ((type === "replica_rewind_failed" && state.state === "REPLICA_REWINDING") || (type === "replica_rejoin_failed" && state.state === "REPLICA_REJOINING") || (type === "wal_removed_on_primary" && state.state === "REPLICA_STREAMING")) {
    const primaryId = state.lease?.primaryNodeId;
    if (!primaryId || !state.primaryOnline) return { state: patchState(state, { state: "REPLICA_BACKOFF", lastError: type }), effects: fx };
    const nextOpGen = state.opGen + 1;
    fx.push({ type: "run_replica_seed", opGen: nextOpGen, primaryNodeId: primaryId });
    return { state: patchState(state, { state: "REPLICA_SEEDING", opGen: nextOpGen, seedAttempts: 1, lastError: type }), effects: fx };
  }
  if (type === "replica_telemetry" && state.state === "REPLICA_STREAMING") {
    const nextTl = Number.isSafeInteger(event.timeline) ? event.timeline : state.localTimeline;
    const nextLsn = event.flushLsn || state.localFlushLsn;
    if (compareTimelineLsn({ timeline: nextTl, lsn: nextLsn }, { timeline: state.localTimeline, lsn: state.localFlushLsn }) >= 0) {
      return { state: patchState(state, { localTimeline: nextTl, localFlushLsn: nextLsn }), effects: fx };
    }
    return noop;
  }
  if (type === "toggle_replica_enabled") {
    const enabled = Boolean(event.enabled);
    if (enabled === state.replicaEnabled) return noop;
    const next = patchState(state, { replicaEnabled: enabled });
    return enabled && state.state === "STATELESS_CLIENT" ? enterFromIdle(patchState(next, { state: "IDLE" }), wallNowMs, monoNowMs, fx) : { state: next, effects: fx };
  }

  if (type === "external_host_confirmed") {
    const next = patchState(state, { externalConfirmed: true });
    return next.state === "IDLE" && next.charter?.mode === "external" ? enterFromIdle(next, wallNowMs, monoNowMs, fx) : { state: next, effects: fx };
  }
  if (type === "external_connect_ok" && state.state === "EXTERNAL_CONNECTING") {
    fx.push({ type: "set_router_target", target: "external" });
    return { state: patchState(state, { state: "EXTERNAL_ACTIVE", lastError: null }), effects: fx };
  }
  if (type === "external_connect_failed" && state.state === "EXTERNAL_CONNECTING") {
    routerFenceEffects(fx);
    return { state: patchState(state, { state: "ERROR_BACKOFF", lastError: event.error || "external_failed" }), effects: fx };
  }
  if (type === "error_backoff_fired" && state.state === "ERROR_BACKOFF") {
    return enterFromIdle(patchState(state, { state: "IDLE", lastError: null }), wallNowMs, monoNowMs, fx);
  }
  return noop;
}
