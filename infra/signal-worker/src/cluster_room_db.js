// ============================================================================
// Signal Worker DO Database HA Charter, Atomic Epoch CAS, Lease, and Handoff
// ============================================================================

import {
  DB_HANDOFF_TTL_MS,
  HA_PROTO_VERSION,
  NODE_ID_RE,
  compareTimelineLsn,
  isNodeEligibleForDbCharter,
  isValidPgLsn,
  isValidSystemId,
  verifyDbCharter,
} from "./cluster_verify.js";
import { readAttachment, safeJsonSend, writeAttachment } from "./do_sockets.js";
import {
  broadcastClusterTopology,
  findClusterNodeById,
  getClusterNodeSockets,
  getRevocationInfo,
  isClusterNodeCertCurrentlyValid,
  markClusterClosedAndClose,
  persistClusterField,
  scheduleClusterAlarmIfNeeded,
} from "./cluster_room_state.js";

export const DB_LEASE_RATE_WINDOW_MS = 10_000;
export const DB_LEASE_RATE_MAX_FRAMES = 30;
export const DB_NODE_MSG_TYPES = Object.freeze(
  new Set([
    "cluster-db-charter-update",
    "cluster-db-claim",
    "cluster-db-renew",
    "cluster-db-handoff",
    "cluster-db-release",
    "cluster-db-sync-set",
  ])
);

function cleanReqId(raw) {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  return s.length >= 1 && s.length <= 64 ? s : null;
}

function checkLeaseRateLimitNonClosing(ws, att, now, reqId) {
  const cur = readAttachment(ws) || att;
  const prevStart = typeof cur.dbLeaseWindowStart === "number" ? cur.dbLeaseWindowStart : 0;
  let nextStart = prevStart;
  let nextCount = typeof cur.dbLeaseCount === "number" ? cur.dbLeaseCount : 0;
  if (!nextStart || now - nextStart >= DB_LEASE_RATE_WINDOW_MS) {
    nextStart = now;
    nextCount = 1;
  } else {
    nextCount += 1;
  }
  writeAttachment(ws, { ...cur, dbLeaseWindowStart: nextStart, dbLeaseCount: nextCount });
  if (nextCount > DB_LEASE_RATE_MAX_FRAMES) {
    safeJsonSend(ws, {
      type: "error",
      code: "rate_limited",
      ...(reqId ? { reqId } : {}),
      message: "Database lease rate limit exceeded",
    });
    return false;
  }
  return true;
}

export function getDbCharterEpoch(state) {
  const cur = state?.dbCharter?.payload?.charterEpoch;
  const hw = state?.dbCharterEpochHighWater;
  return Math.max(
    Number.isSafeInteger(cur) && cur >= 0 ? cur : 0,
    Number.isSafeInteger(hw) && hw >= 0 ? hw : 0
  );
}

export function getDbEpoch(state) {
  const cur = state?.dbLease?.dbEpoch;
  const hw = state?.dbEpochHighWater;
  return Math.max(
    Number.isSafeInteger(cur) && cur >= 0 ? cur : 0,
    Number.isSafeInteger(hw) && hw >= 0 ? hw : 0
  );
}

export function sanitizePublicLease(lease) {
  if (!lease || typeof lease !== "object") return null;
  return {
    dbEpoch: lease.dbEpoch,
    charterEpoch: lease.charterEpoch,
    primaryNodeId: lease.primaryNodeId,
    systemId: lease.systemId || null,
    timeline: lease.timeline || 0,
    flushLsn: lease.flushLsn || "0/0",
    syncStandbySet: Array.isArray(lease.syncStandbySet) ? [...lease.syncStandbySet] : [],
    syncEffective: lease.syncEffective === "sync" ? "sync" : "async",
    leaseTtlMs: lease.leaseTtlMs,
    leaseIssuedAt: lease.leaseIssuedAt,
    leaseExpiresAt: lease.leaseExpiresAt,
    handoff: lease.handoff ? { ...lease.handoff } : null,
  };
}

export function broadcastDbFrame(ctx, clusterId, state, now, payload, excludeWs = null) {
  const { revokedSet } = getRevocationInfo(state);
  const serialized = JSON.stringify({ ...payload, clusterId, serverNow: now });
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    try {
      nws.send(serialized);
    } catch {}
  }
}

export function getDbLeaseNextAlarm(state, now) {
  const lease = state?.dbLease;
  if (!lease || typeof lease !== "object") return null;
  let earliest = null;
  if (
    typeof lease.leaseExpiresAt === "number" &&
    lease.leaseExpiresAt > 0 &&
    lease.leaseExpiredNotifiedEpoch !== lease.dbEpoch
  ) {
    earliest = lease.leaseExpiresAt;
  }
  if (lease.handoff && typeof lease.handoff.expiresAt === "number" && lease.handoff.expiresAt > 0) {
    earliest = earliest === null ? lease.handoff.expiresAt : Math.min(earliest, lease.handoff.expiresAt);
  }
  if (earliest === null) return null;
  return Math.max(now + 1_000, earliest);
}

export async function handleDbLeaseAlarm(ctx, clusterId, state, now) {
  const lease = state?.dbLease;
  if (!lease || typeof lease !== "object") return null;
  let changed = false;
  let handoffExpired = false;
  let leaseExpired = false;
  let nextLease = { ...lease };

  if (nextLease.handoff && now >= nextLease.handoff.expiresAt) {
    nextLease.handoff = null;
    changed = true;
    handoffExpired = true;
  }
  if (
    typeof nextLease.leaseExpiresAt === "number" &&
    now >= nextLease.leaseExpiresAt &&
    nextLease.leaseExpiredNotifiedEpoch !== nextLease.dbEpoch
  ) {
    nextLease.leaseExpiredNotifiedEpoch = nextLease.dbEpoch;
    changed = true;
    leaseExpired = true;
  }
  if (changed) {
    await persistClusterField(ctx, state, "clusterDbLease", "dbLease", nextLease);
    const pub = sanitizePublicLease(nextLease);
    if (handoffExpired) {
      broadcastDbFrame(ctx, clusterId, state, now, {
        type: "cluster-db-handoff-expired",
        dbEpoch: nextLease.dbEpoch,
        lease: pub,
      });
    }
    if (leaseExpired) {
      broadcastDbFrame(ctx, clusterId, state, now, {
        type: "cluster-db-lease-expired",
        dbEpoch: nextLease.dbEpoch,
        primaryNodeId: nextLease.primaryNodeId,
        lease: pub,
      });
    }
  }
  return getDbLeaseNextAlarm(state, now);
}

export function isHaProtoSufficientForCluster(state, haProtoVersion) {
  const mode = state?.dbCharter?.payload?.mode || "local_primary";
  if (mode === "local_primary") return true;
  return Number.isSafeInteger(haProtoVersion) && haProtoVersion >= HA_PROTO_VERSION;
}

function validateLineageFields(msg, { required = false } = {}) {
  const hasAny =
    msg.systemId !== undefined || msg.timeline !== undefined || msg.flushLsn !== undefined;
  if (!hasAny && !required) return { ok: true, systemId: null, timeline: 0, flushLsn: "0/0" };
  const systemId = typeof msg.systemId === "string" ? msg.systemId.trim() : "";
  const timeline = msg.timeline;
  const flushLsn = typeof msg.flushLsn === "string" ? msg.flushLsn.trim().toUpperCase() : "";
  if (!isValidSystemId(systemId)) return { ok: false, error: "Invalid systemId" };
  if (!Number.isSafeInteger(timeline) || timeline < 1) return { ok: false, error: "Invalid timeline" };
  if (!isValidPgLsn(flushLsn)) return { ok: false, error: "Invalid flushLsn" };
  return { ok: true, systemId, timeline, flushLsn };
}

export async function handleClusterDbNodeMessage(
  ctx,
  ws,
  curAtt,
  state,
  msg,
  { now, checkControlPlaneRateLimit, requireMldsaBudget }
) {
  const { type } = msg;
  const clusterId = curAtt.clusterId;
  const reqId = cleanReqId(msg.reqId);

  if (type === "cluster-db-charter-update") {
    if (curAtt.nodeRole !== "control") {
      safeJsonSend(ws, { type: "error", code: "forbidden", ...(reqId ? { reqId } : {}), message: "Only control nodes can update dbCharter" });
      return true;
    }
    if (!checkControlPlaneRateLimit()) return true;
    if (!requireMldsaBudget()) return true;

    const currentCharterEpoch = getDbCharterEpoch(state);
    const res = verifyDbCharter(msg.dbCharter, {
      expectedClusterId: clusterId,
      currentEpoch: currentCharterEpoch,
      requireStrictlyNewer: true,
    });
    if (!res.ok) {
      safeJsonSend(ws, { type: "error", code: "db_charter_rejected", ...(reqId ? { reqId } : {}), message: res.error });
      if (res.error !== "dbCharter epoch rollback rejected") {
        markClusterClosedAndClose(ctx, ws, 1008, "Invalid dbCharter signature", { now });
      }
      return true;
    }

    const charter = res.payload;
    if (charter.mode !== "local_primary") {
      // Disable ephemeral idle wipe permanently so dbEpoch & charterEpoch floors survive idle
      await persistClusterField(ctx, state, "clusterEphemeral", "ephemeral", false);
    }
    await persistClusterField(ctx, state, "clusterDbCharter", "dbCharter", msg.dbCharter);
    await persistClusterField(
      ctx,
      state,
      "clusterDbCharterEpochHighWater",
      "dbCharterEpochHighWater",
      charter.charterEpoch
    );

    if (charter.mode === "replicated_ha" && msg.initialLease && typeof msg.initialLease === "object") {
      const lin = validateLineageFields(msg.initialLease, { required: true });
      if (!lin.ok) {
        safeJsonSend(ws, { type: "error", code: "invalid_initial_lease", ...(reqId ? { reqId } : {}), message: lin.error });
        return true;
      }
      const nextEpoch = getDbEpoch(state) + 1;
      const bootLease = {
        dbEpoch: nextEpoch,
        charterEpoch: charter.charterEpoch,
        primaryNodeId: curAtt.nodeId,
        systemId: lin.systemId,
        timeline: lin.timeline,
        flushLsn: lin.flushLsn,
        syncStandbySet: [],
        syncEffective: "async",
        leaseTtlMs: charter.leaseTtlMs,
        leaseIssuedAt: now,
        leaseExpiresAt: now + charter.leaseTtlMs,
        handoff: null,
        leaseExpiredNotifiedEpoch: 0,
      };
      await persistClusterField(ctx, state, "clusterDbLease", "dbLease", bootLease);
      await persistClusterField(ctx, state, "clusterDbEpochHighWater", "dbEpochHighWater", nextEpoch);
      await scheduleClusterAlarmIfNeeded(ctx, now, state);
    } else if (charter.mode !== "replicated_ha" && state.dbLease) {
      const nextEpoch = getDbEpoch(state) + 1;
      const clearedLease = {
        dbEpoch: nextEpoch,
        charterEpoch: charter.charterEpoch,
        primaryNodeId: null,
        systemId: state.dbLease.systemId || null,
        timeline: state.dbLease.timeline || 0,
        flushLsn: state.dbLease.flushLsn || "0/0",
        syncStandbySet: [],
        syncEffective: "async",
        leaseTtlMs: charter.leaseTtlMs,
        leaseIssuedAt: now,
        leaseExpiresAt: now,
        handoff: null,
        leaseExpiredNotifiedEpoch: nextEpoch,
      };
      await persistClusterField(ctx, state, "clusterDbLease", "dbLease", clearedLease);
      await persistClusterField(ctx, state, "clusterDbEpochHighWater", "dbEpochHighWater", nextEpoch);
    }

    safeJsonSend(ws, {
      type: "cluster-db-charter-ok",
      ...(reqId ? { reqId } : {}),
      charterEpoch: charter.charterEpoch,
      lease: sanitizePublicLease(state.dbLease),
      serverNow: now,
    });
    broadcastClusterTopology(ctx, clusterId, state, now, null, { includeFullPolicies: true });
    if (state.dbLease) {
      broadcastDbFrame(ctx, clusterId, state, now, {
        type: "cluster-db-lease",
        lease: sanitizePublicLease(state.dbLease),
      });
    }
    return true;
  }

  // All lease/handoff/sync messages use the non-closing dedicated lease rate bucket
  if (!checkLeaseRateLimitNonClosing(ws, curAtt, now, reqId)) return true;

  const charter = state?.dbCharter?.payload || null;
  if (!charter || charter.mode !== "replicated_ha") {
    safeJsonSend(ws, {
      type: "cluster-db-claim-rejected",
      ...(reqId ? { reqId } : {}),
      code: "ha_not_active",
      message: "Cluster is not in replicated_ha mode",
      lease: sanitizePublicLease(state?.dbLease),
      serverNow: now,
    });
    return true;
  }

  const lease = state.dbLease;

  if (type === "cluster-db-claim") {
    const reject = (code, message, extra = {}) => {
      safeJsonSend(ws, {
        type: "cluster-db-claim-rejected",
        ...(reqId ? { reqId } : {}),
        code,
        message,
        lease: sanitizePublicLease(lease),
        serverNow: now,
        ...extra,
      });
    };

    if (!isNodeEligibleForDbCharter(charter, curAtt.nodeId, curAtt.nodeRole)) {
      reject("not_eligible", "Node is not eligible to hold database primary lease under dbCharter");
      return true;
    }
    const expectedEpoch = msg.expectedEpoch;
    const currentEpoch = lease ? lease.dbEpoch : 0;
    if (!Number.isSafeInteger(expectedEpoch) || expectedEpoch !== currentEpoch) {
      reject("epoch_conflict", "Expected database epoch does not match current DO epoch");
      return true;
    }

    const mode = msg.mode === "handoff" ? "handoff" : "claim";
    const forceDataLoss = msg.forceDataLoss === true;
    const isHolder = Boolean(lease && lease.primaryNodeId === curAtt.nodeId);
    const activeHandoff = lease?.handoff && now < lease.handoff.expiresAt ? lease.handoff : null;

    // D1 Grant Table (strictly checked on DO clock; forceDataLoss NEVER bypasses expiry!)
    if (lease) {
      if (isHolder) {
        if (activeHandoff) {
          reject("handoff_in_progress", "Switchover handoff window still active for target replica", {
            retryAfterMs: Math.max(0, activeHandoff.expiresAt - now),
          });
          return true;
        }
      } else if (mode === "handoff") {
        if (!activeHandoff || activeHandoff.targetNodeId !== curAtt.nodeId) {
          reject("handoff_invalid", "No active switchover handoff authorizes this node");
          return true;
        }
      } else {
        if (now < lease.leaseExpiresAt) {
          reject("lease_held", "Current primary lease has not expired", {
            retryAfterMs: Math.max(0, lease.leaseExpiresAt - now),
          });
          return true;
        }
      }

      // Sync-set check (R2-H8): when sync is effective with a non-empty sync set, non-members need forceDataLoss
      if (
        !isHolder &&
        mode !== "handoff" &&
        !forceDataLoss &&
        lease.syncEffective === "sync" &&
        Array.isArray(lease.syncStandbySet) &&
        lease.syncStandbySet.length > 0 &&
        !lease.syncStandbySet.includes(curAtt.nodeId)
      ) {
        reject("not_in_sync_set", "Replica is not in active synchronous standby set");
        return true;
      }
    }

    const lin = validateLineageFields(msg, { required: Boolean(lease?.systemId && !forceDataLoss) });
    if (!lin.ok) {
      reject("invalid_lineage", lin.error);
      return true;
    }

    // Lineage guard (R2-B3): non-forced claim must match systemId and not regress (timeline, flushLsn)
    if (lease?.systemId && !forceDataLoss) {
      if (lin.systemId !== lease.systemId) {
        reject("lineage_mismatch", "Claimant systemId does not match cluster database lineage");
        return true;
      }
      if (
        compareTimelineLsn(
          { timeline: lin.timeline, lsn: lin.flushLsn },
          { timeline: lease.timeline, lsn: lease.flushLsn }
        ) < 0
      ) {
        reject("lineage_behind", "Claimant WAL position is behind cluster primary lineage");
        return true;
      }
      if (
        mode === "handoff" &&
        activeHandoff?.shutdownCheckpointLsn &&
        compareTimelineLsn(
          { timeline: lin.timeline, lsn: lin.flushLsn },
          { timeline: activeHandoff.timeline, lsn: activeHandoff.shutdownCheckpointLsn }
        ) < 0
      ) {
        reject("handoff_lsn_behind", "Handoff target has not replayed the primary shutdown checkpoint");
        return true;
      }
    }

    // Zero non-storage awaits between check and atomic single-key storage.put!
    const nextEpoch = getDbEpoch(state) + 1;
    const nextLease = {
      dbEpoch: nextEpoch,
      charterEpoch: charter.charterEpoch,
      primaryNodeId: curAtt.nodeId,
      systemId: lin.systemId || lease?.systemId || null,
      timeline: lin.timeline || lease?.timeline || 1,
      flushLsn: lin.flushLsn || lease?.flushLsn || "0/0",
      syncStandbySet: [],
      syncEffective: "async",
      leaseTtlMs: charter.leaseTtlMs,
      leaseIssuedAt: now,
      leaseExpiresAt: now + charter.leaseTtlMs,
      handoff: null,
      leaseExpiredNotifiedEpoch: 0,
    };
    await persistClusterField(ctx, state, "clusterDbLease", "dbLease", nextLease);
    await persistClusterField(ctx, state, "clusterDbEpochHighWater", "dbEpochHighWater", nextEpoch);
    await scheduleClusterAlarmIfNeeded(ctx, now, state);

    const pub = sanitizePublicLease(nextLease);
    safeJsonSend(ws, {
      type: "cluster-db-claim-ok",
      ...(reqId ? { reqId } : {}),
      lease: pub,
      serverNow: now,
    });
    broadcastDbFrame(ctx, clusterId, state, now, { type: "cluster-db-lease", lease: pub });
    return true;
  }

  if (type === "cluster-db-renew") {
    const reject = (code, message) => {
      safeJsonSend(ws, {
        type: "cluster-db-renew-rejected",
        ...(reqId ? { reqId } : {}),
        code,
        message,
        lease: sanitizePublicLease(lease),
        serverNow: now,
      });
    };
    if (!lease || lease.primaryNodeId !== curAtt.nodeId || msg.dbEpoch !== lease.dbEpoch) {
      reject("not_holder", "Node does not hold the active database primary lease");
      return true;
    }
    if (lease.handoff) {
      reject("handoff_in_progress", "Cannot renew lease after switchover handoff has been initiated");
      return true;
    }
    if (now >= lease.leaseExpiresAt) {
      reject("lease_expired", "Lease already expired; reclaim with a new epoch CAS");
      return true;
    }

    let nextTimeline = lease.timeline || 1;
    let nextFlushLsn = lease.flushLsn || "0/0";
    if (msg.timeline !== undefined || msg.flushLsn !== undefined) {
      const lin = validateLineageFields(
        {
          systemId: msg.systemId || lease.systemId,
          timeline: msg.timeline ?? lease.timeline,
          flushLsn: msg.flushLsn ?? lease.flushLsn,
        },
        { required: true }
      );
      if (!lin.ok || (lease.systemId && lin.systemId !== lease.systemId)) {
        reject("invalid_lineage", lin.error || "systemId mismatch");
        return true;
      }
      if (
        compareTimelineLsn(
          { timeline: lin.timeline, lsn: lin.flushLsn },
          { timeline: nextTimeline, lsn: nextFlushLsn }
        ) >= 0
      ) {
        nextTimeline = lin.timeline;
        nextFlushLsn = lin.flushLsn;
      }
    }

    const nextLease = {
      ...lease,
      timeline: nextTimeline,
      flushLsn: nextFlushLsn,
      leaseExpiresAt: now + charter.leaseTtlMs,
    };
    await persistClusterField(ctx, state, "clusterDbLease", "dbLease", nextLease);
    await scheduleClusterAlarmIfNeeded(ctx, now, state);

    const pub = sanitizePublicLease(nextLease);
    safeJsonSend(ws, {
      type: "cluster-db-renew-ok",
      ...(reqId ? { reqId } : {}),
      lease: pub,
      serverNow: now,
    });
    if (nextTimeline !== lease.timeline) {
      broadcastDbFrame(ctx, clusterId, state, now, { type: "cluster-db-lease", lease: pub });
    }
    return true;
  }

  if (type === "cluster-db-handoff") {
    const reject = (code, message) => {
      safeJsonSend(ws, {
        type: "cluster-db-handoff-rejected",
        ...(reqId ? { reqId } : {}),
        code,
        message,
        lease: sanitizePublicLease(lease),
        serverNow: now,
      });
    };
    if (!lease || lease.primaryNodeId !== curAtt.nodeId || msg.expectedEpoch !== lease.dbEpoch) {
      reject("not_holder", "Only the active primary can initiate switchover handoff");
      return true;
    }
    if (now >= lease.leaseExpiresAt) {
      reject("lease_expired", "Cannot initiate handoff on an expired lease");
      return true;
    }
    const targetNodeId = typeof msg.targetNodeId === "string" ? msg.targetNodeId : "";
    if (!NODE_ID_RE.test(targetNodeId) || targetNodeId === curAtt.nodeId) {
      reject("invalid_target", "Invalid handoff targetNodeId");
      return true;
    }
    const targetWs = findClusterNodeById(ctx, targetNodeId, ws);
    const targetAtt = targetWs ? readAttachment(targetWs) : null;
    const { revokedSet } = getRevocationInfo(state);
    if (
      !targetWs ||
      !isClusterNodeCertCurrentlyValid(targetAtt, revokedSet, now) ||
      !isNodeEligibleForDbCharter(charter, targetAtt.nodeId, targetAtt.nodeRole)
    ) {
      reject("target_unavailable", "Handoff target is offline or ineligible under dbCharter");
      return true;
    }
    const lin = validateLineageFields(
      {
        systemId: msg.systemId || lease.systemId,
        timeline: msg.timeline ?? lease.timeline,
        flushLsn: msg.shutdownCheckpointLsn,
      },
      { required: true }
    );
    if (!lin.ok || (lease.systemId && lin.systemId !== lease.systemId)) {
      reject("invalid_shutdown_lsn", lin.error || "Invalid handoff lineage");
      return true;
    }

    const nextLease = {
      ...lease,
      timeline: lin.timeline,
      flushLsn: lin.flushLsn,
      handoff: {
        targetNodeId,
        systemId: lin.systemId,
        timeline: lin.timeline,
        shutdownCheckpointLsn: lin.flushLsn,
        expiresAt: now + DB_HANDOFF_TTL_MS,
      },
    };
    await persistClusterField(ctx, state, "clusterDbLease", "dbLease", nextLease);
    await scheduleClusterAlarmIfNeeded(ctx, now, state);

    const pub = sanitizePublicLease(nextLease);
    safeJsonSend(ws, {
      type: "cluster-db-handoff-ok",
      ...(reqId ? { reqId } : {}),
      lease: pub,
      serverNow: now,
    });
    broadcastDbFrame(ctx, clusterId, state, now, { type: "cluster-db-handoff", lease: pub });
    return true;
  }

  if (type === "cluster-db-release") {
    if (!lease || lease.primaryNodeId !== curAtt.nodeId || msg.dbEpoch !== lease.dbEpoch) {
      safeJsonSend(ws, { type: "error", code: "not_holder", ...(reqId ? { reqId } : {}), message: "Not active primary" });
      return true;
    }
    const nextLease = {
      ...lease,
      leaseExpiresAt: now,
      handoff: null,
      leaseExpiredNotifiedEpoch: lease.dbEpoch,
    };
    await persistClusterField(ctx, state, "clusterDbLease", "dbLease", nextLease);
    const pub = sanitizePublicLease(nextLease);
    safeJsonSend(ws, { type: "cluster-db-release-ok", ...(reqId ? { reqId } : {}), lease: pub, serverNow: now });
    broadcastDbFrame(ctx, clusterId, state, now, { type: "cluster-db-lease", lease: pub });
    return true;
  }

  if (type === "cluster-db-sync-set") {
    if (
      !lease ||
      lease.primaryNodeId !== curAtt.nodeId ||
      msg.dbEpoch !== lease.dbEpoch ||
      now >= lease.leaseExpiresAt
    ) {
      safeJsonSend(ws, { type: "error", code: "not_holder", ...(reqId ? { reqId } : {}), message: "Not active primary" });
      return true;
    }
    const rawSet = Array.isArray(msg.syncStandbySet) ? msg.syncStandbySet : [];
    // Phase 2 guardrail: v1 allows at most 1 sync standby so sync failover guarantees 0 committed loss
    if (rawSet.length > 1) {
      safeJsonSend(ws, { type: "error", code: "invalid_sync_set", ...(reqId ? { reqId } : {}), message: "v1 supports at most one synchronous standby" });
      return true;
    }
    const cleanSet = [];
    for (const id of rawSet) {
      if (typeof id !== "string" || !NODE_ID_RE.test(id) || id === curAtt.nodeId) {
        safeJsonSend(ws, { type: "error", code: "invalid_sync_set", ...(reqId ? { reqId } : {}), message: "Invalid sync standby nodeId" });
        return true;
      }
      cleanSet.push(id);
    }
    const syncEffective = msg.syncEffective === "sync" && cleanSet.length === 1 ? "sync" : "async";
    const nextLease = { ...lease, syncStandbySet: cleanSet, syncEffective };
    await persistClusterField(ctx, state, "clusterDbLease", "dbLease", nextLease);
    const pub = sanitizePublicLease(nextLease);
    safeJsonSend(ws, { type: "cluster-db-sync-set-ok", ...(reqId ? { reqId } : {}), lease: pub, serverNow: now });
    broadcastDbFrame(ctx, clusterId, state, now, { type: "cluster-db-lease", lease: pub });
    return true;
  }

  return false;
}
