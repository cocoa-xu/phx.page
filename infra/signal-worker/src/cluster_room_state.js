// ============================================================================
// Cluster room state caches, persistence, topology broadcast, and failover
// ============================================================================

import {
  NODE_ID_RE,
  SHA512_HEX_RE,
  VALID_VIEWER_ACCESS_MODES,
  getEffectiveNodeVariant,
} from "./cluster_verify.js";
import {
  CLUSTER_AUTH_TIMEOUT_MS,
  EPHEMERAL_IDLE_CLEANUP_MS,
  MAX_MLDSA_VERIFIES_PER_WINDOW,
  MAX_VIEWERS_PER_NODE,
  MLDSA_RATE_WINDOW_MS,
  PENDING_SOCKET_TTL_MS,
  canServeWebRole,
} from "./constants.js";
import {
  closeWithDisconnect,
  getAllActiveSockets,
  getPendingSockets,
  readAttachment,
  safeClose,
  safeJsonSend,
  writeAttachment,
} from "./do_sockets.js";
import { clearRoomTurnCache } from "./turn_cache.js";

// Per-DO caches owned by cluster room state
const clusterStateCache = new WeakMap();
const clusterMldsaRateCache = new WeakMap();
const ephemeralIdleTtlCache = new WeakMap();

export function clearClusterCaches(ctx) {
  clusterStateCache.delete(ctx);
  clusterMldsaRateCache.delete(ctx);
}

export function getCachedClusterState(ctx) {
  return clusterStateCache.get(ctx);
}

export function setCachedClusterState(ctx, state) {
  clusterStateCache.set(ctx, state);
}

export function consumeMldsaVerifyBudget(ctx, now, cost = 1) {
  let bucket = clusterMldsaRateCache.get(ctx);
  if (!bucket || now - bucket.windowStart >= MLDSA_RATE_WINDOW_MS) {
    bucket = { windowStart: now, count: 0 };
  }
  if (bucket.count + cost > MAX_MLDSA_VERIFIES_PER_WINDOW) {
    clusterMldsaRateCache.set(ctx, bucket);
    return false;
  }
  bucket.count += cost;
  clusterMldsaRateCache.set(ctx, bucket);
  return true;
}

export function rebuildClusterRevokedSet(state) {
  state.revokedSet = new Set(
    Array.isArray(state?.revocationList?.payload?.revokedNodeIds)
      ? state.revocationList.payload.revokedNodeIds
      : []
  );
  return state.revokedSet;
}

export function createEmptyClusterState() {
  return {
    loaded: true,
    revocationList: null,
    revokedSet: new Set(),
    routingPolicy: null,
    viewerKeyPolicy: null,
    viewerKnockHash: null,
    dbCharter: null,
    dbLease: null,
    dbEpochHighWater: 0,
    dbCharterEpochHighWater: 0,
    ephemeral: null,
    ephemeralIdleAt: null,
  };
}

export function resolveEphemeralIdleMs(ctx, env = null, deps = null) {
  if (Number.isFinite(deps?.ephemeralIdleCleanupMs) && deps.ephemeralIdleCleanupMs > 0) {
    const val = Math.floor(deps.ephemeralIdleCleanupMs);
    ephemeralIdleTtlCache.set(ctx, val);
    return val;
  }
  const cached = ephemeralIdleTtlCache.get(ctx);
  if (Number.isFinite(cached) && cached > 0) {
    return cached;
  }
  const envVal = Number(env?.EPHEMERAL_IDLE_CLEANUP_MS);
  if (Number.isFinite(envVal) && envVal > 0) {
    const val = Math.floor(envVal);
    ephemeralIdleTtlCache.set(ctx, val);
    return val;
  }
  return EPHEMERAL_IDLE_CLEANUP_MS;
}

export async function loadClusterState(ctx) {
  const cached = clusterStateCache.get(ctx);
  if (cached && cached.loaded) return cached;
  const state = createEmptyClusterState();
  if (typeof ctx?.storage?.get === "function") {
    // Propagate storage errors so callers fail closed without poisoning clusterStateCache.
    const [
      revList,
      policy,
      viewerKeyPolicy,
      knockHash,
      storedEphemeral,
      storedIdleAt,
      dbCharter,
      dbLease,
      dbEpochHighWater,
      dbCharterEpochHighWater,
    ] = await Promise.all([
      ctx.storage.get("clusterRevocationList"),
      ctx.storage.get("clusterRoutingPolicy"),
      ctx.storage.get("clusterViewerKeyPolicy"),
      ctx.storage.get("clusterViewerKnockHash"),
      ctx.storage.get("clusterEphemeral"),
      ctx.storage.get("clusterEphemeralIdleAt"),
      ctx.storage.get("clusterDbCharter"),
      ctx.storage.get("clusterDbLease"),
      ctx.storage.get("clusterDbEpochHighWater"),
      ctx.storage.get("clusterDbCharterEpochHighWater"),
    ]);
    if (revList && typeof revList === "object") state.revocationList = revList;
    if (policy && typeof policy === "object") state.routingPolicy = policy;
    if (viewerKeyPolicy && typeof viewerKeyPolicy === "object") {
      state.viewerKeyPolicy = viewerKeyPolicy;
    }
    if (dbCharter && typeof dbCharter === "object") state.dbCharter = dbCharter;
    if (dbLease && typeof dbLease === "object") state.dbLease = dbLease;
    if (Number.isSafeInteger(dbEpochHighWater) && dbEpochHighWater > 0) {
      state.dbEpochHighWater = dbEpochHighWater;
    }
    if (Number.isSafeInteger(dbCharterEpochHighWater) && dbCharterEpochHighWater > 0) {
      state.dbCharterEpochHighWater = dbCharterEpochHighWater;
    }
    if (typeof knockHash === "string" && SHA512_HEX_RE.test(knockHash)) {
      state.viewerKnockHash = knockHash;
    }
    if (
      state.viewerKeyPolicy?.payload?.viewerKnockHash &&
      SHA512_HEX_RE.test(state.viewerKeyPolicy.payload.viewerKnockHash)
    ) {
      state.viewerKnockHash = state.viewerKeyPolicy.payload.viewerKnockHash;
    }
    if (storedEphemeral === true) {
      state.ephemeral = true;
    } else if (
      storedEphemeral === false ||
      state.revocationList !== null ||
      state.routingPolicy !== null ||
      state.viewerKeyPolicy !== null ||
      state.viewerKnockHash !== null
    ) {
      state.ephemeral = false;
    }
    if (Number.isSafeInteger(storedIdleAt) && storedIdleAt > 0) {
      state.ephemeralIdleAt = storedIdleAt;
    }
    rebuildClusterRevokedSet(state);
  }
  clusterStateCache.set(ctx, state);
  return state;
}

export async function clearEphemeralIdleDeadline(ctx, state) {
  if (!state) return;
  const hadDeadline = state.ephemeralIdleAt !== null;
  state.ephemeralIdleAt = null;
  clusterStateCache.set(ctx, state);
  if (hadDeadline && typeof ctx?.storage?.delete === "function") {
    try {
      await ctx.storage.delete("clusterEphemeralIdleAt");
    } catch {}
  }
}

export async function wipeEphemeralClusterState(ctx) {
  clusterStateCache.delete(ctx);
  clearRoomTurnCache(ctx);
  if (typeof ctx?.storage?.delete === "function") {
    const keys = [
      "clusterRoutingPolicy",
      "clusterViewerKeyPolicy",
      "clusterViewerKnockHash",
      "clusterRevocationList",
      "clusterEphemeral",
      "clusterEphemeralIdleAt",
      "turnCache",
    ];
    await Promise.allSettled(keys.map((k) => ctx.storage.delete(k)));
  }
}

export async function maybeScheduleEphemeralIdleCleanup(ctx, state, now, excludeWs = null) {
  if (!state || state.ephemeral !== true) return false;
  if (
    getClusterNodeSockets(ctx, excludeWs).length > 0 ||
    getClusterViewerSockets(ctx, excludeWs).length > 0
  ) {
    return false;
  }
  const idleMs = resolveEphemeralIdleMs(ctx);
  const idleAt = now + idleMs;
  state.ephemeralIdleAt = idleAt;
  clusterStateCache.set(ctx, state);
  if (typeof ctx?.storage?.put === "function") {
    try {
      await ctx.storage.put("clusterEphemeralIdleAt", idleAt);
    } catch {}
  }
  await scheduleClusterAlarmIfNeeded(ctx, now, state);
  return true;
}

export async function persistClusterField(ctx, state, storageKey, fieldName, value) {
  // Persist durably first and propagate errors without mutating in-memory cache on failure.
  if (typeof ctx?.storage?.put === "function") {
    await ctx.storage.put(storageKey, value);
  }
  state[fieldName] = value;
  if (fieldName === "revocationList") {
    rebuildClusterRevokedSet(state);
  }
  clusterStateCache.set(ctx, state);
}

export function getRevocationInfo(state) {
  const revEpoch =
    Number.isSafeInteger(state?.revocationList?.payload?.epoch) && state.revocationList.payload.epoch >= 0
      ? state.revocationList.payload.epoch
      : 0;
  const revokedSet =
    state?.revokedSet instanceof Set
      ? state.revokedSet
      : new Set(
          Array.isArray(state?.revocationList?.payload?.revokedNodeIds)
            ? state.revocationList.payload.revokedNodeIds
            : []
        );
  return { revEpoch, revokedSet };
}

export function getPolicyEpoch(state) {
  return Number.isSafeInteger(state?.routingPolicy?.payload?.policyEpoch) &&
    state.routingPolicy.payload.policyEpoch >= 0
    ? state.routingPolicy.payload.policyEpoch
    : 0;
}

export function getViewerKeyEpoch(state) {
  return Number.isSafeInteger(state?.viewerKeyPolicy?.payload?.keyEpoch) &&
    state.viewerKeyPolicy.payload.keyEpoch >= 1
    ? state.viewerKeyPolicy.payload.keyEpoch
    : 0;
}

export function getViewerAccessMode(state) {
  const mode = state?.viewerKeyPolicy?.payload?.accessMode;
  return VALID_VIEWER_ACCESS_MODES.includes(mode) ? mode : "secret";
}

export function getEffectiveViewerKnockHash(state) {
  if (
    typeof state?.viewerKeyPolicy?.payload?.viewerKnockHash === "string" &&
    SHA512_HEX_RE.test(state.viewerKeyPolicy.payload.viewerKnockHash)
  ) {
    return state.viewerKeyPolicy.payload.viewerKnockHash;
  }
  if (typeof state?.viewerKnockHash === "string" && SHA512_HEX_RE.test(state.viewerKnockHash)) {
    return state.viewerKnockHash;
  }
  return null;
}

export function getClusterNodeSockets(ctx, excludeWs = null) {
  const nodes = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.mode === "cluster" && att.role === "node" && att.nodeId) {
      nodes.push(ws);
    }
  }
  return nodes;
}

export function getClusterViewerSockets(ctx, excludeWs = null) {
  const viewers = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.mode === "cluster" && att.role === "viewer" && att.peerId) {
      viewers.push(ws);
    }
  }
  return viewers;
}

export function isClusterNodeCertCurrentlyValid(att, revokedSet, now) {
  return Boolean(
    att &&
      !att.closed &&
      att.mode === "cluster" &&
      att.role === "node" &&
      typeof att.nodeId === "string" &&
      NODE_ID_RE.test(att.nodeId) &&
      typeof att.certExpiresAt === "number" &&
      now <= att.certExpiresAt &&
      !revokedSet.has(att.nodeId)
  );
}

export function findClusterNodeById(ctx, nodeId, excludeWs = null) {
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) return null;
  for (const ws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && att.nodeId === nodeId) {
      return ws;
    }
  }
  return null;
}

export function findClusterViewerByPeerId(ctx, peerId, excludeWs = null) {
  if (typeof peerId !== "string" || !peerId) return null;
  for (const ws of getClusterViewerSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && att.peerId === peerId) {
      return ws;
    }
  }
  return null;
}

export function computeClusterViewerCounts(ctx, excludeViewerWs = null, { admittedOnly = false } = {}) {
  const counts = new Map();
  for (const vws of getClusterViewerSockets(ctx, excludeViewerWs)) {
    const vAtt = readAttachment(vws);
    if (!vAtt?.targetNodeId) continue;
    if (admittedOnly && vAtt.admitted !== true && vAtt.reattached !== true) continue;
    counts.set(vAtt.targetNodeId, (counts.get(vAtt.targetNodeId) || 0) + 1);
  }
  return counts;
}

export function buildClusterNodesList(ctx, state, now, excludeWs = null) {
  const { revokedSet } = getRevocationInfo(state);
  const viewerCounts = computeClusterViewerCounts(ctx, null, { admittedOnly: true });
  const nodes = [];
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    nodes.push({
      nodeId: att.nodeId,
      label: att.label,
      role: att.nodeRole,
      variant: getEffectiveNodeVariant(att, state?.routingPolicy),
      certVariant: att.variant,
      serveWeb: canServeWebRole(att.nodeRole) && Boolean(att.serveWeb),
      draining: Boolean(att.draining),
      viewerKeyEpoch: Number.isSafeInteger(att.viewerKeyEpoch) ? att.viewerKeyEpoch : 0,
      viewerCount: viewerCounts.get(att.nodeId) || 0,
      connectedAt: att.connectedAt,
    });
  }
  nodes.sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
  return nodes;
}

export function getHealthyClusterWebNodes(
  ctx,
  state,
  now,
  excludeWs = null,
  { includeViewerCounts = true, enforcePerNodeCap = true } = {}
) {
  const { revokedSet } = getRevocationInfo(state);
  const activeKeyEpoch = getViewerKeyEpoch(state);
  const viewerCounts = includeViewerCounts ? computeClusterViewerCounts(ctx) : null;
  const out = [];
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    if (!canServeWebRole(att.nodeRole) || !att.serveWeb || att.draining) continue;
    if (activeKeyEpoch >= 1 && (att.viewerKeyEpoch || 0) !== activeKeyEpoch) continue;
    const count = viewerCounts ? viewerCounts.get(att.nodeId) || 0 : 0;
    if (enforcePerNodeCap && count >= MAX_VIEWERS_PER_NODE) continue;
    // Omit role property so control nodes with serveWeb=true remain routable by selectRouteTarget.
    out.push({
      nodeId: att.nodeId,
      label: att.label,
      nodeRole: att.nodeRole,
      variant: getEffectiveNodeVariant(att, state?.routingPolicy),
      certVariant: att.variant,
      healthy: true,
      viewerCount: count,
    });
  }
  out.sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
  return out;
}

export function broadcastClusterTopology(
  ctx,
  clusterId,
  state,
  now,
  excludeWs = null,
  { includeFullPolicies = false } = {}
) {
  const { revEpoch, revokedSet } = getRevocationInfo(state);
  const nodes = buildClusterNodesList(ctx, state, now, excludeWs);
  const frame = includeFullPolicies
    ? {
        type: "cluster-topology",
        clusterId,
        nodes,
        routingPolicy: state?.routingPolicy || null,
        revocationList: state?.revocationList || null,
        viewerKeyPolicy: state?.viewerKeyPolicy || null,
        dbCharter: state?.dbCharter || null,
        dbLease: state?.dbLease
          ? {
              dbEpoch: state.dbLease.dbEpoch,
              charterEpoch: state.dbLease.charterEpoch,
              primaryNodeId: state.dbLease.primaryNodeId,
              systemId: state.dbLease.systemId || null,
              timeline: state.dbLease.timeline || 0,
              flushLsn: state.dbLease.flushLsn || "0/0",
              syncStandbySet: Array.isArray(state.dbLease.syncStandbySet) ? [...state.dbLease.syncStandbySet] : [],
              syncEffective: state.dbLease.syncEffective === "sync" ? "sync" : "async",
              leaseTtlMs: state.dbLease.leaseTtlMs,
              leaseIssuedAt: state.dbLease.leaseIssuedAt,
              leaseExpiresAt: state.dbLease.leaseExpiresAt,
              handoff: state.dbLease.handoff ? { ...state.dbLease.handoff } : null,
            }
          : null,
        policyEpoch: getPolicyEpoch(state),
        revocationEpoch: revEpoch,
        viewerKeyEpoch: getViewerKeyEpoch(state),
        charterEpoch: state?.dbCharter?.payload?.charterEpoch || 0,
        dbEpoch: state?.dbLease?.dbEpoch || 0,
      }
    : {
        type: "cluster-topology",
        clusterId,
        nodes,
        policyEpoch: getPolicyEpoch(state),
        revocationEpoch: revEpoch,
        viewerKeyEpoch: getViewerKeyEpoch(state),
        charterEpoch: state?.dbCharter?.payload?.charterEpoch || 0,
        dbEpoch: state?.dbLease?.dbEpoch || 0,
      };
  const serialized = JSON.stringify(frame);
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    try {
      nws.send(serialized);
    } catch {}
  }
}

export function kickAllClusterViewersOnKeyRotation(
  ctx,
  excludeViewerWs = null,
  {
    code = "viewer_key_rotated",
    message = "Viewer access key rotated",
    closeReason = message,
  } = {}
) {
  let kicked = 0;
  for (const vws of getClusterViewerSockets(ctx, excludeViewerWs)) {
    const vAtt = readAttachment(vws);
    if (!vAtt || vAtt.closed) continue;
    const prevTargetId = vAtt.targetNodeId;
    const prevPeerId = vAtt.peerId;
    writeAttachment(vws, {
      ...vAtt,
      role: null,
      peerId: null,
      targetNodeId: null,
      closed: true,
    });
    safeJsonSend(vws, {
      type: "error",
      code,
      message,
    });
    safeClose(vws, 1008, closeReason);
    if (prevTargetId && prevPeerId) {
      const nodeWs = findClusterNodeById(ctx, prevTargetId);
      if (nodeWs) {
        safeJsonSend(nodeWs, { type: "peer-left", peerId: prevPeerId });
      }
    }
    kicked += 1;
  }
  return kicked;
}

export function getEarliestClusterCertExpiry(ctx) {
  let earliest = null;
  for (const nws of getClusterNodeSockets(ctx)) {
    const att = readAttachment(nws);
    if (att && !att.closed && typeof att.certExpiresAt === "number" && att.certExpiresAt > 0) {
      if (earliest === null || att.certExpiresAt < earliest) {
        earliest = att.certExpiresAt;
      }
    }
  }
  return earliest;
}

export async function scheduleClusterAlarmIfNeeded(ctx, now, state = null) {
  if (typeof ctx?.storage?.setAlarm !== "function") return;
  let desired = null;
  for (const ws of getPendingSockets(ctx)) {
    const att = readAttachment(ws);
    if (!att || att.closed) continue;
    const connectedAt = typeof att.connectedAt === "number" ? att.connectedAt : now;
    const ttl = att.mode === "cluster" ? CLUSTER_AUTH_TIMEOUT_MS : PENDING_SOCKET_TTL_MS;
    const exp = connectedAt + ttl + 100;
    if (desired === null || exp < desired) desired = exp;
  }
  const earliestCert = getEarliestClusterCertExpiry(ctx);
  if (earliestCert !== null) {
    const certAlarm = earliestCert + 1;
    if (desired === null || certAlarm < desired) desired = certAlarm;
  }
  const resolvedState = state || clusterStateCache.get(ctx) || null;
  if (resolvedState?.dbLease && typeof resolvedState.dbLease === "object") {
    const l = resolvedState.dbLease;
    if (
      typeof l.leaseExpiresAt === "number" &&
      l.leaseExpiresAt > 0 &&
      l.leaseExpiredNotifiedEpoch !== l.dbEpoch &&
      (desired === null || l.leaseExpiresAt < desired)
    ) {
      desired = l.leaseExpiresAt;
    }
    if (
      l.handoff &&
      typeof l.handoff.expiresAt === "number" &&
      l.handoff.expiresAt > 0 &&
      (desired === null || l.handoff.expiresAt < desired)
    ) {
      desired = l.handoff.expiresAt;
    }
  }
  if (
    resolvedState?.ephemeral === true &&
    typeof resolvedState.ephemeralIdleAt === "number" &&
    resolvedState.ephemeralIdleAt > 0 &&
    getClusterNodeSockets(ctx).length === 0 &&
    getClusterViewerSockets(ctx).length === 0
  ) {
    if (desired === null || resolvedState.ephemeralIdleAt < desired) {
      desired = resolvedState.ephemeralIdleAt;
    }
  }
  if (desired === null) return;
  const targetAlarm = Math.max(now + 1_000, desired);
  try {
    const existing =
      typeof ctx.storage.getAlarm === "function" ? await ctx.storage.getAlarm() : null;
    if (!existing || existing <= now || targetAlarm !== existing) {
      await ctx.storage.setAlarm(targetAlarm);
    }
  } catch {}
}

export function failoverViewersForNode(ctx, clusterId, failedNodeId, reason, state, now, excludeNodeWs = null) {
  const remainingWebNodes = getHealthyClusterWebNodes(ctx, state, now, excludeNodeWs).length;
  const affected = [];
  for (const vws of getClusterViewerSockets(ctx)) {
    const vAtt = readAttachment(vws);
    if (vAtt && vAtt.targetNodeId === failedNodeId) {
      affected.push({ ws: vws, att: vAtt });
    }
  }
  for (const { ws: vws, att: vAtt } of affected) {
    writeAttachment(vws, {
      ...vAtt,
      role: null,
      peerId: null,
      targetNodeId: null,
      closed: true,
    });
    safeJsonSend(vws, {
      type: "cluster-host-failover",
      clusterId,
      failedNodeId,
      reason,
      remainingWebNodes,
    });
    safeClose(vws, 1000, "Cluster host failover");
  }
  return affected.length;
}

export function notifyViewersNodeSignalLost(ctx, clusterId, failedNodeId, state, now, excludeNodeWs = null) {
  const remainingWebNodes = getHealthyClusterWebNodes(ctx, state, now, excludeNodeWs).length;
  let notified = 0;
  for (const vws of getClusterViewerSockets(ctx)) {
    const vAtt = readAttachment(vws);
    if (!vAtt || vAtt.closed || vAtt.targetNodeId !== failedNodeId) continue;
    if (vAtt.admitted === true || vAtt.reattached === true) {
      safeJsonSend(vws, {
        type: "cluster-host-failover",
        clusterId,
        failedNodeId,
        reason: "node-signal-lost",
        remainingWebNodes,
      });
    } else {
      // Hard-close unadmitted viewers so pending sockets never linger as zombie slots,
      // while sending node-signal-lost so waiting viewers retry cleanly instead of settling offline.
      writeAttachment(vws, {
        ...vAtt,
        role: null,
        peerId: null,
        targetNodeId: null,
        closed: true,
      });
      safeJsonSend(vws, {
        type: "cluster-host-failover",
        clusterId,
        failedNodeId,
        reason: "node-signal-lost",
        remainingWebNodes,
      });
      safeClose(vws, 1000, "Cluster host failover");
    }
    notified += 1;
  }
  return notified;
}

export function kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now, excludeWs = null) {
  const { revokedSet } = getRevocationInfo(state);
  const kickedNodeIds = [];
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const nAtt = readAttachment(nws);
    if (!nAtt || nAtt.closed) continue;
    if (!isClusterNodeCertCurrentlyValid(nAtt, revokedSet, now)) {
      const kickedId = nAtt.nodeId;
      writeAttachment(nws, { ...nAtt, role: null, nodeId: null, closed: true });
      safeJsonSend(nws, {
        type: "error",
        code: "cert_invalid",
        message: "Node certificate expired or revoked",
      });
      safeClose(nws, 1008, "Node certificate expired or revoked");
      kickedNodeIds.push(kickedId);
    }
  }
  for (const kickedId of kickedNodeIds) {
    failoverViewersForNode(ctx, clusterId, kickedId, "node-offline", state, now, excludeWs);
  }
  return kickedNodeIds;
}

export function handleClusterDisconnectSync(ctx, ws, prevAtt, state, now, { hardFailover = false } = {}) {
  if (prevAtt.role === "node" && prevAtt.nodeId) {
    if (hardFailover) {
      failoverViewersForNode(ctx, prevAtt.clusterId, prevAtt.nodeId, "node-offline", state, now, ws);
    } else {
      notifyViewersNodeSignalLost(ctx, prevAtt.clusterId, prevAtt.nodeId, state, now, ws);
    }
    broadcastClusterTopology(ctx, prevAtt.clusterId, state, now, ws);
  } else if (prevAtt.role === "viewer" && prevAtt.peerId) {
    if (prevAtt.targetNodeId) {
      const targetWs = findClusterNodeById(ctx, prevAtt.targetNodeId, ws);
      if (targetWs) {
        safeJsonSend(targetWs, { type: "peer-left", peerId: prevAtt.peerId });
      }
    }
    broadcastClusterTopology(ctx, prevAtt.clusterId, state, now, ws);
  }
  if (state?.ephemeral === true) {
    return maybeScheduleEphemeralIdleCleanup(ctx, state, now, ws);
  }
  return null;
}

export function markClusterClosedAndClose(
  ctx,
  ws,
  code = 1000,
  reason = "",
  { notify = true, now = Date.now(), hardFailover = false } = {}
) {
  closeWithDisconnect(ws, code, reason, {
    notify,
    onDisconnect: (prevAtt) => {
      const cached = clusterStateCache.get(ctx);
      if (cached && cached.loaded) {
        handleClusterDisconnectSync(ctx, ws, prevAtt, cached, now, { hardFailover });
      } else if (typeof ctx?.storage?.get === "function") {
        void loadClusterState(ctx)
          .then((state) => {
            handleClusterDisconnectSync(ctx, ws, prevAtt, state, now, { hardFailover });
          })
          .catch(() => {});
      } else {
        handleClusterDisconnectSync(ctx, ws, prevAtt, createEmptyClusterState(), now, { hardFailover });
      }
    },
  });
}
