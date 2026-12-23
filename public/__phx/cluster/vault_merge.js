// Monotonic vault record merge, timestamp extraction, and tombstone
// pruning/propagation across tabs.
import { CLUSTER_ID_RE, NODE_ID_RE, isPlainObject } from "./core/jcs_and_ids.js";
import { cloneRecord } from "./vault_idb.js";
import {
  MAX_PERSISTED_EPOCH,
  MAX_PERSISTED_TOMBSTONES,
  TOMBSTONE_TTL_MS,
  compositeNodeKey,
  canRoleHaveViewerKey,
  sanitizeClusterName,
  sanitizeBoundProjectSlug,
  sanitizePersistedTagCodeState,
  mergePersistedTagCodeState,
  sanitizeVerifiedRebaseCmds,
  mergeVerifiedRebaseCmds,
  validateNodeIdentity,
  validateRootKeypair,
  viewerKeyMatchesPolicy,
  validateClusterRecord,
} from "./vault_validate.js";

export {
  MAX_PERSISTED_EPOCH,
  MAX_PERSISTED_TOMBSTONES,
  TOMBSTONE_TTL_MS,
  compositeNodeKey,
  canRoleHaveViewerKey,
  sanitizeClusterName,
  sanitizeBoundProjectSlug,
  sanitizePersistedTagCodeState,
  sanitizeVerifiedRebaseCmds,
  mergeVerifiedRebaseCmds,
  validateNodeIdentity,
  validateRootKeypair,
  validateClusterRecord,
};

export function getRevocationEpoch(obj) {
  const ep = obj?.revocationList?.payload?.epoch;
  return Number.isSafeInteger(ep) && ep >= 0 ? ep : 0;
}

export function getPolicyEpoch(obj) {
  const ep = obj?.routingPolicy?.payload?.policyEpoch;
  return Number.isSafeInteger(ep) && ep >= 0 ? ep : 0;
}

export function getViewerKeyPolicyEpoch(obj) {
  const pEp = obj?.viewerKeyPolicy?.payload?.keyEpoch;
  return Number.isSafeInteger(pEp) && pEp >= 1 ? pEp : 0;
}

export function getViewerKeyEpoch(obj) {
  const fEp = obj?.viewerKeyEpoch;
  if (Number.isSafeInteger(fEp) && fEp >= 1) return fEp;
  const pEp = getViewerKeyPolicyEpoch(obj);
  if (pEp >= 1 && obj?.clusterId && viewerKeyMatchesPolicy(obj.clusterId, obj.viewerKey, obj.viewerKeyPolicy)) {
    return pEp;
  }
  return obj?.viewerKey ? 1 : 0;
}

export function getCertIssuedAt(obj) {
  const ts = obj?.nodeCert?.payload?.issuedAt;
  return Number.isSafeInteger(ts) && ts > 0 ? ts : 0;
}

export function pickMonotonicPolicy(existing, incoming) {
  if (!existing) return incoming ? cloneRecord(incoming) : null;
  if (!incoming) return cloneRecord(existing);
  const eEp = Number.isSafeInteger(existing?.payload?.policyEpoch) ? existing.payload.policyEpoch : 0;
  const iEp = Number.isSafeInteger(incoming?.payload?.policyEpoch) ? incoming.payload.policyEpoch : 0;
  return eEp > iEp ? cloneRecord(existing) : cloneRecord(incoming);
}

export function pickMonotonicRevocation(existing, incoming) {
  if (!existing) return incoming ? cloneRecord(incoming) : null;
  if (!incoming) return cloneRecord(existing);
  const eEp = Number.isSafeInteger(existing?.payload?.epoch) ? existing.payload.epoch : 0;
  const iEp = Number.isSafeInteger(incoming?.payload?.epoch) ? incoming.payload.epoch : 0;
  return eEp > iEp ? cloneRecord(existing) : cloneRecord(incoming);
}

export function pickMonotonicViewerKey(existing, incoming) {
  const cid = incoming?.clusterId || existing?.clusterId || "";
  const ePolEp = getViewerKeyPolicyEpoch(existing);
  const iPolEp = getViewerKeyPolicyEpoch(incoming);
  const bestPolicy =
    ePolEp > iPolEp
      ? existing?.viewerKeyPolicy
        ? cloneRecord(existing.viewerKeyPolicy)
        : null
      : incoming?.viewerKeyPolicy
        ? cloneRecord(incoming.viewerKeyPolicy)
        : existing?.viewerKeyPolicy
          ? cloneRecord(existing.viewerKeyPolicy)
          : null;

  const eKeyEp = getViewerKeyEpoch(existing);
  const iKeyEp = getViewerKeyEpoch(incoming);
  // Only advance the actually-held viewerKey + held viewerKeyEpoch when a record carries a higher-epoch key
  // (never silently claim the new policy epoch when only an older viewerKey is held!).
  if (existing?.viewerKey && (!incoming?.viewerKey || eKeyEp > iKeyEp)) {
    const heldEp =
      bestPolicy && viewerKeyMatchesPolicy(cid, existing.viewerKey, bestPolicy)
        ? Math.max(eKeyEp, getViewerKeyPolicyEpoch({ viewerKeyPolicy: bestPolicy }))
        : eKeyEp;
    return {
      viewerKey: existing.viewerKey,
      viewerKeyEpoch: heldEp,
      viewerKeyPolicy: bestPolicy,
    };
  }
  const chosenKey = incoming?.viewerKey ?? existing?.viewerKey ?? null;
  const baseHeldEp = incoming?.viewerKey ? iKeyEp : eKeyEp;
  const finalHeldEp =
    chosenKey && bestPolicy && viewerKeyMatchesPolicy(cid, chosenKey, bestPolicy)
      ? Math.max(baseHeldEp, getViewerKeyPolicyEpoch({ viewerKeyPolicy: bestPolicy }))
      : baseHeldEp;
  return {
    viewerKey: chosenKey,
    viewerKeyEpoch: chosenKey ? finalHeldEp : 0,
    viewerKeyPolicy: bestPolicy,
  };
}

export function mergeNodeRecordMonotonic(existing, incoming) {
  if (!existing) return cloneRecord(incoming);
  const merged = cloneRecord(incoming);
  const existingIsNewer = (existing.updatedAt || 0) > (incoming.updatedAt || 0);
  if (existingIsNewer && existing.name) {
    merged.name = existing.name;
  }
  const role = merged.nodeCert?.payload?.role || existing.nodeCert?.payload?.role || "web";

  merged.revocationList = pickMonotonicRevocation(existing.revocationList, incoming.revocationList);
  merged.routingPolicy = pickMonotonicPolicy(existing.routingPolicy, incoming.routingPolicy);

  if (canRoleHaveViewerKey(role)) {
    const vk = pickMonotonicViewerKey(existing, incoming);
    merged.viewerKey = vk.viewerKey;
    merged.viewerKeyEpoch = vk.viewerKeyEpoch;
    merged.viewerKeyPolicy = vk.viewerKeyPolicy;
  } else {
    merged.viewerKey = null;
    merged.viewerKeyEpoch = 0;
    merged.viewerKeyPolicy = null;
  }

  // Never downgrade nodeCert to an older issuedAt for the same nodeId
  if (existing.nodeCert && getCertIssuedAt(existing) > getCertIssuedAt(incoming)) {
    merged.nodeCert = cloneRecord(existing.nodeCert);
  }

  // Preserve controller flag if existing was controller on the same nodeId
  if (existing.isController && !merged.isController) {
    merged.isController = true;
  }

  merged.controllerRebaseEpoch = Math.max(
    Number.isSafeInteger(existing.controllerRebaseEpoch) &&
      existing.controllerRebaseEpoch >= 0 &&
      existing.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
      ? existing.controllerRebaseEpoch
      : 0,
    Number.isSafeInteger(incoming.controllerRebaseEpoch) &&
      incoming.controllerRebaseEpoch >= 0 &&
      incoming.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
      ? incoming.controllerRebaseEpoch
      : 0
  );
  merged.persistedTagCodeState = mergePersistedTagCodeState(
    existing.persistedTagCodeState,
    incoming.persistedTagCodeState
  );
  merged.verifiedRebaseCmds = mergeVerifiedRebaseCmds(
    existing.verifiedRebaseCmds,
    incoming.verifiedRebaseCmds
  );
  merged.knownNodes = {
    ...(isPlainObject(existing.knownNodes) ? cloneRecord(existing.knownNodes) : {}),
    ...(isPlainObject(incoming.knownNodes) ? cloneRecord(incoming.knownNodes) : {}),
  };
  const exCreated = existing.createdAt || 0;
  const inCreated = merged.createdAt || 0;
  merged.createdAt = exCreated && inCreated ? Math.min(exCreated, inCreated) : (exCreated || inCreated || 0);
  merged.originatedAt = Math.max(
    existing.originatedAt || existing.createdAt || 0,
    incoming.originatedAt || incoming.createdAt || 0
  );
  merged.updatedAt = Math.max(existing.updatedAt || 0, incoming.updatedAt || 0);
  // Node records never store rootKeypair directly (roots live in rootsByClusterId)
  merged.rootKeypair = null;
  return merged;
}

export function mergeRootRecordMonotonic(existingRoot, incoming) {
  const incomingRootKp = incoming.rootKeypair || null;
  const finalRootKp = incomingRootKp
    ? cloneRecord(incomingRootKp)
    : existingRoot?.rootKeypair
      ? cloneRecord(existingRoot.rootKeypair)
      : null;
  if (!finalRootKp) return existingRoot ? cloneRecord(existingRoot) : null;

  const vk = pickMonotonicViewerKey(existingRoot, incoming);
  const existingUpdated = existingRoot?.updatedAt || 0;
  const incomingUpdated = incoming.updatedAt || 0;
  const existingIsNewer = existingUpdated > incomingUpdated;
  const incomingSlug = sanitizeBoundProjectSlug(incoming.boundProjectSlug);
  const existingSlug = sanitizeBoundProjectSlug(existingRoot?.boundProjectSlug);
  const incomingHasBoundProp = Object.prototype.hasOwnProperty.call(incoming, "boundProjectSlug");
  const incomingIsRootAuthoritative =
    Boolean(incomingRootKp) && (incomingHasBoundProp || incoming._clearBoundProjectSlug === true);
  let boundProjectSlug;
  if (!incomingIsRootAuthoritative) {
    boundProjectSlug = existingSlug;
  } else if (existingIsNewer) {
    boundProjectSlug = existingSlug;
  } else if (incomingUpdated > existingUpdated) {
    boundProjectSlug = incoming._clearBoundProjectSlug === true ? null : incomingSlug;
  } else {
    boundProjectSlug = incoming._clearBoundProjectSlug === true
      ? null
      : incomingSlug ?? existingSlug;
  }

  const incomingApproval =
    incoming.approvalMode === "approval" || incoming.approvalMode === "secret" || incoming.approvalMode === "open"
      ? incoming.approvalMode
      : null;
  const existingApproval =
    existingRoot?.approvalMode === "approval" || existingRoot?.approvalMode === "secret" || existingRoot?.approvalMode === "open"
      ? existingRoot.approvalMode
      : null;
  const approvalMode = !incomingRootKp
    ? existingApproval
    : existingIsNewer
      ? (existingApproval || incomingApproval)
      : (incomingApproval || existingApproval);

  const exCreated = existingRoot?.createdAt || 0;
  const inCreated = incoming.createdAt || 0;
  const createdAt = exCreated && inCreated ? Math.min(exCreated, inCreated) : (exCreated || inCreated || 0);
  const exOrig = existingRoot?.originatedAt || existingRoot?.createdAt || 0;
  const inOrig = incoming.originatedAt || incoming.createdAt || 0;
  const originatedAt = incomingRootKp || !existingRoot ? Math.max(exOrig, inOrig) : exOrig;

  return {
    clusterId: incoming.clusterId,
    name: existingIsNewer
      ? (existingRoot?.name || incoming.name || `Cluster ${incoming.clusterId.slice(0, 8)}`)
      : (incoming.name || existingRoot?.name || `Cluster ${incoming.clusterId.slice(0, 8)}`),
    rootKeypair: finalRootKp,
    boundProjectSlug,
    approvalMode,
    viewerKey: vk.viewerKey,
    viewerKeyEpoch: vk.viewerKeyEpoch,
    viewerKeyPolicy: vk.viewerKeyPolicy,
    routingPolicy: pickMonotonicPolicy(existingRoot?.routingPolicy, incoming.routingPolicy),
    revocationList: pickMonotonicRevocation(existingRoot?.revocationList, incoming.revocationList),
    controllerRebaseEpoch: Math.max(
      Number.isSafeInteger(existingRoot?.controllerRebaseEpoch) &&
        existingRoot.controllerRebaseEpoch >= 0 &&
        existingRoot.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
        ? existingRoot.controllerRebaseEpoch
        : 0,
      Number.isSafeInteger(incoming.controllerRebaseEpoch) &&
        incoming.controllerRebaseEpoch >= 0 &&
        incoming.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
        ? incoming.controllerRebaseEpoch
        : 0
    ),
    verifiedRebaseCmds: mergeVerifiedRebaseCmds(
      existingRoot?.verifiedRebaseCmds,
      incoming.verifiedRebaseCmds
    ),
    knownNodes: {
      ...(isPlainObject(existingRoot?.knownNodes) ? cloneRecord(existingRoot.knownNodes) : {}),
      ...(isPlainObject(incoming.knownNodes) ? cloneRecord(incoming.knownNodes) : {}),
    },
    createdAt,
    originatedAt,
    updatedAt: Math.max(existingUpdated, incomingUpdated),
  };
}

export function recordOriginatedAt(rec) {
  if (!rec || typeof rec !== "object") return 0;
  if (Number.isSafeInteger(rec.originatedAt) && rec.originatedAt > 0) return rec.originatedAt;
  if (Number.isSafeInteger(rec.createdAt) && rec.createdAt > 0) return rec.createdAt;
  return 0;
}

export function recordMaxTimestamp(rec) {
  if (!rec || typeof rec !== "object") return 0;
  return Math.max(
    Number.isSafeInteger(rec.updatedAt) && rec.updatedAt > 0 ? rec.updatedAt : 0,
    Number.isSafeInteger(rec.originatedAt) && rec.originatedAt > 0 ? rec.originatedAt : 0,
    Number.isSafeInteger(rec.createdAt) && rec.createdAt > 0 ? rec.createdAt : 0
  );
}

export function pruneAndSerializeTombstones(state, nowMs = state.currentTimeMs()) {
  const { deletedClusterTombstones, deletedNodeTombstones } = state;
  const cutoff = nowMs - TOMBSTONE_TTL_MS;
  const entries = [];
  for (const [cid, at] of deletedClusterTombstones.entries()) {
    if (CLUSTER_ID_RE.test(cid) && Number.isSafeInteger(at) && at > 0 && at >= cutoff) {
      entries.push({ clusterId: cid, at });
    }
  }
  for (const [nodeKey, at] of deletedNodeTombstones.entries()) {
    const sep = nodeKey.indexOf(":");
    if (sep <= 0) continue;
    const cid = nodeKey.slice(0, sep);
    const nid = nodeKey.slice(sep + 1);
    if (
      CLUSTER_ID_RE.test(cid) &&
      NODE_ID_RE.test(nid) &&
      Number.isSafeInteger(at) &&
      at > 0 &&
      at >= cutoff
    ) {
      entries.push({ clusterId: cid, nodeKey, at });
    }
  }
  entries.sort((a, b) => b.at - a.at);
  const bounded = entries.slice(0, MAX_PERSISTED_TOMBSTONES);
  deletedClusterTombstones.clear();
  deletedNodeTombstones.clear();
  for (const item of bounded) {
    if (item.nodeKey) {
      deletedNodeTombstones.set(item.nodeKey, item.at);
    } else {
      deletedClusterTombstones.set(item.clusterId, item.at);
    }
  }
  return bounded;
}

export function applyRemoteTombstones(state, deletedList, nowMs = state.currentTimeMs()) {
  if (!Array.isArray(deletedList) || deletedList.length === 0) return;
  const {
    rootsByClusterId,
    nodesByKey,
    ephemeralClusterIds,
    deletedClusterTombstones,
    deletedNodeTombstones,
  } = state;
  const cutoff = nowMs - TOMBSTONE_TTL_MS;
  for (const item of deletedList) {
    if (!isPlainObject(item)) continue;
    const cid = item.clusterId;
    const at = item.at;
    if (typeof cid !== "string" || !CLUSTER_ID_RE.test(cid)) continue;
    if (!Number.isSafeInteger(at) || at <= 0 || at < cutoff) continue;
    if (typeof item.nodeKey === "string") {
      const sep = item.nodeKey.indexOf(":");
      if (sep <= 0) continue;
      const keyCid = item.nodeKey.slice(0, sep);
      const keyNid = item.nodeKey.slice(sep + 1);
      if (keyCid !== cid || !NODE_ID_RE.test(keyNid)) continue;
      const prevAt = deletedNodeTombstones.get(item.nodeKey) || 0;
      if (at > prevAt) deletedNodeTombstones.set(item.nodeKey, at);
      const existingNode = nodesByKey.get(item.nodeKey);
      if (existingNode && !ephemeralClusterIds.has(cid) && recordOriginatedAt(existingNode) <= at) {
        nodesByKey.delete(item.nodeKey);
      }
    } else {
      const prevAt = deletedClusterTombstones.get(cid) || 0;
      if (at > prevAt) deletedClusterTombstones.set(cid, at);
      if (!ephemeralClusterIds.has(cid)) {
        const existingRoot = rootsByClusterId.get(cid);
        if (existingRoot && recordOriginatedAt(existingRoot) <= at) {
          rootsByClusterId.delete(cid);
        }
        for (const [k, n] of Array.from(nodesByKey.entries())) {
          if (n.clusterId === cid && recordOriginatedAt(n) <= at) {
            nodesByKey.delete(k);
          }
        }
        if (state.getActiveClusterId() === cid && !rootsByClusterId.has(cid)) {
          const hasRemainingNode = Array.from(nodesByKey.values()).some((n) => n.clusterId === cid);
          if (!hasRemainingNode) state.setActiveClusterId(null);
        }
      }
    }
  }
  pruneAndSerializeTombstones(state, nowMs);
}

export function applyPendingDeleteToRemote(state, remoteData, pendingDelete) {
  if (!pendingDelete || !CLUSTER_ID_RE.test(pendingDelete.clusterId || "")) return;
  const { deletedClusterTombstones, deletedNodeTombstones, currentTimeMs } = state;
  const delCid = pendingDelete.clusterId;
  const delNodeKey = pendingDelete.nodeKey || null;
  let maxSeenTs = pendingDelete.localMaxTs || 0;
  if (delNodeKey) {
    if (Array.isArray(remoteData?.nodes)) {
      for (const n of remoteData.nodes) {
        if (n?.clusterId === delCid && compositeNodeKey(delCid, n?.nodeIdentity?.nodeId || "") === delNodeKey) {
          maxSeenTs = Math.max(maxSeenTs, recordMaxTimestamp(n));
        }
      }
    }
    const prevAt = deletedNodeTombstones.get(delNodeKey) || 0;
    const monotonicAt = Math.max(currentTimeMs(), prevAt, maxSeenTs + 1);
    deletedNodeTombstones.set(delNodeKey, monotonicAt);
  } else {
    if (Array.isArray(remoteData?.roots)) {
      for (const r of remoteData.roots) {
        if (r?.clusterId === delCid) {
          maxSeenTs = Math.max(maxSeenTs, recordMaxTimestamp(r));
        }
      }
    }
    if (Array.isArray(remoteData?.nodes)) {
      for (const n of remoteData.nodes) {
        if (n?.clusterId === delCid) {
          maxSeenTs = Math.max(maxSeenTs, recordMaxTimestamp(n));
        }
      }
    }
    const prevAt = deletedClusterTombstones.get(delCid) || 0;
    const monotonicAt = Math.max(currentTimeMs(), prevAt, maxSeenTs + 1);
    deletedClusterTombstones.set(delCid, monotonicAt);
  }
}

export function applyTombstoneOverridesFromRemote(state, remoteData, overrideTombstoneClusterIds) {
  if (!overrideTombstoneClusterIds || overrideTombstoneClusterIds.size === 0) return;
  if (!Array.isArray(remoteData?.deleted)) return;
  const { rootsByClusterId, nodesByKey, currentTimeMs } = state;
  for (const cid of overrideTombstoneClusterIds) {
    let maxRemoteTomb = 0;
    for (const item of remoteData.deleted) {
      if (item?.clusterId === cid && Number.isSafeInteger(item.at) && item.at > maxRemoteTomb) {
        maxRemoteTomb = item.at;
      }
    }
    if (maxRemoteTomb > 0) {
      const nextTs = Math.max(currentTimeMs(), maxRemoteTomb + 1);
      const curRoot = rootsByClusterId.get(cid);
      if (curRoot) {
        rootsByClusterId.set(cid, {
          ...curRoot,
          originatedAt: Math.max(recordOriginatedAt(curRoot), nextTs),
          updatedAt: Math.max(curRoot.updatedAt || 0, nextTs),
        });
      }
      for (const [k, n] of Array.from(nodesByKey.entries())) {
        if (n.clusterId === cid) {
          nodesByKey.set(k, {
            ...n,
            originatedAt: Math.max(recordOriginatedAt(n), nextTs),
            updatedAt: Math.max(n.updatedAt || 0, nextTs),
          });
        }
      }
    }
  }
}
