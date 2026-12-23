// In-memory cluster vault state serialization, hydration, view assembly,
// cross-tab decrypted merge, and non-ephemeral RAM clearing helpers.
import { CLUSTER_ID_RE, NODE_ID_RE, isPlainObject } from "./core/jcs_and_ids.js";
import { cloneRecord } from "./vault_idb.js";
import {
  MAX_PERSISTED_EPOCH,
  compositeNodeKey,
  canRoleHaveViewerKey,
  sanitizeBoundProjectSlug,
  sanitizePersistedTagCodeState,
  mergeVerifiedRebaseCmds,
  validateNodeIdentity,
  validateRootKeypair,
  validateClusterRecord,
  pickMonotonicPolicy,
  pickMonotonicRevocation,
  pickMonotonicViewerKey,
  mergeNodeRecordMonotonic,
  mergeRootRecordMonotonic,
  recordOriginatedAt,
  pruneAndSerializeTombstones,
  applyRemoteTombstones,
} from "./vault_merge.js";

export function clearNonEphemeralRamState(state) {
  const {
    rootsByClusterId,
    nodesByKey,
    pendingCsrs,
    ephemeralClusterIds,
    deletedClusterTombstones,
    deletedNodeTombstones,
  } = state;
  for (const cid of Array.from(rootsByClusterId.keys())) {
    if (!ephemeralClusterIds.has(cid)) {
      rootsByClusterId.delete(cid);
    }
  }
  for (const [k, nodeRec] of Array.from(nodesByKey.entries())) {
    if (!ephemeralClusterIds.has(nodeRec.clusterId)) {
      nodesByKey.delete(k);
    }
  }
  pendingCsrs.clear();
  deletedClusterTombstones.clear();
  deletedNodeTombstones.clear();
  const activeId = state.getActiveClusterId();
  if (activeId && !ephemeralClusterIds.has(activeId)) {
    state.setActiveClusterId(null);
  }
}

export function mergeRemoteDecryptedVaultState(state, remoteData) {
  if (!isPlainObject(remoteData)) return;
  const {
    rootsByClusterId,
    nodesByKey,
    pendingCsrs,
    ephemeralClusterIds,
    deletedClusterTombstones,
    deletedNodeTombstones,
    currentTimeMs,
  } = state;
  const nowMs = currentTimeMs();
  applyRemoteTombstones(state, remoteData.deleted, nowMs);
  if (Array.isArray(remoteData.roots)) {
    for (const r of remoteData.roots) {
      if (!isPlainObject(r) || typeof r.clusterId !== "string" || !CLUSTER_ID_RE.test(r.clusterId)) continue;
      if (ephemeralClusterIds.has(r.clusterId)) continue;
      const tombAt = deletedClusterTombstones.get(r.clusterId) || 0;
      if (tombAt > 0 && recordOriginatedAt(r) <= tombAt) continue;
      const curRoot = rootsByClusterId.get(r.clusterId) || null;
      const mergedRoot = mergeRootRecordMonotonic(curRoot, r);
      if (mergedRoot) rootsByClusterId.set(r.clusterId, mergedRoot);
    }
  }
  if (Array.isArray(remoteData.nodes)) {
    for (const n of remoteData.nodes) {
      if (!isPlainObject(n) || typeof n.clusterId !== "string" || !CLUSTER_ID_RE.test(n.clusterId)) continue;
      if (ephemeralClusterIds.has(n.clusterId)) continue;
      const nid = n.nodeIdentity?.nodeId;
      if (typeof nid !== "string" || !NODE_ID_RE.test(nid)) continue;
      const k = compositeNodeKey(n.clusterId, nid);
      const effTombAt = Math.max(
        deletedClusterTombstones.get(n.clusterId) || 0,
        deletedNodeTombstones.get(k) || 0
      );
      if (effTombAt > 0 && recordOriginatedAt(n) <= effTombAt) continue;
      const curNode = nodesByKey.get(k) || null;
      const mergedNode = mergeNodeRecordMonotonic(curNode, n);
      nodesByKey.set(k, mergedNode);
    }
  }
  if (Array.isArray(remoteData.pendingCsrs)) {
    for (const p of remoteData.pendingCsrs) {
      if (!isPlainObject(p) || typeof p.nodeId !== "string" || !NODE_ID_RE.test(p.nodeId)) continue;
      if (!pendingCsrs.has(p.nodeId)) {
        pendingCsrs.set(p.nodeId, cloneRecord(p));
      }
    }
  }
}

export function serializeVaultState(state) {
  const { rootsByClusterId, nodesByKey, pendingCsrs, ephemeralClusterIds } = state;
  const persistedRoots = [];
  for (const r of rootsByClusterId.values()) {
    if (!ephemeralClusterIds.has(r.clusterId)) {
      persistedRoots.push(cloneRecord(r));
    }
  }
  const persistedNodes = [];
  for (const n of nodesByKey.values()) {
    if (!ephemeralClusterIds.has(n.clusterId)) {
      persistedNodes.push(cloneRecord(n));
    }
  }
  const curActive = state.getActiveClusterId();
  const persistedActive = curActive && !ephemeralClusterIds.has(curActive) ? curActive : null;
  return {
    v: 2,
    roots: persistedRoots,
    nodes: persistedNodes,
    pendingCsrs: Array.from(pendingCsrs.values()).map(cloneRecord),
    deleted: pruneAndSerializeTombstones(state),
    activeClusterId: persistedActive,
  };
}

export function resolveNodeRecordForTab(state, clusterId, explicitNodeId = null) {
  const { nodesByKey, readTabNodePin } = state;
  if (explicitNodeId && NODE_ID_RE.test(explicitNodeId)) {
    const exact = nodesByKey.get(compositeNodeKey(clusterId, explicitNodeId));
    if (exact) return exact;
  }
  const pinned = readTabNodePin(clusterId);
  if (pinned) {
    const hit = nodesByKey.get(compositeNodeKey(clusterId, pinned));
    if (hit) return hit;
  }
  let best = null;
  for (const nodeRec of nodesByKey.values()) {
    if (nodeRec.clusterId !== clusterId) continue;
    if (!best || (nodeRec.isController && !best.isController) || (nodeRec.updatedAt || 0) > (best.updatedAt || 0)) {
      best = nodeRec;
    }
  }
  return best;
}

export function assembleClusterView(state, clusterId, explicitNodeId = null) {
  const nodeRec = resolveNodeRecordForTab(state, clusterId, explicitNodeId);
  const rootRec = state.rootsByClusterId.get(clusterId) || null;
  if (!nodeRec) return null;

  const certRole = nodeRec.nodeCert?.payload?.role || (nodeRec.isController ? "control" : "web");
  const hasControllerAccess = Boolean(nodeRec.isController && rootRec?.rootKeypair);
  const mergedPol = pickMonotonicPolicy(rootRec?.routingPolicy, nodeRec.routingPolicy);
  const mergedRev = pickMonotonicRevocation(rootRec?.revocationList, nodeRec.revocationList);
  const vk = canRoleHaveViewerKey(certRole)
    ? pickMonotonicViewerKey(rootRec, nodeRec)
    : { viewerKey: null, viewerKeyEpoch: 0, viewerKeyPolicy: null };

  return cloneRecord({
    clusterId,
    name: nodeRec.name || rootRec?.name || `Cluster ${clusterId.slice(0, 8)}`,
    isController: hasControllerAccess,
    rootKeypair: hasControllerAccess ? rootRec.rootKeypair : null,
    boundProjectSlug: sanitizeBoundProjectSlug(rootRec?.boundProjectSlug),
    approvalMode:
      rootRec?.approvalMode === "approval" || rootRec?.approvalMode === "secret" || rootRec?.approvalMode === "open"
        ? rootRec.approvalMode
        : null,
    viewerKey: vk.viewerKey,
    viewerKeyEpoch: vk.viewerKeyEpoch,
    viewerKeyPolicy: vk.viewerKeyPolicy,
    nodeIdentity: nodeRec.nodeIdentity,
    controllerRebaseEpoch: Math.max(
      Number.isSafeInteger(rootRec?.controllerRebaseEpoch) &&
        rootRec.controllerRebaseEpoch >= 0 &&
        rootRec.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
        ? rootRec.controllerRebaseEpoch
        : 0,
      Number.isSafeInteger(nodeRec.controllerRebaseEpoch) &&
        nodeRec.controllerRebaseEpoch >= 0 &&
        nodeRec.controllerRebaseEpoch <= MAX_PERSISTED_EPOCH
        ? nodeRec.controllerRebaseEpoch
        : 0
    ),
    persistedTagCodeState: sanitizePersistedTagCodeState(nodeRec.persistedTagCodeState),
    verifiedRebaseCmds: mergeVerifiedRebaseCmds(rootRec?.verifiedRebaseCmds, nodeRec.verifiedRebaseCmds),
    nodeCert: nodeRec.nodeCert,
    routingPolicy: mergedPol,
    revocationList: mergedRev,
    knownNodes: {
      ...(rootRec?.knownNodes || {}),
      ...(nodeRec.knownNodes || {}),
    },
    createdAt: Math.min(rootRec?.createdAt || nodeRec.createdAt, nodeRec.createdAt),
    originatedAt: Math.max(recordOriginatedAt(rootRec), recordOriginatedAt(nodeRec)),
    updatedAt: Math.max(rootRec?.updatedAt || 0, nodeRec.updatedAt || 0),
  });
}

export function upsertValidatedRecordInMemory(
  state,
  validated,
  { pinTab = true, allowTombstoneOverride = false } = {}
) {
  const {
    rootsByClusterId,
    nodesByKey,
    deletedClusterTombstones,
    deletedNodeTombstones,
    writeTabNodePin,
  } = state;
  const cid = validated.clusterId;
  const nid = validated.nodeIdentity.nodeId;
  const key = compositeNodeKey(cid, nid);
  const incomingOrigAt = recordOriginatedAt(validated);
  const clusterTombAt = deletedClusterTombstones.get(cid) || 0;
  const nodeTombAt = deletedNodeTombstones.get(key) || 0;
  const effectiveTombAt = Math.max(clusterTombAt, nodeTombAt);
  if (!allowTombstoneOverride && effectiveTombAt > 0 && incomingOrigAt <= effectiveTombAt) {
    return null;
  }
  if (allowTombstoneOverride || incomingOrigAt > clusterTombAt) {
    deletedClusterTombstones.delete(cid);
  }
  if (allowTombstoneOverride || incomingOrigAt > nodeTombAt) {
    deletedNodeTombstones.delete(key);
  }

  // Update Cluster Root store ONLY if controller/rootKeypair present OR root already exists
  const existingRoot = rootsByClusterId.get(cid) || null;
  if (validated.rootKeypair || existingRoot) {
    const nextRoot = mergeRootRecordMonotonic(existingRoot, validated);
    if (nextRoot) {
      rootsByClusterId.set(cid, nextRoot);
    }
  }

  // Update composite node membership store (never overwrites other nodeIds!)
  const existingNode = nodesByKey.get(key) || null;
  const mergedNode = mergeNodeRecordMonotonic(existingNode, validated);
  nodesByKey.set(key, mergedNode);

  if (pinTab) {
    writeTabNodePin(cid, nid);
  }
  return assembleClusterView(state, cid, nid);
}

export function hydrateDecryptedVaultData(state, data) {
  const {
    rootsByClusterId,
    nodesByKey,
    pendingCsrs,
    ephemeralClusterIds,
    deletedClusterTombstones,
    currentTimeMs,
  } = state;
  const nowMs = currentTimeMs();
  applyRemoteTombstones(state, data?.deleted, nowMs);

  // Monotonically hydrate roots, nodes, and pending CSRs from decrypted vault
  if (Array.isArray(data?.roots)) {
    for (const rawRoot of data.roots) {
      if (!isPlainObject(rawRoot) || !CLUSTER_ID_RE.test(rawRoot.clusterId || "")) continue;
      const tombAt = deletedClusterTombstones.get(rawRoot.clusterId) || 0;
      if (tombAt > 0 && recordOriginatedAt(rawRoot) <= tombAt) continue;
      const validRootKp = validateRootKeypair(rawRoot.rootKeypair, rawRoot.clusterId);
      if (!validRootKp) continue;
      const existingRoot = rootsByClusterId.get(rawRoot.clusterId) || null;
      const mergedRoot = mergeRootRecordMonotonic(existingRoot, { ...rawRoot, rootKeypair: validRootKp });
      if (mergedRoot) rootsByClusterId.set(rawRoot.clusterId, mergedRoot);
    }
  }
  if (Array.isArray(data?.nodes)) {
    for (const rawNode of data.nodes) {
      if (!isPlainObject(rawNode) || !CLUSTER_ID_RE.test(rawNode.clusterId || "")) continue;
      const rootForNode = rootsByClusterId.get(rawNode.clusterId) || null;
      const validated = validateClusterRecord(
        {
          ...rawNode,
          rootKeypair: rawNode.isController && rootForNode ? rootForNode.rootKeypair : null,
          boundProjectSlug: rootForNode?.boundProjectSlug || null,
          approvalMode: rootForNode?.approvalMode || null,
        },
        { verifyCrypto: false }
      );
      upsertValidatedRecordInMemory(state, validated, { pinTab: false });
    }
  }
  if (Array.isArray(data?.pendingCsrs)) {
    for (const rawCsr of data.pendingCsrs) {
      if (isPlainObject(rawCsr) && isPlainObject(rawCsr.nodeIdentity)) {
        const id = validateNodeIdentity(rawCsr.nodeIdentity);
        if (!pendingCsrs.has(id.nodeId)) {
          pendingCsrs.set(id.nodeId, cloneRecord({ ...rawCsr, nodeIdentity: id }));
        }
      }
    }
  }
  if (
    !state.getActiveClusterId() &&
    typeof data?.activeClusterId === "string" &&
    CLUSTER_ID_RE.test(data.activeClusterId) &&
    !ephemeralClusterIds.has(data.activeClusterId) &&
    Array.from(nodesByKey.values()).some((n) => n.clusterId === data.activeClusterId)
  ) {
    state.setActiveClusterId(data.activeClusterId);
  }
}
