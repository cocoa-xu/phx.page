// ============================================================================
// phx.page Cluster Control Plane Policy, Routing, Revocation & Key Rotation
// ============================================================================
// Handles Blue/Green & A/B weight normalization, signed routing policy
// mutations, dynamic nodeSlots assignments, cumulative node revocation,
// monotonic viewerKeyPolicy rotation, and incoming signed state verification.

import {
  NODE_ID_RE,
  VALID_NODE_ROLES,
  VALID_VARIANTS,
  CONTROL_CHAR_RE,
  isValidTag,
  base64UrlToBytes,
  bytesToBase64Url,
} from "./core/jcs_and_ids.js";
import { randomBytes } from "./core/backup_codec.js";
import {
  sha512Hex,
  verifyRoutingPolicy,
  verifyRevocationList,
  verifyViewerKeyPolicy,
  getEffectiveNodeVariant,
  computeClusterViewerKnockHash,
} from "./crypto_identity.js";
import { signRoutingPolicy, signRevocationList, signViewerKeyPolicy } from "./crypto_sign.js";

export function canRoleServeWeb(role) {
  return role === "web" || role === "control";
}

export function defaultAllowedPortsForRole(role) {
  if (role === "control" || role === "web") return [4000, 5432];
  return role === "worker" ? [5432] : [];
}

export function validateLabelOrFallback(label, fallback) {
  const s = typeof label === "string" ? label.trim() : "";
  return s.length >= 1 && s.length <= 64 && !CONTROL_CHAR_RE.test(s) ? s : fallback;
}

export function resolveRecordRootPubHash(rec) {
  if (!rec) return "";
  if (rec.rootKeypair?.rootPubHash) return rec.rootKeypair.rootPubHash;
  if (rec.rootPubHash) return rec.rootPubHash;
  const rootPubB64 = rec.nodeCert?.payload?.rootPubKeyB64 || rec.nodeCert?.rootPubKeyB64;
  if (rootPubB64) {
    try { return sha512Hex(base64UrlToBytes(rootPubB64)); } catch {}
  }
  return "";
}

export function localViewerKeyMatchesPolicy(clusterId, viewerKey, viewerKeyPolicy) {
  if (typeof clusterId !== "string" || typeof viewerKey !== "string" || !viewerKey) return false;
  const expectedHash = viewerKeyPolicy?.payload?.viewerKnockHash;
  if (typeof expectedHash !== "string" || !expectedHash) return true;
  return computeClusterViewerKnockHash(clusterId, viewerKey) === expectedHash;
}

export function normalizeAbWeights(rawWeights = {}) {
  const keys = ["blue", "green", "canary", "primary"].filter((v) =>
    Object.prototype.hasOwnProperty.call(rawWeights, v)
  );
  if (!keys.includes("blue") && !keys.includes("green") && keys.length === 0) {
    return { blue: 100, green: 0 };
  }
  const cleaned = keys.map((key) => {
    const n = Number(rawWeights[key]);
    return { key, raw: Number.isFinite(n) && n > 0 ? n : 0 };
  });
  const totalRaw = cleaned.reduce((acc, x) => acc + x.raw, 0);
  if (totalRaw <= 0) {
    const out = Object.fromEntries(cleaned.map(({ key }) => [key, 0]));
    out[Object.prototype.hasOwnProperty.call(out, "blue") ? "blue" : cleaned[0].key] = 100;
    return out;
  }
  const scaled = cleaned.map((x) => {
    const exact = (x.raw / totalRaw) * 100;
    const floor = Math.floor(exact);
    return { key: x.key, floor, rem: exact - floor };
  });
  let sum = scaled.reduce((acc, x) => acc + x.floor, 0);
  const byRem = [...scaled].sort((a, b) => b.rem - a.rem);
  for (let idx = 0; sum < 100 && idx < byRem.length; idx += 1) {
    byRem[idx].floor += 1;
    sum += 1;
  }
  return Object.fromEntries(scaled.map((item) => [item.key, item.floor]));
}

export function collectActiveClusterNodes(record, { activeClusterId = null, liveNodes = [] } = {}) {
  const revoked = new Set(record?.revocationList?.payload?.revokedNodeIds || []);
  const byId = new Map();
  for (const n of Object.values(record?.knownNodes || {})) {
    if (n && n.nodeId && !n.revoked && !revoked.has(n.nodeId)) byId.set(n.nodeId, n);
  }
  if (record?.clusterId === activeClusterId) {
    for (const n of liveNodes) {
      if (n && n.nodeId && !revoked.has(n.nodeId)) {
        byId.set(n.nodeId, { ...(byId.get(n.nodeId) || {}), ...n });
      }
    }
  }
  return Array.from(byId.values());
}

export function pickAutoEnrollmentVariant(role, record, ctx = {}, { preferred = null } = {}) {
  if (!canRoleServeWeb(role)) return "primary";
  const policy = record?.routingPolicy || null;
  const activeSlot = policy?.payload?.activeVariant === "green" ? "green" : "blue";
  const standbySlot = activeSlot === "green" ? "blue" : "green";
  if (preferred === "active") return activeSlot;
  if (preferred === "standby") return standbySlot;
  if (
    preferred === activeSlot ||
    preferred === standbySlot ||
    preferred === "blue" ||
    preferred === "green"
  ) {
    return preferred;
  }
  const webNodes = collectActiveClusterNodes(record, ctx).filter((n) =>
    canRoleServeWeb(n.role || "web")
  );
  let activeCount = 0;
  let standbyCount = 0;
  for (const n of webNodes) {
    const slot = getEffectiveNodeVariant(n, policy);
    if (slot === activeSlot) activeCount += 1;
    else if (slot === standbySlot) standbyCount += 1;
  }
  return activeCount >= 1 && standbyCount === 0 ? standbySlot : activeSlot;
}

export function pickAutoEnrollmentLabel(role, record, ctx = {}) {
  const nodes = collectActiveClusterNodes(record, ctx);
  const usedLabels = new Set(
    nodes.map((n) => String(n.label || "").trim().toLowerCase()).filter(Boolean)
  );
  const prefix = role === "worker" ? "worker" : role === "db" ? "db" : "node";
  const sameKindCount = nodes.filter((n) => {
    const r = n.role || "web";
    if (role === "worker") return r === "worker";
    if (role === "db") return r === "db";
    return canRoleServeWeb(r);
  }).length;
  let idx = Math.max(1, sameKindCount + 1);
  while (usedLabels.has(`${prefix}-${idx}`) && idx < 999) idx += 1;
  return `${prefix}-${idx}`;
}

export function createPolicyController(ctx) {
  const {
    vault,
    getActiveClusterId,
    getActiveNodeId,
    getConnectionState,
    getServeWeb,
    setServeWeb,
    getLocalDraining,
    setLocalDraining,
    getLiveNodes,
    setLiveNodes,
    getCachedClusters,
    getActiveRecordCached,
    refreshClustersCache,
    getClusterShareUrl,
    sendClusterWs,
    syncLocalSlotToMesh,
    onRoutingPolicyUpdated,
    onRevocationUpdated,
    onViewerKeyRotated,
    onViewerKeyStale,
    emitState,
    log,
  } = ctx;

  async function requireControllerRecord(clusterId = getActiveClusterId()) {
    if (!clusterId) throw new Error("No active cluster selected");
    const rec = await vault.getCluster(clusterId, { nodeId: getActiveNodeId() });
    if (!rec) throw new Error("Cluster not found in vault");
    if (!rec.isController || !rec.rootKeypair) {
      throw new Error("Only the Cluster Control Plane can perform this action");
    }
    return {
      record: rec,
      rootPubBytes: base64UrlToBytes(rec.rootKeypair.rootPubKeyB64),
      rootSecBytes: base64UrlToBytes(rec.rootKeypair.rootSecretKeyB64),
    };
  }

  async function applyIncomingPolicyIfNewer(clusterId, incomingPolicy) {
    if (!incomingPolicy || typeof incomingPolicy !== "object" || !incomingPolicy.payload) return;
    const cached = getCachedClusters().find((c) => c.clusterId === clusterId);
    const cachedEpoch = cached?.routingPolicy?.payload?.policyEpoch || 0;
    const incomingEpoch = incomingPolicy.payload.policyEpoch;
    // Fast-path skip without ML-DSA-87 verify or store write when epoch has not strictly increased
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) return;

    const check = verifyRoutingPolicy(incomingPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: cachedEpoch,
      requireStrictlyNewer: true,
    });
    if (!check.ok) {
      log(`[cluster] Ignored invalid routing policy (${check.error})`);
      return;
    }

    await vault.updateCluster(
      clusterId,
      (cur) => {
        const curEp = cur.routingPolicy?.payload?.policyEpoch || 0;
        return check.payload.policyEpoch <= curEp ? null : { ...cur, routingPolicy: incomingPolicy };
      },
      { nodeId: getActiveNodeId(), pinTab: false }
    );
    await refreshClustersCache();
    if (getActiveClusterId() === clusterId) onRoutingPolicyUpdated?.(incomingPolicy);
  }

  async function applyIncomingRevocationIfNewer(clusterId, incomingRevList) {
    if (!incomingRevList || typeof incomingRevList !== "object" || !incomingRevList.payload) {
      return null;
    }
    const cached = getCachedClusters().find((c) => c.clusterId === clusterId);
    const cachedEpoch = cached?.revocationList?.payload?.epoch || 0;
    const incomingEpoch = incomingRevList.payload.epoch;
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) return null;

    const expectedRootPubHash = resolveRecordRootPubHash(cached);
    if (!expectedRootPubHash) {
      log("[cluster] Ignored revocation list (missing expectedRootPubHash)");
      return null;
    }
    const check = verifyRevocationList(incomingRevList, {
      expectedClusterId: clusterId,
      expectedRootPubHash,
      currentEpoch: cachedEpoch,
      requireStrictlyNewer: true,
    });
    if (!check.ok) {
      log(`[cluster] Ignored invalid revocation list (${check.error})`);
      return null;
    }

    await vault.updateCluster(
      clusterId,
      (cur) => {
        const curEp = cur.revocationList?.payload?.epoch || 0;
        return check.payload.epoch <= curEp ? null : { ...cur, revocationList: incomingRevList };
      },
      { nodeId: getActiveNodeId(), pinTab: false }
    );
    await refreshClustersCache();
    return incomingRevList;
  }

  async function applyIncomingViewerKeyPolicyIfNewer(clusterId, incomingVkPolicy) {
    if (!incomingVkPolicy || typeof incomingVkPolicy !== "object" || !incomingVkPolicy.payload) {
      return;
    }
    const cached = getCachedClusters().find((c) => c.clusterId === clusterId);
    const cachedEpoch = cached?.viewerKeyPolicy?.payload?.keyEpoch || 0;
    const incomingEpoch = incomingVkPolicy.payload.keyEpoch;
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) return;

    const check = verifyViewerKeyPolicy(incomingVkPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: cachedEpoch,
      requireStrictlyNewer: true,
    });
    if (!check.ok) {
      log(`[cluster] Ignored invalid viewer key policy (${check.error})`);
      return;
    }

    let staleMemberKeyDetected = false;
    let heldMemberKeyEpoch = 0;
    await vault.updateCluster(
      clusterId,
      (cur) => {
        const curEp = cur.viewerKeyPolicy?.payload?.keyEpoch || 0;
        if (check.payload.keyEpoch <= curEp) return null;
        const keyMatches =
          Boolean(cur.viewerKey) &&
          computeClusterViewerKnockHash(clusterId, cur.viewerKey) === check.payload.viewerKnockHash;
        if (!cur.isController && !keyMatches) {
          staleMemberKeyDetected = true;
          heldMemberKeyEpoch = cur.viewerKeyEpoch || 1;
        }
        return {
          ...cur,
          viewerKeyPolicy: incomingVkPolicy,
          viewerKeyEpoch: keyMatches ? check.payload.keyEpoch : (cur.viewerKeyEpoch || 0),
        };
      },
      { nodeId: getActiveNodeId(), pinTab: false }
    );
    await refreshClustersCache();
    if (staleMemberKeyDetected && getActiveClusterId() === clusterId) {
      setServeWeb(false);
      onViewerKeyStale?.();
      sendClusterWs({
        type: "cluster-node-state",
        draining: getLocalDraining(),
        serveWeb: false,
        viewerKeyEpoch: heldMemberKeyEpoch,
      });
      log(
        "[cluster] Viewer key rotated on controller; paused web serving on this member until re-enrolled with new key"
      );
      emitState();
    }
  }

  async function refreshKnownNodesFromTopology(clusterId, nodesList) {
    if (!Array.isArray(nodesList) || nodesList.length === 0) return;
    const curRec =
      getCachedClusters().find((c) => c.clusterId === clusterId) ||
      (await vault.getCluster(clusterId, { nodeId: getActiveNodeId() }));
    const known = curRec?.knownNodes || {};
    const unknownPeers = nodesList.filter(
      (n) => n && typeof n.nodeId === "string" && NODE_ID_RE.test(n.nodeId) && !known[n.nodeId]
    );
    if (unknownPeers.length === 0) return;

    await vault
      .updateCluster(
        clusterId,
        (cur) => {
          const nextKnown = { ...(cur.knownNodes || {}) };
          let changed = false;
          for (const peer of unknownPeers) {
            if (!nextKnown[peer.nodeId]) {
              nextKnown[peer.nodeId] = {
                nodeId: peer.nodeId,
                label: validateLabelOrFallback(peer.label, peer.nodeId),
                role: VALID_NODE_ROLES.includes(peer.role) ? peer.role : "web",
                variant: VALID_VARIANTS.includes(peer.variant) ? peer.variant : "blue",
                ...(Number.isSafeInteger(peer.expiresAt) ? { expiresAt: peer.expiresAt } : {}),
              };
              changed = true;
            }
          }
          return changed ? { ...cur, knownNodes: nextKnown } : null;
        },
        { nodeId: getActiveNodeId(), pinTab: false }
      )
      .catch(() => {});
    await refreshClustersCache();
  }

  async function publishRoutingPolicy(clusterId, patchFn) {
    await requireControllerRecord(clusterId);
    let signedPolicy = null;
    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) {
        throw new Error("Only the Cluster Control Plane can update routing policy");
      }
      const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
      const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
      const p = cur.routingPolicy?.payload || {};
      const base = {
        clusterId: cur.clusterId,
        policyEpoch: (Number.isSafeInteger(p.policyEpoch) ? p.policyEpoch : 0) + 1,
        mode: p.mode || "blue-green",
        activeVariant: VALID_VARIANTS.includes(p.activeVariant) ? p.activeVariant : "blue",
        weights: p.weights || { blue: 100, green: 0 },
        sticky: typeof p.sticky === "boolean" ? p.sticky : true,
        pinnedNodeId: p.mode === "manual-pin" ? (p.pinnedNodeId || null) : null,
        nodeSlots: p.nodeSlots,
        updatedAt: Date.now(),
      };
      signedPolicy = signRoutingPolicy(rootSecBytes, rootPubBytes, { ...base, ...patchFn(p, cur) });
      return { ...cur, routingPolicy: signedPolicy };
    }, { nodeId: getActiveNodeId(), pinTab: false });
    const list = await refreshClustersCache();
    if (getActiveClusterId() === clusterId && getConnectionState() === "connected") {
      const curForSlot = list.find((c) => c.clusterId === clusterId);
      if (curForSlot) syncLocalSlotToMesh(curForSlot, signedPolicy);
      sendClusterWs({ type: "cluster-policy-update", routingPolicy: signedPolicy });
    } else if (getActiveClusterId() === clusterId) {
      onRoutingPolicyUpdated?.(signedPolicy);
    }
    emitState();
    return signedPolicy;
  }

  async function setBlueGreen(variant, { clusterId = getActiveClusterId() } = {}) {
    if (variant !== "blue" && variant !== "green") {
      throw new Error("Blue-Green active variant must be blue or green");
    }
    const pol = await publishRoutingPolicy(clusterId, () => ({
      mode: "blue-green",
      activeVariant: variant,
      weights: variant === "green" ? { blue: 0, green: 100 } : { blue: 100, green: 0 },
      pinnedNodeId: null,
    }));
    log(`[cluster] Signed Blue/Green policy epoch ${pol.payload.policyEpoch} (${variant} 100%)`);
    return pol;
  }

  async function setAbWeights(
    { blue = 0, green = 0, canary = undefined } = {},
    { clusterId = getActiveClusterId() } = {}
  ) {
    const rawWeights = { blue, green };
    if (canary !== undefined && Number(canary) > 0) rawWeights.canary = canary;
    const weights = normalizeAbWeights(rawWeights);
    let activeVariant = "blue";
    let maxWeight = -1;
    for (const v of ["blue", "green", "canary", "primary"]) {
      if (typeof weights[v] === "number" && weights[v] > maxWeight) {
        maxWeight = weights[v];
        activeVariant = v;
      }
    }
    const pol = await publishRoutingPolicy(clusterId, () => ({
      mode: "ab-weighted",
      activeVariant,
      weights,
      pinnedNodeId: null,
    }));
    log(
      `[cluster] Signed A/B split policy epoch ${pol.payload.policyEpoch} (blue ${weights.blue || 0}%, green ${weights.green || 0}%)`
    );
    return pol;
  }

  async function setManualPin(nodeId, { clusterId = getActiveClusterId() } = {}) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid nodeId for manual pin");
    }
    const pol = await publishRoutingPolicy(clusterId, () => ({
      mode: "manual-pin",
      pinnedNodeId: nodeId,
    }));
    log(`[cluster] Signed manual-pin policy epoch ${pol.payload.policyEpoch} (${nodeId})`);
    return pol;
  }

  async function setSticky(sticky, { clusterId = getActiveClusterId() } = {}) {
    return await publishRoutingPolicy(clusterId, () => ({ sticky: Boolean(sticky) }));
  }

  async function assignNodeSlot(nodeId, slot, { clusterId = getActiveClusterId() } = {}) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid nodeId for slot assignment");
    }
    if (!isValidTag(slot)) throw new Error("Deployment slot must be a valid tag");
    const pol = await publishRoutingPolicy(clusterId, (p) => ({
      nodeSlots: { ...(p.nodeSlots || {}), [nodeId]: slot },
    }));
    log(`[cluster] Assigned node ${nodeId} to ${slot} slot (policy epoch ${pol.payload.policyEpoch})`);
    return pol;
  }

  function triggerRerouteViewers() {
    const rec = getActiveRecordCached();
    if (!rec || !rec.isController) {
      throw new Error("Only the Cluster Control Plane can trigger viewer migration");
    }
    if (getConnectionState() !== "connected") {
      throw new Error("Connect to the cluster before migrating active viewers");
    }
    const sent = sendClusterWs({ type: "cluster-reroute-viewers" });
    if (sent) log("[cluster] Requested live viewer reroute across cluster");
    return sent;
  }

  async function revokeNode(nodeId, { clusterId = getActiveClusterId() } = {}) {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) {
      throw new Error("Invalid nodeId to revoke");
    }
    await requireControllerRecord(clusterId);

    // Increment revocationList.epoch and append nodeId to cumulative
    // revokedNodeIds WITHOUT wiping healthy member nodes or disrupting active viewers.
    let signedRevList = null;
    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) {
        throw new Error("Only the Cluster Control Plane can revoke nodes");
      }
      if (nodeId === cur.nodeIdentity.nodeId) {
        throw new Error("Cannot revoke the active control plane node");
      }
      const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
      const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
      const curRev = cur.revocationList?.payload || { epoch: 0, revokedNodeIds: [] };
      const nextEpoch = (Number.isSafeInteger(curRev.epoch) ? curRev.epoch : 0) + 1;
      const nextRevoked = Array.from(new Set([...(curRev.revokedNodeIds || []), nodeId]));
      signedRevList = signRevocationList(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        epoch: nextEpoch,
        revokedNodeIds: nextRevoked,
        updatedAt: Date.now(),
      });
      const nextKnown = { ...(cur.knownNodes || {}) };
      if (nextKnown[nodeId]) nextKnown[nodeId] = { ...nextKnown[nodeId], revoked: true };
      return { ...cur, revocationList: signedRevList, knownNodes: nextKnown };
    }, { nodeId: getActiveNodeId(), pinTab: false });

    await refreshClustersCache();
    if (getActiveClusterId() === clusterId && getConnectionState() === "connected") {
      sendClusterWs({ type: "cluster-revocation-update", revocationList: signedRevList });
      onRevocationUpdated?.(signedRevList);
    }
    setLiveNodes(getLiveNodes().filter((n) => n.nodeId !== nodeId));
    emitState();
    log(`[cluster] Revoked node ${nodeId} (revocation epoch ${signedRevList.payload.epoch})`);
    return signedRevList;
  }

  function toggleDrain(draining) {
    const nextDraining = Boolean(draining);
    setLocalDraining(nextDraining);
    const activeRec = getActiveRecordCached();
    const activeRole = activeRec?.nodeCert?.payload?.role || "web";
    const keyMatches =
      activeRec &&
      localViewerKeyMatchesPolicy(activeRec.clusterId, activeRec.viewerKey, activeRec.viewerKeyPolicy);
    const canServeNow = getServeWeb() && canRoleServeWeb(activeRole) && Boolean(keyMatches);
    if (getConnectionState() === "connected") {
      sendClusterWs({
        type: "cluster-node-state",
        draining: nextDraining,
        serveWeb: canServeNow,
        viewerKeyEpoch: activeRec?.viewerKeyEpoch || 0,
      });
    }
    emitState();
    log(`[cluster] Local node draining ${nextDraining ? "enabled" : "disabled"}`);
    return nextDraining;
  }

  async function rotateViewerKey({ clusterId = getActiveClusterId(), disconnectViewers = true } = {}) {
    await requireControllerRecord(clusterId);
    const nextViewerKey = bytesToBase64Url(randomBytes(32));
    const viewerKnockHash = computeClusterViewerKnockHash(clusterId, nextViewerKey);
    let viewerKeyPolicy = null;
    let nextKeyEpoch = 1;

    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) {
        throw new Error("Only the Cluster Control Plane can rotate viewer keys");
      }
      const rootPubBytes = base64UrlToBytes(cur.rootKeypair.rootPubKeyB64);
      const rootSecBytes = base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64);
      const prevEpoch = Math.max(
        Number(cur.viewerKeyEpoch) || 0,
        Number(cur.viewerKeyPolicy?.payload?.keyEpoch) || 0
      );
      nextKeyEpoch = prevEpoch + 1;
      viewerKeyPolicy = signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
        clusterId: cur.clusterId,
        keyEpoch: nextKeyEpoch,
        viewerKnockHash,
        updatedAt: Date.now(),
      });
      return { ...cur, viewerKey: nextViewerKey, viewerKeyEpoch: nextKeyEpoch, viewerKeyPolicy };
    }, { nodeId: getActiveNodeId(), pinTab: false });

    await refreshClustersCache();
    const shareUrl = getClusterShareUrl(clusterId);
    if (getActiveClusterId() === clusterId && getConnectionState() === "connected") {
      sendClusterWs({ type: "cluster-viewer-knock-update", viewerKnockHash, viewerKeyPolicy });
      sendClusterWs({
        type: "cluster-node-state",
        draining: getLocalDraining(),
        serveWeb: getServeWeb(),
        viewerKeyEpoch: nextKeyEpoch,
      });
      onViewerKeyRotated?.(nextViewerKey, { shareUrl, closeExisting: Boolean(disconnectViewers) });
    }
    emitState();
    log(`[cluster] Rotated persistent viewer key (epoch ${nextKeyEpoch}) for cluster ${clusterId}`);
    return { viewerKey: nextViewerKey, viewerKnockHash, viewerKeyPolicy, keyEpoch: nextKeyEpoch, shareUrl };
  }

  return {
    requireControllerRecord,
    applyIncomingPolicyIfNewer,
    applyIncomingRevocationIfNewer,
    applyIncomingViewerKeyPolicyIfNewer,
    refreshKnownNodesFromTopology,
    setBlueGreen,
    setAbWeights,
    setManualPin,
    setSticky,
    assignNodeSlot,
    triggerRerouteViewers,
    revokeNode,
    toggleDrain,
    rotateViewerKey,
  };
}
