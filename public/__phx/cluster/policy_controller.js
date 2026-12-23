// phx.page Cluster Control Plane Policy, Routing, Revocation & Key Rotation
// Handles Blue/Green & A/B weight normalization, signed routing mutations,
// dynamic nodeSlots assignments, cumulative revocation, and key rotation.

import {
  NODE_ID_RE, VALID_NODE_ROLES, VALID_VARIANTS, CONTROL_CHAR_RE,
  normalizeViewerAccessMode, isValidTag, base64UrlToBytes, bytesToBase64Url,
} from "./core/jcs_and_ids.js";
import { randomBytes } from "./core/backup_codec.js";
import {
  sha512Hex, verifyRoutingPolicy, verifyRevocationList, verifyViewerKeyPolicy,
  getEffectiveNodeVariant, computeClusterViewerKnockHash,
} from "./crypto_identity.js";
import { signRoutingPolicy, signRevocationList, signViewerKeyPolicy } from "./crypto_sign.js";

const WEIGHT_VARIANTS = ["blue", "green", "canary", "primary"];

export const canRoleServeWeb = (role) => role === "web" || role === "control";
export const defaultAllowedPortsForRole = (role) =>
  canRoleServeWeb(role)
    ? [4000, 5432, 5433, 5434]
    : role === "db"
      ? [5432, 5433, 5434]
      : role === "worker"
        ? [5432, 5433]
        : [];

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
  const keys = WEIGHT_VARIANTS.filter((v) => Object.prototype.hasOwnProperty.call(rawWeights, v));
  if (!keys.length) return { blue: 100, green: 0 };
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
    const exact = (x.raw / totalRaw) * 100, floor = Math.floor(exact);
    return { key: x.key, floor, rem: exact - floor };
  });
  let sum = scaled.reduce((acc, x) => acc + x.floor, 0);
  const byRem = [...scaled].sort((a, b) => b.rem - a.rem);
  for (let i = 0; sum < 100 && i < byRem.length; i += 1, sum += 1) byRem[i].floor += 1;
  return Object.fromEntries(scaled.map((item) => [item.key, item.floor]));
}

export function collectActiveClusterNodes(record, { activeClusterId = null, liveNodes = [] } = {}) {
  const revoked = new Set(record?.revocationList?.payload?.revokedNodeIds || []);
  const byId = new Map();
  for (const n of Object.values(record?.knownNodes || {})) {
    if (n?.nodeId && !n.revoked && !revoked.has(n.nodeId)) byId.set(n.nodeId, n);
  }
  if (record?.clusterId === activeClusterId) {
    for (const n of liveNodes) {
      if (n?.nodeId && !revoked.has(n.nodeId)) byId.set(n.nodeId, { ...(byId.get(n.nodeId) || {}), ...n });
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
  if (preferred === "blue" || preferred === "green") return preferred;
  let activeCount = 0, standbyCount = 0;
  for (const n of collectActiveClusterNodes(record, ctx)) {
    if (!canRoleServeWeb(n.role || "web")) continue;
    const slot = getEffectiveNodeVariant(n, policy);
    if (slot === activeSlot) activeCount += 1;
    else if (slot === standbySlot) standbyCount += 1;
  }
  return activeCount >= 1 && standbyCount === 0 ? standbySlot : activeSlot;
}

export function pickAutoEnrollmentLabel(role, record, ctx = {}) {
  const nodes = collectActiveClusterNodes(record, ctx);
  const usedLabels = new Set(nodes.map((n) => String(n.label || "").trim().toLowerCase()).filter(Boolean));
  const prefix = role === "worker" ? "worker" : role === "db" ? "db" : "node";
  const sameKindCount = nodes.filter((n) => {
    const r = n.role || "web";
    return role === "worker" || role === "db" ? r === role : canRoleServeWeb(r);
  }).length;
  let idx = Math.max(1, sameKindCount + 1);
  while (usedLabels.has(`${prefix}-${idx}`) && idx < 999) idx += 1;
  return `${prefix}-${idx}`;
}

export function createPolicyController(ctx) {
  const {
    vault, getActiveClusterId, getActiveNodeId, getConnectionState,
    getServeWeb, setServeWeb, getLocalDraining, setLocalDraining, getLiveNodes, setLiveNodes,
    getCachedClusters, getActiveRecordCached, refreshClustersCache, getClusterShareUrl,
    sendClusterWs, syncLocalSlotToMesh, onRoutingPolicyUpdated, onRevocationUpdated,
    onViewerKeyRotated, onViewerAccessPolicyApplied, onViewerKeyStale, emitState, log,
  } = ctx;

  const isConnectedActive = (cid) => getActiveClusterId() === cid && getConnectionState() === "connected";
  const findCached = (cid) => getCachedClusters().find((c) => c.clusterId === cid);
  const sendNodeState = (draining, serveWeb, viewerKeyEpoch) =>
    sendClusterWs({ type: "cluster-node-state", draining, serveWeb, viewerKeyEpoch });
  const assertNodeId = (nodeId, msg) => {
    if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) throw new Error(msg);
  };
  const nextEpoch = (v) => (Number.isSafeInteger(v) ? v : 0) + 1;
  const updateOpts = () => ({ nodeId: getActiveNodeId(), pinTab: false });

  async function requireControllerRecord(clusterId = getActiveClusterId()) {
    if (!clusterId) throw new Error("No active cluster selected");
    const rec = await vault.getCluster(clusterId, { nodeId: getActiveNodeId() });
    if (!rec) throw new Error("Cluster not found in vault");
    if (!rec.isController || !rec.rootKeypair) throw new Error("Only the Cluster Control Plane can perform this action");
    return {
      record: rec,
      rootPubBytes: base64UrlToBytes(rec.rootKeypair.rootPubKeyB64),
      rootSecBytes: base64UrlToBytes(rec.rootKeypair.rootSecretKeyB64),
    };
  }

  async function applyIncomingSigned(clusterId, incoming, field, epochKey, label, verifyFn, buildPatch, getExtraOpts = null) {
    if (!incoming || typeof incoming !== "object" || !incoming.payload) return null;
    const cached = findCached(clusterId), cachedEpoch = cached?.[field]?.payload?.[epochKey] || 0;
    const incomingEpoch = incoming.payload[epochKey];
    // Fast-path skip without ML-DSA-87 verify or store write when epoch has not increased
    if (!Number.isSafeInteger(incomingEpoch) || incomingEpoch <= cachedEpoch) return null;
    const extraOpts = getExtraOpts ? getExtraOpts(cached) : {};
    if (!extraOpts) return null;
    const check = verifyFn(incoming, {
      expectedClusterId: clusterId, currentEpoch: cachedEpoch, requireStrictlyNewer: true, ...extraOpts,
    });
    if (!check.ok) { log(`[cluster] Ignored invalid ${label} (${check.error})`); return null; }
    await vault.updateCluster(
      clusterId,
      (cur) => (check.payload[epochKey] <= (cur[field]?.payload?.[epochKey] || 0) ? null : buildPatch(cur, check.payload)),
      updateOpts()
    );
    await refreshClustersCache();
    return incoming;
  }

  async function applyIncomingPolicyIfNewer(clusterId, incomingPolicy) {
    const applied = await applyIncomingSigned(
      clusterId, incomingPolicy, "routingPolicy", "policyEpoch", "routing policy",
      verifyRoutingPolicy, (cur) => ({ ...cur, routingPolicy: incomingPolicy })
    );
    if (applied && getActiveClusterId() === clusterId) onRoutingPolicyUpdated?.(incomingPolicy);
  }

  const applyIncomingRevocationIfNewer = (clusterId, incomingRevList) =>
    applyIncomingSigned(
      clusterId, incomingRevList, "revocationList", "epoch", "revocation list",
      verifyRevocationList, (cur) => ({ ...cur, revocationList: incomingRevList }),
      (cached) => {
        const expectedRootPubHash = resolveRecordRootPubHash(cached);
        if (!expectedRootPubHash) {
          log("[cluster] Ignored revocation list (missing expectedRootPubHash)");
          return null;
        }
        return { expectedRootPubHash };
      }
    );

  async function applyIncomingViewerKeyPolicyIfNewer(clusterId, incomingVkPolicy) {
    let staleMemberKeyDetected = false, heldMemberKeyEpoch = 0;
    let syncedKeyEpoch = 0, syncedAccessMode = null;
    await applyIncomingSigned(
      clusterId, incomingVkPolicy, "viewerKeyPolicy", "keyEpoch", "viewer key policy",
      verifyViewerKeyPolicy, (cur, payload) => {
        const keyMatches =
          Boolean(cur.viewerKey) &&
          computeClusterViewerKnockHash(clusterId, cur.viewerKey) === payload.viewerKnockHash;
        if (!cur.isController && !keyMatches) {
          staleMemberKeyDetected = true;
          heldMemberKeyEpoch = cur.viewerKeyEpoch || 1;
        } else if (keyMatches) {
          syncedKeyEpoch = payload.keyEpoch;
          if (payload.accessMode) syncedAccessMode = payload.accessMode;
        }
        return {
          ...cur, viewerKeyPolicy: incomingVkPolicy,
          ...(keyMatches && payload.accessMode ? { approvalMode: payload.accessMode } : {}),
          viewerKeyEpoch: keyMatches ? payload.keyEpoch : cur.viewerKeyEpoch || 0,
        };
      }
    );
    if (getActiveClusterId() !== clusterId) return;
    if (staleMemberKeyDetected) {
      setServeWeb(false);
      onViewerKeyStale?.();
      sendNodeState(getLocalDraining(), false, heldMemberKeyEpoch);
      log("[cluster] Viewer key rotated on controller; paused web serving on this member until re-enrolled with new key");
      emitState();
    } else if (syncedKeyEpoch > 0) {
      if (syncedAccessMode) onViewerAccessPolicyApplied?.(syncedAccessMode);
      if (isConnectedActive(clusterId)) sendNodeState(getLocalDraining(), getServeWeb(), syncedKeyEpoch);
      emitState();
    }
  }

  async function refreshKnownNodesFromTopology(clusterId, nodesList) {
    if (!Array.isArray(nodesList) || !nodesList.length) return;
    const curRec = findCached(clusterId) || (await vault.getCluster(clusterId, { nodeId: getActiveNodeId() }));
    const known = curRec?.knownNodes || {};
    const unknownPeers = nodesList.filter((n) => n && typeof n.nodeId === "string" && NODE_ID_RE.test(n.nodeId) && !known[n.nodeId]);
    if (!unknownPeers.length) return;

    await vault.updateCluster(clusterId, (cur) => {
      const nextKnown = { ...(cur.knownNodes || {}) };
      let changed = false;
      for (const peer of unknownPeers) {
        if (nextKnown[peer.nodeId]) continue;
        nextKnown[peer.nodeId] = {
          nodeId: peer.nodeId, label: validateLabelOrFallback(peer.label, peer.nodeId),
          role: VALID_NODE_ROLES.includes(peer.role) ? peer.role : "web",
          variant: VALID_VARIANTS.includes(peer.variant) ? peer.variant : "blue",
          ...(Number.isSafeInteger(peer.expiresAt) ? { expiresAt: peer.expiresAt } : {}),
        };
        changed = true;
      }
      return changed ? { ...cur, knownNodes: nextKnown } : null;
    }, updateOpts()).catch(() => {});
    await refreshClustersCache();
  }

  async function updateAsController(clusterId, roleErr, mutateFn, prepareFn = null) {
    await requireControllerRecord(clusterId);
    const prepared = prepareFn ? prepareFn() : undefined;
    let result;
    await vault.updateCluster(clusterId, (cur) => {
      if (!cur.isController || !cur.rootKeypair) throw new Error(roleErr);
      const out = mutateFn(
        cur, base64UrlToBytes(cur.rootKeypair.rootSecretKeyB64), base64UrlToBytes(cur.rootKeypair.rootPubKeyB64), prepared
      );
      result = out.result;
      return out.record;
    }, updateOpts());
    return { result, list: await refreshClustersCache(), prepared };
  }

  async function publishRoutingPolicy(clusterId, patchFn, formatLog = null) {
    const { result: signedPolicy, list } = await updateAsController(
      clusterId, "Only the Cluster Control Plane can update routing policy",
      (cur, rootSec, rootPub) => {
        const p = cur.routingPolicy?.payload || {};
        const signed = signRoutingPolicy(rootSec, rootPub, {
          clusterId: cur.clusterId, policyEpoch: nextEpoch(p.policyEpoch),
          mode: p.mode || "blue-green", activeVariant: VALID_VARIANTS.includes(p.activeVariant) ? p.activeVariant : "blue",
          weights: p.weights || { blue: 100, green: 0 }, sticky: typeof p.sticky === "boolean" ? p.sticky : true,
          pinnedNodeId: p.mode === "manual-pin" ? p.pinnedNodeId || null : null,
          nodeSlots: p.nodeSlots, updatedAt: Date.now(), ...patchFn(p, cur),
        });
        return { result: signed, record: { ...cur, routingPolicy: signed } };
      }
    );
    if (isConnectedActive(clusterId)) {
      const curForSlot = list.find((c) => c.clusterId === clusterId);
      if (curForSlot) syncLocalSlotToMesh(curForSlot, signedPolicy);
      sendClusterWs({ type: "cluster-policy-update", routingPolicy: signedPolicy });
    } else if (getActiveClusterId() === clusterId) {
      onRoutingPolicyUpdated?.(signedPolicy);
    }
    emitState();
    if (formatLog) log(formatLog(signedPolicy));
    return signedPolicy;
  }

  function setBlueGreen(variant, { clusterId = getActiveClusterId() } = {}) {
    if (variant !== "blue" && variant !== "green") {
      return Promise.reject(new Error("Blue-Green active variant must be blue or green"));
    }
    return publishRoutingPolicy(
      clusterId,
      () => ({
        mode: "blue-green", activeVariant: variant,
        weights: variant === "green" ? { blue: 0, green: 100 } : { blue: 100, green: 0 }, pinnedNodeId: null,
      }),
      (pol) => `[cluster] Signed Blue/Green policy epoch ${pol.payload.policyEpoch} (${variant} 100%)`
    );
  }

  function setAbWeights({ blue = 0, green = 0, canary = undefined } = {}, { clusterId = getActiveClusterId() } = {}) {
    const weights = normalizeAbWeights({ blue, green, ...(canary !== undefined && Number(canary) > 0 ? { canary } : {}) });
    const activeVariant = WEIGHT_VARIANTS.reduce(
      (best, v) => (typeof weights[v] === "number" && weights[v] > (typeof weights[best] === "number" ? weights[best] : -1) ? v : best),
      "blue"
    );
    return publishRoutingPolicy(
      clusterId,
      () => ({ mode: "ab-weighted", activeVariant, weights, pinnedNodeId: null }),
      (pol) => `[cluster] Signed A/B split policy epoch ${pol.payload.policyEpoch} (blue ${weights.blue || 0}%, green ${weights.green || 0}%)`
    );
  }

  async function setManualPin(nodeId, { clusterId = getActiveClusterId() } = {}) {
    assertNodeId(nodeId, "Invalid nodeId for manual pin");
    return publishRoutingPolicy(
      clusterId, () => ({ mode: "manual-pin", pinnedNodeId: nodeId }),
      (pol) => `[cluster] Signed manual-pin policy epoch ${pol.payload.policyEpoch} (${nodeId})`
    );
  }

  const setSticky = (sticky, { clusterId = getActiveClusterId() } = {}) =>
    publishRoutingPolicy(clusterId, () => ({ sticky: Boolean(sticky) }));

  async function assignNodeSlot(nodeId, slot, { clusterId = getActiveClusterId() } = {}) {
    assertNodeId(nodeId, "Invalid nodeId for slot assignment");
    if (!isValidTag(slot)) throw new Error("Deployment slot must be a valid tag");
    return publishRoutingPolicy(
      clusterId, (p) => ({ nodeSlots: { ...(p.nodeSlots || {}), [nodeId]: slot } }),
      (pol) => `[cluster] Assigned node ${nodeId} to ${slot} slot (policy epoch ${pol.payload.policyEpoch})`
    );
  }

  function triggerRerouteViewers() {
    const rec = getActiveRecordCached();
    if (!rec || !rec.isController) throw new Error("Only the Cluster Control Plane can trigger viewer migration");
    if (getConnectionState() !== "connected") throw new Error("Connect to the cluster before migrating active viewers");
    const sent = sendClusterWs({ type: "cluster-reroute-viewers" });
    if (sent) log("[cluster] Requested live viewer reroute across cluster");
    return sent;
  }

  async function revokeNode(nodeId, { clusterId = getActiveClusterId() } = {}) {
    assertNodeId(nodeId, "Invalid nodeId to revoke");
    // Append nodeId to cumulative revokedNodeIds without disrupting healthy members
    const { result: signedRevList } = await updateAsController(
      clusterId, "Only the Cluster Control Plane can revoke nodes",
      (cur, rootSec, rootPub) => {
        if (nodeId === cur.nodeIdentity.nodeId) throw new Error("Cannot revoke the active control plane node");
        const curRev = cur.revocationList?.payload || { epoch: 0, revokedNodeIds: [] };
        const signed = signRevocationList(rootSec, rootPub, {
          clusterId: cur.clusterId, epoch: nextEpoch(curRev.epoch),
          revokedNodeIds: Array.from(new Set([...(curRev.revokedNodeIds || []), nodeId])), updatedAt: Date.now(),
        });
        const nextKnown = { ...(cur.knownNodes || {}) };
        if (nextKnown[nodeId]) nextKnown[nodeId] = { ...nextKnown[nodeId], revoked: true };
        return { result: signed, record: { ...cur, revocationList: signed, knownNodes: nextKnown } };
      }
    );
    if (isConnectedActive(clusterId)) {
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
      activeRec && localViewerKeyMatchesPolicy(activeRec.clusterId, activeRec.viewerKey, activeRec.viewerKeyPolicy);
    if (getConnectionState() === "connected") {
      sendNodeState(nextDraining, getServeWeb() && canRoleServeWeb(activeRole) && Boolean(keyMatches), activeRec?.viewerKeyEpoch || 0);
    }
    emitState();
    log(`[cluster] Local node draining ${nextDraining ? "enabled" : "disabled"}`);
    return nextDraining;
  }

  async function setViewerAccessMode(nextMode, { clusterId = getActiveClusterId() } = {}) {
    const cleanMode = normalizeViewerAccessMode(nextMode, "approval");
    const cached = findCached(clusterId);
    if (
      cached?.viewerKeyPolicy?.payload?.accessMode === cleanMode &&
      cached?.approvalMode === cleanMode
    ) {
      return { accessMode: cleanMode, viewerKeyPolicy: cached.viewerKeyPolicy, keyEpoch: cached.viewerKeyEpoch || 1 };
    }
    const { result } = await updateAsController(
      clusterId, "Only the Cluster Control Plane can update guest access policy",
      (cur, rootSec, rootPub) => {
        const viewerKnockHash = computeClusterViewerKnockHash(cur.clusterId, cur.viewerKey);
        const nextKeyEpoch =
          Math.max(Number(cur.viewerKeyEpoch) || 0, Number(cur.viewerKeyPolicy?.payload?.keyEpoch) || 0) + 1;
        const viewerKeyPolicy = signViewerKeyPolicy(rootSec, rootPub, {
          clusterId: cur.clusterId, keyEpoch: nextKeyEpoch, viewerKnockHash, accessMode: cleanMode, updatedAt: Date.now(),
        });
        return {
          result: { viewerKeyPolicy, nextKeyEpoch, viewerKnockHash, viewerKey: cur.viewerKey },
          record: {
            ...cur, approvalMode: cleanMode, viewerKeyEpoch: nextKeyEpoch, viewerKeyPolicy,
          },
        };
      }
    );
    const { viewerKeyPolicy, nextKeyEpoch, viewerKnockHash, viewerKey } = result;
    const shareUrl = getClusterShareUrl(clusterId);
    if (isConnectedActive(clusterId)) {
      sendClusterWs({ type: "cluster-viewer-knock-update", viewerKnockHash, viewerKeyPolicy });
      sendNodeState(getLocalDraining(), getServeWeb(), nextKeyEpoch);
      onViewerKeyRotated?.(viewerKey, { shareUrl, closeExisting: false });
    }
    emitState();
    log(`[cluster] Signed guest access mode "${cleanMode}" (epoch ${nextKeyEpoch}) for cluster ${clusterId}`);
    return { accessMode: cleanMode, viewerKeyPolicy, keyEpoch: nextKeyEpoch, shareUrl };
  }

  async function rotateViewerKey({ clusterId = getActiveClusterId(), disconnectViewers = true } = {}) {
    const { result, prepared } = await updateAsController(
      clusterId, "Only the Cluster Control Plane can rotate viewer keys",
      (cur, rootSec, rootPub, { nextViewerKey, viewerKnockHash }) => {
        const nextKeyEpoch =
          Math.max(Number(cur.viewerKeyEpoch) || 0, Number(cur.viewerKeyPolicy?.payload?.keyEpoch) || 0) + 1;
        const accessMode = normalizeViewerAccessMode(
          cur.viewerKeyPolicy?.payload?.accessMode || cur.approvalMode, "secret"
        );
        const viewerKeyPolicy = signViewerKeyPolicy(rootSec, rootPub, {
          clusterId: cur.clusterId, keyEpoch: nextKeyEpoch, viewerKnockHash, accessMode, updatedAt: Date.now(),
        });
        return {
          result: { viewerKeyPolicy, nextKeyEpoch },
          record: { ...cur, viewerKey: nextViewerKey, viewerKeyEpoch: nextKeyEpoch, viewerKeyPolicy },
        };
      },
      () => {
        const nextViewerKey = bytesToBase64Url(randomBytes(32));
        return { nextViewerKey, viewerKnockHash: computeClusterViewerKnockHash(clusterId, nextViewerKey) };
      }
    );
    const { nextViewerKey, viewerKnockHash } = prepared, { viewerKeyPolicy, nextKeyEpoch } = result;
    const shareUrl = getClusterShareUrl(clusterId);
    if (isConnectedActive(clusterId)) {
      sendClusterWs({ type: "cluster-viewer-knock-update", viewerKnockHash, viewerKeyPolicy });
      sendNodeState(getLocalDraining(), getServeWeb(), nextKeyEpoch);
      onViewerKeyRotated?.(nextViewerKey, { shareUrl, closeExisting: Boolean(disconnectViewers) });
    }
    emitState();
    log(`[cluster] Rotated persistent viewer key (epoch ${nextKeyEpoch}) for cluster ${clusterId}`);
    return { viewerKey: nextViewerKey, viewerKnockHash, viewerKeyPolicy, keyEpoch: nextKeyEpoch, shareUrl };
  }

  return {
    requireControllerRecord, applyIncomingPolicyIfNewer, applyIncomingRevocationIfNewer,
    applyIncomingViewerKeyPolicyIfNewer, refreshKnownNodesFromTopology,
    setBlueGreen, setAbWeights, setManualPin, setSticky, assignNodeSlot,
    triggerRerouteViewers, revokeNode, toggleDrain, setViewerAccessMode, rotateViewerKey,
  };
}
