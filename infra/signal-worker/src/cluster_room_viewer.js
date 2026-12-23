// ============================================================================
// Cluster viewer join, reattach, and authenticated viewer signaling handlers
// ============================================================================

import {
  NODE_ID_RE,
  SHA512_HEX_RE,
  VALID_VARIANTS,
  getEffectiveNodeVariant,
  hashClusterViewerKnockToken,
  selectRouteTarget,
} from "./cluster_verify.js";
import {
  CLUSTER_AUTH_TIMEOUT_MS,
  DEFAULT_ICE_SERVERS,
  MAX_VIEWERS_PER_CLUSTER,
  MAX_VIEWERS_PER_NODE,
  SIGNAL_RATE_MAX_FRAMES,
  VIEWER_SEED_HEX_RE,
  canServeWebRole,
} from "./constants.js";
import {
  constantTimeEqualHex,
  generatePeerId,
  generateRandomHex,
  readAttachment,
  safeClose,
  safeJsonSend,
  sanitizeSignalPayload,
  writeAttachment,
} from "./do_sockets.js";
import {
  hasClusterSubdomainBaseHostConfig,
  isAllowedClusterViewerSubdomainOrigin,
} from "./origin_route.js";
import {
  broadcastClusterTopology,
  findClusterNodeById,
  getClusterViewerSockets,
  getEffectiveViewerKnockHash,
  getHealthyClusterWebNodes,
  getRevocationInfo,
  getViewerAccessMode,
  getViewerKeyEpoch,
  isClusterNodeCertCurrentlyValid,
  loadClusterState,
  markClusterClosedAndClose,
} from "./cluster_room_state.js";
import { doesViewerNeedReroute } from "./cluster_room_node.js";
import { DB_NODE_MSG_TYPES } from "./cluster_room_db.js";

export async function handleAuthenticatedClusterViewerMessage(
  ctx,
  ws,
  att,
  msg,
  { now, checkSocketRateLimit }
) {
  const { type } = msg;

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "signal") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    const target = typeof msg.target === "string" ? msg.target : typeof msg.to === "string" ? msg.to : "";
    if (!att.targetNodeId || target !== att.targetNodeId) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden_target",
        message: "Viewers can only signal their assigned cluster node",
      });
      return;
    }
    const sanitized = sanitizeSignalPayload("viewer", msg.payload);
    if (!sanitized) {
      safeJsonSend(ws, {
        type: "error",
        code: "invalid_signal_payload",
        message: "Signal payload must be a valid answer or candidate",
      });
      return;
    }
    const curViewerAtt = readAttachment(ws) || att;
    if (curViewerAtt.admitted !== true) {
      safeJsonSend(ws, {
        type: "error",
        code: "awaiting_approval",
        message: "Waiting for host approval",
      });
      return;
    }
    const state = await loadClusterState(ctx);
    const { revokedSet } = getRevocationInfo(state);
    const targetNodeWs = findClusterNodeById(ctx, att.targetNodeId, ws);
    const targetAtt = targetNodeWs ? readAttachment(targetNodeWs) : null;
    if (!targetNodeWs || !isClusterNodeCertCurrentlyValid(targetAtt, revokedSet, now)) {
      safeJsonSend(ws, {
        type: "error",
        code: "peer_not_found",
        message: "Assigned cluster node is offline",
      });
      return;
    }
    safeJsonSend(targetNodeWs, {
      type: "signal",
      from: att.peerId,
      payload: sanitized.payload,
    });
    return;
  }

  if (
    type === "cluster-policy-update" ||
    type === "cluster-revocation-update" ||
    type === "cluster-viewer-knock-update" ||
    type === "cluster-node-cert-update" ||
    type === "cluster-node-state" ||
    type === "cluster-node-stop" ||
    type === "cluster-reroute-viewers" ||
    DB_NODE_MSG_TYPES.has(type)
  ) {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, {
      type: "error",
      code: "unauthorized",
      message: "Viewers cannot invoke cluster control operations",
    });
    return;
  }

  if (type === "cluster-node-auth" || type === "cluster-viewer-join") {
    safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
    markClusterClosedAndClose(ctx, ws, 1008, "Already registered", { now });
    return;
  }

  if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
  safeJsonSend(ws, {
    type: "error",
    code: "unknown_type",
    message: "Unsupported cluster signaling message type",
  });
}

export async function handlePendingClusterViewerJoin(ctx, env, ws, att, msg, { now }) {
  const clusterId = att.clusterId;

  if (att.pendingRole !== "viewer") {
    safeJsonSend(ws, {
      type: "error",
      code: "role_mismatch",
      message: "Socket role query parameter does not allow viewer join",
    });
    markClusterClosedAndClose(ctx, ws, 1008, "Role mismatch", { now });
    return;
  }
  if (
    hasClusterSubdomainBaseHostConfig(env) &&
    !isAllowedClusterViewerSubdomainOrigin(att.origin, clusterId, env)
  ) {
    safeJsonSend(ws, {
      type: "error",
      code: "forbidden_origin",
      message: "Origin is not allowed to join this cluster as a viewer",
    });
    markClusterClosedAndClose(ctx, ws, 1008, "Forbidden viewer origin", { now });
    return;
  }
  if (typeof att.connectedAt === "number" && now - att.connectedAt > CLUSTER_AUTH_TIMEOUT_MS) {
    safeJsonSend(ws, {
      type: "error",
      code: "auth_failed",
      message: "Viewer join timed out",
    });
    markClusterClosedAndClose(ctx, ws, 1008, "Join timeout", { now });
    return;
  }

  const state = await loadClusterState(ctx);
  const postLoadAtt = readAttachment(ws);
  if (!postLoadAtt || postLoadAtt.closed || postLoadAtt.role !== null) return;

  // 1. Verify cluster viewer configuration and enforce knock proof in secret mode
  const effectiveKnockHash = getEffectiveViewerKnockHash(state);
  if (typeof effectiveKnockHash !== "string" || !SHA512_HEX_RE.test(effectiveKnockHash)) {
    safeJsonSend(ws, {
      type: "error",
      code: "unauthorized",
      message: "Cluster viewer access is not configured",
    });
    markClusterClosedAndClose(ctx, ws, 1008, "Viewer access not configured", { now });
    return;
  }
  const accessMode = getViewerAccessMode(state);
  if (accessMode === "secret") {
    const knockToken = typeof msg.knockToken === "string" ? msg.knockToken : "";
    if (!knockToken) {
      safeJsonSend(ws, {
        type: "error",
        code: "secret_required",
        message: "This preview requires a secret share link (#k=...).",
      });
      markClusterClosedAndClose(ctx, ws, 1008, "Secret link required", { now });
      return;
    }
    if (!SHA512_HEX_RE.test(knockToken)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Missing or invalid cluster knock proof",
      });
      markClusterClosedAndClose(ctx, ws, 1008, "Invalid knock proof", { now });
      return;
    }
    const computedKnockHash = hashClusterViewerKnockToken(knockToken);
    if (!constantTimeEqualHex(computedKnockHash, effectiveKnockHash)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Invalid cluster knock proof",
      });
      markClusterClosedAndClose(ctx, ws, 1008, "Invalid knock proof", { now });
      return;
    }
  }

  const viewerSeedHex =
    typeof msg.viewerSeedHex === "string" && VIEWER_SEED_HEX_RE.test(msg.viewerSeedHex.trim())
      ? msg.viewerSeedHex.trim().toLowerCase()
      : generateRandomHex(32);
  const rawReqVariant =
    typeof msg.requestedVariant === "string" ? msg.requestedVariant.trim().toLowerCase() : "";
  const requestedVariant = VALID_VARIANTS.includes(rawReqVariant) ? rawReqVariant : null;

  // Background signaling WS reattach for an already-live P2P viewer without duplicate peer-joined.
  // Allow reattaching to a draining node so existing live viewers stay connected during graceful drain.
  if (
    msg.reattach === true &&
    typeof msg.currentTargetNodeId === "string" &&
    NODE_ID_RE.test(msg.currentTargetNodeId)
  ) {
    const { revokedSet } = getRevocationInfo(state);
    const activeKeyEpoch = getViewerKeyEpoch(state);
    const targetWs = findClusterNodeById(ctx, msg.currentTargetNodeId, ws);
    const targetAtt = targetWs ? readAttachment(targetWs) : null;
    const targetValid =
      Boolean(targetWs && targetAtt) &&
      isClusterNodeCertCurrentlyValid(targetAtt, revokedSet, now) &&
      canServeWebRole(targetAtt.nodeRole) &&
      Boolean(targetAtt.serveWeb) &&
      (activeKeyEpoch === 0 || (targetAtt.viewerKeyEpoch || 0) === activeKeyEpoch);
    const currentTarget = targetValid
      ? {
          nodeId: targetAtt.nodeId,
          variant: getEffectiveNodeVariant(targetAtt, state?.routingPolicy),
          label: targetAtt.label,
        }
      : null;
    if (!currentTarget) {
      const remainingWebNodes = getHealthyClusterWebNodes(ctx, state, now).length;
      writeAttachment(ws, { ...postLoadAtt, role: null, peerId: null, targetNodeId: null, closed: true });
      safeJsonSend(ws, {
        type: "cluster-host-failover",
        clusterId,
        failedNodeId: msg.currentTargetNodeId,
        reason: "node-offline",
        remainingWebNodes,
      });
      safeClose(ws, 1000, "Cluster host failover");
      return;
    }

    const activeViewers = getClusterViewerSockets(ctx, ws);
    if (activeViewers.length >= MAX_VIEWERS_PER_CLUSTER) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_full",
        message: "Cluster has reached its maximum viewer limit",
      });
      markClusterClosedAndClose(ctx, ws, 1008, "Cluster full", { now });
      return;
    }

    const usedPeerIds = new Set(
      activeViewers.map((s) => readAttachment(s)?.peerId).filter(Boolean)
    );
    let peerId = generatePeerId();
    while (usedPeerIds.has(peerId)) {
      peerId = generatePeerId();
    }

    writeAttachment(ws, {
      ...(readAttachment(ws) || postLoadAtt),
      mode: "cluster",
      role: "viewer",
      pendingRole: null,
      clusterId,
      peerId,
      targetNodeId: currentTarget.nodeId,
      variant: currentTarget.variant,
      label: currentTarget.label,
      viewerSeedHex,
      requestedVariant,
      admitted: false,
      reattached: true,
      registeredAt: now,
      closed: false,
    });
    safeJsonSend(ws, {
      type: "cluster-reattached",
      peerId,
      clusterId,
      targetNodeId: currentTarget.nodeId,
      variant: currentTarget.variant,
      label: currentTarget.label,
    });
    const reattachedAtt = readAttachment(ws);
    const policyEpoch = state?.routingPolicy?.payload?.policyEpoch || 0;
    if (policyEpoch > 0 && reattachedAtt) {
      const healthyForCheck = getHealthyClusterWebNodes(ctx, state, now, null, {
        includeViewerCounts: false,
        enforcePerNodeCap: false,
      });
      if (healthyForCheck.length > 0) {
        const healthyMap = new Map(healthyForCheck.map((n) => [n.nodeId, n]));
        if (doesViewerNeedReroute(reattachedAtt, state, healthyForCheck, healthyMap)) {
          safeJsonSend(ws, {
            type: "cluster-update-available",
            clusterId,
            policyEpoch,
          });
        }
      }
    }
    broadcastClusterTopology(ctx, clusterId, state, now);
    return;
  }

  // 2. Gather healthy web nodes enforcing role, active viewerKeyEpoch, and MAX_VIEWERS_PER_NODE cap
  const healthyWebNodes = getHealthyClusterWebNodes(ctx, state, now);
  if (healthyWebNodes.length === 0) {
    const eligibleWithoutCap = getHealthyClusterWebNodes(ctx, state, now, null, {
      includeViewerCounts: false,
      enforcePerNodeCap: false,
    });
    const offlineReason = eligibleWithoutCap.length > 0 ? "capacity" : "no-nodes";
    const closeReason =
      offlineReason === "capacity"
        ? "All web nodes are at viewer capacity"
        : "No healthy web nodes available";
    safeJsonSend(ws, {
      type: "host-offline",
      clusterId,
      reason: offlineReason,
    });
    markClusterClosedAndClose(ctx, ws, 1000, closeReason, { notify: false, now });
    return;
  }

  // 3. Enforce MAX_VIEWERS_PER_CLUSTER
  const activeViewers = getClusterViewerSockets(ctx, ws);
  if (activeViewers.length >= MAX_VIEWERS_PER_CLUSTER) {
    safeJsonSend(ws, {
      type: "error",
      code: "room_full",
      message: "Cluster has reached its maximum viewer limit",
    });
    markClusterClosedAndClose(ctx, ws, 1008, "Cluster full", { now });
    return;
  }

  const chosen = selectRouteTarget(state.routingPolicy, healthyWebNodes, {
    viewerSeedHex,
    requestedVariant,
    maxViewersPerNode: MAX_VIEWERS_PER_NODE,
  });
  if (!chosen) {
    safeJsonSend(ws, {
      type: "host-offline",
      clusterId,
      reason: "capacity",
    });
    markClusterClosedAndClose(ctx, ws, 1000, "All web nodes are at viewer capacity", { notify: false, now });
    return;
  }

  const targetNodeWs = findClusterNodeById(ctx, chosen.nodeId, ws);
  if (!targetNodeWs) {
    safeJsonSend(ws, {
      type: "host-offline",
      clusterId,
      reason: "no-nodes",
    });
    markClusterClosedAndClose(ctx, ws, 1000, "No healthy web nodes available", { notify: false, now });
    return;
  }

  const usedPeerIds = new Set(
    activeViewers.map((s) => readAttachment(s)?.peerId).filter(Boolean)
  );
  let peerId = generatePeerId();
  while (usedPeerIds.has(peerId)) {
    peerId = generatePeerId();
  }

  const effectiveChosenVariant = getEffectiveNodeVariant(chosen, state?.routingPolicy);

  // Bind viewer synchronously as not yet admitted and omit TURN credentials until host sends an offer.
  writeAttachment(ws, {
    ...(readAttachment(ws) || postLoadAtt),
    mode: "cluster",
    role: "viewer",
    pendingRole: null,
    clusterId,
    peerId,
    targetNodeId: chosen.nodeId,
    variant: effectiveChosenVariant,
    label: chosen.label,
    viewerSeedHex,
    requestedVariant,
    admitted: false,
    registeredAt: now,
    closed: false,
  });

  safeJsonSend(ws, {
    type: "cluster-joined",
    peerId,
    clusterId,
    targetNodeId: chosen.nodeId,
    variant: effectiveChosenVariant,
    label: chosen.label,
    iceServers: DEFAULT_ICE_SERVERS,
  });
  safeJsonSend(targetNodeWs, {
    type: "peer-joined",
    peerId,
    clusterId,
    variant: effectiveChosenVariant,
  });
  broadcastClusterTopology(ctx, clusterId, state, now);
}
