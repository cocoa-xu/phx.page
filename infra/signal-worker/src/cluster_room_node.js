// ============================================================================
// Authenticated cluster node control-plane and signaling message handlers
// ============================================================================

import {
  NODE_ID_RE,
  SHA512_HEX_RE,
  getEffectiveNodeVariant,
  selectRouteTarget,
  verifyNodeCertificate,
  verifyRevocationList,
  verifyRoutingPolicy,
  verifyViewerKeyPolicy,
} from "./cluster_verify.js";
import {
  DEFAULT_ICE_SERVERS,
  MAX_CLUSTER_NODES,
  MAX_VIEWERS_PER_CLUSTER,
  SIGNAL_RATE_MAX_FRAMES,
  canServeWebRole,
} from "./constants.js";
import {
  readAttachment,
  safeClose,
  safeJsonSend,
  sanitizePeerSignalPayload,
  sanitizeSignalPayload,
  writeAttachment,
} from "./do_sockets.js";
import { getCachedRoomIceServers } from "./turn_cache.js";
import {
  broadcastClusterTopology,
  clearEphemeralIdleDeadline,
  failoverViewersForNode,
  findClusterNodeById,
  findClusterViewerByPeerId,
  getClusterNodeSockets,
  getClusterViewerSockets,
  getEffectiveViewerKnockHash,
  getHealthyClusterWebNodes,
  getPolicyEpoch,
  getRevocationInfo,
  getViewerAccessMode,
  getViewerKeyEpoch,
  isClusterNodeCertCurrentlyValid,
  kickAllClusterViewersOnKeyRotation,
  kickRevokedOrExpiredClusterNodes,
  loadClusterState,
  markClusterClosedAndClose,
  maybeScheduleEphemeralIdleCleanup,
  persistClusterField,
  scheduleClusterAlarmIfNeeded,
} from "./cluster_room_state.js";
import { DB_NODE_MSG_TYPES, handleClusterDbNodeMessage } from "./cluster_room_db.js";

export function doesViewerNeedReroute(vAtt, state, healthyWebNodes, healthyById) {
  if (!vAtt || vAtt.closed || !vAtt.targetNodeId) return false;
  const policyMode = state?.routingPolicy?.payload?.mode || null;
  if (!policyMode) return false;
  const pinnedNodeId =
    policyMode === "manual-pin" ? state.routingPolicy?.payload?.pinnedNodeId || null : null;
  const pinnedHealthy = Boolean(pinnedNodeId && healthyById.has(pinnedNodeId));
  const currentNode = healthyById.get(vAtt.targetNodeId) || null;
  if (!currentNode) return true;
  if (policyMode === "manual-pin") {
    return pinnedHealthy && vAtt.targetNodeId !== pinnedNodeId;
  }
  const desired = selectRouteTarget(state.routingPolicy, healthyWebNodes, {
    viewerSeedHex: vAtt.viewerSeedHex || "",
    requestedVariant: vAtt.requestedVariant || null,
  });
  if (!desired) return false;
  const currentSlot = getEffectiveNodeVariant(currentNode, state.routingPolicy);
  const desiredSlot = getEffectiveNodeVariant(desired, state.routingPolicy);
  return currentSlot !== desiredSlot;
}

export function notifyViewersOfPolicyUpdate(ctx, clusterId, state, now, policyEpoch) {
  const healthyWebNodes = getHealthyClusterWebNodes(ctx, state, now, null, {
    includeViewerCounts: false,
    enforcePerNodeCap: false,
  });
  if (healthyWebNodes.length === 0) return 0;
  const healthyById = new Map(healthyWebNodes.map((n) => [n.nodeId, n]));
  let notified = 0;
  for (const vws of getClusterViewerSockets(ctx)) {
    const vAtt = readAttachment(vws);
    if (!vAtt || vAtt.closed || !vAtt.targetNodeId) continue;
    if (vAtt.admitted !== true && vAtt.reattached !== true) continue;
    if (!doesViewerNeedReroute(vAtt, state, healthyWebNodes, healthyById)) continue;
    safeJsonSend(vws, {
      type: "cluster-update-available",
      clusterId,
      policyEpoch,
    });
    notified += 1;
  }
  return notified;
}

export async function handleAuthenticatedClusterNodeMessage(
  ctx,
  env,
  ws,
  att,
  msg,
  { fetchImpl, now, checkSocketRateLimit, checkControlPlaneRateLimit, requireMldsaBudget }
) {
  const { type } = msg;
  const clusterId = att.clusterId;

  const state = await loadClusterState(ctx);
  const curAtt = readAttachment(ws);
  if (!curAtt || curAtt.closed || curAtt.role !== "node") return;
  const { revEpoch, revokedSet } = getRevocationInfo(state);
  if (!isClusterNodeCertCurrentlyValid(curAtt, revokedSet, now)) {
    safeJsonSend(ws, {
      type: "error",
      code: "cert_invalid",
      message: "Node certificate expired or revoked",
    });
    markClusterClosedAndClose(ctx, ws, 1008, "Node certificate expired or revoked", {
      now,
      hardFailover: true,
    });
    return;
  }

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (DB_NODE_MSG_TYPES.has(type)) {
    await handleClusterDbNodeMessage(ctx, ws, curAtt, state, msg, {
      now,
      checkControlPlaneRateLimit,
      requireMldsaBudget,
    });
    return;
  }

  if (type === "cluster-policy-update") {
    if (curAtt.nodeRole !== "control") {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden",
        message: "Only control nodes can update routing policy",
      });
      return;
    }
    if (!checkControlPlaneRateLimit()) return;
    if (!requireMldsaBudget()) return;
    const policyEpoch = getPolicyEpoch(state);
    const res = verifyRoutingPolicy(msg.routingPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: policyEpoch,
      requireStrictlyNewer: true,
    });
    if (!res.ok) {
      safeJsonSend(ws, {
        type: "error",
        code: "policy_rejected",
        message: res.error,
      });
      if (res.error !== "Routing policy epoch rollback rejected") {
        markClusterClosedAndClose(ctx, ws, 1008, "Invalid routing policy signature", { now });
      }
      return;
    }
    await persistClusterField(ctx, state, "clusterRoutingPolicy", "routingPolicy", msg.routingPolicy);
    broadcastClusterTopology(ctx, clusterId, state, now, null, { includeFullPolicies: true });
    notifyViewersOfPolicyUpdate(ctx, clusterId, state, now, res.payload.policyEpoch);
    return;
  }

  if (type === "cluster-revocation-update") {
    if (curAtt.nodeRole !== "control") {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden",
        message: "Only control nodes can update revocation list",
      });
      return;
    }
    if (!checkControlPlaneRateLimit()) return;
    if (!requireMldsaBudget()) return;
    const res = verifyRevocationList(msg.revocationList, {
      expectedClusterId: clusterId,
      currentEpoch: revEpoch,
      requireStrictlyNewer: true,
    });
    if (!res.ok) {
      safeJsonSend(ws, {
        type: "error",
        code: "revocation_rejected",
        message: res.error,
      });
      if (res.error !== "Revocation list epoch rollback rejected") {
        markClusterClosedAndClose(ctx, ws, 1008, "Invalid revocation list signature", { now });
      }
      return;
    }
    await persistClusterField(ctx, state, "clusterRevocationList", "revocationList", msg.revocationList);
    kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now);
    broadcastClusterTopology(ctx, clusterId, state, now, null, { includeFullPolicies: true });
    return;
  }

  if (type === "cluster-viewer-knock-update") {
    if (curAtt.nodeRole !== "control") {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden",
        message: "Only control nodes can update viewer knock hash",
      });
      return;
    }
    if (!checkControlPlaneRateLimit()) return;
    const currentKeyEpoch = getViewerKeyEpoch(state);

    if (msg.viewerKeyPolicy !== undefined && msg.viewerKeyPolicy !== null) {
      if (!requireMldsaBudget()) return;
      const vkRes = verifyViewerKeyPolicy(msg.viewerKeyPolicy, {
        expectedClusterId: clusterId,
        currentEpoch: currentKeyEpoch,
        requireStrictlyNewer: true,
      });
      if (!vkRes.ok) {
        safeJsonSend(ws, {
          type: "error",
          code: "viewer_key_rejected",
          message: vkRes.error,
        });
        if (vkRes.error !== "Viewer key policy epoch rollback rejected") {
          markClusterClosedAndClose(ctx, ws, 1008, "Invalid viewer key policy signature", { now });
        }
        return;
      }
      const prevHash = getEffectiveViewerKnockHash(state);
      const prevAccessMode = getViewerAccessMode(state);
      const nextAccessMode = vkRes.accessMode || "secret";
      await persistClusterField(
        ctx,
        state,
        "clusterViewerKeyPolicy",
        "viewerKeyPolicy",
        msg.viewerKeyPolicy
      );
      await persistClusterField(
        ctx,
        state,
        "clusterViewerKnockHash",
        "viewerKnockHash",
        vkRes.payload.viewerKnockHash
      );
      const hashChanged = Boolean(prevHash && prevHash !== vkRes.payload.viewerKnockHash);
      const sameKeyHash = Boolean(prevHash && prevHash === vkRes.payload.viewerKnockHash);
      const tightenedToSecret = prevAccessMode !== "secret" && nextAccessMode === "secret";
      if (sameKeyHash) {
        const senderAtt = readAttachment(ws);
        if (senderAtt && !senderAtt.closed && senderAtt.role === "node") {
          writeAttachment(ws, { ...senderAtt, viewerKeyEpoch: vkRes.payload.keyEpoch });
        }
        if (nextAccessMode !== "secret") {
          for (const nws of getClusterNodeSockets(ctx, ws)) {
            const nAtt = readAttachment(nws);
            if (!nAtt || nAtt.closed || nAtt.role !== "node") continue;
            if (currentKeyEpoch === 0 || (nAtt.viewerKeyEpoch || 0) === currentKeyEpoch) {
              writeAttachment(nws, { ...nAtt, viewerKeyEpoch: vkRes.payload.keyEpoch });
            }
          }
        }
      }
      if (hashChanged) {
        kickAllClusterViewersOnKeyRotation(ctx);
      } else if (tightenedToSecret) {
        kickAllClusterViewersOnKeyRotation(ctx, null, {
          code: "secret_required",
          message: "This preview requires a secret share link (#k=...).",
          closeReason: "Secret link required",
        });
      }
      safeJsonSend(ws, { type: "cluster-viewer-knock-ok", keyEpoch: vkRes.payload.keyEpoch });
      broadcastClusterTopology(ctx, clusterId, state, now, null, { includeFullPolicies: true });
      return;
    }

    if (state.viewerKeyPolicy !== null) {
      safeJsonSend(ws, {
        type: "error",
        code: "viewer_key_rejected",
        message: "Signed viewerKeyPolicy is required",
      });
      return;
    }
    if (typeof msg.viewerKnockHash !== "string" || !SHA512_HEX_RE.test(msg.viewerKnockHash)) {
      safeJsonSend(ws, {
        type: "error",
        code: "invalid_knock_hash",
        message: "Invalid viewer knock hash",
      });
      return;
    }
    const prevHash = getEffectiveViewerKnockHash(state);
    await persistClusterField(ctx, state, "clusterViewerKnockHash", "viewerKnockHash", msg.viewerKnockHash);
    if (prevHash && prevHash !== msg.viewerKnockHash) {
      const kicked = kickAllClusterViewersOnKeyRotation(ctx);
      if (kicked > 0) {
        broadcastClusterTopology(ctx, clusterId, state, now);
      }
    }
    safeJsonSend(ws, { type: "cluster-viewer-knock-ok" });
    return;
  }

  if (type === "cluster-node-cert-update") {
    if (!checkControlPlaneRateLimit()) return;
    if (!requireMldsaBudget()) return;
    const certRes = verifyNodeCertificate(msg.nodeCert, {
      expectedClusterId: clusterId,
      now,
      minEpoch: 0,
      revokedNodeIds: revokedSet,
    });
    if (!certRes.ok) {
      safeJsonSend(ws, {
        type: "error",
        code: "cert_update_rejected",
        message: certRes.error,
      });
      return;
    }
    if (
      certRes.payload.clusterId !== clusterId ||
      certRes.payload.nodeId !== curAtt.nodeId ||
      certRes.payload.role !== curAtt.nodeRole
    ) {
      safeJsonSend(ws, {
        type: "error",
        code: "cert_update_rejected",
        message: "Updated certificate identity does not match authenticated node",
      });
      return;
    }
    if (
      !Number.isSafeInteger(certRes.payload.expiresAt) ||
      certRes.payload.expiresAt <= now
    ) {
      safeJsonSend(ws, {
        type: "error",
        code: "cert_update_rejected",
        message: "Updated certificate must have a valid future expiry",
      });
      return;
    }
    if (
      typeof curAtt.certExpiresAt === "number" &&
      certRes.payload.expiresAt < curAtt.certExpiresAt
    ) {
      safeJsonSend(ws, {
        type: "error",
        code: "cert_update_rejected",
        message: "Updated certificate expiry cannot move backward",
      });
      return;
    }
    const latestAtt = readAttachment(ws) || curAtt;
    if (latestAtt.closed || latestAtt.role !== "node") return;
    writeAttachment(ws, {
      ...latestAtt,
      label: certRes.payload.label,
      variant: certRes.payload.variant,
      certExpiresAt: certRes.payload.expiresAt,
      certRevocationEpoch: certRes.payload.revocationEpoch,
    });
    await scheduleClusterAlarmIfNeeded(ctx, now, state);
    safeJsonSend(ws, {
      type: "cluster-node-cert-updated",
      expiresAt: certRes.payload.expiresAt,
    });
    return;
  }

  if (type === "cluster-node-state") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    if (msg.serveWeb === true && !canServeWebRole(curAtt.nodeRole)) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden",
        message: "Only web and control nodes can serve web traffic",
      });
      return;
    }
    if (curAtt.nodeRole === "control" && msg.ephemeral === false && state.ephemeral === true) {
      await persistClusterField(ctx, state, "clusterEphemeral", "ephemeral", false);
      await clearEphemeralIdleDeadline(ctx, state);
    }
    const latestAtt = readAttachment(ws) || curAtt;
    const nextServeWeb =
      typeof msg.serveWeb === "boolean"
        ? canServeWebRole(curAtt.nodeRole) && msg.serveWeb
        : canServeWebRole(curAtt.nodeRole) && Boolean(latestAtt.serveWeb);
    const nextDraining =
      typeof msg.draining === "boolean" ? msg.draining : Boolean(latestAtt.draining);
    const nextViewerKeyEpoch =
      Number.isSafeInteger(msg.viewerKeyEpoch) && msg.viewerKeyEpoch >= 1
        ? msg.viewerKeyEpoch
        : Number.isSafeInteger(latestAtt.viewerKeyEpoch)
          ? latestAtt.viewerKeyEpoch
          : 0;
    writeAttachment(ws, {
      ...latestAtt,
      draining: nextDraining,
      serveWeb: nextServeWeb,
      viewerKeyEpoch: nextViewerKeyEpoch,
    });
    broadcastClusterTopology(ctx, clusterId, state, now);
    return;
  }

  if (type === "cluster-node-stop") {
    if (!checkControlPlaneRateLimit()) return;
    const stopAtt = readAttachment(ws);
    if (!stopAtt || stopAtt.closed || stopAtt.role !== "node" || !stopAtt.nodeId) return;
    const stoppingNodeId = stopAtt.nodeId;
    writeAttachment(ws, {
      ...stopAtt,
      role: null,
      nodeId: null,
      serveWeb: false,
      closed: true,
    });
    failoverViewersForNode(ctx, clusterId, stoppingNodeId, "host-stopped", state, now, ws);
    broadcastClusterTopology(ctx, clusterId, state, now, ws);
    await maybeScheduleEphemeralIdleCleanup(ctx, state, now, ws);
    safeClose(ws, 1000, "Cluster node stopped");
    return;
  }

  if (type === "cluster-reroute-viewers") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    if (curAtt.nodeRole !== "control") {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden",
        message: "Only control nodes can reroute viewers",
      });
      return;
    }
    const healthyWebNodes = getHealthyClusterWebNodes(ctx, state, now, null, {
      includeViewerCounts: false,
      enforcePerNodeCap: false,
    });
    const remainingWebNodes = healthyWebNodes.length;
    if (remainingWebNodes === 0) {
      return;
    }
    const healthyById = new Map(healthyWebNodes.map((n) => [n.nodeId, n]));

    let reroutedCount = 0;
    for (const vws of getClusterViewerSockets(ctx)) {
      const vAtt = readAttachment(vws);
      if (!vAtt || vAtt.closed || !vAtt.targetNodeId) continue;
      if (!doesViewerNeedReroute(vAtt, state, healthyWebNodes, healthyById)) continue;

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
        type: "cluster-host-failover",
        clusterId,
        failedNodeId: prevTargetId,
        reason: "reroute",
        remainingWebNodes,
      });
      safeClose(vws, 1000, "Cluster viewer reroute");

      const prevNodeWs = findClusterNodeById(ctx, prevTargetId);
      if (prevNodeWs && prevPeerId) {
        safeJsonSend(prevNodeWs, { type: "peer-left", peerId: prevPeerId });
      }
      reroutedCount += 1;
    }

    if (reroutedCount > 0) {
      broadcastClusterTopology(ctx, clusterId, state, now);
    }
    return;
  }

  if (type === "signal") {
    const nodeRateLimit = SIGNAL_RATE_MAX_FRAMES * (MAX_VIEWERS_PER_CLUSTER + MAX_CLUSTER_NODES);
    if (!checkSocketRateLimit(nodeRateLimit)) return;
    const target = typeof msg.target === "string" ? msg.target : typeof msg.to === "string" ? msg.to : "";

    if (target.startsWith("p_")) {
      const targetViewer = findClusterViewerByPeerId(ctx, target, ws);
      if (!targetViewer) {
        safeJsonSend(ws, { type: "error", code: "peer_not_found", message: "Target viewer not found" });
        return;
      }
      const vAtt = readAttachment(targetViewer);
      if (!vAtt || vAtt.targetNodeId !== curAtt.nodeId) {
        safeJsonSend(ws, {
          type: "error",
          code: "forbidden_target",
          message: "Viewer is not assigned to this cluster node",
        });
        return;
      }
      const sanitized = sanitizeSignalPayload("host", msg.payload);
      if (!sanitized) {
        safeJsonSend(ws, {
          type: "error",
          code: "invalid_signal_payload",
          message: "Signal payload must be a valid offer or candidate",
        });
        return;
      }
      let admittedIceServers = null;
      let newlyAdmitted = false;
      if (sanitized.kind === "standard" && sanitized.payload.type === "offer") {
        if (!vAtt.closed && vAtt.admitted !== true) {
          writeAttachment(targetViewer, { ...vAtt, admitted: true });
          newlyAdmitted = true;
          const roomIce = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
          const postVAtt = readAttachment(targetViewer);
          const postNodeAtt = readAttachment(ws);
          const latestRev = getRevocationInfo(state);
          if (
            !postVAtt ||
            postVAtt.closed ||
            postVAtt.role !== "viewer" ||
            postVAtt.targetNodeId !== curAtt.nodeId ||
            !postNodeAtt ||
            postNodeAtt.closed ||
            postNodeAtt.role !== "node" ||
            postNodeAtt.nodeId !== curAtt.nodeId ||
            !isClusterNodeCertCurrentlyValid(postNodeAtt, latestRev.revokedSet, now)
          ) {
            return;
          }
          if (roomIce.length > DEFAULT_ICE_SERVERS.length) {
            admittedIceServers = roomIce;
          }
        }
      }
      safeJsonSend(targetViewer, {
        type: "signal",
        from: curAtt.nodeId,
        payload: sanitized.payload,
        ...(admittedIceServers ? { iceServers: admittedIceServers } : {}),
      });
      if (newlyAdmitted) {
        broadcastClusterTopology(ctx, clusterId, state, now);
      }
      if (sanitized.kind === "approval" && sanitized.payload.type === "approval-denied") {
        markClusterClosedAndClose(ctx, targetViewer, 1000, "Join request declined", { notify: false, now });
        broadcastClusterTopology(ctx, clusterId, state, now);
      }
      return;
    }

    if (NODE_ID_RE.test(target)) {
      if (target === curAtt.nodeId) {
        safeJsonSend(ws, {
          type: "error",
          code: "forbidden_target",
          message: "Node cannot signal itself",
        });
        return;
      }
      const targetNodeWs = findClusterNodeById(ctx, target, ws);
      const targetAtt = targetNodeWs ? readAttachment(targetNodeWs) : null;
      if (!targetNodeWs || !isClusterNodeCertCurrentlyValid(targetAtt, revokedSet, now)) {
        safeJsonSend(ws, {
          type: "error",
          code: "peer_not_found",
          message: "Target cluster node not found",
        });
        return;
      }
      const sanitized = sanitizePeerSignalPayload(msg.payload);
      if (!sanitized) {
        safeJsonSend(ws, {
          type: "error",
          code: "invalid_signal_payload",
          message: "Signal payload must be a valid offer, answer, or candidate",
        });
        return;
      }
      safeJsonSend(targetNodeWs, {
        type: "signal",
        from: curAtt.nodeId,
        payload: sanitized.payload,
      });
      return;
    }

    safeJsonSend(ws, {
      type: "error",
      code: "forbidden_target",
      message: "Invalid cluster signal target",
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
