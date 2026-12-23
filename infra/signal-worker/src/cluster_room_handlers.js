// ============================================================================
// Cluster room DO fetch, pending node authentication, message, close, and alarm
// ============================================================================

import {
  SHA512_HEX_RE, verifyChallenge, verifyNodeCertificate,
  verifyRevocationList, verifyRoutingPolicy, verifyViewerKeyPolicy,
} from "./cluster_verify.js";
import {
  CLUSTER_AUTH_TIMEOUT_MS, CONTROL_PLANE_RATE_MAX_FRAMES, MAX_CLUSTER_NODES,
  MAX_CLUSTER_PENDING_SOCKETS, MAX_VIEWERS_PER_CLUSTER, SIGNAL_RATE_MAX_FRAMES,
  SIGNAL_RATE_WINDOW_MS, canServeWebRole,
} from "./constants.js";
import {
  evictStalePendingSockets, generateRandomHex, getAllActiveSockets, getPendingSockets,
  readAttachment, safeClose, safeJsonSend, writeAttachment,
} from "./do_sockets.js";
import { getHostAllowedOrigins } from "./origin_route.js";
import { getCachedRoomIceServers } from "./turn_cache.js";
import {
  broadcastClusterTopology, buildClusterNodesList, clearEphemeralIdleDeadline,
  consumeMldsaVerifyBudget, createEmptyClusterState, failoverViewersForNode,
  findClusterNodeById, getCachedClusterState, getClusterNodeSockets,
  getClusterViewerSockets, getEarliestClusterCertExpiry, getEffectiveViewerKnockHash,
  getPolicyEpoch, getRevocationInfo, getViewerAccessMode, getViewerKeyEpoch, handleClusterDisconnectSync,
  isClusterNodeCertCurrentlyValid, kickAllClusterViewersOnKeyRotation,
  kickRevokedOrExpiredClusterNodes, loadClusterState, markClusterClosedAndClose,
  persistClusterField, resolveEphemeralIdleMs, scheduleClusterAlarmIfNeeded,
  setCachedClusterState, wipeEphemeralClusterState,
} from "./cluster_room_state.js";
import { handleAuthenticatedClusterNodeMessage } from "./cluster_room_node.js";
import {
  handleDbLeaseAlarm,
  isHaProtoSufficientForCluster,
  sanitizePublicLease,
} from "./cluster_room_db.js";
import {
  handleAuthenticatedClusterViewerMessage,
  handlePendingClusterViewerJoin,
} from "./cluster_room_viewer.js";

async function handlePendingClusterNodeAuth(
  ctx,
  env,
  ws,
  att,
  msg,
  { fetchImpl, now, requireMldsaBudget }
) {
  const clusterId = att.clusterId;
  const rejectAuth = (code, message, closeReason = "Authentication failed") => {
    safeJsonSend(ws, { type: "error", code, message });
    markClusterClosedAndClose(ctx, ws, 1008, closeReason, { now });
  };

  if (att.pendingRole !== "node") {
    return rejectAuth("role_mismatch", "Socket role query parameter does not allow node authentication", "Role mismatch");
  }
  // Synchronously lock out concurrent pipelined cluster-node-auth frames and burn challengeNonce before any await.
  if (att.authenticating || typeof att.challengeNonce !== "string" || !att.challengeNonce) {
    return rejectAuth("auth_failed", "Authentication already in progress or challenge already consumed", "Duplicate authentication attempt");
  }
  const challengeNonce = att.challengeNonce;
  writeAttachment(ws, { ...att, authenticating: true, challengeNonce: null });

  const hostAllowedOrigins = getHostAllowedOrigins(env);
  const socketOrigin = typeof att.origin === "string" ? att.origin.trim().toLowerCase() : "";
  if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
    return rejectAuth("forbidden_origin", "Origin is not allowed to connect as a cluster node", "Forbidden host origin");
  }
  if (typeof att.connectedAt === "number" && now - att.connectedAt > CLUSTER_AUTH_TIMEOUT_MS) {
    return rejectAuth("auth_failed", "Node authentication challenge timed out", "Authentication timeout");
  }

  const state = await loadClusterState(ctx);
  const postLoadAtt = readAttachment(ws);
  if (!postLoadAtt || postLoadAtt.closed || postLoadAtt.role !== null) return;

  let { revEpoch, revokedSet } = getRevocationInfo(state);
  let policyEpoch = getPolicyEpoch(state);
  let viewerKeyEpoch = getViewerKeyEpoch(state);
  let policyOrRevUpdated = false;

  if (!requireMldsaBudget()) return;
  // Cumulative revocation check enforces revokedNodeIds and expiry while minEpoch 0 keeps unrevoked peers alive.
  const certRes = verifyNodeCertificate(msg.cert, {
    expectedClusterId: clusterId,
    now,
    minEpoch: 0,
    revokedNodeIds: revokedSet,
  });
  if (!certRes.ok) return rejectAuth("auth_failed", certRes.error);

  if (!requireMldsaBudget()) return;
  const chalRes = verifyChallenge(msg.challengeSigB64, certRes.nodePubKey, {
    purpose: "signal-node-auth",
    clusterId,
    nodeId: certRes.payload.nodeId,
    nonce: challengeNonce,
    ts: msg.ts,
    now,
  });
  if (!chalRes.ok) return rejectAuth("auth_failed", chalRes.error);

  // Clear any pending idle cleanup deadline once a valid node authenticates
  await clearEphemeralIdleDeadline(ctx, state);
  if (msg.ephemeral === true) {
    if (
      state.ephemeral === null &&
      state.routingPolicy === null &&
      state.revocationList === null &&
      state.viewerKeyPolicy === null &&
      state.viewerKnockHash === null
    ) {
      await persistClusterField(ctx, state, "clusterEphemeral", "ephemeral", true);
    }
  } else if (state.ephemeral === true) {
    // Promoted permanent node clears clusterEphemeral immediately so idle GC never wipes it
    await persistClusterField(ctx, state, "clusterEphemeral", "ephemeral", false);
  } else if (state.ephemeral === null) {
    state.ephemeral = false;
    setCachedClusterState(ctx, state);
  }

  // Optional revocation list update
  let kickedDuringAuth = [];
  if (msg.revocationList !== undefined && msg.revocationList !== null) {
    if (!requireMldsaBudget()) return;
    const revRes = verifyRevocationList(msg.revocationList, {
      expectedClusterId: clusterId,
      currentEpoch: revEpoch,
    });
    if (!revRes.ok) {
      if (revRes.error !== "Revocation list epoch rollback rejected") {
        return rejectAuth("auth_failed", revRes.error);
      }
    } else if (state.revocationList === null || revRes.payload.epoch > revEpoch) {
      await persistClusterField(ctx, state, "clusterRevocationList", "revocationList", msg.revocationList);
      ({ revEpoch, revokedSet } = getRevocationInfo(state));
      policyOrRevUpdated = true;
      kickedDuringAuth = kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now, ws);

      // Re-check authenticating node certificate against the newly persisted revocation list
      if (revokedSet.has(certRes.payload.nodeId)) {
        if (kickedDuringAuth.length > 0) {
          broadcastClusterTopology(ctx, clusterId, state, now, ws, { includeFullPolicies: true });
        }
        return rejectAuth("auth_failed", "Node certificate revoked by updated revocation list", "Certificate revoked");
      }
    }
  }

  // Optional routing policy update
  if (msg.routingPolicy !== undefined && msg.routingPolicy !== null) {
    if (!requireMldsaBudget()) return;
    const polRes = verifyRoutingPolicy(msg.routingPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: policyEpoch,
    });
    if (!polRes.ok) {
      if (polRes.error !== "Routing policy epoch rollback rejected") {
        return rejectAuth("auth_failed", polRes.error);
      }
    } else if (state.routingPolicy === null || polRes.payload.policyEpoch > policyEpoch) {
      await persistClusterField(ctx, state, "clusterRoutingPolicy", "routingPolicy", msg.routingPolicy);
      policyEpoch = getPolicyEpoch(state);
      policyOrRevUpdated = true;
    }
  }

  // Optional signed viewerKeyPolicy update (preferred, monotonic keyEpoch)
  if (msg.viewerKeyPolicy !== undefined && msg.viewerKeyPolicy !== null) {
    if (!requireMldsaBudget()) return;
    const vkRes = verifyViewerKeyPolicy(msg.viewerKeyPolicy, {
      expectedClusterId: clusterId,
      currentEpoch: viewerKeyEpoch,
    });
    if (!vkRes.ok) {
      if (vkRes.error !== "Viewer key policy epoch rollback rejected") {
        return rejectAuth("auth_failed", vkRes.error);
      }
    } else if (vkRes.payload.keyEpoch > viewerKeyEpoch) {
      const prevHash = getEffectiveViewerKnockHash(state);
      const prevAccessMode = getViewerAccessMode(state);
      const nextAccessMode = vkRes.accessMode || "secret";
      await persistClusterField(ctx, state, "clusterViewerKeyPolicy", "viewerKeyPolicy", msg.viewerKeyPolicy);
      await persistClusterField(ctx, state, "clusterViewerKnockHash", "viewerKnockHash", vkRes.payload.viewerKnockHash);
      viewerKeyEpoch = getViewerKeyEpoch(state);
      policyOrRevUpdated = true;
      const hashChanged = Boolean(prevHash && prevHash !== vkRes.payload.viewerKnockHash);
      const tightenedToSecret = prevAccessMode !== "secret" && nextAccessMode === "secret";
      if (hashChanged) {
        kickAllClusterViewersOnKeyRotation(ctx);
      } else if (tightenedToSecret) {
        kickAllClusterViewersOnKeyRotation(ctx, null, {
          code: "secret_required",
          message: "This preview requires a secret share link (#k=...).",
          closeReason: "Secret link required",
        });
      }
    }
  } else if (msg.viewerKnockHash !== undefined && msg.viewerKnockHash !== null) {
    // Legacy unsigned viewerKnockHash fallback allowed only for control role without signed viewerKeyPolicy.
    if (certRes.payload.role !== "control") {
      return rejectAuth("auth_failed", "Only control nodes can configure viewer knock hash", "Forbidden viewer knock update");
    }
    if (typeof msg.viewerKnockHash !== "string" || !SHA512_HEX_RE.test(msg.viewerKnockHash)) {
      return rejectAuth("auth_failed", "Invalid viewer knock hash", "Invalid viewer knock hash");
    }
    if (state.viewerKeyPolicy === null) {
      const prevHash = getEffectiveViewerKnockHash(state);
      await persistClusterField(ctx, state, "clusterViewerKnockHash", "viewerKnockHash", msg.viewerKnockHash);
      if (prevHash && prevHash !== msg.viewerKnockHash) {
        kickAllClusterViewersOnKeyRotation(ctx);
      }
    }
  }

  // Reap expired or revoked nodes before checking MAX_CLUSTER_NODES so expired sockets never lock out new nodes.
  kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now, ws);

  // If same nodeId is already connected, signal node_replaced, close old socket cleanly (1000), and failover its viewers.
  const existingSameNode = findClusterNodeById(ctx, certRes.payload.nodeId, ws);
  if (existingSameNode) {
    const oldAtt = readAttachment(existingSameNode);
    if (oldAtt) {
      writeAttachment(existingSameNode, { ...oldAtt, role: null, nodeId: null, closed: true });
    }
    safeJsonSend(existingSameNode, {
      type: "error",
      code: "node_replaced",
      message: "Replaced by newer connection for this node",
    });
    safeClose(existingSameNode, 1000, "Replaced by newer connection for this node");
    failoverViewersForNode(ctx, clusterId, certRes.payload.nodeId, "node-replaced", state, now, existingSameNode);
  }

  const activeNodes = getClusterNodeSockets(ctx, ws);
  if (activeNodes.length >= MAX_CLUSTER_NODES) {
    return rejectAuth("cluster_full", "Cluster has reached its maximum node limit", "Cluster full");
  }

  const wantServeWeb = canServeWebRole(certRes.payload.role) && Boolean(msg.serveWeb);
  const nodeViewerKeyEpoch =
    Number.isSafeInteger(msg.viewerKeyEpoch) && msg.viewerKeyEpoch >= 1
      ? msg.viewerKeyEpoch
      : Number.isSafeInteger(msg.viewerKeyPolicy?.payload?.keyEpoch) &&
          msg.viewerKeyPolicy.payload.keyEpoch >= 1
        ? msg.viewerKeyPolicy.payload.keyEpoch
        : 0;

  const haProtoVersion = Number.isSafeInteger(msg.haProtoVersion) && msg.haProtoVersion >= 0 ? msg.haProtoVersion : 0;
  if (!isHaProtoSufficientForCluster(state, haProtoVersion)) {
    return rejectAuth(
      "upgrade_required",
      "Cluster requires a newer client build for Database HA mode; please reload this tab",
      "Client upgrade required"
    );
  }

  // Bind authenticated node synchronously with serveWeb false before awaiting TURN credentials
  // so early viewers are never routed to a node before cluster-node-ready has been sent.
  writeAttachment(ws, {
    ...(readAttachment(ws) || postLoadAtt),
    mode: "cluster",
    role: "node",
    pendingRole: null,
    authenticating: false,
    challengeNonce: null,
    nodeId: certRes.payload.nodeId,
    label: certRes.payload.label,
    nodeRole: certRes.payload.role,
    variant: certRes.payload.variant,
    serveWeb: false,
    draining: false,
    viewerKeyEpoch: nodeViewerKeyEpoch,
    haProtoVersion,
    certExpiresAt: certRes.payload.expiresAt,
    certRevocationEpoch: certRes.payload.revocationEpoch,
    viewerCount: 0,
    connectedAt: postLoadAtt.connectedAt ?? now,
    registeredAt: now,
    closed: false,
  });

  const iceServers = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
  const latestAtt = readAttachment(ws);
  if (!latestAtt || latestAtt.closed || latestAtt.role !== "node") return;
  const latestRev = getRevocationInfo(state);
  if (!isClusterNodeCertCurrentlyValid(latestAtt, latestRev.revokedSet, now)) {
    return rejectAuth("cert_invalid", "Node certificate expired or revoked", "Node certificate expired or revoked");
  }

  const activateServeWebNow = wantServeWeb && msg.readyForWeb !== false;
  const readyNodes = buildClusterNodesList(ctx, state, now).map((n) =>
    n.nodeId === certRes.payload.nodeId && activateServeWebNow ? { ...n, serveWeb: true } : n
  );
  safeJsonSend(ws, {
    type: "cluster-node-ready",
    clusterId,
    nodeId: certRes.payload.nodeId,
    iceServers,
    routingPolicy: state.routingPolicy || null,
    revocationList: state.revocationList || null,
    revocationEpoch: latestRev.revEpoch,
    viewerKeyPolicy: state.viewerKeyPolicy || null,
    viewerKeyEpoch: getViewerKeyEpoch(state),
    dbCharter: state.dbCharter || null,
    dbLease: sanitizePublicLease(state.dbLease),
    serverNow: now,
    nodes: readyNodes,
  });

  // Activate serveWeb only after cluster-node-ready is sent or wait for cluster-node-state
  if (activateServeWebNow) {
    writeAttachment(ws, { ...(readAttachment(ws) || latestAtt), serveWeb: true });
  }

  await scheduleClusterAlarmIfNeeded(ctx, now, state);
  broadcastClusterTopology(ctx, clusterId, state, now, null, {
    includeFullPolicies: policyOrRevUpdated,
  });
}

export async function handleClusterFetch(ctx, route, origin, now, WebSocketPairImpl, createUpgradeResponse) {
  const { clusterId, role } = route;
  let pending = getPendingSockets(ctx);
  if (pending.length >= MAX_CLUSTER_PENDING_SOCKETS) {
    evictStalePendingSockets(ctx, now);
    pending = getPendingSockets(ctx);
    const nodePending = pending.filter((s) => readAttachment(s)?.pendingRole === "node").length;
    const reserveForNode = role === "node" && nodePending < 4;
    if (pending.length >= MAX_CLUSTER_PENDING_SOCKETS && !reserveForNode) {
      return new Response("Too many pending connections", {
        status: 429,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      });
    }
  }

  let openSockets = getAllActiveSockets(ctx);
  const maxOpenCluster = MAX_CLUSTER_NODES + MAX_VIEWERS_PER_CLUSTER + 16;
  if (openSockets.length >= maxOpenCluster) {
    evictStalePendingSockets(ctx, now);
    openSockets = getAllActiveSockets(ctx);
    if (openSockets.length >= maxOpenCluster) {
      return new Response("Cluster connection limit reached", {
        status: 429,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      });
    }
  }

  const pair = new WebSocketPairImpl();
  const [client, server] = Object.values(pair);

  ctx.acceptWebSocket(server, ["cluster", `pending:${role}`]);
  if (role === "node") {
    const nonce = generateRandomHex(32);
    writeAttachment(server, {
      mode: "cluster",
      role: null,
      pendingRole: "node",
      clusterId,
      origin,
      challengeNonce: nonce,
      connectedAt: now,
      closed: false,
      signalWindowStart: 0,
      signalCount: 0,
    });
    safeJsonSend(server, { type: "cluster-challenge", clusterId, nonce });
  } else {
    writeAttachment(server, {
      mode: "cluster",
      role: null,
      pendingRole: "viewer",
      clusterId,
      origin,
      connectedAt: now,
      closed: false,
      signalWindowStart: 0,
      signalCount: 0,
    });
  }

  await scheduleClusterAlarmIfNeeded(ctx, now);
  return createUpgradeResponse(client);
}

export async function handleClusterMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit }) {
  const { type } = msg;

  function checkControlPlaneRateLimit() {
    const cur = readAttachment(ws) || att;
    const prevStart =
      typeof cur.controlWindowStart === "number" && cur.controlWindowStart > 0
        ? cur.controlWindowStart
        : 0;
    let nextStart = prevStart;
    let nextCount = typeof cur.controlCount === "number" ? cur.controlCount : 0;
    if (!nextStart || now - nextStart >= SIGNAL_RATE_WINDOW_MS) {
      nextStart = now;
      nextCount = 1;
    } else {
      nextCount += 1;
    }
    writeAttachment(ws, { ...cur, controlWindowStart: nextStart, controlCount: nextCount });
    if (nextCount > CONTROL_PLANE_RATE_MAX_FRAMES) {
      safeJsonSend(ws, { type: "error", code: "rate_limited", message: "Control plane rate limit exceeded" });
      markClusterClosedAndClose(ctx, ws, 1008, "Control plane rate limit exceeded", { now });
      return false;
    }
    return true;
  }

  function requireMldsaBudget() {
    if (!consumeMldsaVerifyBudget(ctx, now, 1)) {
      safeJsonSend(ws, { type: "error", code: "rate_limited", message: "Too many verification attempts" });
      markClusterClosedAndClose(ctx, ws, 1008, "Too many verification attempts", { now });
      return false;
    }
    return true;
  }

  if (att.role === "node") {
    await handleAuthenticatedClusterNodeMessage(ctx, env, ws, att, msg, {
      fetchImpl,
      now,
      checkSocketRateLimit,
      checkControlPlaneRateLimit,
      requireMldsaBudget,
    });
    return;
  }

  if (att.role === "viewer") {
    await handleAuthenticatedClusterViewerMessage(ctx, ws, att, msg, { now, checkSocketRateLimit });
    return;
  }

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "cluster-node-auth") {
    await handlePendingClusterNodeAuth(ctx, env, ws, att, msg, { fetchImpl, now, requireMldsaBudget });
    return;
  }

  if (type === "cluster-viewer-join") {
    await handlePendingClusterViewerJoin(ctx, env, ws, att, msg, { now });
    return;
  }

  if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
  safeJsonSend(ws, { type: "error", code: "not_in_room", message: "Authenticate before sending cluster messages" });
}

export function handleClusterClose(ctx, ws, att, now) {
  const cached = getCachedClusterState(ctx);
  if (cached && cached.loaded) {
    const cleanupOp = handleClusterDisconnectSync(ctx, ws, att, cached, now);
    safeClose(ws, 1000, "Closed");
    return cleanupOp || undefined;
  }
  if (typeof ctx?.storage?.get === "function") {
    return loadClusterState(ctx)
      .then(async (state) => {
        const cleanupOp = handleClusterDisconnectSync(ctx, ws, att, state, now);
        if (cleanupOp) await cleanupOp;
        safeClose(ws, 1000, "Closed");
      })
      .catch(() => {
        safeClose(ws, 1011, "Storage unavailable");
      });
  }
  handleClusterDisconnectSync(ctx, ws, att, createEmptyClusterState(), now);
  safeClose(ws, 1000, "Closed");
  return undefined;
}

export async function handleClusterAlarm(ctx, now) {
  let kickedClusterCount = 0;
  let dbLeaseNextAlarm = null;
  const clusterNodes = getClusterNodeSockets(ctx);
  if (clusterNodes.length > 0) {
    const firstAtt = readAttachment(clusterNodes[0]);
    const clusterId = firstAtt?.clusterId || null;
    if (clusterId) {
      const state = await loadClusterState(ctx);
      const kickedIds = kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now);
      kickedClusterCount = kickedIds.length;
      if (kickedClusterCount > 0) {
        broadcastClusterTopology(ctx, clusterId, state, now);
      }
      dbLeaseNextAlarm = await handleDbLeaseAlarm(ctx, clusterId, state, now);
    }
  } else {
    const cachedForLease = getCachedClusterState(ctx);
    if (cachedForLease?.dbLease) {
      dbLeaseNextAlarm = await handleDbLeaseAlarm(ctx, cachedForLease.dbCharter?.payload?.clusterId || "", cachedForLease, now);
    }
  }

  // Wipe idle ephemeral cluster DO storage when zero active sockets remain past idle deadline
  let ephemeralNextAlarm = null;
  const maybeEphemeralCached = getCachedClusterState(ctx);
  let hasPersistedEphemeral = maybeEphemeralCached?.ephemeral === true;
  if (!hasPersistedEphemeral && !maybeEphemeralCached && typeof ctx?.storage?.get === "function") {
    try {
      hasPersistedEphemeral = (await ctx.storage.get("clusterEphemeral")) === true;
    } catch {}
  }
  if (hasPersistedEphemeral) {
    const ephemState = await loadClusterState(ctx);
    if (ephemState.ephemeral === true) {
      const liveNodesCount = getClusterNodeSockets(ctx).length;
      const liveViewersCount = getClusterViewerSockets(ctx).length;
      const pendingCount = getPendingSockets(ctx).length;
      if (liveNodesCount === 0 && liveViewersCount === 0) {
        if (pendingCount === 0 && ephemState.ephemeralIdleAt && now >= ephemState.ephemeralIdleAt) {
          await wipeEphemeralClusterState(ctx);
        } else if (!ephemState.ephemeralIdleAt) {
          const idleAt = now + resolveEphemeralIdleMs(ctx);
          ephemState.ephemeralIdleAt = idleAt;
          setCachedClusterState(ctx, ephemState);
          if (typeof ctx?.storage?.put === "function") {
            try { await ctx.storage.put("clusterEphemeralIdleAt", idleAt); } catch {}
          }
          ephemeralNextAlarm = idleAt;
        } else if (ephemState.ephemeralIdleAt > now) {
          ephemeralNextAlarm = ephemState.ephemeralIdleAt;
        } else {
          ephemeralNextAlarm = now + 1_000;
        }
      }
    }
  }

  let nextAlarm = null;
  const earliestCert = getEarliestClusterCertExpiry(ctx);
  if (earliestCert !== null) {
    nextAlarm = Math.max(now + 1_000, earliestCert + 1);
  }
  if (ephemeralNextAlarm !== null) {
    const idleAlarm = Math.max(now + 1_000, ephemeralNextAlarm);
    nextAlarm = nextAlarm === null ? idleAlarm : Math.min(nextAlarm, idleAlarm);
  }
  if (dbLeaseNextAlarm !== null) {
    nextAlarm = nextAlarm === null ? dbLeaseNextAlarm : Math.min(nextAlarm, dbLeaseNextAlarm);
  }

  return { kickedClusterCount, nextAlarm };
}
