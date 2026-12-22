// ============================================================================
// Single-use enrollment relay DO state, fetch, message, close, and alarm
// ============================================================================

import {
  CLUSTER_ID_RE, SHA512_HEX_RE, hashEnrollKnockToken, verifyEnrollOpenProof,
} from "./cluster_verify.js";
import {
  ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE, ENROLL_DEFAULT_TTL_MS,
  ENROLL_MAX_TTL_MS, ENROLL_MIN_TTL_MS, PENDING_ALARM_DELAY_MS, SIGNAL_RATE_MAX_FRAMES,
} from "./constants.js";
import {
  closeWithDisconnect, constantTimeEqualHex, evictStalePendingSockets, getAllActiveSockets,
  readAttachment, safeClose, safeJsonSend, sanitizePeerSignalPayload,
  schedulePendingAlarmIfNeeded, writeAttachment,
} from "./do_sockets.js";
import { getHostAllowedOrigins, isAbuseBlocked } from "./origin_route.js";
import { getCachedRoomIceServers } from "./turn_cache.js";
import { consumeMldsaVerifyBudget } from "./cluster_room_state.js";

// Per-DO enrollment state cache
const enrollStateCache = new WeakMap();

export function clearEnrollCache(ctx) {
  enrollStateCache.delete(ctx);
}

export async function loadEnrollState(ctx) {
  const cached = enrollStateCache.get(ctx);
  if (cached && cached.loaded) return cached;
  const state = {
    loaded: true,
    burned: false,
    enrollKnockHash: null,
    expiresAt: null,
    clusterId: null,
  };
  if (typeof ctx?.storage?.get === "function") {
    // Propagate storage errors so callers fail closed without poisoning enrollStateCache.
    const stored = await ctx.storage.get("enrollState");
    if (stored && typeof stored === "object") {
      state.burned = Boolean(stored.burned);
      state.enrollKnockHash =
        typeof stored.enrollKnockHash === "string" && SHA512_HEX_RE.test(stored.enrollKnockHash)
          ? stored.enrollKnockHash
          : null;
      state.expiresAt =
        Number.isSafeInteger(stored.expiresAt) && stored.expiresAt > 0 ? stored.expiresAt : null;
      state.clusterId =
        typeof stored.clusterId === "string" && CLUSTER_ID_RE.test(stored.clusterId)
          ? stored.clusterId
          : null;
    }
  }
  enrollStateCache.set(ctx, state);
  return state;
}

export async function saveEnrollState(ctx, state) {
  const persisted = {
    burned: Boolean(state.burned),
    enrollKnockHash: state.enrollKnockHash || null,
    expiresAt: state.expiresAt || null,
    ...(typeof state.clusterId === "string" && CLUSTER_ID_RE.test(state.clusterId)
      ? { clusterId: state.clusterId }
      : {}),
  };
  if (typeof ctx?.storage?.put === "function") {
    await ctx.storage.put("enrollState", persisted);
  }
  const next = { loaded: true, clusterId: null, ...persisted };
  enrollStateCache.set(ctx, next);
  return next;
}

export function isEnrollExpiredOrBurned(enrollState, now) {
  return Boolean(
    enrollState?.burned === true ||
      (typeof enrollState?.expiresAt === "number" && now > enrollState.expiresAt)
  );
}

export function findEnrollSocketByRole(ctx, role, excludeWs = null) {
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.mode === "enroll" && att.role === role) {
      return ws;
    }
  }
  return null;
}

export function closeAllEnrollSockets(ctx, code, reason, errorFrame = null) {
  let closedCount = 0;
  for (const ws of getAllActiveSockets(ctx)) {
    const att = readAttachment(ws);
    if (!att || att.closed) continue;
    writeAttachment(ws, { ...att, role: null, closed: true });
    if (errorFrame) safeJsonSend(ws, errorFrame);
    safeClose(ws, code, reason);
    closedCount += 1;
  }
  return closedCount;
}

export function handleEnrollDisconnect(ctx, ws, prevAtt) {
  if (enrollStateCache.get(ctx)?.burned) return;
  if (prevAtt.role === "controller" || prevAtt.role === "joiner") {
    const otherRole = prevAtt.role === "controller" ? "joiner" : "controller";
    const otherWs = findEnrollSocketByRole(ctx, otherRole, ws);
    if (otherWs) {
      safeJsonSend(otherWs, {
        type: "enroll-peer-left",
        enrollId: prevAtt.enrollId,
        from: prevAtt.role,
      });
    }
  }
}

export function markEnrollClosedAndClose(ctx, ws, code = 1000, reason = "", { notify = true } = {}) {
  closeWithDisconnect(ws, code, reason, {
    notify,
    onDisconnect: (prevAtt) => handleEnrollDisconnect(ctx, ws, prevAtt),
  });
}

export async function handleEnrollFetch(ctx, route, origin, now, WebSocketPairImpl, createUpgradeResponse) {
  const { enrollId, role } = route;
  let enrollState;
  try {
    enrollState = await loadEnrollState(ctx);
    if (isEnrollExpiredOrBurned(enrollState, now)) {
      if (!enrollState.burned) {
        await saveEnrollState(ctx, { ...enrollState, burned: true });
      }
      const pair = new WebSocketPairImpl();
      const [client, server] = Object.values(pair);
      ctx.acceptWebSocket(server, ["enroll", "rejected"]);
      writeAttachment(server, {
        mode: "enroll",
        role: null,
        pendingRole: role,
        enrollId,
        origin,
        connectedAt: now,
        closed: true,
        signalWindowStart: 0,
        signalCount: 0,
      });
      safeJsonSend(server, {
        type: "error",
        code: "enroll_expired",
        message: "Enrollment link expired or already used",
      });
      safeClose(server, 1008, "Enrollment expired");
      return createUpgradeResponse(client);
    }
  } catch {
    return new Response("Enrollment state unavailable", {
      status: 503,
      headers: { "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  let openSockets = getAllActiveSockets(ctx);
  if (openSockets.length >= 6) {
    evictStalePendingSockets(ctx, now);
    openSockets = getAllActiveSockets(ctx);
    if (openSockets.length >= 6) {
      return new Response("Enrollment connection limit reached", {
        status: 429,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      });
    }
  }

  const pair = new WebSocketPairImpl();
  const [client, server] = Object.values(pair);

  ctx.acceptWebSocket(server, ["enroll", `pending:${role}`]);
  writeAttachment(server, {
    mode: "enroll",
    role: null,
    pendingRole: role,
    enrollId,
    queryClusterId: route.clusterId,
    origin,
    connectedAt: now,
    closed: false,
    signalWindowStart: 0,
    signalCount: 0,
  });

  await schedulePendingAlarmIfNeeded(ctx, now, PENDING_ALARM_DELAY_MS);
  return createUpgradeResponse(client);
}

export async function handleEnrollMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit }) {
  const { type } = msg;
  const enrollId = att.enrollId;
  const enrollState = await loadEnrollState(ctx);
  const curAtt = readAttachment(ws);
  if (!curAtt || curAtt.closed) return;

  const reject = (code, message, closeReason, { closeCode = 1008, notify = true } = {}) => {
    safeJsonSend(ws, { type: "error", code, message });
    markEnrollClosedAndClose(ctx, ws, closeCode, closeReason, { notify });
  };

  if (isEnrollExpiredOrBurned(enrollState, now)) {
    if (!enrollState.burned) {
      await saveEnrollState(ctx, { ...enrollState, burned: true });
    }
    const errFrame = {
      type: "error",
      code: "enroll_expired",
      message: "Enrollment link expired or already used",
    };
    safeJsonSend(ws, errFrame);
    markEnrollClosedAndClose(ctx, ws, 1008, "Enrollment expired", { notify: false });
    closeAllEnrollSockets(ctx, 1008, "Enrollment expired", errFrame);
    return;
  }

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "enroll-open") {
    if (curAtt.role !== null) return reject("already_registered", "Socket already bound", "Already registered");
    if (curAtt.pendingRole !== "controller") {
      return reject("role_mismatch", "Socket role query parameter does not allow enroll-open", "Role mismatch");
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    const socketOrigin = typeof curAtt.origin === "string" ? curAtt.origin.trim().toLowerCase() : "";
    if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
      return reject("forbidden_origin", "Origin is not allowed to open an enrollment session", "Forbidden host origin");
    }
    if (curAtt.opening) {
      return reject("already_registered", "Enrollment open already in progress", "Already opening");
    }
    if (findEnrollSocketByRole(ctx, "controller", ws) || enrollState.enrollKnockHash) {
      return reject("enroll_exists", "Enrollment session already initialized", "Enrollment exists");
    }
    if (typeof msg.enrollKnockHash !== "string" || !SHA512_HEX_RE.test(msg.enrollKnockHash)) {
      return reject("invalid_knock_hash", "Invalid enrollment knock hash", "Invalid knock hash");
    }
    if (typeof msg.clusterId !== "string" || !CLUSTER_ID_RE.test(msg.clusterId)) {
      return reject("invalid_cluster_id", "Missing or invalid cluster ID", "Invalid cluster ID");
    }
    if (!curAtt.queryClusterId || curAtt.queryClusterId !== msg.clusterId) {
      return reject("cluster_mismatch", "Cluster ID does not match enrollment query", "Cluster mismatch");
    }
    if (!consumeMldsaVerifyBudget(ctx, now, 1)) {
      return reject("rate_limited", "Too many verification attempts", "Too many verification attempts");
    }
    const proofRes = verifyEnrollOpenProof(
      { rootPubKeyB64: msg.rootPubKeyB64, enrollOpenSigB64: msg.enrollOpenSigB64 },
      {
        expectedEnrollId: enrollId,
        expectedEnrollKnockHash: msg.enrollKnockHash,
        expectedClusterId: msg.clusterId,
      }
    );
    if (!proofRes.ok) return reject("auth_failed", proofRes.error, "Authentication failed");
    const enrollClusterId = proofRes.derivedClusterId;

    // Lock socket synchronously before awaiting blocklist lookup
    writeAttachment(ws, { ...curAtt, opening: true });

    const clusterBlock = await isAbuseBlocked(env, "cluster", enrollClusterId);
    const postBlockAtt = readAttachment(ws);
    if (!postBlockAtt || postBlockAtt.closed || postBlockAtt.role !== null) return;
    if (clusterBlock.blocked) {
      return reject("suspended", ABUSE_SUSPENDED_MESSAGE, ABUSE_SUSPENDED_MESSAGE, {
        closeCode: ABUSE_SUSPENDED_CLOSE_CODE,
        notify: false,
      });
    }
    const postBlockEnroll = await loadEnrollState(ctx);
    if (
      findEnrollSocketByRole(ctx, "controller", ws) ||
      postBlockEnroll.enrollKnockHash ||
      isEnrollExpiredOrBurned(postBlockEnroll, now)
    ) {
      return reject("enroll_exists", "Enrollment session already initialized", "Enrollment exists");
    }

    const rawTtl =
      msg.ttlMs === undefined || msg.ttlMs === null ? ENROLL_DEFAULT_TTL_MS : Number(msg.ttlMs);
    const clampedTtl = Number.isFinite(rawTtl)
      ? Math.max(ENROLL_MIN_TTL_MS, Math.min(ENROLL_MAX_TTL_MS, Math.floor(rawTtl)))
      : ENROLL_DEFAULT_TTL_MS;
    const expiresAt = now + clampedTtl;

    // Bind controller synchronously before awaiting storage and ICE servers
    writeAttachment(ws, {
      ...postBlockAtt,
      mode: "enroll",
      role: "controller",
      pendingRole: null,
      opening: false,
      registeredAt: now,
    });

    await saveEnrollState(ctx, {
      burned: false,
      enrollKnockHash: msg.enrollKnockHash,
      expiresAt,
      clusterId: enrollClusterId,
    });
    if (typeof ctx?.storage?.setAlarm === "function") {
      try { await ctx.storage.setAlarm(expiresAt); } catch {}
    }

    const iceServers = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
    const postAtt = readAttachment(ws);
    if (!postAtt || postAtt.closed || postAtt.role !== "controller") return;
    const latestEnroll = await loadEnrollState(ctx);
    if (isEnrollExpiredOrBurned(latestEnroll, now)) return;

    safeJsonSend(ws, { type: "enroll-ready", enrollId, expiresAt, iceServers });
    return;
  }

  if (type === "enroll-join") {
    if (curAtt.role !== null) return reject("already_registered", "Socket already bound", "Already registered");
    if (curAtt.pendingRole !== "joiner") {
      return reject("role_mismatch", "Socket role query parameter does not allow enroll-join", "Role mismatch");
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    const socketOrigin = typeof curAtt.origin === "string" ? curAtt.origin.trim().toLowerCase() : "";
    if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
      return reject("forbidden_origin", "Origin is not allowed to join an enrollment session", "Forbidden host origin");
    }
    const controllerWs = findEnrollSocketByRole(ctx, "controller", ws);
    if (!controllerWs || !enrollState.enrollKnockHash) {
      return reject("enroll_not_found", "Enrollment session is not open", "Enrollment not found");
    }
    const knockToken = typeof msg.enrollKnockToken === "string" ? msg.enrollKnockToken : "";
    if (!SHA512_HEX_RE.test(knockToken)) {
      return reject("unauthorized", "Missing or invalid enrollment knock proof", "Invalid enrollment knock proof");
    }
    const computedHash = hashEnrollKnockToken(knockToken);
    if (!constantTimeEqualHex(computedHash, enrollState.enrollKnockHash)) {
      return reject("unauthorized", "Invalid enrollment knock proof", "Invalid enrollment knock proof");
    }
    let joinClusterId = curAtt.queryClusterId || null;
    if (msg.clusterId !== undefined && msg.clusterId !== null) {
      if (typeof msg.clusterId !== "string" || !CLUSTER_ID_RE.test(msg.clusterId)) {
        return reject("invalid_cluster_id", "Invalid cluster ID", "Invalid cluster ID");
      }
      if (!joinClusterId || joinClusterId !== msg.clusterId) {
        return reject("cluster_mismatch", "Cluster ID does not match enrollment query", "Cluster mismatch");
      }
      joinClusterId = msg.clusterId;
    }
    if (!enrollState.clusterId || !joinClusterId || enrollState.clusterId !== joinClusterId) {
      return reject("cluster_mismatch", "Cluster ID does not match enrollment session", "Cluster mismatch");
    }
    const clusterBlock = await isAbuseBlocked(env, "cluster", enrollState.clusterId);
    const postBlockAtt = readAttachment(ws);
    if (!postBlockAtt || postBlockAtt.closed || postBlockAtt.role !== null) return;
    if (clusterBlock.blocked) {
      const suspendedFrame = { type: "error", code: "suspended", message: ABUSE_SUSPENDED_MESSAGE };
      safeJsonSend(ws, suspendedFrame);
      markEnrollClosedAndClose(ctx, ws, ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE, { notify: false });
      closeAllEnrollSockets(ctx, ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE, suspendedFrame);
      return;
    }
    if (findEnrollSocketByRole(ctx, "joiner", ws)) {
      return reject("enroll_full", "Enrollment session already has an active joiner", "Enrollment full");
    }

    writeAttachment(ws, { ...curAtt, mode: "enroll", role: "joiner", pendingRole: null, registeredAt: now });

    const iceServers = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
    const postAtt = readAttachment(ws);
    if (!postAtt || postAtt.closed || postAtt.role !== "joiner") return;
    const liveController = findEnrollSocketByRole(ctx, "controller", ws);
    const latestEnroll = await loadEnrollState(ctx);
    if (!liveController || isEnrollExpiredOrBurned(latestEnroll, now)) {
      markEnrollClosedAndClose(ctx, ws, 1008, "Enrollment closed", { notify: false });
      return;
    }

    safeJsonSend(ws, { type: "enroll-joined", enrollId, iceServers });
    safeJsonSend(liveController, { type: "enroll-peer-joined", enrollId });
    return;
  }

  if (type === "enroll-burn") {
    if (curAtt.role !== "controller") {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Only enrollment controller can burn this session",
      });
      return;
    }
    await saveEnrollState(ctx, { ...enrollState, burned: true });
    closeAllEnrollSockets(ctx, 1000, "Enrollment completed");
    return;
  }

  if (type === "signal") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    if (curAtt.role !== "controller" && curAtt.role !== "joiner") {
      safeJsonSend(ws, { type: "error", code: "not_in_room", message: "Complete enrollment handshake first" });
      return;
    }
    const otherRole = curAtt.role === "controller" ? "joiner" : "controller";
    const explicitTarget =
      typeof msg.target === "string" ? msg.target : typeof msg.to === "string" ? msg.to : null;
    if (explicitTarget !== null && explicitTarget !== "" && explicitTarget !== otherRole) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden_target",
        message: "Enrollment signal target must be the paired peer",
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
    const otherWs = findEnrollSocketByRole(ctx, otherRole, ws);
    if (!otherWs) {
      safeJsonSend(ws, { type: "error", code: "peer_not_found", message: "Enrollment peer is not connected" });
      return;
    }
    safeJsonSend(otherWs, { type: "signal", from: curAtt.role, payload: sanitized.payload });
    return;
  }

  if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
  safeJsonSend(ws, { type: "error", code: "unknown_type", message: "Unsupported enrollment signaling message type" });
}

export function handleEnrollClose(ctx, ws, att) {
  handleEnrollDisconnect(ctx, ws, att);
  safeClose(ws, 1000, "Closed");
}

export async function handleEnrollAlarm(ctx, now) {
  const enrollState = await loadEnrollState(ctx);
  if (
    enrollState &&
    !enrollState.burned &&
    typeof enrollState.expiresAt === "number" &&
    now >= enrollState.expiresAt
  ) {
    await saveEnrollState(ctx, { ...enrollState, burned: true });
    const closedCount = closeAllEnrollSockets(ctx, 1008, "Enrollment expired", {
      type: "error",
      code: "enroll_expired",
      message: "Enrollment link expired or already used",
    });
    return { expired: true, closedCount, nextAlarm: null };
  }
  const nextAlarm =
    enrollState &&
    !enrollState.burned &&
    typeof enrollState.expiresAt === "number" &&
    enrollState.expiresAt > now
      ? enrollState.expiresAt
      : null;
  return { expired: false, closedCount: 0, nextAlarm };
}
