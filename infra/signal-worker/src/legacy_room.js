// ============================================================================
// Legacy single-host 1-to-N share room DO fetch, message, close, and auth cache
// ============================================================================

import { ROOM_ID_RE } from "./cluster_verify.js";
import {
  DEFAULT_ICE_SERVERS,
  DEFAULT_MAX_VIEWERS_PER_ROOM,
  MAX_PENDING_SOCKETS,
  PENDING_ALARM_DELAY_MS,
  ROOM_JOIN_RATE_MAX,
  ROOM_JOIN_RATE_WINDOW_MS,
  SHA256_HEX_RE,
  SIGNAL_RATE_MAX_FRAMES,
} from "./constants.js";
import {
  closeWithDisconnect,
  constantTimeEqualHex,
  evictStalePendingSockets,
  generatePeerId,
  getAllActiveSockets,
  getPendingSockets,
  readAttachment,
  safeClose,
  safeJsonSend,
  sanitizeSignalPayload,
  schedulePendingAlarmIfNeeded,
  sha256Hex,
  writeAttachment,
} from "./do_sockets.js";
import { getHostAllowedOrigins, parseIntEnv } from "./origin_route.js";
import { clearRoomTurnCache, getCachedRoomIceServers } from "./turn_cache.js";

// Maps Durable Object ctx to bound hostAuthHash (64-hex, bound on first host-open)
const roomHostAuthCache = new WeakMap();

export function clearLegacyRoomCache(ctx) {
  roomHostAuthCache.delete(ctx);
}

export function findHostSocket(ctx, excludeWs = null) {
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.role === "host") {
      return ws;
    }
  }
  return null;
}

export function getViewerSockets(ctx, excludeWs = null) {
  const viewers = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.role === "viewer" && att.peerId) {
      viewers.push(ws);
    }
  }
  return viewers;
}

export function findViewerByPeerId(ctx, peerId, excludeWs = null) {
  if (typeof peerId !== "string" || !peerId) return null;
  for (const ws of getViewerSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && att.peerId === peerId) {
      return ws;
    }
  }
  return null;
}

export function teardownViewers(ctx, reason, excludeWs = null) {
  for (const viewerWs of getViewerSockets(ctx, excludeWs)) {
    const vAtt = readAttachment(viewerWs);
    if (vAtt) {
      writeAttachment(viewerWs, { ...vAtt, role: null, peerId: null, closed: true });
    }
    safeJsonSend(viewerWs, { type: "host-offline" });
    safeClose(viewerWs, 1000, reason);
  }
}

export function notifyPeerDisconnected(ctx, ws, role, peerId, hostTeardownReason = "Host offline") {
  if (role === "host") {
    clearRoomTurnCache(ctx, { deleteStorage: true });
    teardownViewers(ctx, hostTeardownReason, ws);
  } else if (role === "viewer" && peerId) {
    const hostWs = findHostSocket(ctx, ws);
    if (hostWs) {
      safeJsonSend(hostWs, { type: "peer-left", peerId });
    }
  }
}

export function markLegacyClosedAndClose(ctx, ws, code = 1000, reason = "", { notify = true } = {}) {
  closeWithDisconnect(ws, code, reason, {
    notify,
    onDisconnect: (prevAtt) =>
      notifyPeerDisconnected(ctx, ws, prevAtt.role, prevAtt.peerId, reason || "Host disconnected"),
  });
}

export async function handleLegacyFetch(
  ctx,
  env,
  route,
  origin,
  now,
  WebSocketPairImpl,
  createUpgradeResponse
) {
  const { roomId, roleHint } = route;
  const maxViewers = parseIntEnv(env?.MAX_VIEWERS_PER_ROOM, DEFAULT_MAX_VIEWERS_PER_ROOM, 1, 32);

  // Cap unregistered (role === null) sockets separately at max 4, evicting stale (>5s) pending
  // sockets first. Reserve emergency headroom for an authenticated host-origin ?role=host when
  // no host is bound yet so viewer pending churn cannot lock out the host.
  let pending = getPendingSockets(ctx);
  if (pending.length >= MAX_PENDING_SOCKETS) {
    evictStalePendingSockets(ctx, now);
    pending = getPendingSockets(ctx);
    const hostPendingCount = pending.filter((s) => readAttachment(s)?.roleHint === "host").length;
    const reserveForHost = roleHint === "host" && !findHostSocket(ctx) && hostPendingCount < 2;
    if (pending.length >= MAX_PENDING_SOCKETS && !reserveForHost) {
      return new Response("Too many pending connections", {
        status: 429,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      });
    }
  }

  // Count only non-closed sockets against overall room connection cap.
  let openSockets = getAllActiveSockets(ctx);
  if (openSockets.length >= maxViewers + 8) {
    evictStalePendingSockets(ctx, now);
    openSockets = getAllActiveSockets(ctx);
    if (openSockets.length >= maxViewers + 8) {
      return new Response("Room connection limit reached", {
        status: 429,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      });
    }
  }

  const pair = new WebSocketPairImpl();
  const [client, server] = Object.values(pair);

  const tags = roleHint ? ["signal", `hint:${roleHint}`] : ["signal"];
  ctx.acceptWebSocket(server, tags);
  writeAttachment(server, {
    roomId,
    role: null,
    roleHint,
    origin,
    peerId: null,
    closed: false,
    connectedAt: now,
    signalWindowStart: 0,
    signalCount: 0,
  });

  await schedulePendingAlarmIfNeeded(ctx, now, PENDING_ALARM_DELAY_MS);
  return createUpgradeResponse(client);
}

export async function handleLegacyMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit }) {
  const { type } = msg;

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "host-open") {
    if (att.role !== null) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
      markLegacyClosedAndClose(ctx, ws, 1008, "Already registered");
      return;
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    const socketOrigin = typeof att.origin === "string" ? att.origin.trim().toLowerCase() : "";
    if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden_origin",
        message: "Origin is not allowed to host a share room",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Forbidden host origin");
      return;
    }
    if (att.roleHint && att.roleHint !== "host") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow host-open",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Role mismatch");
      return;
    }
    const roomId = msg.roomId;
    if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId)) {
      safeJsonSend(ws, { type: "error", code: "invalid_room_id", message: "Invalid roomId format" });
      markLegacyClosedAndClose(ctx, ws, 1008, "Invalid roomId");
      return;
    }
    if (roomId !== att.roomId) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_mismatch",
        message: "roomId does not match connected room",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room mismatch");
      return;
    }
    let knockHash = null;
    if (msg.knockHash !== undefined && msg.knockHash !== null) {
      if (typeof msg.knockHash !== "string" || !SHA256_HEX_RE.test(msg.knockHash)) {
        safeJsonSend(ws, {
          type: "error",
          code: "invalid_knock_hash",
          message: "Invalid room knock hash",
        });
        markLegacyClosedAndClose(ctx, ws, 1008, "Invalid knock hash");
        return;
      }
      knockHash = msg.knockHash.toLowerCase();
    }
    let providedHostTokenHash = null;
    if (msg.hostToken !== undefined && msg.hostToken !== null) {
      if (typeof msg.hostToken !== "string" || !SHA256_HEX_RE.test(msg.hostToken)) {
        safeJsonSend(ws, {
          type: "error",
          code: "invalid_host_token",
          message: "Invalid host token",
        });
        markLegacyClosedAndClose(ctx, ws, 1008, "Invalid host token");
        return;
      }
      providedHostTokenHash = await sha256Hex(msg.hostToken.toLowerCase());
      const postTokAtt = readAttachment(ws);
      if (!postTokAtt || postTokAtt.closed || postTokAtt.role !== null) return;
    }
    // Bind host reconnect ownership so another client cannot squat an existing roomId during reconnect
    let boundHostAuthHash = roomHostAuthCache.get(ctx) || null;
    if (!boundHostAuthHash && typeof ctx?.storage?.get === "function") {
      try {
        const stored = await ctx.storage.get("hostAuthHash");
        if (typeof stored === "string" && SHA256_HEX_RE.test(stored)) {
          boundHostAuthHash = stored.toLowerCase();
          roomHostAuthCache.set(ctx, boundHostAuthHash);
        }
      } catch {}
    }
    if (boundHostAuthHash) {
      if (!providedHostTokenHash || !constantTimeEqualHex(providedHostTokenHash, boundHostAuthHash)) {
        safeJsonSend(ws, {
          type: "error",
          code: "unauthorized",
          message: "Room ID belongs to another host session",
        });
        markLegacyClosedAndClose(ctx, ws, 1008, "Unauthorized host reconnect");
        return;
      }
    } else if (providedHostTokenHash) {
      roomHostAuthCache.set(ctx, providedHostTokenHash);
      if (typeof ctx?.storage?.put === "function") {
        try {
          await ctx.storage.put("hostAuthHash", providedHostTokenHash);
        } catch {}
      }
    }
    if (findHostSocket(ctx, ws)) {
      safeJsonSend(ws, { type: "error", code: "room_exists", message: "Room ID already in use" });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room exists");
      return;
    }

    // Claim host synchronously before awaiting external TURN credentials to avoid races.
    writeAttachment(ws, {
      ...(readAttachment(ws) || att),
      role: "host",
      peerId: "host",
      knockHash,
      joinWindowStart: 0,
      joinCount: 0,
      registeredAt: now,
    });

    const iceServers = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
    const latest = readAttachment(ws);
    if (!latest || latest.closed || latest.role !== "host") return;

    safeJsonSend(ws, { type: "room-ready", roomId: att.roomId, iceServers });
    return;
  }

  if (type === "host-close") {
    if (att.role !== "host" || !att.roomId) {
      safeJsonSend(ws, { type: "error", code: "unauthorized", message: "Not a room host" });
      return;
    }
    clearRoomTurnCache(ctx, { deleteStorage: true });
    writeAttachment(ws, { ...att, role: null, peerId: null, closed: true });
    teardownViewers(ctx, "Host closed share", ws);
    safeClose(ws, 1000, "Room closed");
    return;
  }

  if (type === "viewer-join") {
    if (att.role !== null) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
      markLegacyClosedAndClose(ctx, ws, 1008, "Already registered");
      return;
    }
    if (att.roleHint && att.roleHint !== "viewer") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow viewer-join",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Role mismatch");
      return;
    }
    const roomId = msg.roomId;
    if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId) || roomId !== att.roomId) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room not found");
      return;
    }

    const hostWs = findHostSocket(ctx, ws);
    if (!hostWs) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room not found");
      return;
    }

    // 1. Verify zero-knowledge room knock proof first so invalid knocks carrying only public
    // roomId can never exhaust the room shared join quota, viewer slots, or TURN creds.
    const initialHostAtt = readAttachment(hostWs);
    if (initialHostAtt?.knockHash) {
      const rawToken = typeof msg.knockToken === "string" ? msg.knockToken.trim().toLowerCase() : "";
      if (!SHA256_HEX_RE.test(rawToken)) {
        safeJsonSend(ws, {
          type: "error",
          code: "unauthorized",
          message: "Missing or invalid share link proof",
        });
        markLegacyClosedAndClose(ctx, ws, 1008, "Invalid knock proof");
        return;
      }
      const computedHash = await sha256Hex(rawToken);
      if (!constantTimeEqualHex(computedHash, initialHostAtt.knockHash)) {
        safeJsonSend(ws, {
          type: "error",
          code: "unauthorized",
          message: "Invalid share link proof",
        });
        markLegacyClosedAndClose(ctx, ws, 1008, "Invalid knock proof");
        return;
      }
      // Re-verify socket and exact host identity after async hash
      const postHashAtt = readAttachment(ws);
      if (!postHashAtt || postHashAtt.closed || postHashAtt.role !== null) return;
      if (findHostSocket(ctx, ws) !== hostWs) {
        safeJsonSend(ws, {
          type: "error",
          code: "room_not_found",
          message: "Share link expired or host offline",
        });
        markLegacyClosedAndClose(ctx, ws, 1008, "Room not found");
        return;
      }
    }

    // 2. Per-room sliding-window join rate limit charged only to verified knocks
    const hostAtt = readAttachment(hostWs);
    if (!hostAtt || hostAtt.closed || hostAtt.role !== "host") {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room not found");
      return;
    }
    const prevWin =
      typeof hostAtt.joinWindowStart === "number" && hostAtt.joinWindowStart > 0
        ? hostAtt.joinWindowStart
        : 0;
    let nextWin = prevWin;
    let nextJoinCount = typeof hostAtt.joinCount === "number" ? hostAtt.joinCount : 0;
    if (!nextWin || now - nextWin >= ROOM_JOIN_RATE_WINDOW_MS) {
      nextWin = now;
      nextJoinCount = 1;
    } else {
      nextJoinCount += 1;
    }
    writeAttachment(hostWs, {
      ...hostAtt,
      joinWindowStart: nextWin,
      joinCount: nextJoinCount,
    });
    if (nextJoinCount > ROOM_JOIN_RATE_MAX) {
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Too many join attempts for this room",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Join rate limit exceeded");
      return;
    }

    const maxViewers = parseIntEnv(env?.MAX_VIEWERS_PER_ROOM, DEFAULT_MAX_VIEWERS_PER_ROOM, 1, 32);
    const activeViewers = getViewerSockets(ctx, ws);
    if (activeViewers.length >= maxViewers) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_full",
        message: "Share room has reached its maximum viewer limit",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room full");
      return;
    }

    const usedPeerIds = new Set(
      activeViewers.map((s) => readAttachment(s)?.peerId).filter(Boolean)
    );
    let peerId = generatePeerId();
    while (usedPeerIds.has(peerId)) {
      peerId = generatePeerId();
    }

    // Claim viewer slot synchronously and omit TURN credentials from pre-approval joined frame
    // delivering TURN credentials only when the host admits the viewer with an offer.
    writeAttachment(ws, {
      ...(readAttachment(ws) || att),
      role: "viewer",
      peerId,
      admitted: false,
      registeredAt: now,
    });

    safeJsonSend(ws, { type: "joined", peerId, roomId: att.roomId, iceServers: DEFAULT_ICE_SERVERS });
    safeJsonSend(hostWs, { type: "peer-joined", peerId, iceServers: DEFAULT_ICE_SERVERS });
    return;
  }

  if (type === "signal") {
    // Scale host signal budget by maxViewers so concurrent multi-viewer ICE bursts never trip 1008
    // while viewers and unregistered sockets stay strictly capped at SIGNAL_RATE_MAX_FRAMES / 10 s.
    const maxViewers = parseIntEnv(env?.MAX_VIEWERS_PER_ROOM, DEFAULT_MAX_VIEWERS_PER_ROOM, 1, 32);
    const rateLimit =
      att.role === "host" ? SIGNAL_RATE_MAX_FRAMES * maxViewers : SIGNAL_RATE_MAX_FRAMES;
    if (!checkSocketRateLimit(rateLimit)) return;

    if (!att.role || !att.roomId) {
      safeJsonSend(ws, { type: "error", code: "not_in_room", message: "Join or host a room first" });
      return;
    }

    const hostWs = findHostSocket(ctx);
    if (!hostWs) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markLegacyClosedAndClose(ctx, ws, 1008, "Room gone");
      return;
    }

    const sanitized = sanitizeSignalPayload(att.role, msg.payload);
    if (!sanitized) {
      safeJsonSend(ws, {
        type: "error",
        code: "invalid_signal_payload",
        message: "Signal payload must be a valid offer, answer, or candidate",
      });
      return;
    }

    if (att.role === "host") {
      const to = msg.to;
      const targetViewer = findViewerByPeerId(ctx, to, ws);
      if (!targetViewer) {
        safeJsonSend(ws, { type: "error", code: "peer_not_found", message: "Target viewer not found" });
        return;
      }
      let admittedIceServers = null;
      if (sanitized.kind === "standard" && sanitized.payload.type === "offer") {
        const vAtt = readAttachment(targetViewer);
        if (vAtt && !vAtt.closed && !vAtt.admitted) {
          writeAttachment(targetViewer, { ...vAtt, admitted: true });
          const roomIce = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
          const postAtt = readAttachment(targetViewer);
          if (!postAtt || postAtt.closed || postAtt.role !== "viewer") return;
          if (roomIce.length > DEFAULT_ICE_SERVERS.length) {
            admittedIceServers = roomIce;
          }
        }
      }
      safeJsonSend(targetViewer, {
        type: "signal",
        from: "host",
        payload: sanitized.payload,
        ...(admittedIceServers ? { iceServers: admittedIceServers } : {}),
      });
      if (sanitized.kind === "approval" && sanitized.payload.type === "approval-denied") {
        markLegacyClosedAndClose(ctx, targetViewer, 1000, "Join request declined", { notify: false });
      }
      return;
    }

    if (att.role === "viewer") {
      // Strict star topology where viewers can only signal the host and never another viewer.
      if (msg.to !== "host") {
        safeJsonSend(ws, {
          type: "error",
          code: "forbidden_target",
          message: "Viewers can only signal the host",
        });
        return;
      }
      // Gate viewer signaling until host has admitted the peer with an offer
      const curViewerAtt = readAttachment(ws) || att;
      if (curViewerAtt.admitted !== true) {
        safeJsonSend(ws, {
          type: "error",
          code: "awaiting_approval",
          message: "Waiting for host approval",
        });
        return;
      }
      safeJsonSend(hostWs, {
        type: "signal",
        from: att.peerId,
        payload: sanitized.payload,
      });
      return;
    }
    return;
  }

  if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
  safeJsonSend(ws, {
    type: "error",
    code: "unknown_type",
    message: "Unsupported signaling message type",
  });
}

export function handleLegacyClose(ctx, ws, att) {
  notifyPeerDisconnected(ctx, ws, att.role, att.peerId, "Host offline");
  safeClose(ws, 1000, "Closed");
}
