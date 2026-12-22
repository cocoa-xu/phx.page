// ============================================================================
// phx.page P2P WebRTC Signaling Protocol Barrel and DO Entry Composition
// ============================================================================

export {
  CLUSTER_ID_RE, ENROLL_ID_RE, NODE_ID_RE, ROOM_ID_RE, SHA512_HEX_RE,
  parseClusterSubdomainBaseHost,
} from "./cluster_verify.js";

export {
  MAX_SIGNAL_BYTES, DEFAULT_MAX_VIEWERS_PER_ROOM, MAX_VIEWERS_PER_NODE,
  MAX_CLUSTER_NODES, MAX_VIEWERS_PER_CLUSTER, MAX_CLUSTER_PENDING_SOCKETS,
  CLUSTER_AUTH_TIMEOUT_MS, MAX_MLDSA_VERIFIES_PER_WINDOW, MLDSA_RATE_WINDOW_MS,
  CONTROL_PLANE_RATE_MAX_FRAMES, ENROLL_MIN_TTL_MS, ENROLL_MAX_TTL_MS,
  ENROLL_DEFAULT_TTL_MS, MAX_PENDING_SOCKETS, PENDING_SOCKET_TTL_MS,
  PENDING_ALARM_DELAY_MS, EPHEMERAL_IDLE_CLEANUP_MS, SIGNAL_RATE_WINDOW_MS,
  SIGNAL_RATE_MAX_FRAMES, ROOM_JOIN_RATE_WINDOW_MS, ROOM_JOIN_RATE_MAX,
  TURN_CACHE_TTL_MS, SHA256_HEX_RE, ADMIN_REVOKE_MAX_BODY_BYTES,
  ADMIN_REVOKE_SECRET_MIN_LEN, ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE,
  ALLOWED_SIGNAL_PAYLOAD_TYPES, HOST_ONLY_SIGNAL_PAYLOAD_TYPES,
  ALLOWED_APPROVAL_DENIED_REASONS, DEFAULT_ALLOWED_ORIGINS,
  DEFAULT_HOST_ALLOWED_ORIGINS, DEFAULT_ICE_SERVERS, canServeWebRole,
} from "./constants.js";

export {
  isAbuseBlocked, hasClusterSubdomainBaseHostConfig,
  isAllowedClusterViewerSubdomainOrigin, parseCsvSet, getHostAllowedOrigins,
  parseIntEnv, isAllowedSignalOrigin,
} from "./origin_route.js";

export { getIceServers } from "./turn_cache.js";
export { evictStalePendingSockets } from "./do_sockets.js";

import { PENDING_SOCKET_TTL_MS } from "./constants.js";
import {
  handleWorkerNonUpgrade, validateRoomUpgradeRequest, validateWorkerUpgradeRequest,
} from "./origin_route.js";
import {
  createSocketRateLimiter, evictStalePendingSockets, parseIncomingRoomFrame,
  readAttachment, resolveCtxNow, safeClose, safeJsonSend, writeAttachment,
} from "./do_sockets.js";
import { markClusterClosedAndClose, resolveEphemeralIdleMs } from "./cluster_room_state.js";
import {
  handleClusterAlarm, handleClusterClose, handleClusterFetch, handleClusterMessage,
} from "./cluster_room_handlers.js";
import {
  handleEnrollAlarm, handleEnrollClose, handleEnrollFetch, handleEnrollMessage,
  markEnrollClosedAndClose,
} from "./enroll_room.js";
import {
  handleLegacyClose, handleLegacyFetch, handleLegacyMessage, markLegacyClosedAndClose,
} from "./legacy_room.js";
import { handleAdminRevoke, handleInternalRoomRevoke } from "./admin_revoke.js";

function markModeClosedAndClose(ctx, ws, code, reason, now) {
  const mode = readAttachment(ws)?.mode;
  if (mode === "cluster") markClusterClosedAndClose(ctx, ws, code, reason, { now });
  else if (mode === "enroll") markEnrollClosedAndClose(ctx, ws, code, reason);
  else markLegacyClosedAndClose(ctx, ws, code, reason);
}

export async function handleRoomAlarm(ctx, now = Date.now()) {
  const enrollRes = await handleEnrollAlarm(ctx, now);
  if (enrollRes.expired) return enrollRes.closedCount;

  const { evicted, oldestRemaining, nextExpiryAt } = evictStalePendingSockets(ctx, now);
  const clusterRes = await handleClusterAlarm(ctx, now);

  let nextAlarm = null;
  if (oldestRemaining !== null) {
    nextAlarm = Math.max(now + 1_000, nextExpiryAt ?? oldestRemaining + PENDING_SOCKET_TTL_MS + 100);
  }
  if (enrollRes.nextAlarm !== null) {
    nextAlarm = nextAlarm === null ? enrollRes.nextAlarm : Math.min(nextAlarm, enrollRes.nextAlarm);
  }
  if (clusterRes.nextAlarm !== null) {
    nextAlarm = nextAlarm === null ? clusterRes.nextAlarm : Math.min(nextAlarm, clusterRes.nextAlarm);
  }
  if (nextAlarm !== null && typeof ctx?.storage?.setAlarm === "function") {
    try { await ctx.storage.setAlarm(nextAlarm); } catch {}
  }
  return evicted + clusterRes.kickedClusterCount;
}

export async function handleRoomFetch(ctx, env, request, deps = {}) {
  const url = new URL(request.url);
  if (
    request.method === "POST" &&
    url.hostname === "internal.signal" &&
    url.pathname === "/__internal/revoke" &&
    request.headers.get("X-Internal-Revoke") === "1"
  ) {
    return handleInternalRoomRevoke(ctx, request);
  }
  if (request.headers.has("X-Internal-Revoke")) {
    return new Response("Forbidden", {
      status: 403,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  const WebSocketPairImpl = deps.WebSocketPair || globalThis.WebSocketPair;
  const createUpgradeResponse = deps.createUpgradeResponse || ((client) => new Response(null, { status: 101, webSocket: client }));

  const check = validateRoomUpgradeRequest(request, url, env);
  if (!check.ok) return check.response;
  const { route, origin } = check;

  const now = resolveCtxNow(ctx, deps);
  if (deps?.ephemeralIdleCleanupMs !== undefined || env?.EPHEMERAL_IDLE_CLEANUP_MS !== undefined) {
    resolveEphemeralIdleMs(ctx, env, deps);
  }

  if (route.mode === "cluster") {
    return handleClusterFetch(ctx, route, origin, now, WebSocketPairImpl, createUpgradeResponse);
  }
  if (route.mode === "enroll") {
    return handleEnrollFetch(ctx, route, origin, now, WebSocketPairImpl, createUpgradeResponse);
  }
  return handleLegacyFetch(ctx, env, route, origin, now, WebSocketPairImpl, createUpgradeResponse);
}

export async function handleRoomMessage(ctx, env, ws, message, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const now = resolveCtxNow(ctx, deps);
  if (deps?.ephemeralIdleCleanupMs !== undefined || env?.EPHEMERAL_IDLE_CLEANUP_MS !== undefined) {
    resolveEphemeralIdleMs(ctx, env, deps);
  }

  const parsed = parseIncomingRoomFrame(ws, message, (code, reason) =>
    markModeClosedAndClose(ctx, ws, code, reason, now)
  );
  if (!parsed) return;
  const { msg, att } = parsed;

  const checkSocketRateLimit = createSocketRateLimiter(ws, att, now, () =>
    markModeClosedAndClose(ctx, ws, 1008, "Signal rate limit exceeded", now)
  );

  if (att.mode === "cluster") {
    try {
      await handleClusterMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit });
    } catch {
      safeJsonSend(ws, { type: "error", code: "storage_error", message: "Cluster state unavailable" });
      markClusterClosedAndClose(ctx, ws, 1011, "Storage unavailable", { now });
    }
    return;
  }
  if (att.mode === "enroll") {
    try {
      await handleEnrollMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit });
    } catch {
      safeJsonSend(ws, { type: "error", code: "storage_error", message: "Enrollment state unavailable" });
      markEnrollClosedAndClose(ctx, ws, 1011, "Storage unavailable");
    }
    return;
  }
  await handleLegacyMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit });
}

export function handleRoomClose(ctx, ws, deps = {}) {
  const att = readAttachment(ws);
  if (!att || att.closed) {
    safeClose(ws, 1000, "Closed");
    return;
  }
  const now = resolveCtxNow(ctx, deps);
  writeAttachment(ws, { ...att, role: null, peerId: null, nodeId: null, targetNodeId: null, closed: true });
  if (att.mode === "cluster") return handleClusterClose(ctx, ws, att, now);
  if (att.mode === "enroll") {
    handleEnrollClose(ctx, ws, att);
    return;
  }
  handleLegacyClose(ctx, ws, att);
}

export async function handleWorkerFetch(request, env) {
  const url = new URL(request.url);
  const baseHeaders = { "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store" };

  if (request.headers.has("X-Internal-Revoke")) {
    return new Response("Forbidden", { status: 403, headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" } });
  }
  if (url.pathname === "/__admin/revoke") return handleAdminRevoke(request, env, baseHeaders);
  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return handleWorkerNonUpgrade(request, url, baseHeaders);
  }

  const check = await validateWorkerUpgradeRequest(request, url, env, baseHeaders);
  if (!check.ok) return check.response;
  const id = env.SIGNAL_ROOMS.idFromName(check.route.doName);
  return env.SIGNAL_ROOMS.get(id).fetch(request);
}
