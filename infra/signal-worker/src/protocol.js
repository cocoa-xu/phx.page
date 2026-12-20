// ============================================================================
// phx.page P2P WebRTC Signaling Protocol Core (Hibernatable Durable Object)
//
// Compatible with both local dev_server.mjs and Cloudflare Durable Objects:
//   - Route: GET /__signal?room=<roomId>[&role=host|viewer]
//   - Strict Origin allowlist (403 on missing/disallowed Origin)
//   - Protocol frames:
//       Client -> Server: host-open, host-close, viewer-join, signal, ping
//       Server -> Client: room-ready, joined, peer-joined, peer-left,
//                         host-offline, signal, error, pong
//   - Strict star topology: viewers can ONLY signal "host" (forbidden_target)
//   - Caps: 64 KiB max frame size (close 1009), MAX_VIEWERS_PER_ROOM = 10
//   - Optional Cloudflare Calls TURN: TURN_TOKEN_ID + TURN_API_TOKEN secrets
// ============================================================================

export const MAX_SIGNAL_BYTES = 64 * 1024;
export const DEFAULT_MAX_VIEWERS_PER_ROOM = 10;
export const MAX_PENDING_SOCKETS = 4;
export const PENDING_SOCKET_TTL_MS = 5_000;
export const PENDING_ALARM_DELAY_MS = 10_000;
export const SIGNAL_RATE_WINDOW_MS = 10_000;
export const SIGNAL_RATE_MAX_FRAMES = 60;
export const ROOM_JOIN_RATE_WINDOW_MS = 60_000;
export const ROOM_JOIN_RATE_MAX = 25;
export const TURN_CACHE_TTL_MS = 15 * 60 * 1000;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
export const ALLOWED_SIGNAL_PAYLOAD_TYPES = new Set(["offer", "answer", "candidate"]);
export const HOST_ONLY_SIGNAL_PAYLOAD_TYPES = new Set(["approval-pending", "approval-denied"]);

const roomTurnCache = new WeakMap(); // ctx -> { iceServers, expiresAt, inFlight }
const roomHostAuthCache = new WeakMap(); // ctx -> hostAuthHash (64-hex, bound on first host-open)

export const DEFAULT_ALLOWED_ORIGINS = [
  "https://staging.phx.page",
  "https://live-staging.phx.page",
];

export const DEFAULT_HOST_ALLOWED_ORIGINS = [
  "https://staging.phx.page",
];

export const DEFAULT_ICE_SERVERS = [
  {
    urls: [
      "stun:stun.cloudflare.com:3478",
      "stun:stun.l.google.com:19302",
    ],
  },
];

const utf8Encoder = new TextEncoder();

export function parseCsvSet(val, fallback = []) {
  const raw = typeof val === "string" ? val : "";
  const items = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return new Set(items.length ? items : fallback);
}

export function getHostAllowedOrigins(env) {
  if (typeof env?.HOST_ALLOWED_ORIGINS === "string") {
    const items = env.HOST_ALLOWED_ORIGINS.split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    return new Set(items);
  }
  if (env?.HOST_ALLOWED_ORIGINS === undefined || env?.HOST_ALLOWED_ORIGINS === null) {
    if (env?.ALLOWED_ORIGINS !== undefined && env?.ALLOWED_ORIGINS !== null) {
      return new Set();
    }
    return new Set(DEFAULT_HOST_ALLOWED_ORIGINS);
  }
  return new Set();
}

export function parseIntEnv(val, fallback, min, max) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(n)));
}

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", utf8Encoder.encode(String(text)));
  return bytesToHex(new Uint8Array(digest));
}

function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function sanitizeSignalPayload(role, payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const type = payload.type;
  if (role === "host" && HOST_ONLY_SIGNAL_PAYLOAD_TYPES.has(type)) {
    return { kind: "approval", payload: { type } };
  }
  if (type === "offer") {
    if (role !== "host") return null;
    if (typeof payload.sdp !== "string" || payload.sdp.length === 0 || payload.sdp.length > 60 * 1024) {
      return null;
    }
    return { kind: "standard", payload: { type: "offer", sdp: payload.sdp } };
  }
  if (type === "answer") {
    if (role !== "viewer") return null;
    if (typeof payload.sdp !== "string" || payload.sdp.length === 0 || payload.sdp.length > 60 * 1024) {
      return null;
    }
    return { kind: "standard", payload: { type: "answer", sdp: payload.sdp } };
  }
  if (type === "candidate") {
    const c = payload.candidate;
    if (!c || typeof c !== "object" || Array.isArray(c)) return null;
    if (typeof c.candidate !== "string" || c.candidate.length > 4096) return null;
    const clean = { candidate: c.candidate };
    if (c.sdpMid !== undefined && c.sdpMid !== null) {
      if (typeof c.sdpMid !== "string" || c.sdpMid.length > 128) return null;
      clean.sdpMid = c.sdpMid;
    }
    if (c.sdpMLineIndex !== undefined && c.sdpMLineIndex !== null) {
      if (!Number.isInteger(c.sdpMLineIndex) || c.sdpMLineIndex < 0 || c.sdpMLineIndex > 1024) {
        return null;
      }
      clean.sdpMLineIndex = c.sdpMLineIndex;
    }
    if (c.usernameFragment !== undefined && c.usernameFragment !== null) {
      if (typeof c.usernameFragment !== "string" || c.usernameFragment.length > 256) return null;
      clean.usernameFragment = c.usernameFragment;
    }
    return { kind: "standard", payload: { type: "candidate", candidate: clean } };
  }
  return null;
}

function generatePeerId() {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  return `p_${bytesToBase64Url(buf)}`;
}

function safeJsonSend(ws, obj) {
  try {
    ws.send(JSON.stringify(obj));
    return true;
  } catch {
    return false;
  }
}

function safeClose(ws, code = 1000, reason = "") {
  try {
    ws.close(code, reason);
  } catch {}
}

function readAttachment(ws) {
  try {
    return ws.deserializeAttachment();
  } catch {
    return null;
  }
}

function writeAttachment(ws, att) {
  try {
    ws.serializeAttachment(att);
  } catch {}
}

function notifyPeerDisconnected(ctx, ws, role, peerId, hostTeardownReason = "Host offline") {
  if (role === "host") {
    roomTurnCache.delete(ctx);
    if (typeof ctx?.storage?.delete === "function") {
      try { void ctx.storage.delete("turnCache"); } catch {}
    }
    teardownViewers(ctx, hostTeardownReason, ws);
  } else if (role === "viewer" && peerId) {
    const hostWs = findHostSocket(ctx, ws);
    if (hostWs) {
      safeJsonSend(hostWs, { type: "peer-left", peerId });
    }
  }
}

function markClosedAndClose(ctx, ws, code = 1000, reason = "", { notify = true } = {}) {
  const att = readAttachment(ws);
  if (att && !att.closed) {
    const { role, peerId } = att;
    writeAttachment(ws, { ...att, role: null, peerId: null, closed: true });
    if (notify) {
      notifyPeerDisconnected(ctx, ws, role, peerId, reason || "Host disconnected");
    }
  }
  safeClose(ws, code, reason);
}

function getAllActiveSockets(ctx, excludeWs = null) {
  const list = ctx.getWebSockets();
  const out = [];
  for (const ws of list) {
    if (excludeWs && ws === excludeWs) continue;
    if (readAttachment(ws)?.closed) continue;
    out.push(ws);
  }
  return out;
}

function getPendingSockets(ctx, excludeWs = null) {
  const pending = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (!att || att.role === null) {
      pending.push(ws);
    }
  }
  return pending;
}

export function evictStalePendingSockets(ctx, now = Date.now()) {
  let evicted = 0;
  let oldestRemaining = null;
  for (const ws of getAllActiveSockets(ctx)) {
    const att = readAttachment(ws);
    if (!att) {
      safeClose(ws, 1008, "Registration timeout");
      evicted += 1;
      continue;
    }
    if (att.role !== null) continue;
    const connectedAt = typeof att.connectedAt === "number" ? att.connectedAt : 0;
    if (now - connectedAt > PENDING_SOCKET_TTL_MS) {
      writeAttachment(ws, { ...att, role: null, peerId: null, closed: true });
      safeClose(ws, 1008, "Registration timeout");
      evicted += 1;
    } else if (oldestRemaining === null || connectedAt < oldestRemaining) {
      oldestRemaining = connectedAt;
    }
  }
  return { evicted, oldestRemaining };
}

export async function handleRoomAlarm(ctx, now = Date.now()) {
  const { evicted, oldestRemaining } = evictStalePendingSockets(ctx, now);
  if (oldestRemaining !== null && typeof ctx?.storage?.setAlarm === "function") {
    const nextAlarm = Math.max(now + 1_000, oldestRemaining + PENDING_SOCKET_TTL_MS + 100);
    try {
      await ctx.storage.setAlarm(nextAlarm);
    } catch {}
  }
  return evicted;
}

function findHostSocket(ctx, excludeWs = null) {
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.role === "host") {
      return ws;
    }
  }
  return null;
}

function getViewerSockets(ctx, excludeWs = null) {
  const viewers = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.role === "viewer" && att.peerId) {
      viewers.push(ws);
    }
  }
  return viewers;
}

function findViewerByPeerId(ctx, peerId, excludeWs = null) {
  if (typeof peerId !== "string" || !peerId) return null;
  for (const ws of getViewerSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && att.peerId === peerId) {
      return ws;
    }
  }
  return null;
}

export async function getIceServers(env, fetchImpl = globalThis.fetch) {
  const tokenId = typeof env?.TURN_TOKEN_ID === "string" ? env.TURN_TOKEN_ID.trim() : "";
  const apiToken = typeof env?.TURN_API_TOKEN === "string" ? env.TURN_API_TOKEN.trim() : "";
  if (!tokenId || !apiToken || typeof fetchImpl !== "function") {
    return DEFAULT_ICE_SERVERS;
  }

  try {
    const init = {
      method: "POST",
      headers: {
        Authorization: `Bearer ${apiToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ ttl: 3600 }),
    };
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      init.signal = AbortSignal.timeout(4000);
    }
    const res = await fetchImpl(
      `https://rtc.live.cloudflare.com/v1/turn/keys/${encodeURIComponent(tokenId)}/credentials/generate-ice-servers`,
      init
    );
    if (!res.ok) {
      try { await res.body?.cancel?.(); } catch {}
      return DEFAULT_ICE_SERVERS;
    }
    const data = await res.json();
    const list = Array.isArray(data?.iceServers)
      ? data.iceServers
      : data?.iceServers && typeof data.iceServers === "object"
        ? [data.iceServers]
        : [];
    return list.length ? [...DEFAULT_ICE_SERVERS, ...list] : DEFAULT_ICE_SERVERS;
  } catch {
    return DEFAULT_ICE_SERVERS;
  }
}

async function getCachedRoomIceServers(ctx, env, fetchImpl, now = Date.now()) {
  const tokenId = typeof env?.TURN_TOKEN_ID === "string" ? env.TURN_TOKEN_ID.trim() : "";
  const apiToken = typeof env?.TURN_API_TOKEN === "string" ? env.TURN_API_TOKEN.trim() : "";
  if (!tokenId || !apiToken || typeof fetchImpl !== "function") {
    return DEFAULT_ICE_SERVERS;
  }
  const existing = roomTurnCache.get(ctx);
  if (existing && existing.iceServers && now < existing.expiresAt) {
    return existing.iceServers;
  }
  if (existing && existing.inFlight) {
    return await existing.inFlight;
  }
  if (typeof ctx?.storage?.get === "function") {
    try {
      const persisted = await ctx.storage.get("turnCache");
      if (
        persisted &&
        Array.isArray(persisted.iceServers) &&
        persisted.iceServers.length > DEFAULT_ICE_SERVERS.length &&
        typeof persisted.expiresAt === "number" &&
        now < persisted.expiresAt
      ) {
        roomTurnCache.set(ctx, { iceServers: persisted.iceServers, expiresAt: persisted.expiresAt, inFlight: null });
        return persisted.iceServers;
      }
    } catch {}
  }
  const entry = { iceServers: null, expiresAt: 0, inFlight: null };
  entry.inFlight = getIceServers(env, fetchImpl)
    .then(async (servers) => {
      entry.inFlight = null;
      if (servers.length > DEFAULT_ICE_SERVERS.length) {
        entry.iceServers = servers;
        entry.expiresAt = now + TURN_CACHE_TTL_MS;
        if (typeof ctx?.storage?.put === "function") {
          try {
            await ctx.storage.put("turnCache", { iceServers: servers, expiresAt: entry.expiresAt });
          } catch {}
        }
      } else {
        roomTurnCache.delete(ctx);
      }
      return servers;
    })
    .catch(() => {
      entry.inFlight = null;
      roomTurnCache.delete(ctx);
      return DEFAULT_ICE_SERVERS;
    });
  roomTurnCache.set(ctx, entry);
  return await entry.inFlight;
}

function teardownViewers(ctx, reason, excludeWs = null) {
  for (const viewerWs of getViewerSockets(ctx, excludeWs)) {
    const vAtt = readAttachment(viewerWs);
    if (vAtt) {
      writeAttachment(viewerWs, { ...vAtt, role: null, peerId: null, closed: true });
    }
    safeJsonSend(viewerWs, { type: "host-offline" });
    safeClose(viewerWs, 1000, reason);
  }
}

export async function handleRoomFetch(ctx, env, request, deps = {}) {
  const WebSocketPairImpl = deps.WebSocketPair || globalThis.WebSocketPair;
  const createUpgradeResponse =
    deps.createUpgradeResponse ||
    ((client) => new Response(null, { status: 101, webSocket: client }));

  if (request.method !== "GET") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { Allow: "GET", "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
    return new Response("Upgrade Required", {
      status: 426,
      headers: { "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  const url = new URL(request.url);
  const roomId = (url.searchParams.get("room") || "").trim();
  if (!ROOM_ID_RE.test(roomId)) {
    return new Response("Invalid room parameter", {
      status: 400,
      headers: { "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  const allowedOrigins = parseCsvSet(env?.ALLOWED_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  const origin = (request.headers.get("Origin") || "").trim().toLowerCase();
  if (!origin || !allowedOrigins.has(origin)) {
    return new Response("Forbidden origin", {
      status: 403,
      headers: { "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  const rawRole = url.searchParams.get("role");
  const roleHint = rawRole === null || rawRole === "" ? null : rawRole.trim().toLowerCase();
  if (roleHint !== null && roleHint !== "host" && roleHint !== "viewer") {
    return new Response("Invalid role parameter", {
      status: 400,
      headers: { "X-Robots-Tag": "noindex, nofollow" },
    });
  }
  if (roleHint === "host") {
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    if (!hostAllowedOrigins.has(origin)) {
      return new Response("Forbidden host origin", {
        status: 403,
        headers: { "X-Robots-Tag": "noindex, nofollow" },
      });
    }
  }

  const now = typeof deps.now === "function" ? deps.now() : Date.now();
  const maxViewers = parseIntEnv(env?.MAX_VIEWERS_PER_ROOM, DEFAULT_MAX_VIEWERS_PER_ROOM, 1, 32);

  // Cap unregistered (role === null) sockets separately (max 4), evicting stale (>5s) pending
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

  if (typeof ctx?.storage?.setAlarm === "function") {
    try {
      const existing =
        typeof ctx.storage.getAlarm === "function" ? await ctx.storage.getAlarm() : null;
      if (!existing || existing <= now) {
        await ctx.storage.setAlarm(now + PENDING_ALARM_DELAY_MS);
      }
    } catch {}
  }

  return createUpgradeResponse(client);
}

export async function handleRoomMessage(ctx, env, ws, message, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const now = typeof deps.now === "function" ? deps.now() : Date.now();

  if (typeof message !== "string") {
    safeJsonSend(ws, {
      type: "error",
      code: "invalid_message",
      message: "Binary signaling frames unsupported",
    });
    markClosedAndClose(ctx, ws, 1003, "Binary signaling frames unsupported");
    return;
  }

  if (utf8Encoder.encode(message).byteLength > MAX_SIGNAL_BYTES) {
    safeJsonSend(ws, {
      type: "error",
      code: "message_too_big",
      message: "Signaling message exceeds 64 KiB limit",
    });
    markClosedAndClose(ctx, ws, 1009, "Message too big");
    return;
  }

  let msg;
  try {
    msg = JSON.parse(message);
  } catch {
    safeJsonSend(ws, { type: "error", code: "invalid_json", message: "Invalid JSON message" });
    markClosedAndClose(ctx, ws, 1003, "Invalid JSON");
    return;
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    safeJsonSend(ws, { type: "error", code: "invalid_message", message: "Expected JSON object" });
    markClosedAndClose(ctx, ws, 1008, "Invalid message");
    return;
  }

  const att = readAttachment(ws);
  if (!att || att.closed) {
    safeClose(ws, 1008, "Invalid socket state");
    return;
  }

  const { type } = msg;

  function checkSocketRateLimit(rateLimit) {
    const curAtt = readAttachment(ws) || att;
    const prevWindowStart =
      typeof curAtt.signalWindowStart === "number" && curAtt.signalWindowStart > 0
        ? curAtt.signalWindowStart
        : 0;
    let nextWindowStart = prevWindowStart;
    let nextCount = typeof curAtt.signalCount === "number" ? curAtt.signalCount : 0;
    if (!nextWindowStart || now - nextWindowStart >= SIGNAL_RATE_WINDOW_MS) {
      nextWindowStart = now;
      nextCount = 1;
    } else {
      nextCount += 1;
    }
    if (nextCount > rateLimit) {
      writeAttachment(ws, {
        ...curAtt,
        role: null,
        peerId: null,
        closed: true,
        signalWindowStart: nextWindowStart,
        signalCount: nextCount,
      });
      notifyPeerDisconnected(ctx, ws, curAtt.role, curAtt.peerId, "Host disconnected");
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Signal rate limit exceeded",
      });
      safeClose(ws, 1008, "Signal rate limit exceeded");
      return false;
    }
    writeAttachment(ws, {
      ...curAtt,
      signalWindowStart: nextWindowStart,
      signalCount: nextCount,
    });
    return true;
  }

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "host-open") {
    if (att.role !== null) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
      markClosedAndClose(ctx, ws, 1008, "Already registered");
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
      markClosedAndClose(ctx, ws, 1008, "Forbidden host origin");
      return;
    }
    if (att.roleHint && att.roleHint !== "host") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow host-open",
      });
      markClosedAndClose(ctx, ws, 1008, "Role mismatch");
      return;
    }
    const roomId = msg.roomId;
    if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId)) {
      safeJsonSend(ws, { type: "error", code: "invalid_room_id", message: "Invalid roomId format" });
      markClosedAndClose(ctx, ws, 1008, "Invalid roomId");
      return;
    }
    if (roomId !== att.roomId) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_mismatch",
        message: "roomId does not match connected room",
      });
      markClosedAndClose(ctx, ws, 1008, "Room mismatch");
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
        markClosedAndClose(ctx, ws, 1008, "Invalid knock hash");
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
        markClosedAndClose(ctx, ws, 1008, "Invalid host token");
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
        markClosedAndClose(ctx, ws, 1008, "Unauthorized host reconnect");
        return;
      }
    } else if (providedHostTokenHash) {
      roomHostAuthCache.set(ctx, providedHostTokenHash);
      if (typeof ctx?.storage?.put === "function") {
        try { await ctx.storage.put("hostAuthHash", providedHostTokenHash); } catch {}
      }
    }
    if (findHostSocket(ctx, ws)) {
      safeJsonSend(ws, { type: "error", code: "room_exists", message: "Room ID already in use" });
      markClosedAndClose(ctx, ws, 1008, "Room exists");
      return;
    }

    // Claim host synchronously BEFORE awaiting external TURN credentials to avoid races.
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
    roomTurnCache.delete(ctx);
    if (typeof ctx?.storage?.delete === "function") {
      try { void ctx.storage.delete("turnCache"); } catch {}
    }
    writeAttachment(ws, { ...att, role: null, peerId: null, closed: true });
    teardownViewers(ctx, "Host closed share", ws);
    safeClose(ws, 1000, "Room closed");
    return;
  }

  if (type === "viewer-join") {
    if (att.role !== null) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
      markClosedAndClose(ctx, ws, 1008, "Already registered");
      return;
    }
    if (att.roleHint && att.roleHint !== "viewer") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow viewer-join",
      });
      markClosedAndClose(ctx, ws, 1008, "Role mismatch");
      return;
    }
    const roomId = msg.roomId;
    if (typeof roomId !== "string" || !ROOM_ID_RE.test(roomId) || roomId !== att.roomId) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markClosedAndClose(ctx, ws, 1008, "Room not found");
      return;
    }

    const hostWs = findHostSocket(ctx, ws);
    if (!hostWs) {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markClosedAndClose(ctx, ws, 1008, "Room not found");
      return;
    }

    // 1. Verify zero-knowledge room knock proof FIRST so invalid knocks carrying only public
    //    roomId can NEVER exhaust the room's shared join quota, viewer slots, or TURN creds.
    const initialHostAtt = readAttachment(hostWs);
    if (initialHostAtt?.knockHash) {
      const rawToken = typeof msg.knockToken === "string" ? msg.knockToken.trim().toLowerCase() : "";
      if (!SHA256_HEX_RE.test(rawToken)) {
        safeJsonSend(ws, {
          type: "error",
          code: "unauthorized",
          message: "Missing or invalid share link proof",
        });
        markClosedAndClose(ctx, ws, 1008, "Invalid knock proof");
        return;
      }
      const computedHash = await sha256Hex(rawToken);
      if (!constantTimeEqualHex(computedHash, initialHostAtt.knockHash)) {
        safeJsonSend(ws, {
          type: "error",
          code: "unauthorized",
          message: "Invalid share link proof",
        });
        markClosedAndClose(ctx, ws, 1008, "Invalid knock proof");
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
        markClosedAndClose(ctx, ws, 1008, "Room not found");
        return;
      }
    }

    // 2. Per-room sliding-window join rate limit charged ONLY to verified knocks
    const hostAtt = readAttachment(hostWs);
    if (!hostAtt || hostAtt.closed || hostAtt.role !== "host") {
      safeJsonSend(ws, {
        type: "error",
        code: "room_not_found",
        message: "Share link expired or host offline",
      });
      markClosedAndClose(ctx, ws, 1008, "Room not found");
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
      markClosedAndClose(ctx, ws, 1008, "Join rate limit exceeded");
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
      markClosedAndClose(ctx, ws, 1008, "Room full");
      return;
    }

    const usedPeerIds = new Set(
      activeViewers.map((s) => readAttachment(s)?.peerId).filter(Boolean)
    );
    let peerId = generatePeerId();
    while (usedPeerIds.has(peerId)) {
      peerId = generatePeerId();
    }

    // Claim viewer slot synchronously; omit TURN credentials from pre-approval `joined` frame
    // and deliver TURN credentials only when the host admits the viewer with an `offer`.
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
    // Scale host signal budget by maxViewers so concurrent multi-viewer ICE bursts never trip 1008;
    // keep viewers and unregistered sockets strictly capped at SIGNAL_RATE_MAX_FRAMES / 10 s.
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
      markClosedAndClose(ctx, ws, 1008, "Room gone");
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
        markClosedAndClose(ctx, targetViewer, 1000, "Join request declined", { notify: false });
      }
      return;
    }

    if (att.role === "viewer") {
      // Strict star topology: viewers can ONLY signal the host, never another viewer.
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

export function handleRoomClose(ctx, ws) {
  const att = readAttachment(ws);
  if (!att || att.closed) {
    safeClose(ws, 1000, "Closed");
    return;
  }

  const { role, peerId } = att;
  writeAttachment(ws, { ...att, role: null, peerId: null, closed: true });
  notifyPeerDisconnected(ctx, ws, role, peerId, "Host offline");
  safeClose(ws, 1000, "Closed");
}

export async function handleWorkerFetch(request, env) {
  const url = new URL(request.url);
  const baseHeaders = { "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store" };

  const isUpgrade = request.headers.get("Upgrade")?.toLowerCase() === "websocket";

  if (!isUpgrade) {
    if ((url.pathname === "/" || url.pathname === "/health") && (request.method === "GET" || request.method === "HEAD")) {
      return new Response(request.method === "HEAD" ? null : "phx.page WebRTC signaling service\n", {
        status: 200,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
    if (url.pathname === "/__signal") {
      return new Response("Upgrade Required", {
        status: 426,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
    return new Response("Not Found", {
      status: 404,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (request.method !== "GET") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: { ...baseHeaders, Allow: "GET" },
    });
  }

  if (url.pathname !== "/__signal") {
    return new Response("Not Found", {
      status: 404,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const allowedOrigins = parseCsvSet(env?.ALLOWED_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  const origin = (request.headers.get("Origin") || "").trim().toLowerCase();
  if (!origin || !allowedOrigins.has(origin)) {
    return new Response("Forbidden origin", {
      status: 403,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const roomId = (url.searchParams.get("room") || "").trim();
  if (!ROOM_ID_RE.test(roomId)) {
    return new Response("Missing or invalid room query parameter", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const rawRole = url.searchParams.get("role");
  if (rawRole !== null && rawRole !== "") {
    const normalized = rawRole.trim().toLowerCase();
    if (normalized !== "host" && normalized !== "viewer") {
      return new Response("Invalid role query parameter", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
    if (normalized === "host") {
      const hostAllowedOrigins = getHostAllowedOrigins(env);
      if (!hostAllowedOrigins.has(origin)) {
        return new Response("Forbidden host origin", {
          status: 403,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        });
      }
    }
  }

  const id = env.SIGNAL_ROOMS.idFromName(roomId);
  const stub = env.SIGNAL_ROOMS.get(id);
  return stub.fetch(request);
}
