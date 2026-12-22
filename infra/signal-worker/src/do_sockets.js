// ============================================================================
// Durable Object WebSocket helpers, attachment I/O, rate limits, and payload sanitization
// ============================================================================

import {
  ALLOWED_APPROVAL_DENIED_REASONS,
  CLUSTER_AUTH_TIMEOUT_MS,
  HOST_ONLY_SIGNAL_PAYLOAD_TYPES,
  MAX_SIGNAL_BYTES,
  PENDING_SOCKET_TTL_MS,
  SIGNAL_RATE_WINDOW_MS,
} from "./constants.js";

export const utf8Encoder = new TextEncoder();
export const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

// Maps Durable Object ctx to injected test clock callback
const roomClockCache = new WeakMap();

export function resolveCtxNow(ctx, deps = null) {
  if (typeof deps?.now === "function") {
    roomClockCache.set(ctx, deps.now);
    return deps.now();
  }
  const cached = roomClockCache.get(ctx);
  if (typeof cached === "function") {
    return cached();
  }
  return Date.now();
}

export function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", utf8Encoder.encode(String(text)));
  return bytesToHex(new Uint8Array(digest));
}

export function constantTimeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function generatePeerId() {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  return `p_${bytesToBase64Url(buf)}`;
}

export function generateRandomHex(byteLen = 32) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

export function sanitizeSignalPayload(role, payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const type = payload.type;
  if (role === "host" && HOST_ONLY_SIGNAL_PAYLOAD_TYPES.has(type)) {
    if (type === "approval-denied") {
      const out = { type };
      if (typeof payload.reason === "string" && ALLOWED_APPROVAL_DENIED_REASONS.has(payload.reason)) {
        out.reason = payload.reason;
      }
      return { kind: "approval", payload: out };
    }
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

export function sanitizePeerSignalPayload(payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const type = payload.type;
  if (type === "offer" || type === "answer") {
    if (typeof payload.sdp !== "string" || payload.sdp.length === 0 || payload.sdp.length > 60 * 1024) {
      return null;
    }
    return { kind: "standard", payload: { type, sdp: payload.sdp } };
  }
  if (type === "candidate") {
    return sanitizeSignalPayload("viewer", payload);
  }
  return null;
}

export function safeJsonSend(ws, obj) {
  try {
    ws.send(JSON.stringify(obj));
    return true;
  } catch {
    return false;
  }
}

export function safeClose(ws, code = 1000, reason = "") {
  try {
    ws.close(code, reason);
  } catch {}
}

export function readAttachment(ws) {
  try {
    return ws.deserializeAttachment();
  } catch {
    return null;
  }
}

export function writeAttachment(ws, att) {
  try {
    ws.serializeAttachment(att);
  } catch {}
}

export function getAllActiveSockets(ctx, excludeWs = null) {
  const list = ctx.getWebSockets();
  const out = [];
  for (const ws of list) {
    if (excludeWs && ws === excludeWs) continue;
    if (readAttachment(ws)?.closed) continue;
    out.push(ws);
  }
  return out;
}

export function getPendingSockets(ctx, excludeWs = null) {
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
  let nextExpiryAt = null;
  for (const ws of getAllActiveSockets(ctx)) {
    const att = readAttachment(ws);
    if (!att) {
      safeClose(ws, 1008, "Registration timeout");
      evicted += 1;
      continue;
    }
    if (att.role !== null) continue;
    const connectedAt = typeof att.connectedAt === "number" ? att.connectedAt : 0;
    const ttlMs = att.mode === "cluster" ? CLUSTER_AUTH_TIMEOUT_MS : PENDING_SOCKET_TTL_MS;
    if (now - connectedAt > ttlMs) {
      writeAttachment(ws, { ...att, role: null, peerId: null, nodeId: null, closed: true });
      safeClose(ws, 1008, "Registration timeout");
      evicted += 1;
    } else {
      if (oldestRemaining === null || connectedAt < oldestRemaining) {
        oldestRemaining = connectedAt;
      }
      const exp = connectedAt + ttlMs + 100;
      if (nextExpiryAt === null || exp < nextExpiryAt) {
        nextExpiryAt = exp;
      }
    }
  }
  return { evicted, oldestRemaining, nextExpiryAt };
}

export async function schedulePendingAlarmIfNeeded(ctx, now, delayMs) {
  if (typeof ctx?.storage?.setAlarm !== "function") return;
  try {
    const existing =
      typeof ctx.storage.getAlarm === "function" ? await ctx.storage.getAlarm() : null;
    if (!existing || existing <= now) {
      await ctx.storage.setAlarm(now + delayMs);
    }
  } catch {}
}

export function closeWithDisconnect(ws, code = 1000, reason = "", { notify = true, onDisconnect = null } = {}) {
  const att = readAttachment(ws);
  if (att && !att.closed) {
    writeAttachment(ws, {
      ...att,
      role: null,
      peerId: null,
      nodeId: null,
      targetNodeId: null,
      closed: true,
    });
    if (notify && typeof onDisconnect === "function") {
      onDisconnect(att);
    }
  }
  safeClose(ws, code, reason);
}

export function createSocketRateLimiter(ws, att, now, onRateExceeded) {
  return function checkSocketRateLimit(rateLimit) {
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
        signalWindowStart: nextWindowStart,
        signalCount: nextCount,
      });
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Signal rate limit exceeded",
      });
      onRateExceeded();
      return false;
    }
    writeAttachment(ws, {
      ...curAtt,
      signalWindowStart: nextWindowStart,
      signalCount: nextCount,
    });
    return true;
  };
}

export function parseIncomingRoomFrame(ws, message, onClose) {
  if (typeof message !== "string") {
    safeJsonSend(ws, {
      type: "error",
      code: "invalid_message",
      message: "Binary signaling frames unsupported",
    });
    onClose(1003, "Binary signaling frames unsupported");
    return null;
  }

  if (utf8Encoder.encode(message).byteLength > MAX_SIGNAL_BYTES) {
    safeJsonSend(ws, {
      type: "error",
      code: "message_too_big",
      message: "Signaling message exceeds 64 KiB limit",
    });
    onClose(1009, "Message too big");
    return null;
  }

  let msg;
  try {
    msg = JSON.parse(message);
  } catch {
    safeJsonSend(ws, { type: "error", code: "invalid_json", message: "Invalid JSON message" });
    onClose(1003, "Invalid JSON");
    return null;
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    safeJsonSend(ws, { type: "error", code: "invalid_message", message: "Expected JSON object" });
    onClose(1008, "Invalid message");
    return null;
  }

  const att = readAttachment(ws);
  if (!att || att.closed) {
    safeClose(ws, 1008, "Invalid socket state");
    return null;
  }

  return { msg, att };
}
