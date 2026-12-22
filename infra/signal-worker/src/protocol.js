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

import {
  CLUSTER_ID_RE,
  ENROLL_ID_RE,
  NODE_ID_RE,
  SHA512_HEX_RE,
  VALID_VARIANTS,
  getEffectiveNodeVariant,
  selectRouteTarget,
  sha512Hex,
  verifyChallenge,
  verifyEnrollOpenProof,
  verifyNodeCertificate,
  verifyRevocationList,
  verifyRoutingPolicy,
  verifyViewerKeyPolicy,
} from "./cluster_verify.js";

export { CLUSTER_ID_RE, ENROLL_ID_RE, NODE_ID_RE, SHA512_HEX_RE };

export const MAX_SIGNAL_BYTES = 64 * 1024;
export const DEFAULT_MAX_VIEWERS_PER_ROOM = 10;
export const MAX_VIEWERS_PER_NODE = DEFAULT_MAX_VIEWERS_PER_ROOM;
export const MAX_CLUSTER_NODES = 16;
export const MAX_VIEWERS_PER_CLUSTER = 40;
export const MAX_CLUSTER_PENDING_SOCKETS = 24;
export const CLUSTER_AUTH_TIMEOUT_MS = 10_000;
export const MAX_MLDSA_VERIFIES_PER_WINDOW = 20;
export const MLDSA_RATE_WINDOW_MS = 10_000;
export const CONTROL_PLANE_RATE_MAX_FRAMES = 10;
export const ENROLL_MIN_TTL_MS = 10_000;
export const ENROLL_MAX_TTL_MS = 300_000;
export const ENROLL_DEFAULT_TTL_MS = 300_000;
export const MAX_PENDING_SOCKETS = 4;
export const PENDING_SOCKET_TTL_MS = 5_000;
export const PENDING_ALARM_DELAY_MS = 10_000;
export const EPHEMERAL_IDLE_CLEANUP_MS = 2 * 60 * 60 * 1000;
export const SIGNAL_RATE_WINDOW_MS = 10_000;
export const SIGNAL_RATE_MAX_FRAMES = 60;
export const ROOM_JOIN_RATE_WINDOW_MS = 60_000;
export const ROOM_JOIN_RATE_MAX = 25;
export const TURN_CACHE_TTL_MS = 15 * 60 * 1000;
export const ROOM_ID_RE = /^[A-Za-z0-9_-]{12,64}$/;
export const SHA256_HEX_RE = /^[0-9a-fA-F]{64}$/;
export const ADMIN_REVOKE_MAX_BODY_BYTES = 1024;
export const ADMIN_REVOKE_SECRET_MIN_LEN = 32;
export const ABUSE_SUSPENDED_CLOSE_CODE = 4403;
export const ABUSE_SUSPENDED_MESSAGE = "Suspended for policy violation";
const VIEWER_SEED_HEX_RE = /^[0-9a-fA-F]{16,128}$/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
export const ALLOWED_SIGNAL_PAYLOAD_TYPES = new Set(["offer", "answer", "candidate"]);
export const HOST_ONLY_SIGNAL_PAYLOAD_TYPES = new Set(["approval-pending", "approval-denied"]);
export const ALLOWED_APPROVAL_DENIED_REASONS = new Set(["declined", "timeout", "capacity", "reroute"]);

export function canServeWebRole(role) {
  return role === "web" || role === "control";
}

const roomTurnCache = new WeakMap(); // ctx -> { iceServers, expiresAt, inFlight }
const roomHostAuthCache = new WeakMap(); // ctx -> hostAuthHash (64-hex, bound on first host-open)
const clusterStateCache = new WeakMap(); // ctx -> { loaded, revocationList, revokedSet, routingPolicy, viewerKeyPolicy, viewerKnockHash, ephemeral, ephemeralIdleAt }
const clusterMldsaRateCache = new WeakMap(); // ctx -> { windowStart, count }
const enrollStateCache = new WeakMap(); // ctx -> { loaded, burned, enrollKnockHash, expiresAt }
const ephemeralIdleTtlCache = new WeakMap(); // ctx -> configured idle cleanup TTL ms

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
const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

function parseBlockedCsv(raw, { lowercase = false } = {}) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const set = new Set();
  for (const part of raw.split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    set.add(lowercase ? trimmed.toLowerCase() : trimmed);
  }
  return set.size > 0 ? set : null;
}

function isAbuseBlockedByEnv(env, kind, id) {
  if (typeof id !== "string" || !id) return { blocked: false };
  if (kind === "cluster") {
    if (!CLUSTER_ID_RE.test(id)) return { blocked: false };
    const set = parseBlockedCsv(env?.BLOCKED_CLUSTER_IDS, { lowercase: true });
    if (set && set.has(id)) {
      return { blocked: true, source: "env", key: `cluster:${id}` };
    }
  } else if (kind === "room") {
    if (!ROOM_ID_RE.test(id)) return { blocked: false };
    const set = parseBlockedCsv(env?.BLOCKED_ROOM_IDS, { lowercase: false });
    if (set && set.has(id)) {
      return { blocked: true, source: "env", key: `room:${id}` };
    }
  } else if (kind === "enroll") {
    if (!ENROLL_ID_RE.test(id)) return { blocked: false };
    const set = parseBlockedCsv(env?.BLOCKED_ENROLL_IDS, { lowercase: false });
    if (set && set.has(id)) {
      return { blocked: true, source: "env", key: `enroll:${id}` };
    }
  }
  return { blocked: false };
}

export async function isAbuseBlocked(env, kind, id) {
  if (typeof id !== "string" || !id) return { blocked: false };
  if (
    (kind === "cluster" && !CLUSTER_ID_RE.test(id)) ||
    (kind === "room" && !ROOM_ID_RE.test(id)) ||
    (kind === "enroll" && !ENROLL_ID_RE.test(id)) ||
    (kind !== "cluster" && kind !== "room" && kind !== "enroll")
  ) {
    return { blocked: false };
  }
  const envHit = isAbuseBlockedByEnv(env, kind, id);
  if (envHit.blocked) {
    return envHit;
  }
  const kv = env?.ABUSE_BLOCKLIST;
  if (!kv || typeof kv.get !== "function") {
    return { blocked: false };
  }
  const key = `${kind}:${id}`;
  try {
    const val = await kv.get(key, { cacheTtl: 60 });
    if (val !== null && val !== undefined) {
      return { blocked: true, source: "kv", key };
    }
  } catch {
    console.error("[signal-worker] abuse blocklist KV lookup failed");
    return { blocked: false, error: true };
  }
  return { blocked: false };
}

function suspendedForbiddenResponse(baseHeaders = { "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store" }) {
  return new Response(ABUSE_SUSPENDED_MESSAGE, {
    status: 403,
    headers: {
      ...baseHeaders,
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

async function constantTimeEqualSecretSha256(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string") return false;
  const [aBuf, bBuf] = await Promise.all([
    crypto.subtle.digest("SHA-256", utf8Encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", utf8Encoder.encode(expected)),
  ]);
  const a = new Uint8Array(aBuf);
  const b = new Uint8Array(bBuf);
  if (a.length !== 32 || b.length !== 32) return false;
  let diff = 0;
  for (let i = 0; i < 32; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function readRequestBytesWithCap(request, maxBytes) {
  const rawCl = request.headers.get("Content-Length");
  if (rawCl !== null) {
    const clNum = Number(rawCl.trim());
    if (Number.isFinite(clNum) && clNum > maxBytes) {
      return { ok: false, tooLarge: true };
    }
  }
  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || !value.byteLength) continue;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += chunk.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, tooLarge: true };
        }
        chunks.push(chunk);
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {}
    }
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    return { ok: true, bytes: merged };
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > maxBytes) {
    return { ok: false, tooLarge: true };
  }
  return { ok: true, bytes: new Uint8Array(buf) };
}

const CLUSTER_BASE_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function parseClusterSubdomainBaseHost(val) {
  if (typeof val !== "string") return null;
  const trimmed = val.trim().toLowerCase();
  if (!trimmed || trimmed.length > 220 || !CLUSTER_BASE_HOST_RE.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function hasClusterSubdomainBaseHostConfig(env) {
  return (
    typeof env?.CLUSTER_SUBDOMAIN_BASE_HOST === "string" &&
    env.CLUSTER_SUBDOMAIN_BASE_HOST.trim().length > 0
  );
}

export function isAllowedClusterViewerSubdomainOrigin(rawOrigin, clusterId, env) {
  if (typeof rawOrigin !== "string" || typeof clusterId !== "string") return false;
  if (!CLUSTER_ID_RE.test(clusterId)) return false;
  const baseHost = parseClusterSubdomainBaseHost(env?.CLUSTER_SUBDOMAIN_BASE_HOST);
  if (!baseHost) return false;
  // Require exact canonical lowercase origin string without port, path, userinfo, or extra labels.
  return rawOrigin.trim() === `https://${clusterId}.${baseHost}`;
}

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

function sanitizePeerSignalPayload(payload) {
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

function generatePeerId() {
  const buf = new Uint8Array(12);
  crypto.getRandomValues(buf);
  return `p_${bytesToBase64Url(buf)}`;
}

function generateRandomHex(byteLen = 32) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

function consumeMldsaVerifyBudget(ctx, now, cost = 1) {
  let bucket = clusterMldsaRateCache.get(ctx);
  if (!bucket || now - bucket.windowStart >= MLDSA_RATE_WINDOW_MS) {
    bucket = { windowStart: now, count: 0 };
  }
  if (bucket.count + cost > MAX_MLDSA_VERIFIES_PER_WINDOW) {
    clusterMldsaRateCache.set(ctx, bucket);
    return false;
  }
  bucket.count += cost;
  clusterMldsaRateCache.set(ctx, bucket);
  return true;
}

function rebuildClusterRevokedSet(state) {
  state.revokedSet = new Set(
    Array.isArray(state?.revocationList?.payload?.revokedNodeIds)
      ? state.revocationList.payload.revokedNodeIds
      : []
  );
  return state.revokedSet;
}

function createEmptyClusterState() {
  return {
    loaded: true,
    revocationList: null,
    revokedSet: new Set(),
    routingPolicy: null,
    viewerKeyPolicy: null,
    viewerKnockHash: null,
    ephemeral: null,
    ephemeralIdleAt: null,
  };
}

function resolveEphemeralIdleMs(ctx, env = null, deps = null) {
  if (Number.isFinite(deps?.ephemeralIdleCleanupMs) && deps.ephemeralIdleCleanupMs > 0) {
    const val = Math.floor(deps.ephemeralIdleCleanupMs);
    ephemeralIdleTtlCache.set(ctx, val);
    return val;
  }
  const cached = ephemeralIdleTtlCache.get(ctx);
  if (Number.isFinite(cached) && cached > 0) {
    return cached;
  }
  const envVal = Number(env?.EPHEMERAL_IDLE_CLEANUP_MS);
  if (Number.isFinite(envVal) && envVal > 0) {
    const val = Math.floor(envVal);
    ephemeralIdleTtlCache.set(ctx, val);
    return val;
  }
  return EPHEMERAL_IDLE_CLEANUP_MS;
}

async function loadClusterState(ctx) {
  const cached = clusterStateCache.get(ctx);
  if (cached && cached.loaded) return cached;
  const state = createEmptyClusterState();
  if (typeof ctx?.storage?.get === "function") {
    // Propagate storage errors so callers fail closed without poisoning clusterStateCache.
    const [revList, policy, viewerKeyPolicy, knockHash, storedEphemeral, storedIdleAt] =
      await Promise.all([
        ctx.storage.get("clusterRevocationList"),
        ctx.storage.get("clusterRoutingPolicy"),
        ctx.storage.get("clusterViewerKeyPolicy"),
        ctx.storage.get("clusterViewerKnockHash"),
        ctx.storage.get("clusterEphemeral"),
        ctx.storage.get("clusterEphemeralIdleAt"),
      ]);
    if (revList && typeof revList === "object") state.revocationList = revList;
    if (policy && typeof policy === "object") state.routingPolicy = policy;
    if (viewerKeyPolicy && typeof viewerKeyPolicy === "object") {
      state.viewerKeyPolicy = viewerKeyPolicy;
    }
    if (typeof knockHash === "string" && SHA512_HEX_RE.test(knockHash)) {
      state.viewerKnockHash = knockHash;
    }
    if (
      state.viewerKeyPolicy?.payload?.viewerKnockHash &&
      SHA512_HEX_RE.test(state.viewerKeyPolicy.payload.viewerKnockHash)
    ) {
      state.viewerKnockHash = state.viewerKeyPolicy.payload.viewerKnockHash;
    }
    if (storedEphemeral === true) {
      state.ephemeral = true;
    } else if (
      storedEphemeral === false ||
      state.revocationList !== null ||
      state.routingPolicy !== null ||
      state.viewerKeyPolicy !== null ||
      state.viewerKnockHash !== null
    ) {
      state.ephemeral = false;
    }
    if (Number.isSafeInteger(storedIdleAt) && storedIdleAt > 0) {
      state.ephemeralIdleAt = storedIdleAt;
    }
    rebuildClusterRevokedSet(state);
  }
  clusterStateCache.set(ctx, state);
  return state;
}

async function clearEphemeralIdleDeadline(ctx, state) {
  if (!state) return;
  const hadDeadline = state.ephemeralIdleAt !== null;
  state.ephemeralIdleAt = null;
  clusterStateCache.set(ctx, state);
  if (hadDeadline && typeof ctx?.storage?.delete === "function") {
    try {
      await ctx.storage.delete("clusterEphemeralIdleAt");
    } catch {}
  }
}

async function wipeEphemeralClusterState(ctx) {
  clusterStateCache.delete(ctx);
  roomTurnCache.delete(ctx);
  if (typeof ctx?.storage?.delete === "function") {
    const keys = [
      "clusterRoutingPolicy",
      "clusterViewerKeyPolicy",
      "clusterViewerKnockHash",
      "clusterRevocationList",
      "clusterEphemeral",
      "clusterEphemeralIdleAt",
      "turnCache",
    ];
    await Promise.allSettled(keys.map((k) => ctx.storage.delete(k)));
  }
}

async function maybeScheduleEphemeralIdleCleanup(ctx, state, now, excludeWs = null) {
  if (!state || state.ephemeral !== true) return false;
  if (
    getClusterNodeSockets(ctx, excludeWs).length > 0 ||
    getClusterViewerSockets(ctx, excludeWs).length > 0
  ) {
    return false;
  }
  const idleMs = resolveEphemeralIdleMs(ctx);
  const idleAt = now + idleMs;
  state.ephemeralIdleAt = idleAt;
  clusterStateCache.set(ctx, state);
  if (typeof ctx?.storage?.put === "function") {
    try {
      await ctx.storage.put("clusterEphemeralIdleAt", idleAt);
    } catch {}
  }
  await scheduleClusterAlarmIfNeeded(ctx, now, state);
  return true;
}

async function persistClusterField(ctx, state, storageKey, fieldName, value) {
  // Persist durably FIRST; propagate errors without mutating in-memory cache on failure.
  if (typeof ctx?.storage?.put === "function") {
    await ctx.storage.put(storageKey, value);
  }
  state[fieldName] = value;
  if (fieldName === "revocationList") {
    rebuildClusterRevokedSet(state);
  }
  clusterStateCache.set(ctx, state);
}

function getRevocationInfo(state) {
  const revEpoch =
    Number.isSafeInteger(state?.revocationList?.payload?.epoch) && state.revocationList.payload.epoch >= 0
      ? state.revocationList.payload.epoch
      : 0;
  const revokedSet =
    state?.revokedSet instanceof Set
      ? state.revokedSet
      : new Set(
          Array.isArray(state?.revocationList?.payload?.revokedNodeIds)
            ? state.revocationList.payload.revokedNodeIds
            : []
        );
  return { revEpoch, revokedSet };
}

function getPolicyEpoch(state) {
  return Number.isSafeInteger(state?.routingPolicy?.payload?.policyEpoch) &&
    state.routingPolicy.payload.policyEpoch >= 0
    ? state.routingPolicy.payload.policyEpoch
    : 0;
}

function getViewerKeyEpoch(state) {
  return Number.isSafeInteger(state?.viewerKeyPolicy?.payload?.keyEpoch) &&
    state.viewerKeyPolicy.payload.keyEpoch >= 1
    ? state.viewerKeyPolicy.payload.keyEpoch
    : 0;
}

function getEffectiveViewerKnockHash(state) {
  if (
    typeof state?.viewerKeyPolicy?.payload?.viewerKnockHash === "string" &&
    SHA512_HEX_RE.test(state.viewerKeyPolicy.payload.viewerKnockHash)
  ) {
    return state.viewerKeyPolicy.payload.viewerKnockHash;
  }
  if (typeof state?.viewerKnockHash === "string" && SHA512_HEX_RE.test(state.viewerKnockHash)) {
    return state.viewerKnockHash;
  }
  return null;
}

async function loadEnrollState(ctx) {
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

async function saveEnrollState(ctx, state) {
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

function isEnrollExpiredOrBurned(enrollState, now) {
  return Boolean(
    enrollState?.burned === true ||
      (typeof enrollState?.expiresAt === "number" && now > enrollState.expiresAt)
  );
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

function getClusterNodeSockets(ctx, excludeWs = null) {
  const nodes = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.mode === "cluster" && att.role === "node" && att.nodeId) {
      nodes.push(ws);
    }
  }
  return nodes;
}

function getClusterViewerSockets(ctx, excludeWs = null) {
  const viewers = [];
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.mode === "cluster" && att.role === "viewer" && att.peerId) {
      viewers.push(ws);
    }
  }
  return viewers;
}

function isClusterNodeCertCurrentlyValid(att, revokedSet, now) {
  return Boolean(
    att &&
      !att.closed &&
      att.mode === "cluster" &&
      att.role === "node" &&
      typeof att.nodeId === "string" &&
      NODE_ID_RE.test(att.nodeId) &&
      typeof att.certExpiresAt === "number" &&
      now <= att.certExpiresAt &&
      !revokedSet.has(att.nodeId)
  );
}

function findClusterNodeById(ctx, nodeId, excludeWs = null) {
  if (typeof nodeId !== "string" || !NODE_ID_RE.test(nodeId)) return null;
  for (const ws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && att.nodeId === nodeId) {
      return ws;
    }
  }
  return null;
}

function findClusterViewerByPeerId(ctx, peerId, excludeWs = null) {
  if (typeof peerId !== "string" || !peerId) return null;
  for (const ws of getClusterViewerSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && att.peerId === peerId) {
      return ws;
    }
  }
  return null;
}

function computeClusterViewerCounts(ctx, excludeViewerWs = null, { admittedOnly = false } = {}) {
  const counts = new Map();
  for (const vws of getClusterViewerSockets(ctx, excludeViewerWs)) {
    const vAtt = readAttachment(vws);
    if (!vAtt?.targetNodeId) continue;
    if (admittedOnly && vAtt.admitted !== true && vAtt.reattached !== true) continue;
    counts.set(vAtt.targetNodeId, (counts.get(vAtt.targetNodeId) || 0) + 1);
  }
  return counts;
}

function buildClusterNodesList(ctx, state, now, excludeWs = null) {
  const { revokedSet } = getRevocationInfo(state);
  const viewerCounts = computeClusterViewerCounts(ctx, null, { admittedOnly: true });
  const nodes = [];
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    nodes.push({
      nodeId: att.nodeId,
      label: att.label,
      role: att.nodeRole,
      variant: getEffectiveNodeVariant(att, state?.routingPolicy),
      certVariant: att.variant,
      serveWeb: canServeWebRole(att.nodeRole) && Boolean(att.serveWeb),
      draining: Boolean(att.draining),
      viewerKeyEpoch: Number.isSafeInteger(att.viewerKeyEpoch) ? att.viewerKeyEpoch : 0,
      viewerCount: viewerCounts.get(att.nodeId) || 0,
      connectedAt: att.connectedAt,
    });
  }
  nodes.sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
  return nodes;
}

function getHealthyClusterWebNodes(
  ctx,
  state,
  now,
  excludeWs = null,
  { includeViewerCounts = true, enforcePerNodeCap = true } = {}
) {
  const { revokedSet } = getRevocationInfo(state);
  const activeKeyEpoch = getViewerKeyEpoch(state);
  const viewerCounts = includeViewerCounts ? computeClusterViewerCounts(ctx) : null;
  const out = [];
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    if (!canServeWebRole(att.nodeRole) || !att.serveWeb || att.draining) continue;
    if (activeKeyEpoch >= 1 && (att.viewerKeyEpoch || 0) !== activeKeyEpoch) continue;
    const count = viewerCounts ? viewerCounts.get(att.nodeId) || 0 : 0;
    if (enforcePerNodeCap && count >= MAX_VIEWERS_PER_NODE) continue;
    // Omit `role` property so control nodes with serveWeb=true remain routable by selectRouteTarget.
    out.push({
      nodeId: att.nodeId,
      label: att.label,
      nodeRole: att.nodeRole,
      variant: getEffectiveNodeVariant(att, state?.routingPolicy),
      certVariant: att.variant,
      healthy: true,
      viewerCount: count,
    });
  }
  out.sort((a, b) => (a.nodeId < b.nodeId ? -1 : a.nodeId > b.nodeId ? 1 : 0));
  return out;
}

function broadcastClusterTopology(
  ctx,
  clusterId,
  state,
  now,
  excludeWs = null,
  { includeFullPolicies = false } = {}
) {
  const { revEpoch, revokedSet } = getRevocationInfo(state);
  const nodes = buildClusterNodesList(ctx, state, now, excludeWs);
  const frame = includeFullPolicies
    ? {
        type: "cluster-topology",
        clusterId,
        nodes,
        routingPolicy: state?.routingPolicy || null,
        revocationList: state?.revocationList || null,
        viewerKeyPolicy: state?.viewerKeyPolicy || null,
        policyEpoch: getPolicyEpoch(state),
        revocationEpoch: revEpoch,
        viewerKeyEpoch: getViewerKeyEpoch(state),
      }
    : {
        type: "cluster-topology",
        clusterId,
        nodes,
        policyEpoch: getPolicyEpoch(state),
        revocationEpoch: revEpoch,
        viewerKeyEpoch: getViewerKeyEpoch(state),
      };
  const serialized = JSON.stringify(frame);
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const att = readAttachment(nws);
    if (!isClusterNodeCertCurrentlyValid(att, revokedSet, now)) continue;
    try {
      nws.send(serialized);
    } catch {}
  }
}

function kickAllClusterViewersOnKeyRotation(ctx, excludeViewerWs = null) {
  let kicked = 0;
  for (const vws of getClusterViewerSockets(ctx, excludeViewerWs)) {
    const vAtt = readAttachment(vws);
    if (!vAtt || vAtt.closed) continue;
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
      type: "error",
      code: "viewer_key_rotated",
      message: "Viewer access key rotated",
    });
    safeClose(vws, 1008, "Viewer access key rotated");
    if (prevTargetId && prevPeerId) {
      const nodeWs = findClusterNodeById(ctx, prevTargetId);
      if (nodeWs) {
        safeJsonSend(nodeWs, { type: "peer-left", peerId: prevPeerId });
      }
    }
    kicked += 1;
  }
  return kicked;
}

function getEarliestClusterCertExpiry(ctx) {
  let earliest = null;
  for (const nws of getClusterNodeSockets(ctx)) {
    const att = readAttachment(nws);
    if (att && !att.closed && typeof att.certExpiresAt === "number" && att.certExpiresAt > 0) {
      if (earliest === null || att.certExpiresAt < earliest) {
        earliest = att.certExpiresAt;
      }
    }
  }
  return earliest;
}

async function scheduleClusterAlarmIfNeeded(ctx, now, state = null) {
  if (typeof ctx?.storage?.setAlarm !== "function") return;
  let desired = null;
  for (const ws of getPendingSockets(ctx)) {
    const att = readAttachment(ws);
    if (!att || att.closed) continue;
    const connectedAt = typeof att.connectedAt === "number" ? att.connectedAt : now;
    const ttl = att.mode === "cluster" ? CLUSTER_AUTH_TIMEOUT_MS : PENDING_SOCKET_TTL_MS;
    const exp = connectedAt + ttl + 100;
    if (desired === null || exp < desired) desired = exp;
  }
  const earliestCert = getEarliestClusterCertExpiry(ctx);
  if (earliestCert !== null) {
    const certAlarm = earliestCert + 1;
    if (desired === null || certAlarm < desired) desired = certAlarm;
  }
  const resolvedState = state || clusterStateCache.get(ctx) || null;
  if (
    resolvedState?.ephemeral === true &&
    typeof resolvedState.ephemeralIdleAt === "number" &&
    resolvedState.ephemeralIdleAt > 0 &&
    getClusterNodeSockets(ctx).length === 0 &&
    getClusterViewerSockets(ctx).length === 0
  ) {
    if (desired === null || resolvedState.ephemeralIdleAt < desired) {
      desired = resolvedState.ephemeralIdleAt;
    }
  }
  if (desired === null) return;
  const targetAlarm = Math.max(now + 1_000, desired);
  try {
    const existing =
      typeof ctx.storage.getAlarm === "function" ? await ctx.storage.getAlarm() : null;
    if (!existing || existing <= now || targetAlarm !== existing) {
      await ctx.storage.setAlarm(targetAlarm);
    }
  } catch {}
}

function failoverViewersForNode(ctx, clusterId, failedNodeId, reason, state, now, excludeNodeWs = null) {
  const remainingWebNodes = getHealthyClusterWebNodes(ctx, state, now, excludeNodeWs).length;
  const affected = [];
  for (const vws of getClusterViewerSockets(ctx)) {
    const vAtt = readAttachment(vws);
    if (vAtt && vAtt.targetNodeId === failedNodeId) {
      affected.push({ ws: vws, att: vAtt });
    }
  }
  for (const { ws: vws, att: vAtt } of affected) {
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
      failedNodeId,
      reason,
      remainingWebNodes,
    });
    safeClose(vws, 1000, "Cluster host failover");
  }
  return affected.length;
}

function notifyViewersNodeSignalLost(ctx, clusterId, failedNodeId, state, now, excludeNodeWs = null) {
  const remainingWebNodes = getHealthyClusterWebNodes(ctx, state, now, excludeNodeWs).length;
  let notified = 0;
  for (const vws of getClusterViewerSockets(ctx)) {
    const vAtt = readAttachment(vws);
    if (!vAtt || vAtt.closed || vAtt.targetNodeId !== failedNodeId) continue;
    if (vAtt.admitted === true || vAtt.reattached === true) {
      safeJsonSend(vws, {
        type: "cluster-host-failover",
        clusterId,
        failedNodeId,
        reason: "node-signal-lost",
        remainingWebNodes,
      });
    } else {
      // Hard-close unadmitted viewers so pending sockets never linger as zombie slots,
      // while sending node-signal-lost so waiting viewers retry cleanly instead of settling offline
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
        failedNodeId,
        reason: "node-signal-lost",
        remainingWebNodes,
      });
      safeClose(vws, 1000, "Cluster host failover");
    }
    notified += 1;
  }
  return notified;
}

function kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now, excludeWs = null) {
  const { revokedSet } = getRevocationInfo(state);
  const kickedNodeIds = [];
  for (const nws of getClusterNodeSockets(ctx, excludeWs)) {
    const nAtt = readAttachment(nws);
    if (!nAtt || nAtt.closed) continue;
    if (!isClusterNodeCertCurrentlyValid(nAtt, revokedSet, now)) {
      const kickedId = nAtt.nodeId;
      writeAttachment(nws, {
        ...nAtt,
        role: null,
        nodeId: null,
        closed: true,
      });
      safeJsonSend(nws, {
        type: "error",
        code: "cert_invalid",
        message: "Node certificate expired or revoked",
      });
      safeClose(nws, 1008, "Node certificate expired or revoked");
      kickedNodeIds.push(kickedId);
    }
  }
  for (const kickedId of kickedNodeIds) {
    failoverViewersForNode(ctx, clusterId, kickedId, "node-offline", state, now, excludeWs);
  }
  return kickedNodeIds;
}

function findEnrollSocketByRole(ctx, role, excludeWs = null) {
  for (const ws of getAllActiveSockets(ctx, excludeWs)) {
    const att = readAttachment(ws);
    if (att && !att.closed && att.mode === "enroll" && att.role === role) {
      return ws;
    }
  }
  return null;
}

function closeAllEnrollSockets(ctx, code, reason, errorFrame = null) {
  let closedCount = 0;
  for (const ws of getAllActiveSockets(ctx)) {
    const att = readAttachment(ws);
    if (!att || att.closed) continue;
    writeAttachment(ws, { ...att, role: null, closed: true });
    if (errorFrame) {
      safeJsonSend(ws, errorFrame);
    }
    safeClose(ws, code, reason);
    closedCount += 1;
  }
  return closedCount;
}

function handleClusterDisconnectSync(ctx, ws, prevAtt, state, now, { hardFailover = false } = {}) {
  if (prevAtt.role === "node" && prevAtt.nodeId) {
    if (hardFailover) {
      failoverViewersForNode(ctx, prevAtt.clusterId, prevAtt.nodeId, "node-offline", state, now, ws);
    } else {
      notifyViewersNodeSignalLost(ctx, prevAtt.clusterId, prevAtt.nodeId, state, now, ws);
    }
    broadcastClusterTopology(ctx, prevAtt.clusterId, state, now, ws);
  } else if (prevAtt.role === "viewer" && prevAtt.peerId) {
    if (prevAtt.targetNodeId) {
      const targetWs = findClusterNodeById(ctx, prevAtt.targetNodeId, ws);
      if (targetWs) {
        safeJsonSend(targetWs, { type: "peer-left", peerId: prevAtt.peerId });
      }
    }
    broadcastClusterTopology(ctx, prevAtt.clusterId, state, now, ws);
  }
  if (state?.ephemeral === true) {
    return maybeScheduleEphemeralIdleCleanup(ctx, state, now, ws);
  }
  return null;
}

function handleEnrollDisconnect(ctx, ws, prevAtt) {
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

function markClosedAndClose(
  ctx,
  ws,
  code = 1000,
  reason = "",
  { notify = true, now = Date.now(), hardFailover = false } = {}
) {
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
    if (notify) {
      if (att.mode === "cluster") {
        const cached = clusterStateCache.get(ctx);
        if (cached && cached.loaded) {
          handleClusterDisconnectSync(ctx, ws, att, cached, now, { hardFailover });
        } else if (typeof ctx?.storage?.get === "function") {
          void loadClusterState(ctx)
            .then((state) => {
              handleClusterDisconnectSync(ctx, ws, att, state, now, { hardFailover });
            })
            .catch(() => {});
        } else {
          handleClusterDisconnectSync(ctx, ws, att, createEmptyClusterState(), now, { hardFailover });
        }
      } else if (att.mode === "enroll") {
        handleEnrollDisconnect(ctx, ws, att);
      } else {
        notifyPeerDisconnected(ctx, ws, att.role, att.peerId, reason || "Host disconnected");
      }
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

export async function handleRoomAlarm(ctx, now = Date.now()) {
  // 1. Check enrollment TTL expiration first (persisted in DO storage)
  const enrollState = await loadEnrollState(ctx);

  if (enrollState && !enrollState.burned && typeof enrollState.expiresAt === "number" && now >= enrollState.expiresAt) {
    await saveEnrollState(ctx, { ...enrollState, burned: true });
    return closeAllEnrollSockets(ctx, 1008, "Enrollment expired", {
      type: "error",
      code: "enroll_expired",
      message: "Enrollment link expired or already used",
    });
  }

  // 2. Evict stale pending sockets
  const { evicted, oldestRemaining, nextExpiryAt } = evictStalePendingSockets(ctx, now);

  // 3. Reap expired or revoked authenticated cluster nodes and broadcast updated topology
  let kickedClusterCount = 0;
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
    }
  }

  // 3b. Wipe idle ephemeral cluster DO storage when zero active sockets remain past idle deadline
  let ephemeralNextAlarm = null;
  const maybeEphemeralCached = clusterStateCache.get(ctx);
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
          clusterStateCache.set(ctx, ephemState);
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

  // 4. Reschedule next alarm for earliest of pending timeout, enroll TTL, cert expiry, or ephemeral idle cleanup
  let nextAlarm = null;
  if (oldestRemaining !== null) {
    nextAlarm = Math.max(now + 1_000, nextExpiryAt ?? oldestRemaining + PENDING_SOCKET_TTL_MS + 100);
  }
  if (enrollState && !enrollState.burned && typeof enrollState.expiresAt === "number" && enrollState.expiresAt > now) {
    nextAlarm = nextAlarm === null ? enrollState.expiresAt : Math.min(nextAlarm, enrollState.expiresAt);
  }
  const earliestCert = getEarliestClusterCertExpiry(ctx);
  if (earliestCert !== null) {
    const certAlarm = Math.max(now + 1_000, earliestCert + 1);
    nextAlarm = nextAlarm === null ? certAlarm : Math.min(nextAlarm, certAlarm);
  }
  if (ephemeralNextAlarm !== null) {
    const idleAlarm = Math.max(now + 1_000, ephemeralNextAlarm);
    nextAlarm = nextAlarm === null ? idleAlarm : Math.min(nextAlarm, idleAlarm);
  }
  if (nextAlarm !== null && typeof ctx?.storage?.setAlarm === "function") {
    try {
      await ctx.storage.setAlarm(nextAlarm);
    } catch {}
  }
  return evicted + kickedClusterCount;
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

const roomClockCache = new WeakMap(); // ctx -> nowFn (only when custom deps.now is injected in tests)

function resolveCtxNow(ctx, deps = null) {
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

function parseSignalRoute(
  url,
  env,
  rawOrigin,
  baseHeaders = { "X-Robots-Tag": "noindex, nofollow" }
) {
  const origin = typeof rawOrigin === "string" ? rawOrigin.trim().toLowerCase() : "";
  const hasRoom = url.searchParams.has("room");
  const hasCluster = url.searchParams.has("cluster");
  const hasEnroll = url.searchParams.has("enroll");
  const modeCount = (hasRoom ? 1 : 0) + (hasCluster ? 1 : 0) + (hasEnroll ? 1 : 0);

  if (
    modeCount > 1 ||
    url.searchParams.getAll("room").length > 1 ||
    url.searchParams.getAll("cluster").length > 1 ||
    url.searchParams.getAll("enroll").length > 1 ||
    url.searchParams.getAll("role").length > 1
  ) {
    return {
      ok: false,
      response: new Response("Conflicting signaling query parameters", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }

  if (hasCluster) {
    const clusterId = (url.searchParams.get("cluster") || "").trim();
    if (!CLUSTER_ID_RE.test(clusterId)) {
      return {
        ok: false,
        response: new Response("Invalid cluster query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const rawRole = url.searchParams.get("role");
    const role = rawRole === null ? "" : rawRole.trim().toLowerCase();
    if (role !== "node" && role !== "viewer") {
      return {
        ok: false,
        response: new Response("Invalid cluster role query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    if (role === "node") {
      const hostAllowedOrigins = getHostAllowedOrigins(env);
      if (!hostAllowedOrigins.has(origin)) {
        return {
          ok: false,
          response: new Response("Forbidden host origin", {
            status: 403,
            headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
          }),
        };
      }
    } else if (hasClusterSubdomainBaseHostConfig(env)) {
      if (!isAllowedClusterViewerSubdomainOrigin(rawOrigin, clusterId, env)) {
        return {
          ok: false,
          response: new Response("Forbidden origin", {
            status: 403,
            headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
          }),
        };
      }
    }
    return { ok: true, mode: "cluster", clusterId, role, doName: `cluster:${clusterId}` };
  }

  if (hasEnroll) {
    const enrollId = (url.searchParams.get("enroll") || "").trim();
    if (!ENROLL_ID_RE.test(enrollId)) {
      return {
        ok: false,
        response: new Response("Invalid enroll query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const rawRole = url.searchParams.get("role");
    const role = rawRole === null ? "" : rawRole.trim().toLowerCase();
    if (role !== "controller" && role !== "joiner") {
      return {
        ok: false,
        response: new Response("Invalid enroll role query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const clusterIdParams = url.searchParams.getAll("clusterId");
    const clusterId = clusterIdParams.length === 1 ? clusterIdParams[0].trim() : "";
    if (clusterIdParams.length !== 1 || !CLUSTER_ID_RE.test(clusterId)) {
      return {
        ok: false,
        response: new Response("Missing or invalid clusterId query parameter", {
          status: 400,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    if (!hostAllowedOrigins.has(origin)) {
      return {
        ok: false,
        response: new Response("Forbidden host origin", {
          status: 403,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
    return { ok: true, mode: "enroll", enrollId, role, clusterId, doName: `enroll:${enrollId}` };
  }

  const roomId = (url.searchParams.get("room") || "").trim();
  if (!ROOM_ID_RE.test(roomId)) {
    return {
      ok: false,
      response: new Response("Missing or invalid room query parameter", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }

  const rawRole = url.searchParams.get("role");
  const roleHint = rawRole === null || rawRole === "" ? null : rawRole.trim().toLowerCase();
  if (roleHint !== null && roleHint !== "host" && roleHint !== "viewer") {
    return {
      ok: false,
      response: new Response("Invalid role query parameter", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      }),
    };
  }
  if (roleHint === "host") {
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    if (!hostAllowedOrigins.has(origin)) {
      return {
        ok: false,
        response: new Response("Forbidden host origin", {
          status: 403,
          headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
        }),
      };
    }
  }
  return { ok: true, mode: "room", roomId, roleHint, doName: roomId };
}

export function isAllowedSignalOrigin(url, env, rawOrigin) {
  const trimmedOrigin = typeof rawOrigin === "string" ? rawOrigin.trim() : "";
  if (!trimmedOrigin) return false;
  const originLower = trimmedOrigin.toLowerCase();
  const allowedOrigins = parseCsvSet(env?.ALLOWED_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  const useSubdomainClusterLock = hasClusterSubdomainBaseHostConfig(env);

  if (!useSubdomainClusterLock) {
    return allowedOrigins.has(originLower);
  }

  const hasRoom = url.searchParams.has("room");
  const hasCluster = url.searchParams.has("cluster");
  const hasEnroll = url.searchParams.has("enroll");
  const clusterParams = url.searchParams.getAll("cluster");
  const roleParams = url.searchParams.getAll("role");
  const rawRole = roleParams.length === 1 ? roleParams[0].trim().toLowerCase() : "";

  if (hasCluster && !hasRoom && !hasEnroll && roleParams.length === 1 && rawRole === "viewer") {
    if (clusterParams.length !== 1) return false;
    const rawClusterId = clusterParams[0];
    if (!CLUSTER_ID_RE.test(rawClusterId)) return false;
    // When CLUSTER_SUBDOMAIN_BASE_HOST is configured, cluster viewers MUST use
    // their exact cluster-bound subdomain origin and NEVER ALLOWED_ORIGINS.
    return isAllowedClusterViewerSubdomainOrigin(trimmedOrigin, rawClusterId, env);
  }

  return allowedOrigins.has(originLower);
}

async function schedulePendingAlarmIfNeeded(ctx, now, delayMs) {
  if (typeof ctx?.storage?.setAlarm !== "function") return;
  try {
    const existing =
      typeof ctx.storage.getAlarm === "function" ? await ctx.storage.getAlarm() : null;
    if (!existing || existing <= now) {
      await ctx.storage.setAlarm(now + delayMs);
    }
  } catch {}
}

async function handleInternalRoomRevoke(ctx, request) {
  const jsonHeaders = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Robots-Tag": "noindex, nofollow",
  };
  let payload = null;
  try {
    payload = await request.json();
  } catch {
    return new Response(JSON.stringify({ ok: false, error: "Invalid revoke payload" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }
  const kind = payload?.kind === "cluster" || payload?.kind === "room" ? payload.kind : null;
  const id = typeof payload?.id === "string" ? payload.id : null;
  if (
    !kind ||
    !id ||
    (kind === "cluster" && !CLUSTER_ID_RE.test(id)) ||
    (kind === "room" && !ROOM_ID_RE.test(id))
  ) {
    return new Response(JSON.stringify({ ok: false, error: "Invalid revoke target" }), {
      status: 400,
      headers: jsonHeaders,
    });
  }

  let closedSockets = 0;
  const sockets = typeof ctx?.getWebSockets === "function" ? Array.from(ctx.getWebSockets()) : [];
  for (const ws of sockets) {
    const att = readAttachment(ws);
    const alreadyClosed = Boolean(att?.closed);
    try {
      writeAttachment(ws, {
        ...(att || {}),
        role: null,
        peerId: null,
        nodeId: null,
        targetNodeId: null,
        closed: true,
      });
    } catch {}
    if (!alreadyClosed) {
      safeJsonSend(ws, {
        type: "error",
        code: "suspended",
        message: ABUSE_SUSPENDED_MESSAGE,
      });
    }
    try {
      ws.close(ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE);
    } catch {}
    if (!alreadyClosed) {
      closedSockets += 1;
    }
  }

  roomTurnCache.delete(ctx);
  roomHostAuthCache.delete(ctx);
  clusterStateCache.delete(ctx);
  clusterMldsaRateCache.delete(ctx);
  enrollStateCache.delete(ctx);

  if (typeof ctx?.storage?.delete === "function") {
    const keysToDelete = [
      "turnCache",
      "hostAuthHash",
      "clusterRevocationList",
      "clusterRoutingPolicy",
      "clusterViewerKeyPolicy",
      "clusterViewerKnockHash",
      "clusterEphemeral",
      "clusterEphemeralIdleAt",
      "enrollState",
    ];
    await Promise.allSettled(keysToDelete.map((k) => ctx.storage.delete(k)));
  }
  if (typeof ctx?.storage?.deleteAlarm === "function") {
    try {
      await ctx.storage.deleteAlarm();
    } catch {}
  }

  return new Response(JSON.stringify({ ok: true, kind, id, closedSockets }), {
    status: 200,
    headers: jsonHeaders,
  });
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
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Robots-Tag": "noindex, nofollow",
      },
    });
  }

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

  const rawOrigin = (request.headers.get("Origin") || "").trim();
  const origin = rawOrigin.toLowerCase();
  if (!isAllowedSignalOrigin(url, env, rawOrigin)) {
    return new Response("Forbidden origin", {
      status: 403,
      headers: { "X-Robots-Tag": "noindex, nofollow" },
    });
  }

  const route = parseSignalRoute(url, env, rawOrigin);
  if (!route.ok) {
    return route.response;
  }

  // Defense-in-depth env blocklist check when handleRoomFetch is invoked directly
  if (
    (route.mode === "cluster" && isAbuseBlockedByEnv(env, "cluster", route.clusterId).blocked) ||
    (route.mode === "room" && isAbuseBlockedByEnv(env, "room", route.roomId).blocked) ||
    (route.mode === "enroll" &&
      (isAbuseBlockedByEnv(env, "cluster", route.clusterId).blocked ||
        isAbuseBlockedByEnv(env, "enroll", route.enrollId).blocked))
  ) {
    return suspendedForbiddenResponse();
  }

  const now = resolveCtxNow(ctx, deps);
  if (deps?.ephemeralIdleCleanupMs !== undefined || env?.EPHEMERAL_IDLE_CLEANUP_MS !== undefined) {
    resolveEphemeralIdleMs(ctx, env, deps);
  }

  // ---- Cluster Room DO (mode: "cluster") ----
  if (route.mode === "cluster") {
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

  // ---- Single-Use Enrollment Relay DO (mode: "enroll") ----
  if (route.mode === "enroll") {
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

  // ---- Legacy Single-Host Share Room DO (mode: "room") ----
  const { roomId, roleHint } = route;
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

  await schedulePendingAlarmIfNeeded(ctx, now, PENDING_ALARM_DELAY_MS);
  return createUpgradeResponse(client);
}

async function handleClusterMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit }) {
  const { type } = msg;
  const clusterId = att.clusterId;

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
    if (nextCount > CONTROL_PLANE_RATE_MAX_FRAMES) {
      writeAttachment(ws, {
        ...cur,
        controlWindowStart: nextStart,
        controlCount: nextCount,
      });
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Control plane rate limit exceeded",
      });
      markClosedAndClose(ctx, ws, 1008, "Control plane rate limit exceeded", { now });
      return false;
    }
    writeAttachment(ws, {
      ...cur,
      controlWindowStart: nextStart,
      controlCount: nextCount,
    });
    return true;
  }

  function requireMldsaBudget() {
    if (!consumeMldsaVerifyBudget(ctx, now, 1)) {
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Too many verification attempts",
      });
      markClosedAndClose(ctx, ws, 1008, "Too many verification attempts", { now });
      return false;
    }
    return true;
  }

  // On EVERY message from an authenticated cluster node, re-verify certificate expiry and revocations.
  if (att.role === "node") {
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
      markClosedAndClose(ctx, ws, 1008, "Node certificate expired or revoked", {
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
          markClosedAndClose(ctx, ws, 1008, "Invalid routing policy signature", { now });
        }
        return;
      }
      await persistClusterField(ctx, state, "clusterRoutingPolicy", "routingPolicy", msg.routingPolicy);
      broadcastClusterTopology(ctx, clusterId, state, now, null, { includeFullPolicies: true });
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
          markClosedAndClose(ctx, ws, 1008, "Invalid revocation list signature", { now });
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
            markClosedAndClose(ctx, ws, 1008, "Invalid viewer key policy signature", { now });
          }
          return;
        }
        const prevHash = getEffectiveViewerKnockHash(state);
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
        if (prevHash && prevHash !== vkRes.payload.viewerKnockHash) {
          kickAllClusterViewersOnKeyRotation(ctx);
        } else if (currentKeyEpoch >= 1) {
          kickAllClusterViewersOnKeyRotation(ctx);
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
      const policyMode = state.routingPolicy?.payload?.mode || null;
      const pinnedNodeId =
        policyMode === "manual-pin" ? state.routingPolicy?.payload?.pinnedNodeId || null : null;
      const pinnedHealthy = Boolean(pinnedNodeId && healthyById.has(pinnedNodeId));

      let reroutedCount = 0;
      for (const vws of getClusterViewerSockets(ctx)) {
        const vAtt = readAttachment(vws);
        if (!vAtt || vAtt.closed || !vAtt.targetNodeId) continue;

        const currentNode = healthyById.get(vAtt.targetNodeId) || null;
        let needsReroute = false;

        if (!currentNode) {
          needsReroute = true;
        } else if (policyMode === "manual-pin") {
          // Only reroute in manual-pin mode if the pinned node is healthy and viewer is not on it.
          needsReroute = pinnedHealthy && vAtt.targetNodeId !== pinnedNodeId;
        } else {
          const desired = selectRouteTarget(state.routingPolicy, healthyWebNodes, {
            viewerSeedHex: vAtt.viewerSeedHex || "",
            requestedVariant: vAtt.requestedVariant || null,
          });
          if (desired) {
            const currentSlot = getEffectiveNodeVariant(currentNode, state.routingPolicy);
            const desiredSlot = getEffectiveNodeVariant(desired, state.routingPolicy);
            needsReroute = currentSlot !== desiredSlot;
          }
        }

        if (!needsReroute) continue;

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
          markClosedAndClose(ctx, targetViewer, 1000, "Join request declined", { notify: false, now });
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
      markClosedAndClose(ctx, ws, 1008, "Already registered", { now });
      return;
    }

    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, {
      type: "error",
      code: "unknown_type",
      message: "Unsupported cluster signaling message type",
    });
    return;
  }

  // ---- Authenticated Cluster Viewer ----
  if (att.role === "viewer") {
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
      type === "cluster-reroute-viewers"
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
      markClosedAndClose(ctx, ws, 1008, "Already registered", { now });
      return;
    }

    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, {
      type: "error",
      code: "unknown_type",
      message: "Unsupported cluster signaling message type",
    });
    return;
  }

  // ---- Pending (Unauthenticated) Cluster Socket ----
  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "cluster-node-auth") {
    if (att.pendingRole !== "node") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow node authentication",
      });
      markClosedAndClose(ctx, ws, 1008, "Role mismatch", { now });
      return;
    }
    // Synchronously lock out concurrent pipelined cluster-node-auth frames and burn challengeNonce BEFORE any await.
    if (att.authenticating || typeof att.challengeNonce !== "string" || !att.challengeNonce) {
      safeJsonSend(ws, {
        type: "error",
        code: "auth_failed",
        message: "Authentication already in progress or challenge already consumed",
      });
      markClosedAndClose(ctx, ws, 1008, "Duplicate authentication attempt", { now });
      return;
    }
    const challengeNonce = att.challengeNonce;
    writeAttachment(ws, {
      ...att,
      authenticating: true,
      challengeNonce: null,
    });

    const hostAllowedOrigins = getHostAllowedOrigins(env);
    const socketOrigin = typeof att.origin === "string" ? att.origin.trim().toLowerCase() : "";
    if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden_origin",
        message: "Origin is not allowed to connect as a cluster node",
      });
      markClosedAndClose(ctx, ws, 1008, "Forbidden host origin", { now });
      return;
    }
    if (typeof att.connectedAt === "number" && now - att.connectedAt > CLUSTER_AUTH_TIMEOUT_MS) {
      safeJsonSend(ws, {
        type: "error",
        code: "auth_failed",
        message: "Node authentication challenge timed out",
      });
      markClosedAndClose(ctx, ws, 1008, "Authentication timeout", { now });
      return;
    }

    const state = await loadClusterState(ctx);
    const postLoadAtt = readAttachment(ws);
    if (!postLoadAtt || postLoadAtt.closed || postLoadAtt.role !== null) return;

    let { revEpoch, revokedSet } = getRevocationInfo(state);
    let policyEpoch = getPolicyEpoch(state);
    let viewerKeyEpoch = getViewerKeyEpoch(state);
    let policyOrRevUpdated = false;

    if (!requireMldsaBudget()) return;
    // Cumulative revocation check: enforce revokedNodeIds and expiry (minEpoch: 0 keeps unrevoked peers alive).
    const certRes = verifyNodeCertificate(msg.cert, {
      expectedClusterId: clusterId,
      now,
      minEpoch: 0,
      revokedNodeIds: revokedSet,
    });
    if (!certRes.ok) {
      safeJsonSend(ws, {
        type: "error",
        code: "auth_failed",
        message: certRes.error,
      });
      markClosedAndClose(ctx, ws, 1008, "Authentication failed", { now });
      return;
    }

    if (!requireMldsaBudget()) return;
    const chalRes = verifyChallenge(msg.challengeSigB64, certRes.nodePubKey, {
      purpose: "signal-node-auth",
      clusterId,
      nodeId: certRes.payload.nodeId,
      nonce: challengeNonce,
      ts: msg.ts,
      now,
    });
    if (!chalRes.ok) {
      safeJsonSend(ws, {
        type: "error",
        code: "auth_failed",
        message: chalRes.error,
      });
      markClosedAndClose(ctx, ws, 1008, "Authentication failed", { now });
      return;
    }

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
      clusterStateCache.set(ctx, state);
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
          safeJsonSend(ws, {
            type: "error",
            code: "auth_failed",
            message: revRes.error,
          });
          markClosedAndClose(ctx, ws, 1008, "Authentication failed", { now });
          return;
        }
      } else if (state.revocationList === null || revRes.payload.epoch > revEpoch) {
        await persistClusterField(ctx, state, "clusterRevocationList", "revocationList", msg.revocationList);
        ({ revEpoch, revokedSet } = getRevocationInfo(state));
        policyOrRevUpdated = true;
        kickedDuringAuth = kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now, ws);

        // Re-check authenticating node's own certificate against the newly persisted revocation list
        if (revokedSet.has(certRes.payload.nodeId)) {
          if (kickedDuringAuth.length > 0) {
            broadcastClusterTopology(ctx, clusterId, state, now, ws, { includeFullPolicies: true });
          }
          safeJsonSend(ws, {
            type: "error",
            code: "auth_failed",
            message: "Node certificate revoked by updated revocation list",
          });
          markClosedAndClose(ctx, ws, 1008, "Certificate revoked", { now });
          return;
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
          safeJsonSend(ws, {
            type: "error",
            code: "auth_failed",
            message: polRes.error,
          });
          markClosedAndClose(ctx, ws, 1008, "Authentication failed", { now });
          return;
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
          safeJsonSend(ws, {
            type: "error",
            code: "auth_failed",
            message: vkRes.error,
          });
          markClosedAndClose(ctx, ws, 1008, "Authentication failed", { now });
          return;
        }
      } else if (vkRes.payload.keyEpoch > viewerKeyEpoch) {
        const prevHash = getEffectiveViewerKnockHash(state);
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
        viewerKeyEpoch = getViewerKeyEpoch(state);
        policyOrRevUpdated = true;
        if (prevHash && prevHash !== vkRes.payload.viewerKnockHash) {
          kickAllClusterViewersOnKeyRotation(ctx);
        }
      }
    } else if (msg.viewerKnockHash !== undefined && msg.viewerKnockHash !== null) {
      // Legacy unsigned viewerKnockHash fallback: ONLY allowed for control role when no signed viewerKeyPolicy exists.
      if (certRes.payload.role !== "control") {
        safeJsonSend(ws, {
          type: "error",
          code: "auth_failed",
          message: "Only control nodes can configure viewer knock hash",
        });
        markClosedAndClose(ctx, ws, 1008, "Forbidden viewer knock update", { now });
        return;
      }
      if (typeof msg.viewerKnockHash !== "string" || !SHA512_HEX_RE.test(msg.viewerKnockHash)) {
        safeJsonSend(ws, {
          type: "error",
          code: "auth_failed",
          message: "Invalid viewer knock hash",
        });
        markClosedAndClose(ctx, ws, 1008, "Invalid viewer knock hash", { now });
        return;
      }
      if (state.viewerKeyPolicy === null) {
        const prevHash = getEffectiveViewerKnockHash(state);
        await persistClusterField(ctx, state, "clusterViewerKnockHash", "viewerKnockHash", msg.viewerKnockHash);
        if (prevHash && prevHash !== msg.viewerKnockHash) {
          kickAllClusterViewersOnKeyRotation(ctx);
        }
      }
    }

    // Reap expired or revoked nodes BEFORE checking MAX_CLUSTER_NODES so expired sockets never lock out new nodes.
    kickRevokedOrExpiredClusterNodes(ctx, clusterId, state, now, ws);

    // If same nodeId is already connected, signal node_replaced, close old socket cleanly (1000), and failover its viewers.
    const existingSameNode = findClusterNodeById(ctx, certRes.payload.nodeId, ws);
    if (existingSameNode) {
      const oldAtt = readAttachment(existingSameNode);
      if (oldAtt) {
        writeAttachment(existingSameNode, {
          ...oldAtt,
          role: null,
          nodeId: null,
          closed: true,
        });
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
      safeJsonSend(ws, {
        type: "error",
        code: "cluster_full",
        message: "Cluster has reached its maximum node limit",
      });
      markClosedAndClose(ctx, ws, 1008, "Cluster full", { now });
      return;
    }

    const wantServeWeb = canServeWebRole(certRes.payload.role) && Boolean(msg.serveWeb);
    const nodeViewerKeyEpoch =
      Number.isSafeInteger(msg.viewerKeyEpoch) && msg.viewerKeyEpoch >= 1
        ? msg.viewerKeyEpoch
        : Number.isSafeInteger(msg.viewerKeyPolicy?.payload?.keyEpoch) &&
            msg.viewerKeyPolicy.payload.keyEpoch >= 1
          ? msg.viewerKeyPolicy.payload.keyEpoch
          : 0;

    // Bind authenticated node synchronously with serveWeb: false BEFORE awaiting TURN credentials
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
      safeJsonSend(ws, {
        type: "error",
        code: "cert_invalid",
        message: "Node certificate expired or revoked",
      });
      markClosedAndClose(ctx, ws, 1008, "Node certificate expired or revoked", { now });
      return;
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
      nodes: readyNodes,
    });

    // Activate serveWeb ONLY AFTER cluster-node-ready is sent (or stay false until cluster-node-state { serveWeb: true }).
    if (activateServeWebNow) {
      writeAttachment(ws, {
        ...(readAttachment(ws) || latestAtt),
        serveWeb: true,
      });
    }

    await scheduleClusterAlarmIfNeeded(ctx, now, state);
    broadcastClusterTopology(ctx, clusterId, state, now, null, {
      includeFullPolicies: policyOrRevUpdated,
    });
    return;
  }

  if (type === "cluster-viewer-join") {
    if (att.pendingRole !== "viewer") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow viewer join",
      });
      markClosedAndClose(ctx, ws, 1008, "Role mismatch", { now });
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
      markClosedAndClose(ctx, ws, 1008, "Forbidden viewer origin", { now });
      return;
    }
    if (typeof att.connectedAt === "number" && now - att.connectedAt > CLUSTER_AUTH_TIMEOUT_MS) {
      safeJsonSend(ws, {
        type: "error",
        code: "auth_failed",
        message: "Viewer join timed out",
      });
      markClosedAndClose(ctx, ws, 1008, "Join timeout", { now });
      return;
    }

    const state = await loadClusterState(ctx);
    const postLoadAtt = readAttachment(ws);
    if (!postLoadAtt || postLoadAtt.closed || postLoadAtt.role !== null) return;

    // 1. Verify zero-knowledge viewer knock proof FIRST before slot/TURN/node inspection
    const effectiveKnockHash = getEffectiveViewerKnockHash(state);
    if (typeof effectiveKnockHash !== "string" || !SHA512_HEX_RE.test(effectiveKnockHash)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Cluster viewer access is not configured",
      });
      markClosedAndClose(ctx, ws, 1008, "Viewer access not configured", { now });
      return;
    }
    const knockToken = typeof msg.knockToken === "string" ? msg.knockToken : "";
    if (!SHA512_HEX_RE.test(knockToken)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Missing or invalid cluster knock proof",
      });
      markClosedAndClose(ctx, ws, 1008, "Invalid knock proof", { now });
      return;
    }
    const computedKnockHash = sha512Hex(`phx-cluster-knock-hash-v1:${knockToken}`);
    if (!constantTimeEqualHex(computedKnockHash, effectiveKnockHash)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Invalid cluster knock proof",
      });
      markClosedAndClose(ctx, ws, 1008, "Invalid knock proof", { now });
      return;
    }

    const viewerSeedHex =
      typeof msg.viewerSeedHex === "string" && VIEWER_SEED_HEX_RE.test(msg.viewerSeedHex.trim())
        ? msg.viewerSeedHex.trim().toLowerCase()
        : generateRandomHex(32);
    const rawReqVariant =
      typeof msg.requestedVariant === "string" ? msg.requestedVariant.trim().toLowerCase() : "";
    const requestedVariant = VALID_VARIANTS.includes(rawReqVariant) ? rawReqVariant : null;

    // Background signaling WS reattach for an already-live P2P viewer (no duplicate peer-joined / offer).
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
        markClosedAndClose(ctx, ws, 1008, "Cluster full", { now });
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
      broadcastClusterTopology(ctx, clusterId, state, now);
      return;
    }

    // 2. Gather healthy web nodes (enforcing role, active viewerKeyEpoch, and MAX_VIEWERS_PER_NODE cap)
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
      markClosedAndClose(ctx, ws, 1000, closeReason, { notify: false, now });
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
      markClosedAndClose(ctx, ws, 1008, "Cluster full", { now });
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
      markClosedAndClose(ctx, ws, 1000, "All web nodes are at viewer capacity", { notify: false, now });
      return;
    }

    const targetNodeWs = findClusterNodeById(ctx, chosen.nodeId, ws);
    if (!targetNodeWs) {
      safeJsonSend(ws, {
        type: "host-offline",
        clusterId,
        reason: "no-nodes",
      });
      markClosedAndClose(ctx, ws, 1000, "No healthy web nodes available", { notify: false, now });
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

    // Bind viewer synchronously as not yet admitted; omit TURN credentials until the host sends an offer.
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
    return;
  }

  if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
  safeJsonSend(ws, {
    type: "error",
    code: "not_in_room",
    message: "Authenticate before sending cluster messages",
  });
}

async function handleEnrollMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit }) {
  const { type } = msg;
  const enrollId = att.enrollId;
  const enrollState = await loadEnrollState(ctx);
  const curAtt = readAttachment(ws);
  if (!curAtt || curAtt.closed) return;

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
    markClosedAndClose(ctx, ws, 1008, "Enrollment expired", { notify: false, now });
    closeAllEnrollSockets(ctx, 1008, "Enrollment expired", errFrame);
    return;
  }

  if (type === "ping") {
    if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
    safeJsonSend(ws, { type: "pong" });
    return;
  }

  if (type === "enroll-open") {
    if (curAtt.role !== null) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
      markClosedAndClose(ctx, ws, 1008, "Already registered", { now });
      return;
    }
    if (curAtt.pendingRole !== "controller") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow enroll-open",
      });
      markClosedAndClose(ctx, ws, 1008, "Role mismatch", { now });
      return;
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    const socketOrigin = typeof curAtt.origin === "string" ? curAtt.origin.trim().toLowerCase() : "";
    if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden_origin",
        message: "Origin is not allowed to open an enrollment session",
      });
      markClosedAndClose(ctx, ws, 1008, "Forbidden host origin", { now });
      return;
    }
    if (curAtt.opening) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Enrollment open already in progress" });
      markClosedAndClose(ctx, ws, 1008, "Already opening", { now });
      return;
    }
    if (findEnrollSocketByRole(ctx, "controller", ws) || enrollState.enrollKnockHash) {
      safeJsonSend(ws, {
        type: "error",
        code: "enroll_exists",
        message: "Enrollment session already initialized",
      });
      markClosedAndClose(ctx, ws, 1008, "Enrollment exists", { now });
      return;
    }
    if (typeof msg.enrollKnockHash !== "string" || !SHA512_HEX_RE.test(msg.enrollKnockHash)) {
      safeJsonSend(ws, {
        type: "error",
        code: "invalid_knock_hash",
        message: "Invalid enrollment knock hash",
      });
      markClosedAndClose(ctx, ws, 1008, "Invalid knock hash", { now });
      return;
    }

    if (typeof msg.clusterId !== "string" || !CLUSTER_ID_RE.test(msg.clusterId)) {
      safeJsonSend(ws, {
        type: "error",
        code: "invalid_cluster_id",
        message: "Missing or invalid cluster ID",
      });
      markClosedAndClose(ctx, ws, 1008, "Invalid cluster ID", { now });
      return;
    }
    if (!curAtt.queryClusterId || curAtt.queryClusterId !== msg.clusterId) {
      safeJsonSend(ws, {
        type: "error",
        code: "cluster_mismatch",
        message: "Cluster ID does not match enrollment query",
      });
      markClosedAndClose(ctx, ws, 1008, "Cluster mismatch", { now });
      return;
    }
    if (!consumeMldsaVerifyBudget(ctx, now, 1)) {
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Too many verification attempts",
      });
      markClosedAndClose(ctx, ws, 1008, "Too many verification attempts", { now });
      return;
    }
    const proofRes = verifyEnrollOpenProof(
      {
        rootPubKeyB64: msg.rootPubKeyB64,
        enrollOpenSigB64: msg.enrollOpenSigB64,
      },
      {
        expectedEnrollId: enrollId,
        expectedEnrollKnockHash: msg.enrollKnockHash,
        expectedClusterId: msg.clusterId,
      }
    );
    if (!proofRes.ok) {
      safeJsonSend(ws, {
        type: "error",
        code: "auth_failed",
        message: proofRes.error,
      });
      markClosedAndClose(ctx, ws, 1008, "Authentication failed", { now });
      return;
    }
    const enrollClusterId = proofRes.derivedClusterId;

    // Lock socket synchronously before awaiting blocklist lookup
    writeAttachment(ws, {
      ...curAtt,
      opening: true,
    });

    const clusterBlock = await isAbuseBlocked(env, "cluster", enrollClusterId);
    const postBlockAtt = readAttachment(ws);
    if (!postBlockAtt || postBlockAtt.closed || postBlockAtt.role !== null) return;
    if (clusterBlock.blocked) {
      safeJsonSend(ws, {
        type: "error",
        code: "suspended",
        message: ABUSE_SUSPENDED_MESSAGE,
      });
      markClosedAndClose(ctx, ws, ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE, {
        notify: false,
        now,
      });
      return;
    }
    const postBlockEnroll = await loadEnrollState(ctx);
    if (findEnrollSocketByRole(ctx, "controller", ws) || postBlockEnroll.enrollKnockHash || isEnrollExpiredOrBurned(postBlockEnroll, now)) {
      safeJsonSend(ws, {
        type: "error",
        code: "enroll_exists",
        message: "Enrollment session already initialized",
      });
      markClosedAndClose(ctx, ws, 1008, "Enrollment exists", { now });
      return;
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
      try {
        await ctx.storage.setAlarm(expiresAt);
      } catch {}
    }

    const iceServers = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
    const postAtt = readAttachment(ws);
    if (!postAtt || postAtt.closed || postAtt.role !== "controller") return;
    const latestEnroll = await loadEnrollState(ctx);
    if (isEnrollExpiredOrBurned(latestEnroll, now)) return;

    safeJsonSend(ws, {
      type: "enroll-ready",
      enrollId,
      expiresAt,
      iceServers,
    });
    return;
  }

  if (type === "enroll-join") {
    if (curAtt.role !== null) {
      safeJsonSend(ws, { type: "error", code: "already_registered", message: "Socket already bound" });
      markClosedAndClose(ctx, ws, 1008, "Already registered", { now });
      return;
    }
    if (curAtt.pendingRole !== "joiner") {
      safeJsonSend(ws, {
        type: "error",
        code: "role_mismatch",
        message: "Socket role query parameter does not allow enroll-join",
      });
      markClosedAndClose(ctx, ws, 1008, "Role mismatch", { now });
      return;
    }
    const hostAllowedOrigins = getHostAllowedOrigins(env);
    const socketOrigin = typeof curAtt.origin === "string" ? curAtt.origin.trim().toLowerCase() : "";
    if (!socketOrigin || !hostAllowedOrigins.has(socketOrigin)) {
      safeJsonSend(ws, {
        type: "error",
        code: "forbidden_origin",
        message: "Origin is not allowed to join an enrollment session",
      });
      markClosedAndClose(ctx, ws, 1008, "Forbidden host origin", { now });
      return;
    }
    const controllerWs = findEnrollSocketByRole(ctx, "controller", ws);
    if (!controllerWs || !enrollState.enrollKnockHash) {
      safeJsonSend(ws, {
        type: "error",
        code: "enroll_not_found",
        message: "Enrollment session is not open",
      });
      markClosedAndClose(ctx, ws, 1008, "Enrollment not found", { now });
      return;
    }
    const knockToken = typeof msg.enrollKnockToken === "string" ? msg.enrollKnockToken : "";
    if (!SHA512_HEX_RE.test(knockToken)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Missing or invalid enrollment knock proof",
      });
      markClosedAndClose(ctx, ws, 1008, "Invalid enrollment knock proof", { now });
      return;
    }
    const computedHash = sha512Hex(`phx-enroll-knock-hash-v1:${knockToken}`);
    if (!constantTimeEqualHex(computedHash, enrollState.enrollKnockHash)) {
      safeJsonSend(ws, {
        type: "error",
        code: "unauthorized",
        message: "Invalid enrollment knock proof",
      });
      markClosedAndClose(ctx, ws, 1008, "Invalid enrollment knock proof", { now });
      return;
    }
    let joinClusterId = curAtt.queryClusterId || null;
    if (msg.clusterId !== undefined && msg.clusterId !== null) {
      if (typeof msg.clusterId !== "string" || !CLUSTER_ID_RE.test(msg.clusterId)) {
        safeJsonSend(ws, {
          type: "error",
          code: "invalid_cluster_id",
          message: "Invalid cluster ID",
        });
        markClosedAndClose(ctx, ws, 1008, "Invalid cluster ID", { now });
        return;
      }
      if (!joinClusterId || joinClusterId !== msg.clusterId) {
        safeJsonSend(ws, {
          type: "error",
          code: "cluster_mismatch",
          message: "Cluster ID does not match enrollment query",
        });
        markClosedAndClose(ctx, ws, 1008, "Cluster mismatch", { now });
        return;
      }
      joinClusterId = msg.clusterId;
    }
    if (!enrollState.clusterId || !joinClusterId || enrollState.clusterId !== joinClusterId) {
      safeJsonSend(ws, {
        type: "error",
        code: "cluster_mismatch",
        message: "Cluster ID does not match enrollment session",
      });
      markClosedAndClose(ctx, ws, 1008, "Cluster mismatch", { now });
      return;
    }
    const clusterBlock = await isAbuseBlocked(env, "cluster", enrollState.clusterId);
    const postBlockAtt = readAttachment(ws);
    if (!postBlockAtt || postBlockAtt.closed || postBlockAtt.role !== null) return;
    if (clusterBlock.blocked) {
      const suspendedFrame = {
        type: "error",
        code: "suspended",
        message: ABUSE_SUSPENDED_MESSAGE,
      };
      safeJsonSend(ws, suspendedFrame);
      markClosedAndClose(ctx, ws, ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE, {
        notify: false,
        now,
      });
      closeAllEnrollSockets(ctx, ABUSE_SUSPENDED_CLOSE_CODE, ABUSE_SUSPENDED_MESSAGE, suspendedFrame);
      return;
    }
    if (findEnrollSocketByRole(ctx, "joiner", ws)) {
      safeJsonSend(ws, {
        type: "error",
        code: "enroll_full",
        message: "Enrollment session already has an active joiner",
      });
      markClosedAndClose(ctx, ws, 1008, "Enrollment full", { now });
      return;
    }

    writeAttachment(ws, {
      ...curAtt,
      mode: "enroll",
      role: "joiner",
      pendingRole: null,
      registeredAt: now,
    });

    const iceServers = await getCachedRoomIceServers(ctx, env, fetchImpl, now);
    const postAtt = readAttachment(ws);
    if (!postAtt || postAtt.closed || postAtt.role !== "joiner") return;
    const liveController = findEnrollSocketByRole(ctx, "controller", ws);
    const latestEnroll = await loadEnrollState(ctx);
    if (!liveController || isEnrollExpiredOrBurned(latestEnroll, now)) {
      markClosedAndClose(ctx, ws, 1008, "Enrollment closed", { notify: false, now });
      return;
    }

    safeJsonSend(ws, {
      type: "enroll-joined",
      enrollId,
      iceServers,
    });
    safeJsonSend(liveController, {
      type: "enroll-peer-joined",
      enrollId,
    });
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
      safeJsonSend(ws, {
        type: "error",
        code: "not_in_room",
        message: "Complete enrollment handshake first",
      });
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
      safeJsonSend(ws, {
        type: "error",
        code: "peer_not_found",
        message: "Enrollment peer is not connected",
      });
      return;
    }
    safeJsonSend(otherWs, {
      type: "signal",
      from: curAtt.role,
      payload: sanitized.payload,
    });
    return;
  }

  if (!checkSocketRateLimit(SIGNAL_RATE_MAX_FRAMES)) return;
  safeJsonSend(ws, {
    type: "error",
    code: "unknown_type",
    message: "Unsupported enrollment signaling message type",
  });
}

export async function handleRoomMessage(ctx, env, ws, message, deps = {}) {
  const fetchImpl = deps.fetch || globalThis.fetch;
  const now = resolveCtxNow(ctx, deps);
  if (deps?.ephemeralIdleCleanupMs !== undefined || env?.EPHEMERAL_IDLE_CLEANUP_MS !== undefined) {
    resolveEphemeralIdleMs(ctx, env, deps);
  }

  if (typeof message !== "string") {
    safeJsonSend(ws, {
      type: "error",
      code: "invalid_message",
      message: "Binary signaling frames unsupported",
    });
    markClosedAndClose(ctx, ws, 1003, "Binary signaling frames unsupported", { now });
    return;
  }

  if (utf8Encoder.encode(message).byteLength > MAX_SIGNAL_BYTES) {
    safeJsonSend(ws, {
      type: "error",
      code: "message_too_big",
      message: "Signaling message exceeds 64 KiB limit",
    });
    markClosedAndClose(ctx, ws, 1009, "Message too big", { now });
    return;
  }

  let msg;
  try {
    msg = JSON.parse(message);
  } catch {
    safeJsonSend(ws, { type: "error", code: "invalid_json", message: "Invalid JSON message" });
    markClosedAndClose(ctx, ws, 1003, "Invalid JSON", { now });
    return;
  }

  if (!msg || typeof msg !== "object" || Array.isArray(msg)) {
    safeJsonSend(ws, { type: "error", code: "invalid_message", message: "Expected JSON object" });
    markClosedAndClose(ctx, ws, 1008, "Invalid message", { now });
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
        signalWindowStart: nextWindowStart,
        signalCount: nextCount,
      });
      safeJsonSend(ws, {
        type: "error",
        code: "rate_limited",
        message: "Signal rate limit exceeded",
      });
      markClosedAndClose(ctx, ws, 1008, "Signal rate limit exceeded", { now });
      return false;
    }
    writeAttachment(ws, {
      ...curAtt,
      signalWindowStart: nextWindowStart,
      signalCount: nextCount,
    });
    return true;
  }

  if (att.mode === "cluster") {
    try {
      await handleClusterMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit });
    } catch {
      safeJsonSend(ws, {
        type: "error",
        code: "storage_error",
        message: "Cluster state unavailable",
      });
      markClosedAndClose(ctx, ws, 1011, "Storage unavailable", { now });
    }
    return;
  }

  if (att.mode === "enroll") {
    try {
      await handleEnrollMessage(ctx, env, ws, att, msg, { fetchImpl, now, checkSocketRateLimit });
    } catch {
      safeJsonSend(ws, {
        type: "error",
        code: "storage_error",
        message: "Enrollment state unavailable",
      });
      markClosedAndClose(ctx, ws, 1011, "Storage unavailable", { now });
    }
    return;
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

export function handleRoomClose(ctx, ws, deps = {}) {
  const att = readAttachment(ws);
  if (!att || att.closed) {
    safeClose(ws, 1000, "Closed");
    return;
  }

  const now = resolveCtxNow(ctx, deps);
  writeAttachment(ws, {
    ...att,
    role: null,
    peerId: null,
    nodeId: null,
    targetNodeId: null,
    closed: true,
  });

  if (att.mode === "cluster") {
    const cached = clusterStateCache.get(ctx);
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
    return;
  }

  if (att.mode === "enroll") {
    handleEnrollDisconnect(ctx, ws, att);
    safeClose(ws, 1000, "Closed");
    return;
  }

  notifyPeerDisconnected(ctx, ws, att.role, att.peerId, "Host offline");
  safeClose(ws, 1000, "Closed");
}

async function handleAdminRevoke(request, env, baseHeaders) {
  const configuredSecret =
    typeof env?.ADMIN_REVOKE_SECRET === "string" ? env.ADMIN_REVOKE_SECRET.trim() : "";
  if (
    configuredSecret.length < ADMIN_REVOKE_SECRET_MIN_LEN ||
    /\s/.test(configuredSecret) ||
    CONTROL_CHAR_RE.test(configuredSecret)
  ) {
    return new Response("Not Found", {
      status: 404,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (request.method !== "POST") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: {
        ...baseHeaders,
        Allow: "POST",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  if (request.headers.has("Origin")) {
    return new Response("Forbidden", {
      status: 403,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const authHeader = (request.headers.get("Authorization") || "").trim();
  const bearerMatch = /^Bearer\s+(\S+)$/.exec(authHeader);
  if (!bearerMatch) {
    return new Response("Unauthorized", {
      status: 401,
      headers: {
        ...baseHeaders,
        "WWW-Authenticate": "Bearer",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  const secretOk = await constantTimeEqualSecretSha256(bearerMatch[1], configuredSecret);
  if (!secretOk) {
    return new Response("Unauthorized", {
      status: 401,
      headers: {
        ...baseHeaders,
        "WWW-Authenticate": "Bearer",
        "Content-Type": "text/plain; charset=utf-8",
      },
    });
  }

  const bodyRead = await readRequestBytesWithCap(request, ADMIN_REVOKE_MAX_BODY_BYTES);
  if (!bodyRead.ok) {
    return new Response("Payload Too Large", {
      status: 413,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  let parsed;
  try {
    parsed = JSON.parse(utf8Decoder.decode(bodyRead.bytes));
  } catch {
    return new Response("Invalid JSON body", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return new Response("Expected JSON object", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const allowedKeys = new Set(["kind", "id", "reason"]);
  for (const key of Object.keys(parsed)) {
    if (!allowedKeys.has(key)) {
      return new Response("Unexpected field in revoke payload", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  }

  const { kind, id, reason } = parsed;
  if (kind !== "cluster" && kind !== "room") {
    return new Response("Invalid kind field", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }
  if (
    typeof id !== "string" ||
    (kind === "cluster" && !CLUSTER_ID_RE.test(id)) ||
    (kind === "room" && !ROOM_ID_RE.test(id))
  ) {
    return new Response("Invalid target id", {
      status: 400,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }
  if (reason !== undefined && reason !== null) {
    if (typeof reason !== "string" || reason.length > 256 || CONTROL_CHAR_RE.test(reason)) {
      return new Response("Invalid reason field", {
        status: 400,
        headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  }

  const doName = kind === "cluster" ? `cluster:${id}` : id;
  const doId = env.SIGNAL_ROOMS.idFromName(doName);
  const stub = env.SIGNAL_ROOMS.get(doId);
  const internalReq = new Request("https://internal.signal/__internal/revoke", {
    method: "POST",
    headers: {
      "X-Internal-Revoke": "1",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      kind,
      id,
      ...(typeof reason === "string" && reason ? { reason } : {}),
    }),
  });
  const doRes = await stub.fetch(internalReq);
  const respHeaders = new Headers(doRes.headers);
  for (const [k, v] of Object.entries(baseHeaders)) {
    respHeaders.set(k, v);
  }
  if (!respHeaders.has("Content-Type")) {
    respHeaders.set("Content-Type", "application/json; charset=utf-8");
  }
  return new Response(doRes.body, {
    status: doRes.status,
    headers: respHeaders,
  });
}

export async function handleWorkerFetch(request, env) {
  const url = new URL(request.url);
  const baseHeaders = { "X-Robots-Tag": "noindex, nofollow", "Cache-Control": "no-store" };

  if (request.headers.has("X-Internal-Revoke")) {
    return new Response("Forbidden", {
      status: 403,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  if (url.pathname === "/__admin/revoke") {
    return handleAdminRevoke(request, env, baseHeaders);
  }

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

  const rawOrigin = (request.headers.get("Origin") || "").trim();
  if (!isAllowedSignalOrigin(url, env, rawOrigin)) {
    return new Response("Forbidden origin", {
      status: 403,
      headers: { ...baseHeaders, "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const route = parseSignalRoute(url, env, rawOrigin, baseHeaders);
  if (!route.ok) {
    return route.response;
  }

  if (route.mode === "cluster") {
    const blocked = await isAbuseBlocked(env, "cluster", route.clusterId);
    if (blocked.blocked) {
      return suspendedForbiddenResponse(baseHeaders);
    }
  } else if (route.mode === "room") {
    const blocked = await isAbuseBlocked(env, "room", route.roomId);
    if (blocked.blocked) {
      return suspendedForbiddenResponse(baseHeaders);
    }
  } else if (route.mode === "enroll") {
    const blockedCluster = await isAbuseBlocked(env, "cluster", route.clusterId);
    if (blockedCluster.blocked) {
      return suspendedForbiddenResponse(baseHeaders);
    }
    const blockedEnroll = await isAbuseBlocked(env, "enroll", route.enrollId);
    if (blockedEnroll.blocked) {
      return suspendedForbiddenResponse(baseHeaders);
    }
  }

  const id = env.SIGNAL_ROOMS.idFromName(route.doName);
  const stub = env.SIGNAL_ROOMS.get(id);
  return stub.fetch(request);
}
