// ============================================================================
// Edge Auth, Strict Origin / CSRF Guards, and Per-IP Brute-Force Backoff
// ============================================================================

export const SESSION_ID_RE = /^[A-Za-z0-9_-]{22,32}$/;
export const SECRET_RE = /^[A-Za-z0-9_-]{32,128}$/;
export const HASH_B64_RE = /^[A-Za-z0-9_-]{43}$/;
export const MCP_CLIENT_SID_RE = /^[A-Za-z0-9_-]{16,64}$/;
export const MCP_PATH_RE = /^\/v1\/mcp\/([A-Za-z0-9_-]{22,32})$/;
export const MAX_POST_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB safety ceiling

export const NO_STORE_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "X-Robots-Tag": "noindex, nofollow",
  "Referrer-Policy": "no-referrer",
});

const textEnc = new TextEncoder();

export function jsonErrorResponse(status, message, extraHeaders = {}) {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32000, message },
    }),
    {
      status,
      headers: {
        ...NO_STORE_HEADERS,
        "Content-Type": "application/json; charset=utf-8",
        ...extraHeaders,
      },
    }
  );
}

export function plainResponse(status, text, extraHeaders = {}) {
  return new Response(text, {
    status,
    headers: {
      ...NO_STORE_HEADERS,
      "Content-Type": "text/plain; charset=utf-8",
      ...extraHeaders,
    },
  });
}

export function parseCsvSet(raw, fallback = []) {
  const s = typeof raw === "string" ? raw : "";
  const items = s
    .split(",")
    .map((x) => x.trim().toLowerCase())
    .filter(Boolean);
  return new Set(items.length ? items : fallback);
}

export function bytesToBase64Url(bytes) {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function randomBase64Url(byteLen = 16) {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

export async function sha256Base64Url(text) {
  const digest = await crypto.subtle.digest("SHA-256", textEnc.encode(String(text || "")));
  return bytesToBase64Url(new Uint8Array(digest));
}

export function constantTimeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function parseBearerToken(authHeader) {
  if (typeof authHeader !== "string") return null;
  const trimmed = authHeader.trim();
  if (!/^Bearer\s+/i.test(trimmed)) return null;
  const raw = trimmed.replace(/^Bearer\s+/i, "").trim();
  if (!raw.startsWith("phx_mcp_")) return null;
  const rest = raw.slice("phx_mcp_".length);
  const dot = rest.indexOf(".");
  if (dot <= 0 || dot !== rest.lastIndexOf(".")) return null;
  const sessionId = rest.slice(0, dot);
  const secret = rest.slice(dot + 1);
  if (!SESSION_ID_RE.test(sessionId) || !SECRET_RE.test(secret)) return null;
  return { sessionId, secret };
}

export function acceptHeaderFlags(acceptRaw) {
  if (acceptRaw === null || acceptRaw === undefined || String(acceptRaw).trim() === "") {
    return { ok: true, wantsJson: true, wantsSse: false };
  }
  let wantsJson = false;
  let wantsSse = false;
  for (const part of String(acceptRaw).split(",")) {
    const segs = part.split(";").map((s) => s.trim().toLowerCase()).filter(Boolean);
    if (segs.length === 0) continue;
    const type = segs[0];
    const qParam = segs.slice(1).find((p) => p.startsWith("q="));
    if (qParam) {
      const q = Number(qParam.slice(2));
      if (!Number.isFinite(q) || q <= 0) continue;
    }
    if (type === "application/json" || type === "*/*" || type === "application/*") wantsJson = true;
    if (type === "text/event-stream") wantsSse = true;
  }
  return { ok: wantsJson || wantsSse, wantsJson, wantsSse };
}

export function isJsonContentType(raw) {
  if (typeof raw !== "string") return false;
  const mediaType = raw.split(";")[0].trim().toLowerCase();
  return mediaType === "application/json";
}

export function isLocalDevHostname(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

export function validateEdgeRequest(request, env) {
  const url = new URL(request.url);
  const host = url.hostname.toLowerCase();

  // 1. Exact Host allowlist (FAIL CLOSED when unset/empty to prevent DNS rebinding)
  const allowedHosts = parseCsvSet(env?.ALLOWED_HOSTS);
  if (allowedHosts.size === 0 || !allowedHosts.has(host)) {
    return { ok: false, response: plainResponse(404, "Not found") };
  }
  if (url.protocol !== "https:" && !isLocalDevHostname(host)) {
    return { ok: false, response: plainResponse(403, "HTTPS required") };
  }

  // 2. Minimal health / robots paths (never wake DOs)
  if (url.pathname === "/robots.txt" && (request.method === "GET" || request.method === "HEAD")) {
    return { ok: false, response: plainResponse(200, "User-agent: *\nDisallow: /\n") };
  }

  // 3. Browser Host WebSocket route: GET /__mcp/host?session=<sessionId>
  if (url.pathname === "/__mcp/host") {
    if (request.method !== "GET") {
      return { ok: false, response: plainResponse(405, "Method not allowed", { Allow: "GET" }) };
    }
    const upgrade = (request.headers.get("upgrade") || "").toLowerCase();
    if (upgrade !== "websocket") {
      return { ok: false, response: plainResponse(426, "WebSocket upgrade required") };
    }
    const origin = (request.headers.get("origin") || "").trim().toLowerCase();
    const allowedOrigins = parseCsvSet(env?.HOST_ALLOWED_ORIGINS);
    if (!origin || !allowedOrigins.has(origin)) {
      return { ok: false, response: plainResponse(403, "Forbidden host origin") };
    }
    const sessionParams = url.searchParams.getAll("session");
    if (sessionParams.length !== 1 || Array.from(url.searchParams.keys()).length !== 1) {
      return { ok: false, response: plainResponse(400, "Invalid host query parameters") };
    }
    const sessionId = sessionParams[0].trim();
    if (!SESSION_ID_RE.test(sessionId)) {
      return { ok: false, response: plainResponse(400, "Invalid session identifier") };
    }
    return { ok: true, kind: "host_ws", sessionId, origin };
  }

  // 4. External MCP Client Streamable HTTP route: POST|DELETE /v1/mcp/<sessionId>
  const match = MCP_PATH_RE.exec(url.pathname);
  if (!match) {
    return { ok: false, response: plainResponse(404, "Not found") };
  }
  const sessionId = match[1];

  // Hard CSRF / browser-origin ban: reject ANY Origin or Sec-Fetch-Site header (including empty or "null")
  if (request.headers.has("origin") || request.headers.has("sec-fetch-site")) {
    return {
      ok: false,
      response: jsonErrorResponse(403, "Browser cross-origin requests are disallowed on MCP endpoint"),
    };
  }
  if (request.method === "OPTIONS") {
    return { ok: false, response: plainResponse(403, "CORS preflight disallowed") };
  }
  if (request.method === "GET") {
    return { ok: false, response: plainResponse(405, "Method not allowed", { Allow: "POST, DELETE" }) };
  }
  if (request.method !== "POST" && request.method !== "DELETE") {
    return { ok: false, response: plainResponse(405, "Method not allowed", { Allow: "POST, DELETE" }) };
  }

  // Reject ANY non-empty query string so secrets never pass in URLs
  if (url.search !== "") {
    return {
      ok: false,
      response: jsonErrorResponse(400, "Query parameters are disallowed on MCP endpoint; use Authorization header"),
    };
  }

  // Validate Bearer token syntax & sessionId binding BEFORE waking any DO
  const parsedToken = parseBearerToken(request.headers.get("authorization"));
  if (!parsedToken || parsedToken.sessionId !== sessionId) {
    return {
      ok: false,
      response: jsonErrorResponse(401, "Missing or invalid Bearer token", {
        "WWW-Authenticate": 'Bearer realm="phx-mcp"',
      }),
    };
  }

  if (request.method === "POST") {
    if (!isJsonContentType(request.headers.get("content-type"))) {
      return {
        ok: false,
        response: jsonErrorResponse(415, "Content-Type must be application/json"),
      };
    }
    const accept = acceptHeaderFlags(request.headers.get("accept"));
    if (!accept.ok) {
      return {
        ok: false,
        response: jsonErrorResponse(406, "Accept header must allow application/json or text/event-stream"),
      };
    }
    const rawLen = request.headers.get("content-length");
    if (rawLen !== null) {
      const n = Number(rawLen);
      if (Number.isFinite(n) && n > MAX_POST_BODY_BYTES) {
        return { ok: false, response: jsonErrorResponse(413, "Request payload exceeds 4 MiB ceiling") };
      }
    }
    return { ok: true, kind: "mcp_post", sessionId, secret: parsedToken.secret, accept };
  }

  return { ok: true, kind: "mcp_delete", sessionId, secret: parsedToken.secret };
}

export async function readBoundedText(request, maxBytes = MAX_POST_BODY_BYTES) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        const err = new Error("Request payload exceeds ceiling");
        err.httpStatus = 413;
        throw err;
      }
      chunks.push(value);
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

// Per-IP auth failure guard (never burns legitimate session on unauthenticated probes)
export function createIpAuthGuard({ maxIps = 128, softThreshold = 5, baseDelayMs = 1000, maxDelayMs = 60_000 } = {}) {
  const entries = new Map(); // ip -> { fails, blockedUntil, lastSeen }

  function prune(now) {
    for (const [k, v] of entries.entries()) {
      if (now - v.lastSeen > 15 * 60_000 && now >= v.blockedUntil) entries.delete(k);
    }
    if (entries.size > maxIps) {
      // Prefer evicting unblocked LRU entries first so rotating IPs cannot evict active lockouts
      for (const [k, v] of entries.entries()) {
        if (entries.size <= maxIps) break;
        if (now >= v.blockedUntil) entries.delete(k);
      }
    }
    while (entries.size > maxIps) {
      const oldest = entries.keys().next().value;
      if (oldest === undefined) break;
      entries.delete(oldest);
    }
  }

  function check(ip, now = Date.now()) {
    const key = String(ip || "unknown").slice(0, 64);
    const rec = entries.get(key);
    if (!rec) return { allowed: true, retryAfterSec: 0 };
    if (now < rec.blockedUntil) {
      return { allowed: false, retryAfterSec: Math.max(1, Math.ceil((rec.blockedUntil - now) / 1000)) };
    }
    return { allowed: true, retryAfterSec: 0 };
  }

  function recordFailure(ip, now = Date.now()) {
    prune(now);
    const key = String(ip || "unknown").slice(0, 64);
    const prev = entries.get(key) || { fails: 0, blockedUntil: 0, lastSeen: now };
    const fails = prev.fails + 1;
    let blockedUntil = 0;
    if (fails >= softThreshold) {
      const shift = Math.min(8, fails - softThreshold);
      const delay = Math.min(maxDelayMs, baseDelayMs * (1 << shift));
      blockedUntil = now + delay;
    }
    // Delete and re-insert to maintain true LRU ordering
    entries.delete(key);
    entries.set(key, { fails, blockedUntil, lastSeen: now });
    return { fails, blockedUntil };
  }

  function recordSuccess(ip) {
    entries.delete(String(ip || "unknown").slice(0, 64));
  }

  return { check, recordFailure, recordSuccess };
}
