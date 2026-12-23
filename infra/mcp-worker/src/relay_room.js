// ============================================================================
// Durable Object Streamable HTTP <-> Browser Tab WebSocket Relay (McpRelayRoom)
// ============================================================================
// Persists ONLY non-secret TTL-scoped session_meta (SHA-256 hashes, expiry,
// tombstone, active Mcp-Session-Id list) so DO hibernation never wipes security
// state. All tool call arguments and responses stay 100% in volatile RAM.

import {
  HASH_B64_RE,
  MCP_CLIENT_SID_RE,
  NO_STORE_HEADERS,
  SESSION_ID_RE,
  constantTimeEqual,
  createIpAuthGuard,
  jsonErrorResponse,
  plainResponse,
  randomBase64Url,
  readBoundedText,
  sha256Base64Url,
} from "./relay_auth.js";

import {
  createChunkReassembler,
  sendChunkedWsJson,
} from "./relay_chunking.js";
export { createChunkReassembler, sendChunkedWsJson };

const META_KEY = "session_meta";
const MAX_TTL_MS = 24 * 60 * 60 * 1000;
const GRACE_RECONNECT_MS = 15_000;
const TOMBSTONE_HOLD_MS = 24 * 60 * 60 * 1000;
const MAX_MCP_CLIENT_SESSIONS = 16;
const SSE_KEEPALIVE_MS = 12_000;

const textEnc = new TextEncoder();

function safeClose(ws, code = 1000, reason = "") {
  try { ws.close(code, reason); } catch {}
}

function safeSend(ws, obj) {
  try {
    sendChunkedWsJson(ws, obj);
    return true;
  } catch {
    return false;
  }
}

function isPureNotificationPayload(parsed) {
  if (Array.isArray(parsed)) {
    return parsed.length > 0 && parsed.every((item) => item && typeof item === "object" && item.id === undefined);
  }
  return Boolean(parsed && typeof parsed === "object" && parsed.id === undefined);
}

function containsMethod(parsed, methodName) {
  if (Array.isArray(parsed)) {
    return parsed.some((item) => item && typeof item === "object" && item.method === methodName);
  }
  return Boolean(parsed && typeof parsed === "object" && parsed.method === methodName);
}

function extractProgressToken(parsed) {
  if (!parsed || Array.isArray(parsed)) return null;
  const tok = parsed?.params?._meta?.progressToken;
  return typeof tok === "string" || typeof tok === "number" ? tok : null;
}

export function createMcpRelayRoom(ctx, env, { now = () => Date.now() } = {}) {
  const pendingCalls = new Map(); // callId -> { mcpSessionId, mode, resolveJson, sseWriter, progressToken, keepaliveTimer, cleanup }
  const reassembler = createChunkReassembler();
  const ipGuard = createIpAuthGuard();

  async function loadMeta() {
    return (await ctx.storage.get(META_KEY)) || null;
  }

  async function saveMeta(meta) {
    await ctx.storage.put(META_KEY, meta);
  }

  async function scheduleCleanupAlarm(targetMs) {
    if (Number.isFinite(targetMs) && targetMs > 0) {
      await ctx.storage.setAlarm(targetMs);
    }
  }

  function getActiveHostWs(excludeWs = null) {
    const sockets = ctx.getWebSockets();
    for (const ws of sockets) {
      if (ws === excludeWs) continue;
      const att = ws.deserializeAttachment?.();
      if (att && att.role === "host" && att.registered) return ws;
    }
    return null;
  }

  function abortPendingCalls(reason, { filterMcpSessionId = null } = {}) {
    for (const [callId, entry] of pendingCalls.entries()) {
      if (filterMcpSessionId && entry.mcpSessionId !== filterMcpSessionId) continue;
      pendingCalls.delete(callId);
      entry.fail(reason);
    }
  }

  async function tombstoneSession(meta, reason = "Session revoked") {
    const ts = now();
    const holdUntil = Math.max(meta?.expiresAt || 0, ts + TOMBSTONE_HOLD_MS);
    const nextMeta = {
      ...(meta || {}),
      tombstoned: true,
      graceUntil: 0,
      mcpSessions: [],
      tombstonedAt: ts,
    };
    await saveMeta(nextMeta);
    await scheduleCleanupAlarm(holdUntil);
    abortPendingCalls(reason);
    reassembler.clear();
    for (const ws of ctx.getWebSockets()) safeClose(ws, 1000, reason);
    return nextMeta;
  }

  async function handleHostUpgrade(request, sessionId, origin) {
    const pair = new WebSocketPair();
    const [clientWs, serverWs] = Object.values(pair);
    ctx.acceptWebSocket(serverWs);
    serverWs.serializeAttachment({
      role: "host",
      sessionId,
      origin,
      registered: false,
      connectedAt: now(),
    });
    return new Response(null, { status: 101, webSocket: clientWs });
  }

  async function handleHostMessage(ws, rawMessage) {
    if (typeof rawMessage !== "string") {
      safeClose(ws, 1003, "Text JSON frames only");
      return;
    }
    let msg;
    try {
      msg = JSON.parse(rawMessage);
    } catch {
      safeClose(ws, 1007, "Invalid JSON frame");
      return;
    }
    if (!msg || typeof msg !== "object" || Array.isArray(msg)) return;

    if (msg.type === "chunk") {
      const res = reassembler.push(msg, now());
      if (!res.ok) {
        safeClose(ws, 1009, res.error);
        return;
      }
      if (!res.complete) return;
      msg = res.message;
    }

    const att = ws.deserializeAttachment?.() || {};
    const ts = now();

    if (msg.type === "ping") {
      safeSend(ws, { type: "pong" });
      return;
    }

    if (msg.type === "host_register") {
      if (att.registered) return;
      const existing = await loadMeta();
      if (existing) {
        safeSend(ws, { type: "host_error", code: "session_exists", message: "Session already registered or revoked" });
        safeClose(ws, 4009, "Session already exists");
        return;
      }
      const clientSecretHash = typeof msg.clientSecretHash === "string" ? msg.clientSecretHash.trim() : "";
      const hostProofHash = typeof msg.hostProofHash === "string" ? msg.hostProofHash.trim() : "";
      if (!HASH_B64_RE.test(clientSecretHash) || !HASH_B64_RE.test(hostProofHash)) {
        safeSend(ws, { type: "host_error", code: "invalid_hashes", message: "Invalid SHA-256 hash format" });
        safeClose(ws, 1008, "Invalid registration hashes");
        return;
      }
      const rawTtl = Number(msg.ttlMs);
      const expiresAt = Number.isFinite(rawTtl) && rawTtl > 0
        ? ts + Math.min(rawTtl, MAX_TTL_MS)
        : ts + MAX_TTL_MS;
      const meta = {
        sessionId: att.sessionId,
        clientSecretHash,
        hostProofHash,
        createdAt: ts,
        expiresAt,
        tombstoned: false,
        graceUntil: 0,
        mcpSessions: [],
      };
      await saveMeta(meta);
      await scheduleCleanupAlarm(expiresAt);
      ws.serializeAttachment({ ...att, registered: true });
      safeSend(ws, { type: "host_registered", sessionId: att.sessionId, expiresAt });
      return;
    }

    if (msg.type === "host_reconnect") {
      if (att.registered) return;
      const meta = await loadMeta();
      if (!meta || meta.tombstoned || ts >= meta.expiresAt) {
        safeSend(ws, { type: "host_error", code: "session_gone", message: "Session expired or revoked" });
        safeClose(ws, 4010, "Session gone");
        return;
      }
      if (getActiveHostWs(ws)) {
        safeSend(ws, { type: "host_error", code: "host_active", message: "Host already connected" });
        safeClose(ws, 4009, "Host already connected");
        return;
      }
      if (!meta.graceUntil || ts > meta.graceUntil) {
        await tombstoneSession(meta, "Reconnect window expired");
        return;
      }
      const proof = typeof msg.hostProof === "string" ? msg.hostProof.trim() : "";
      const proofHash = proof ? await sha256Base64Url(proof) : "";
      if (!constantTimeEqual(proofHash, meta.hostProofHash)) {
        safeSend(ws, { type: "host_error", code: "invalid_proof", message: "Invalid host reconnect proof" });
        safeClose(ws, 4003, "Invalid reconnect proof");
        return;
      }
      meta.graceUntil = 0;
      await saveMeta(meta);
      await scheduleCleanupAlarm(meta.expiresAt);
      ws.serializeAttachment({ ...att, registered: true });
      safeSend(ws, { type: "host_reconnected", sessionId: att.sessionId, expiresAt: meta.expiresAt });
      return;
    }

    if (!att.registered) {
      safeClose(ws, 1008, "Unregistered host socket");
      return;
    }

    if (msg.type === "host_revoke") {
      const meta = await loadMeta();
      await tombstoneSession(meta, "Session revoked by browser tab");
      return;
    }

    if (msg.type === "host_update_policy") {
      safeSend(ws, { type: "host_policy_ack" });
      return;
    }

    if (msg.type === "mcp_progress") {
      const entry = pendingCalls.get(msg.callId);
      if (entry && entry.onProgress) {
        entry.onProgress(msg.progress, msg.total, msg.message);
      }
      return;
    }

    if (msg.type === "mcp_response") {
      const entry = pendingCalls.get(msg.callId);
      if (!entry) return;
      pendingCalls.delete(msg.callId);
      entry.complete(msg.payload);
    }
  }

  async function handleHostClose(ws) {
    const att = ws.deserializeAttachment?.();
    if (!att || !att.registered) return;
    reassembler.clear();
    abortPendingCalls("Browser tab disconnected");
    const meta = await loadMeta();
    if (!meta || meta.tombstoned) return;
    const ts = now();
    if (ts >= meta.expiresAt) {
      await tombstoneSession(meta, "Session expired");
      return;
    }
    meta.graceUntil = Math.min(meta.expiresAt, ts + GRACE_RECONNECT_MS);
    await saveMeta(meta);
    await scheduleCleanupAlarm(meta.graceUntil);
  }

  async function authenticateClient(request, sessionId, secret) {
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const guard = ipGuard.check(ip, now());
    if (!guard.allowed) {
      return {
        ok: false,
        response: jsonErrorResponse(429, "Too many failed authentication attempts from this IP", {
          "Retry-After": String(guard.retryAfterSec),
        }),
      };
    }

    const meta = await loadMeta();
    const ts = now();
    if (!meta) {
      ipGuard.recordFailure(ip, ts);
      return { ok: false, response: jsonErrorResponse(404, "MCP session not found") };
    }
    if (meta.tombstoned) {
      return { ok: false, response: jsonErrorResponse(410, "MCP session has been revoked") };
    }
    if (ts >= meta.expiresAt) {
      await tombstoneSession(meta, "MCP session expired");
      return { ok: false, response: jsonErrorResponse(410, "MCP session expired") };
    }
    const computedHash = await sha256Base64Url(secret);
    if (!constantTimeEqual(computedHash, meta.clientSecretHash)) {
      const rec = ipGuard.recordFailure(ip, ts);
      const hostWs = getActiveHostWs();
      if (hostWs && (rec.fails === 1 || rec.fails % 5 === 0)) {
        safeSend(hostWs, { type: "host_auth_warning", fails: rec.fails });
      }
      return {
        ok: false,
        response: jsonErrorResponse(401, "Invalid Bearer token", {
          "WWW-Authenticate": 'Bearer realm="phx-mcp"',
        }),
      };
    }
    ipGuard.recordSuccess(ip);
    const hostWs = getActiveHostWs();
    if (!hostWs) {
      return { ok: false, response: jsonErrorResponse(503, "Browser tab is temporarily reconnecting") };
    }
    return { ok: true, meta, hostWs };
  }

  async function handleClientDelete(request, sessionId, secret) {
    const auth = await authenticateClient(request, sessionId, secret);
    if (!auth.ok) return auth.response;
    const mcpSid = (request.headers.get("mcp-session-id") || "").trim();
    if (!mcpSid || !MCP_CLIENT_SID_RE.test(mcpSid)) {
      return jsonErrorResponse(400, "Missing or invalid Mcp-Session-Id header");
    }
    const list = Array.isArray(auth.meta.mcpSessions) ? auth.meta.mcpSessions : [];
    if (!list.includes(mcpSid)) {
      return jsonErrorResponse(404, "Unknown Mcp-Session-Id");
    }
    auth.meta.mcpSessions = list.filter((s) => s !== mcpSid);
    await saveMeta(auth.meta);
    abortPendingCalls("Client session closed via DELETE", { filterMcpSessionId: mcpSid });
    safeSend(auth.hostWs, { type: "mcp_client_closed", mcpSessionId: mcpSid });
    return new Response(null, { status: 204, headers: { ...NO_STORE_HEADERS } });
  }

  async function handleClientPost(request, sessionId, secret, accept) {
    const auth = await authenticateClient(request, sessionId, secret);
    if (!auth.ok) return auth.response;

    let rawBody;
    try {
      rawBody = await readBoundedText(request);
    } catch (err) {
      return jsonErrorResponse(err?.httpStatus || 413, err?.message || "Payload too large");
    }
    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }),
        { status: 400, headers: { ...NO_STORE_HEADERS, "Content-Type": "application/json; charset=utf-8" } }
      );
    }
    if (!parsed || typeof parsed !== "object" || (Array.isArray(parsed) && parsed.length === 0)) {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } }),
        { status: 400, headers: { ...NO_STORE_HEADERS, "Content-Type": "application/json; charset=utf-8" } }
      );
    }

    const isInit = containsMethod(parsed, "initialize");
    let mcpSid = (request.headers.get("mcp-session-id") || "").trim();
    const sessions = Array.isArray(auth.meta.mcpSessions) ? auth.meta.mcpSessions : [];

    if (isInit) {
      mcpSid = randomBase64Url(16);
      const next = [...sessions.filter((s) => s !== mcpSid), mcpSid].slice(-MAX_MCP_CLIENT_SESSIONS);
      auth.meta.mcpSessions = next;
      await saveMeta(auth.meta);
    } else {
      if (!mcpSid) {
        return jsonErrorResponse(400, "Missing Mcp-Session-Id header; call initialize first");
      }
      if (!MCP_CLIENT_SID_RE.test(mcpSid) || !sessions.includes(mcpSid)) {
        return jsonErrorResponse(404, "Unknown or expired Mcp-Session-Id; re-initialize required");
      }
    }

    // Pure JSON-RPC notifications (notifications/initialized, notifications/cancelled): 202 empty body
    if (isPureNotificationPayload(parsed)) {
      safeSend(auth.hostWs, { type: "mcp_notify", mcpSessionId: mcpSid, payload: parsed });
      return new Response(null, {
        status: 202,
        headers: { ...NO_STORE_HEADERS, "Mcp-Session-Id": mcpSid },
      });
    }

    const callId = randomBase64Url(12);
    const useSse = accept.wantsSse && containsMethod(parsed, "tools/call");
    const progressToken = extractProgressToken(parsed);

    if (useSse) {
      const { readable, writable } = new TransformStream();
      const writer = writable.getWriter();
      let closed = false;
      let progressSeq = 0;

      const writeSse = async (chunk) => {
        if (closed) return;
        try {
          await writer.write(textEnc.encode(chunk));
        } catch {
          closed = true;
          pendingCalls.delete(callId);
          safeSend(auth.hostWs, { type: "mcp_cancel", callId, mcpSessionId: mcpSid });
        }
      };

      const sseTask = new Promise((resolveDone) => {
        const keepaliveTimer = setInterval(() => {
          void writeSse(": keepalive\n\n");
        }, SSE_KEEPALIVE_MS);
        keepaliveTimer.unref?.();

        const finish = async (finalPayload) => {
          if (closed) {
            clearInterval(keepaliveTimer);
            resolveDone();
            return;
          }
          clearInterval(keepaliveTimer);
          if (finalPayload !== undefined) {
            const items = Array.isArray(finalPayload) ? finalPayload : [finalPayload];
            for (const item of items) {
              await writeSse(`event: message\ndata: ${JSON.stringify(item)}\n\n`);
            }
          }
          closed = true;
          try { await writer.close(); } catch {}
          resolveDone();
        };

        const onAbort = () => {
          if (!pendingCalls.has(callId)) return;
          pendingCalls.delete(callId);
          safeSend(auth.hostWs, { type: "mcp_cancel", callId, mcpSessionId: mcpSid });
          void finish(undefined);
        };
        request.signal?.addEventListener?.("abort", onAbort, { once: true });

        pendingCalls.set(callId, {
          mcpSessionId: mcpSid,
          onProgress: (progress, total, message) => {
            if (progressToken === null || closed) return;
            progressSeq += 1;
            const note = {
              jsonrpc: "2.0",
              method: "notifications/progress",
              params: {
                progressToken,
                progress: Number.isFinite(progress) ? progress : progressSeq,
                ...(Number.isFinite(total) ? { total } : {}),
                ...(typeof message === "string" && message ? { message } : {}),
              },
            };
            void writeSse(`event: message\ndata: ${JSON.stringify(note)}\n\n`);
          },
          complete: (payload) => {
            request.signal?.removeEventListener?.("abort", onAbort);
            void finish(payload);
          },
          fail: (reason) => {
            request.signal?.removeEventListener?.("abort", onAbort);
            const id = !Array.isArray(parsed) && parsed.id !== undefined ? parsed.id : null;
            void finish({ jsonrpc: "2.0", id, error: { code: -32000, message: reason } });
          },
        });

        const sent = safeSend(auth.hostWs, { type: "mcp_request", callId, mcpSessionId: mcpSid, payload: parsed });
        if (!sent) {
          pendingCalls.delete(callId);
          void finish({ jsonrpc: "2.0", id: parsed.id ?? null, error: { code: -32000, message: "Browser host unreachable" } });
        }
      });

      ctx.waitUntil?.(sseTask);
      return new Response(readable, {
        status: 200,
        headers: {
          ...NO_STORE_HEADERS,
          "Content-Type": "text/event-stream; charset=utf-8",
          "Mcp-Session-Id": mcpSid,
        },
      });
    }

    // Standard single JSON response path
    return await new Promise((resolve) => {
      const onAbort = () => {
        if (!pendingCalls.has(callId)) return;
        pendingCalls.delete(callId);
        safeSend(auth.hostWs, { type: "mcp_cancel", callId, mcpSessionId: mcpSid });
        resolve(jsonErrorResponse(499, "Client aborted request"));
      };
      request.signal?.addEventListener?.("abort", onAbort, { once: true });

      pendingCalls.set(callId, {
        mcpSessionId: mcpSid,
        complete: (payload) => {
          request.signal?.removeEventListener?.("abort", onAbort);
          resolve(
            new Response(JSON.stringify(payload), {
              status: 200,
              headers: {
                ...NO_STORE_HEADERS,
                "Content-Type": "application/json; charset=utf-8",
                "Mcp-Session-Id": mcpSid,
              },
            })
          );
        },
        fail: (reason) => {
          request.signal?.removeEventListener?.("abort", onAbort);
          resolve(jsonErrorResponse(410, reason));
        },
      });

      const sent = safeSend(auth.hostWs, { type: "mcp_request", callId, mcpSessionId: mcpSid, payload: parsed });
      if (!sent) {
        pendingCalls.delete(callId);
        request.signal?.removeEventListener?.("abort", onAbort);
        resolve(jsonErrorResponse(503, "Browser host unreachable"));
      }
    });
  }

  async function handleAlarm() {
    const meta = await loadMeta();
    const ts = now();
    if (!meta) return;
    if (!meta.tombstoned && meta.graceUntil && ts >= meta.graceUntil && !getActiveHostWs()) {
      await tombstoneSession(meta, "Browser tab disconnect grace expired");
      return;
    }
    if (!meta.tombstoned && ts >= meta.expiresAt) {
      await tombstoneSession(meta, "MCP session TTL expired");
      return;
    }
    if (meta.tombstoned && ts >= Math.max(meta.expiresAt || 0, (meta.tombstonedAt || 0) + TOMBSTONE_HOLD_MS)) {
      await ctx.storage.deleteAll();
    }
  }

  async function fetch(request) {
    const kind = request.headers.get("x-phx-mcp-kind") || "";
    const sessionId = request.headers.get("x-phx-mcp-sid") || "";
    if (!SESSION_ID_RE.test(sessionId)) return plainResponse(400, "Invalid internal session route");

    if (kind === "host_ws") {
      return handleHostUpgrade(request, sessionId, request.headers.get("x-phx-mcp-origin") || "");
    }
    const secret = request.headers.get("x-phx-mcp-secret") || "";
    if (kind === "mcp_delete") {
      return handleClientDelete(request, sessionId, secret);
    }
    if (kind === "mcp_post") {
      const accept = {
        wantsJson: request.headers.get("x-phx-mcp-wants-json") === "1",
        wantsSse: request.headers.get("x-phx-mcp-wants-sse") === "1",
      };
      return handleClientPost(request, sessionId, secret, accept);
    }
    return plainResponse(404, "Unknown internal route");
  }

  return {
    fetch,
    webSocketMessage: handleHostMessage,
    webSocketClose: handleHostClose,
    webSocketError: handleHostClose,
    alarm: handleAlarm,
  };
}
