// ============================================================================
// Browser-Tab MCP Host WebSocket Relay Client (Chunked + Zero-Persist RAM Keys)
// ============================================================================
// Generates CSPRNG sessionId, clientSecret, and hostProof strictly in module
// memory, registers only SHA-256 hashes with mcp-staging.phx.page, handles
// UTF-8 byte-safe 240 KiB chunking, transient reconnect with hostProof, and
// immediate revoke on Revoke click or pagehide.

const WS_CHUNK_MAX_BYTES = 240_000;
const MAX_REASSEMBLED_BYTES = 16 * 1024 * 1024;
const MAX_INCOMPLETE_FRAMES = 2;
const MAX_CHUNKS_PER_FRAME = 128;
const INCOMPLETE_FRAME_TTL_MS = 15_000;
const HEARTBEAT_MS = 25_000;

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

function bytesToBase64Url(bytes) {
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function randomBase64Url(byteLen) {
  const buf = new Uint8Array(byteLen);
  globalThis.crypto.getRandomValues(buf);
  return bytesToBase64Url(buf);
}

async function sha256Base64Url(str) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", textEnc.encode(String(str || "")));
  return bytesToBase64Url(new Uint8Array(digest));
}

function utf8ToBase64(str) {
  const bytes = textEnc.encode(str);
  let bin = "";
  const step = 0x8000;
  for (let i = 0; i < bytes.length; i += step) {
    bin += String.fromCharCode(...bytes.subarray(i, i + step));
  }
  return btoa(bin);
}

function base64ToUtf8(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
  return textDec.decode(bytes);
}

function sendChunked(ws, obj) {
  if (!ws || ws.readyState !== 1) return false;
  const raw = JSON.stringify(obj);
  const rawBytes = textEnc.encode(raw).byteLength;
  if (rawBytes > MAX_REASSEMBLED_BYTES) return false;
  if (rawBytes <= WS_CHUNK_MAX_BYTES) {
    ws.send(raw);
    return true;
  }
  const b64 = utf8ToBase64(raw);
  const sliceLen = Math.max(4096, Math.floor(WS_CHUNK_MAX_BYTES / 4) * 4);
  const total = Math.ceil(b64.length / sliceLen);
  if (total > MAX_CHUNKS_PER_FRAME) return false;
  const frameId = randomBase64Url(10);
  for (let idx = 0; idx < total; idx += 1) {
    ws.send(JSON.stringify({ type: "chunk", frameId, idx, total, data: b64.slice(idx * sliceLen, (idx + 1) * sliceLen) }));
  }
  return true;
}

export function createMcpRelayClient({
  relayOrigin,
  dispatcher,
  WebSocketImpl = globalThis.WebSocket,
  win = typeof window !== "undefined" ? window : null,
  onStateChange = () => {},
  onAuthWarning = () => {},
}) {
  let state = "stopped"; // stopped | connecting | active | reconnecting | error
  let ws = null;
  let sessionId = "";
  let clientSecret = "";
  let hostProof = "";
  let expiresAt = 0;
  let lastError = "";
  let sessionTtlMs = 3_600_000;
  let registered = false;
  let missedPongs = 0;
  let pingTimer = null;
  let reconnectTimer = null;
  let reconnectAttempt = 0;
  let intentionallyClosed = false;
  const chunkFrames = new Map();
  let totalChunkBytes = 0;

  function dropChunkFrame(id) {
    const prev = chunkFrames.get(id);
    if (!prev) return;
    totalChunkBytes = Math.max(0, totalChunkBytes - prev.bytes);
    chunkFrames.delete(id);
  }

  function clearChunkFrames() {
    chunkFrames.clear();
    totalChunkBytes = 0;
  }

  function clearTimers() {
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  }

  function emit() {
    onStateChange(getState());
  }

  function wsUrlForSession(sid) {
    const u = new URL(relayOrigin);
    u.protocol = u.protocol === "http:" ? "ws:" : "wss:";
    u.pathname = "/__mcp/host";
    u.search = `?session=${encodeURIComponent(sid)}`;
    return u.href;
  }

  function endpointUrlForSession(sid) {
    const base = String(relayOrigin || "").replace(/\/+$/, "");
    return `${base}/v1/mcp/${sid}`;
  }

  function pushChunk(msg) {
    const now = Date.now();
    for (const [id, f] of chunkFrames.entries()) {
      if (now - f.createdAt > INCOMPLETE_FRAME_TTL_MS) dropChunkFrame(id);
    }
    const { frameId, idx, total, data } = msg;
    if (
      typeof frameId !== "string" ||
      !frameId ||
      frameId.length > 48 ||
      !Number.isInteger(idx) ||
      !Number.isInteger(total) ||
      total < 1 ||
      total > MAX_CHUNKS_PER_FRAME ||
      idx < 0 ||
      idx >= total ||
      typeof data !== "string" ||
      data.length > WS_CHUNK_MAX_BYTES + 4096
    ) {
      return null;
    }
    let entry = chunkFrames.get(frameId);
    if (!entry) {
      if (chunkFrames.size >= MAX_INCOMPLETE_FRAMES) return null;
      entry = { total, parts: new Map(), bytes: 0, createdAt: now };
      chunkFrames.set(frameId, entry);
    }
    if (entry.total !== total || entry.parts.has(idx)) {
      dropChunkFrame(frameId);
      return null;
    }
    const pad = data.endsWith("==") ? 2 : data.endsWith("=") ? 1 : 0;
    const approx = Math.max(0, Math.floor((data.length * 3) / 4) - pad);
    if (entry.bytes + approx > MAX_REASSEMBLED_BYTES || totalChunkBytes + approx > MAX_REASSEMBLED_BYTES) {
      dropChunkFrame(frameId);
      return null;
    }
    entry.parts.set(idx, data);
    entry.bytes += approx;
    totalChunkBytes += approx;
    if (entry.parts.size < entry.total) return undefined;
    dropChunkFrame(frameId);
    let full = "";
    for (let i = 0; i < entry.total; i += 1) full += entry.parts.get(i);
    try {
      const parsed = JSON.parse(base64ToUtf8(full));
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async function handleIncoming(socket, raw) {
    let msg;
    try { msg = JSON.parse(String(raw || "")); } catch { return; }
    if (!msg || typeof msg !== "object") return;
    missedPongs = 0;
    if (msg.type === "chunk") {
      const merged = pushChunk(msg);
      if (!merged) return;
      msg = merged;
    }

    if (msg.type === "pong" || msg.type === "host_policy_ack") return;
    if (msg.type === "host_registered" || msg.type === "host_reconnected") {
      registered = true;
      expiresAt = Number(msg.expiresAt || expiresAt || 0);
      reconnectAttempt = 0;
      state = "active";
      lastError = "";
      emit();
      return;
    }
    if (msg.type === "host_error") {
      lastError = msg.message || msg.code || "Relay rejected host session";
      if (msg.code === "session_gone" || msg.code === "invalid_proof" || msg.code === "session_exists") {
        intentionallyClosed = true;
        stopInternal("error");
      } else {
        emit();
      }
      return;
    }
    if (msg.type === "host_auth_warning") {
      onAuthWarning(Number(msg.fails || 1));
      return;
    }
    if (msg.type === "mcp_cancel") {
      dispatcher.cancelCall(msg.callId);
      return;
    }
    if (msg.type === "mcp_client_closed") {
      dispatcher.cancelSession?.(msg.mcpSessionId, "Client session closed");
      return;
    }
    if (msg.type === "mcp_notify") {
      void dispatcher.dispatchPayload(msg.payload, { mcpSessionId: msg.mcpSessionId });
      return;
    }
    if (msg.type === "mcp_request") {
      const callId = msg.callId;
      const responsePayload = await dispatcher.dispatchPayload(msg.payload, {
        callId,
        mcpSessionId: msg.mcpSessionId,
        onProgress: (progress, total, message) => {
          if (ws === socket) sendChunked(socket, { type: "mcp_progress", callId, progress, total, message });
        },
      });
      if (ws !== socket) return;
      if (responsePayload === null) {
        sendChunked(socket, { type: "mcp_response", callId, payload: null });
        return;
      }
      const sent = sendChunked(socket, { type: "mcp_response", callId, payload: responsePayload });
      if (!sent) {
        const reqItems = Array.isArray(msg.payload) ? msg.payload : [msg.payload];
        const fallback = Array.isArray(msg.payload)
          ? reqItems
              .filter((it) => it && typeof it === "object" && it.id !== undefined)
              .map((it) => ({ jsonrpc: "2.0", id: it.id, error: { code: -32000, message: "MCP tool response exceeds 16 MiB relay ceiling" } }))
          : { jsonrpc: "2.0", id: msg.payload?.id ?? null, error: { code: -32000, message: "MCP tool response exceeds 16 MiB relay ceiling" } };
        sendChunked(socket, { type: "mcp_response", callId, payload: fallback });
      }
    }
  }

  function openSocket({ isReconnect, ttlMs }) {
    clearTimers();
    missedPongs = 0;
    const socket = new WebSocketImpl(wsUrlForSession(sessionId));
    ws = socket;

    socket.addEventListener("open", async () => {
      try {
        if (ws !== socket) return;
        if (isReconnect) {
          sendChunked(socket, { type: "host_reconnect", hostProof });
        } else {
          const [clientSecretHash, hostProofHash] = await Promise.all([
            sha256Base64Url(clientSecret),
            sha256Base64Url(hostProof),
          ]);
          if (ws !== socket) return;
          sendChunked(socket, { type: "host_register", clientSecretHash, hostProofHash, ttlMs });
        }
        pingTimer = setInterval(() => {
          if (ws !== socket || socket.readyState !== 1) return;
          if (missedPongs >= 2) {
            try { socket.close(4000, "Ping timeout"); } catch {}
            return;
          }
          missedPongs += 1;
          sendChunked(socket, { type: "ping" });
        }, HEARTBEAT_MS);
        pingTimer.unref?.();
      } catch (err) {
        lastError = err?.message || "Failed initializing MCP relay socket";
        stopInternal("error");
      }
    });

    socket.addEventListener("message", (ev) => {
      if (ws !== socket) return;
      void handleIncoming(socket, ev.data);
    });

    socket.addEventListener("close", (ev) => {
      if (ws !== socket) return;
      ws = null;
      clearTimers();
      clearChunkFrames();
      dispatcher.cancelAllCalls("Relay connection interrupted");
      if (intentionallyClosed || !sessionId || !hostProof) return;
      const closeCode = Number(ev?.code || 0);
      if (closeCode === 1000 || closeCode === 4010 || (expiresAt && Date.now() >= expiresAt)) {
        stopInternal("stopped");
        return;
      }
      if (reconnectAttempt >= 4) {
        lastError = "Lost connection to MCP relay";
        stopInternal("error");
        return;
      }
      reconnectAttempt += 1;
      state = "reconnecting";
      emit();
      reconnectTimer = setTimeout(() => {
        if (!intentionallyClosed && sessionId && hostProof) {
          openSocket({ isReconnect: registered, ttlMs: sessionTtlMs });
        }
      }, 1000 * reconnectAttempt);
      reconnectTimer.unref?.();
    });

    socket.addEventListener("error", () => {
      if (ws !== socket) return;
      if (!lastError) lastError = "Unable to reach MCP relay";
    });
  }

  function stopInternal(nextState = "stopped") {
    clearTimers();
    clearChunkFrames();
    if (ws) {
      const sock = ws;
      ws = null;
      try { sock.close(1000, "Stopped"); } catch {}
    }
    sessionId = "";
    clientSecret = "";
    hostProof = "";
    expiresAt = 0;
    registered = false;
    missedPongs = 0;
    reconnectAttempt = 0;
    state = nextState;
    dispatcher.cancelAllCalls("MCP session stopped");
    emit();
  }

  async function start({ ttlMs = 3_600_000 } = {}) {
    if (!relayOrigin) throw new Error("MCP relay is not configured in this environment");
    revoke();
    intentionallyClosed = false;
    lastError = "";
    sessionTtlMs = ttlMs;
    registered = false;
    missedPongs = 0;
    sessionId = randomBase64Url(16); // 22 base64url chars
    clientSecret = randomBase64Url(32); // 43 base64url chars (256-bit)
    hostProof = randomBase64Url(32); // 43 base64url chars (browser-only)
    dispatcher.resetSession({ preservePrestartScopes: true });
    state = "connecting";
    emit();
    openSocket({ isReconnect: false, ttlMs });
    return getState();
  }

  function revoke() {
    intentionallyClosed = true;
    if (ws && ws.readyState === 1) {
      try { sendChunked(ws, { type: "host_revoke" }); } catch {}
    }
    lastError = "";
    stopInternal("stopped");
  }

  function notifyPolicyUpdate() {
    if (ws && ws.readyState === 1) sendChunked(ws, { type: "host_update_policy" });
  }

  function onPageHide() {
    if (state !== "stopped") revoke();
  }
  win?.addEventListener?.("pagehide", onPageHide);

  function getState() {
    const hasSession = state === "active" || state === "connecting" || state === "reconnecting";
    const ready = state === "active" && registered;
    return {
      state,
      active: hasSession,
      registered,
      ready,
      sessionId,
      endpointUrl: sessionId ? endpointUrlForSession(sessionId) : "",
      bearerToken: sessionId && clientSecret ? `phx_mcp_${sessionId}.${clientSecret}` : "",
      expiresAt,
      lastError,
    };
  }

  function destroy() {
    win?.removeEventListener?.("pagehide", onPageHide);
    revoke();
  }

  return { start, revoke, notifyPolicyUpdate, getState, destroy };
}
