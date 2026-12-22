// ============================================================================
// Viewer-Side WebRTC P2P Client & Service Worker HostToken Bridge (:4000 ONLY)
// ============================================================================

import {
  SHARE_TARGET_PORT,
  MSG,
  WS_OP,
  MAX_HTTP_HEAD_BYTES,
  MAX_HTTP_RES_BODY_BYTES,
  MAX_WS_MSG_BYTES,
  DEFAULT_ICE_SERVERS,
  ROOM_ID_RE,
  NONCE_HEX_RE,
  randomHex,
  extractDtlsFingerprintFromSdp,
  buildSignalWsUrl,
  mergeIceServers,
  computeAuthProof,
  verifyAuthProof,
  computeKnockToken,
  decodeFrame,
  encodeChunkedFrames,
  encodeJsonFrames,
  decodeJsonPayload,
  ChunkReassembler,
  encodeWsChunks,
  encodeWsCloseChunk,
  decodeWsClosePayload,
  createWsFrameReassembler,
  sendWithBackpressure,
  sendFramesWithBackpressure,
  gunzipBytes,
  validateWsProtocols,
  validateSharePath,
  toUint8Array,
} from "./p2p_protocol.js";

import {
  CLUSTER_ID_RE,
  VALID_VARIANTS,
  parseClusterShareLocation,
  sha512Hex,
} from "./cluster_crypto.js";

const SW_CLAIM_TIMEOUT_MS = 1500;
const SW_CLAIM_RELOAD_KEY = "phx_share_sw_claim_reload_ts";
const SW_CLAIM_RELOAD_WINDOW_MS = 10000;
const CONNECT_TIMEOUT_MS = 20000;
const APPROVAL_WAIT_TIMEOUT_MS = 5 * 60 * 1000;
const CLUSTER_SIGNAL_KEEPALIVE_MS = 25000;
const CLUSTER_FAILOVER_RECONNECT_MS = 250;
const CLUSTER_FAILOVER_ZERO_NODES_MS = 2000;
const CLUSTER_ZERO_NODE_RETRY_DELAYS_MS = Object.freeze([1500, 3000, 5000]);
const CLUSTER_LIVENESS_PROBE_TIMEOUT_MS = 2000;
const CLUSTER_FAILOVER_WINDOW_MS = 90000;
const CLUSTER_FAILOVER_MAX_ATTEMPTS = 6;
const CLUSTER_SIGNAL_RECONNECT_MS = 1000;
const CLUSTER_SIGNAL_RECONNECT_MAX_ATTEMPTS = 5;
const HTTP_TIMEOUT_MS = 30000;
const STATS_POLL_MS = 2000;
const ETAG_CACHE_MAX_ENTRIES = 64;
const ETAG_CACHE_MAX_BYTES = 16 * 1024 * 1024;
const ETAG_CACHE_MAX_ENTRY_BYTES = 4 * 1024 * 1024;
const DEFAULT_SHARE_TITLE = "phx.page | Live Preview";
const REDUNDANT_TITLE_PREFIX_RE = /^phx\.page(?:\s*[|·:\-–—]\s*|\s+|$)/i;

export function sanitizeGuestTitle(rawTitle) {
  if (typeof rawTitle !== "string" || !rawTitle) return "";
  let clean = rawTitle
    .slice(0, 2048)
    .replace(/[\t\n\v\f\r]+/g, " ")
    .replace(/[\u0000-\u001F\u007F-\u009F\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  while (REDUNDANT_TITLE_PREFIX_RE.test(clean)) {
    clean = clean.replace(REDUNDANT_TITLE_PREFIX_RE, "").trim();
  }
  if (!clean) return "";
  return Array.from(clean).slice(0, 72).join("").trim();
}

export function sanitizeClusterNodeLabel(raw) {
  if (typeof raw !== "string" || !raw) return "";
  const clean = raw
    .slice(0, 512)
    .replace(/[\u0000-\u001F\u007F\u200E\u200F\u061C\u202A-\u202E\u2066-\u2069]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!clean) return "";
  return Array.from(clean).slice(0, 64).join("").trim();
}

export function resolveClusterRouteDisplay({
  state = "connecting",
  variant = null,
  nodeLabel = null,
  fallbackText = "",
} = {}) {
  if (state === "live") {
    const cleanVariant =
      typeof variant === "string" && VALID_VARIANTS.includes(variant) ? variant : "";
    const cleanLabel = sanitizeClusterNodeLabel(nodeLabel);
    return {
      verified: true,
      variant: cleanVariant,
      nodeLabel: cleanLabel,
      fallbackText: cleanVariant || cleanLabel ? "" : fallbackText || "Live",
    };
  }
  const defaultFallback =
    state === "authenticating"
      ? "Authenticating..."
      : state === "reconnecting"
        ? "Selecting node..."
        : state === "offline" || state === "denied" || state === "error"
          ? "No active node"
          : "Connecting...";
  return {
    verified: false,
    variant: "",
    nodeLabel: "",
    fallbackText: fallbackText || defaultFallback,
  };
}

export function pruneShareSecretStorage(currentRoomId = null, storage = null) {
  const store = storage || (typeof globalThis.sessionStorage !== "undefined" ? globalThis.sessionStorage : null);
  if (!store) return;
  const keepKey = currentRoomId ? `phx_share_k_${currentRoomId}` : null;
  try {
    const toRemove = [];
    for (let i = 0; i < store.length; i++) {
      const k = store.key(i);
      if (typeof k === "string" && k.startsWith("phx_share_k_") && k !== keepKey) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) {
      store.removeItem(k);
    }
  } catch {}
}

export function clearRoomSecretStorage(roomId, storage = null) {
  const store = storage || (typeof globalThis.sessionStorage !== "undefined" ? globalThis.sessionStorage : null);
  if (!store || !roomId) return;
  try {
    store.removeItem(`phx_share_k_${roomId}`);
  } catch {}
}

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

function defaultSignalUrl() {
  const cfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  if (typeof cfg.signalUrl === "string" && cfg.signalUrl.trim()) {
    return cfg.signalUrl.trim();
  }
  if (typeof window === "undefined" || !window.location) {
    throw new Error("signalUrl is required outside a browser window");
  }
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/__signal`;
}

export function buildClusterSignalWsUrl(baseUrl, { clusterId, role = "viewer" } = {}) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) {
    throw new Error("Invalid signaling URL");
  }
  const baseHref =
    typeof globalThis.location !== "undefined" && typeof globalThis.location?.href === "string"
      ? globalThis.location.href
      : undefined;
  const u = new URL(baseUrl.trim(), baseHref);
  if (u.protocol === "http:") u.protocol = "ws:";
  else if (u.protocol === "https:") u.protocol = "wss:";
  else if (u.protocol !== "ws:" && u.protocol !== "wss:") {
    throw new Error(`Unsupported signaling URL protocol (${u.protocol})`);
  }
  u.searchParams.delete("room");
  u.searchParams.delete("enroll");
  if (typeof clusterId === "string" && clusterId) {
    u.searchParams.set("cluster", clusterId);
  }
  if (typeof role === "string" && role) {
    u.searchParams.set("role", role);
  }
  return u.toString();
}

export function computeClusterViewerKnockToken(clusterId, viewerKey) {
  if (typeof clusterId !== "string" || !CLUSTER_ID_RE.test(clusterId)) {
    throw new Error("Invalid cluster ID");
  }
  if (typeof viewerKey !== "string" || viewerKey.length < 16) {
    throw new Error("Invalid viewer key");
  }
  return sha512Hex(`phx-cluster-knock-token-v1:${clusterId}:${viewerKey}`);
}

export function getOrCreateClusterViewerSeed(clusterId, storage = null) {
  const key = clusterId ? `phx_cluster_seed_${clusterId}` : null;
  const stores = [];
  if (storage) {
    stores.push(storage);
  } else if (typeof window !== "undefined") {
    try {
      if (window.localStorage) stores.push(window.localStorage);
    } catch {}
    try {
      if (window.sessionStorage) stores.push(window.sessionStorage);
    } catch {}
  }
  if (key) {
    for (const store of stores) {
      try {
        const existing = store.getItem(key);
        if (typeof existing === "string" && /^[0-9a-f]{64}$/.test(existing)) {
          // Promote seed to primary store if found only in fallback store
          if (stores[0] && stores[0] !== store) {
            try { stores[0].setItem(key, existing); } catch {}
          }
          return existing;
        }
      } catch {}
    }
  }
  const fresh = randomHex(32);
  if (key) {
    for (const store of stores) {
      try {
        store.setItem(key, fresh);
        break;
      } catch {}
    }
  }
  return fresh;
}

export function parseShareLocation(loc) {
  const pathname = String(loc?.pathname || "");
  const search = String(loc?.search || "");
  const hash = String(loc?.hash || "");
  let roomId = "";
  const pathMatch = /^\/s\/([^/?#]+)\/?$/.exec(pathname);
  if (pathMatch) {
    try {
      roomId = decodeURIComponent(pathMatch[1]).trim();
    } catch {
      roomId = "";
    }
  }
  if (!roomId) {
    const searchParams = new URLSearchParams(search);
    roomId = (searchParams.get("room") || "").trim();
  }
  const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
  const secret = (hashParams.get("k") || "").trim();
  return { roomId, secret };
}

function getHeader(headers, targetLower) {
  if (!Array.isArray(headers)) return null;
  for (const pair of headers) {
    if (Array.isArray(pair) && typeof pair[0] === "string" && pair[0].toLowerCase() === targetLower) {
      return String(pair[1] ?? "");
    }
  }
  return null;
}

function rejectWsClientPort(clientPort, reason, code = 1008) {
  try {
    clientPort.postMessage({ type: "error", message: reason });
    clientPort.postMessage({ type: "close", code, reason, wasClean: false });
    clientPort.close();
  } catch {}
}

class EtagCache {
  constructor() {
    this.entries = new Map(); // path -> { etag, status, statusText, headers, body: Uint8Array }
    this.totalBytes = 0;
  }

  get(path) {
    const entry = this.entries.get(path);
    if (!entry) return null;
    this.entries.delete(path);
    this.entries.set(path, entry);
    return entry;
  }

  set(path, entry) {
    if (!entry || !entry.etag || !entry.body) return;
    const size = entry.body.byteLength;
    if (size > ETAG_CACHE_MAX_ENTRY_BYTES) return;
    if (this.entries.has(path)) {
      this.totalBytes -= this.entries.get(path).body.byteLength;
      this.entries.delete(path);
    }
    this.entries.set(path, entry);
    this.totalBytes += size;
    while (this.entries.size > ETAG_CACHE_MAX_ENTRIES || this.totalBytes > ETAG_CACHE_MAX_BYTES) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const oldest = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      this.totalBytes -= oldest.body.byteLength;
    }
  }

  clear() {
    this.entries.clear();
    this.totalBytes = 0;
  }
}

export function createP2pViewerClient({
  mode: connectionMode = "room",
  clusterId = null,
  roomId = null,
  secret,
  requestedVariant = null,
  viewerSeedHex = null,
  signalUrl = null,
  iceServers = null,
  onStateChange = null,
  onStats = null,
  onClusterTarget = null,
  onClusterFailover = null,
  WebSocketImpl = null,
  RTCPeerConnectionImpl = null,
  connectTimeoutMs = CONNECT_TIMEOUT_MS,
  failoverReconnectDelayMs = CLUSTER_FAILOVER_RECONNECT_MS,
  failoverZeroNodesDelayMs = CLUSTER_FAILOVER_ZERO_NODES_MS,
  failoverZeroNodesDelaysMs = null,
  livenessProbeTimeoutMs = CLUSTER_LIVENESS_PROBE_TIMEOUT_MS,
  signalReconnectDelayMs = CLUSTER_SIGNAL_RECONNECT_MS,
  storage = null,
} = {}) {
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
  const isClusterMode = connectionMode === "cluster" || Boolean(clusterId && !roomId);
  const effectiveRoomId = isClusterMode ? String(clusterId || roomId || "") : String(roomId || "");
  const resolvedRequestedVariant =
    isClusterMode &&
    typeof requestedVariant === "string" &&
    VALID_VARIANTS.includes(requestedVariant.trim().toLowerCase())
      ? requestedVariant.trim().toLowerCase()
      : null;
  const baseIceServers = mergeIceServers(iceServers, DEFAULT_ICE_SERVERS);
  let activeIceServers = baseIceServers;

  let state = "idle"; // "idle" | "connecting" | "authenticating" | "live" | "reconnecting" | "offline" | "denied" | "error"
  let error = null;
  let stateReason = null;
  let mode = null;
  let rttMs = null;
  let activeTargetNodeId = null;
  let activeVariant = null;
  let activeNodeLabel = null;
  let resolvedSeedHex = null;

  let signalWs = null;
  let pc = null;
  let ctrlDc = null;
  let httpDc = null;
  let authenticated = false;
  let everLive = false;
  let pendingAuth = null;
  let closed = false;
  let sessionEpoch = 0;
  let offerReceived = false;
  let remoteDescSet = false;
  const pendingCandidates = [];

  let nextStreamId = 1;
  let nextWsId = 1;
  let statsTimer = null;
  let connectTimer = null;
  let signalSettleTimer = null;
  let signalKeepaliveTimer = null;
  let signalBgReconnectTimer = null;
  let signalBgReconnectAttempts = 0;
  let livenessProbeTimer = null;
  let livenessProbePending = false;
  let failoverTimer = null;
  let failoverInProgress = false;
  let failoverAttempts = 0;
  let zeroNodeRetryCount = 0;
  let failoverWindowStart = 0;
  let connectResolve = null;
  let connectReject = null;

  const ctrlReassemblers = new Map();
  const pendingHttp = new Map(); // streamId -> { resolve, reject, timer, headReasm, bodyReasm, head, cacheHit, path, method }
  const activeWsCleanups = new Set();
  const etagCache = new EtagCache();

  function clearConnectTimer() {
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
  }

  function clearSignalKeepalive() {
    if (signalKeepaliveTimer) {
      clearInterval(signalKeepaliveTimer);
      signalKeepaliveTimer = null;
    }
  }

  function clearFailoverTimer() {
    if (failoverTimer) {
      clearTimeout(failoverTimer);
      failoverTimer = null;
    }
  }

  function clearSignalBgReconnect() {
    if (signalBgReconnectTimer) {
      clearTimeout(signalBgReconnectTimer);
      signalBgReconnectTimer = null;
    }
  }

  function clearLivenessProbe() {
    livenessProbePending = false;
    if (livenessProbeTimer) {
      clearTimeout(livenessProbeTimer);
      livenessProbeTimer = null;
    }
  }

  function getState() {
    return {
      state,
      mode,
      rttMs,
      error,
      reason: stateReason,
      targetNodeId: activeTargetNodeId,
      variant: activeVariant,
      nodeLabel: activeNodeLabel,
    };
  }

  function setState(nextState, nextError = null, nextReason = null) {
    state = nextState;
    error = nextError;
    stateReason = nextReason;
    try {
      onStateChange?.(getState());
    } catch {}
  }

  function emitStats(nextMode, nextRttMs) {
    mode = nextMode;
    rttMs = nextRttMs;
    try {
      onStats?.({ mode, rttMs });
    } catch {}
  }

  function sendSignal(obj) {
    if (!signalWs || signalWs.readyState !== 1) return false;
    try {
      signalWs.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function sendPeerSignal(payload) {
    if (isClusterMode) {
      if (!activeTargetNodeId) return false;
      return sendSignal({
        type: "signal",
        target: activeTargetNodeId,
        payload,
      });
    }
    return sendSignal({
      type: "signal",
      to: "host",
      payload,
    });
  }

  function startClusterSignalKeepalive() {
    clearSignalKeepalive();
    signalKeepaliveTimer = setInterval(() => {
      if (closed || !signalWs || signalWs.readyState !== 1) {
        clearSignalKeepalive();
        return;
      }
      sendSignal({ type: "ping" });
    }, CLUSTER_SIGNAL_KEEPALIVE_MS);
    signalKeepaliveTimer.unref?.();
  }

  function maybeMarkLive() {
    if (closed || !authenticated) return;
    if (!httpDc || httpDc.readyState !== "open") return;
    clearConnectTimer();
    clearLivenessProbe();
    everLive = true;
    failoverInProgress = false;
    failoverAttempts = 0;
    zeroNodeRetryCount = 0;
    signalBgReconnectAttempts = 0;
    if (state !== "live") {
      setState("live", null, null);
      startStatsPolling();
    }
    if (isClusterMode) {
      // Keep cluster signaling WS alive so the viewer stays counted and receives failover/reroute signals.
      if (signalWs && !signalKeepaliveTimer) {
        startClusterSignalKeepalive();
      }
    } else if (signalWs && !signalSettleTimer) {
      // Allow a brief window for late trickle-ICE candidates, then release the DO signaling slot.
      signalSettleTimer = setTimeout(() => {
        signalSettleTimer = null;
        if (closed || !authenticated) return;
        const ws = signalWs;
        signalWs = null;
        try {
          ws?.close(1000, "p2p-live");
        } catch {}
      }, 3000);
      signalSettleTimer.unref?.();
    }
    if (connectResolve) {
      const res = connectResolve;
      connectResolve = null;
      connectReject = null;
      res();
    }
  }

  function failAllPending(reason) {
    for (const [streamId, entry] of Array.from(pendingHttp.entries())) {
      clearTimeout(entry.timer);
      pendingHttp.delete(streamId);
      entry.reject(new Error(reason));
    }
    for (const closeFn of Array.from(activeWsCleanups)) {
      try {
        closeFn(1006, reason);
      } catch {}
    }
    activeWsCleanups.clear();
  }

  function detachAttemptResources() {
    clearConnectTimer();
    clearSignalKeepalive();
    clearSignalBgReconnect();
    clearLivenessProbe();
    if (statsTimer) {
      clearInterval(statsTimer);
      statsTimer = null;
    }
    if (signalSettleTimer) {
      clearTimeout(signalSettleTimer);
      signalSettleTimer = null;
    }
    if (ctrlDc) {
      ctrlDc.onopen = null;
      ctrlDc.onmessage = null;
      ctrlDc.onclose = null;
      try { ctrlDc.close(); } catch {}
    }
    if (httpDc) {
      httpDc.onopen = null;
      httpDc.onmessage = null;
      httpDc.onclose = null;
      try { httpDc.close(); } catch {}
    }
    if (pc) {
      pc.onicecandidate = null;
      pc.oniceconnectionstatechange = null;
      pc.onconnectionstatechange = null;
      pc.ondatachannel = null;
      try { pc.close(); } catch {}
    }
    if (signalWs) {
      signalWs.onopen = null;
      signalWs.onmessage = null;
      signalWs.onerror = null;
      signalWs.onclose = null;
      try { signalWs.close(); } catch {}
    }
    ctrlDc = null;
    httpDc = null;
    pc = null;
    signalWs = null;
    authenticated = false;
    byeHandled = false;
    pendingAuth = null;
    offerReceived = false;
    remoteDescSet = false;
    pendingCandidates.length = 0;
    ctrlReassemblers.clear();
    activeTargetNodeId = null;
    activeIceServers = baseIceServers;
  }

  function teardown(nextState, reasonText, { authFailed = false, reason = null } = {}) {
    if (closed) return;
    closed = true;
    failoverInProgress = false;
    sessionEpoch += 1;
    clearFailoverTimer();
    clearLivenessProbe();
    if (authFailed) {
      clearRoomSecretStorage(effectiveRoomId, storage);
    }
    detachAttemptResources();
    failAllPending(reasonText || "Connection closed");

    setState(nextState, reasonText || null, reason);
    if (connectReject) {
      const rej = connectReject;
      connectResolve = null;
      connectReject = null;
      rej(new Error(reasonText || "Connection failed"));
    }
  }

  async function pollStatsOnce() {
    if (closed || !pc || state !== "live") return;
    let nextMode = mode;
    let nextRtt = rttMs;
    try {
      if (typeof pc.getStats === "function") {
        const report = await pc.getStats();
        let activePair = null;
        let selectedPairId = null;
        const candidates = new Map();

        report.forEach((stat) => {
          if (stat.type === "transport" && stat.selectedCandidatePairId) {
            selectedPairId = stat.selectedCandidatePairId;
          } else if (stat.type === "local-candidate" || stat.type === "remote-candidate") {
            candidates.set(stat.id, stat);
          }
        });

        report.forEach((stat) => {
          if (stat.type !== "candidate-pair") return;
          if (selectedPairId && stat.id === selectedPairId) {
            activePair = stat;
          } else if (!activePair && stat.state === "succeeded" && stat.nominated) {
            activePair = stat;
          } else if (!activePair && stat.state === "succeeded") {
            activePair = stat;
          }
        });

        if (activePair) {
          if (typeof activePair.currentRoundTripTime === "number" && Number.isFinite(activePair.currentRoundTripTime)) {
            nextRtt = Math.max(0, Math.round(activePair.currentRoundTripTime * 1000));
          }
          const local = candidates.get(activePair.localCandidateId);
          const remote = candidates.get(activePair.remoteCandidateId);
          if (local || remote) {
            const lt = local?.candidateType;
            const rt = remote?.candidateType;
            if (lt === "relay" || rt === "relay") nextMode = "Relay";
            else if (lt === "host" && rt === "host") nextMode = "LAN";
            else nextMode = "P2P Direct";
          }
        }
      }
    } catch {}

    // Fallback RTT probe via ctrl PING/PONG if getStats() lacked currentRoundTripTime
    if (nextRtt === null && ctrlDc && ctrlDc.readyState === "open" && authenticated) {
      const pingFrames = encodeJsonFrames(MSG.PING, 0, { ts: Date.now() });
      sendFramesWithBackpressure(ctrlDc, pingFrames).catch(() => {});
    }

    emitStats(nextMode || "P2P Direct", nextRtt);
  }

  function startStatsPolling() {
    if (statsTimer) clearInterval(statsTimer);
    void pollStatsOnce();
    statsTimer = setInterval(() => {
      void pollStatsOnce();
    }, STATS_POLL_MS);
    statsTimer.unref?.();
  }

  let byeHandled = false;

  function normalizeInBandByeReason(rawReason) {
    if (rawReason === "host-stopped" || rawReason === "kicked" || rawReason === "reroute") {
      return rawReason;
    }
    return "kicked";
  }

  function handleInBandBye(rawReason) {
    if (closed || byeHandled) return;
    byeHandled = true;
    const byeReason = normalizeInBandByeReason(rawReason);
    if (byeReason === "host-stopped") {
      teardown("offline", "The host stopped sharing this preview.", { reason: "host-stopped" });
      return;
    }
    if (byeReason === "reroute" && isClusterMode) {
      triggerClusterFailover({
        failedNodeId: activeTargetNodeId,
        reason: "reroute",
        remainingWebNodes: 1,
      });
      return;
    }
    teardown("offline", "The host removed this viewer session.", { reason: "kicked" });
  }

  async function handleCtrlFrame(raw) {
    if (closed) return;
    const frame = decodeFrame(raw);
    if (frame.streamId !== 0) {
      throw new Error("Control frame must use streamId=0");
    }

    if (!authenticated) {
      if (
        frame.type !== MSG.AUTH_CHALLENGE &&
        frame.type !== MSG.AUTH_OK &&
        frame.type !== MSG.AUTH_FAIL
      ) {
        throw new Error(`Unexpected pre-auth ctrl frame type (${frame.type})`);
      }
    } else if (frame.type !== MSG.PONG && frame.type !== MSG.BYE) {
      throw new Error(`Unexpected post-auth ctrl frame type (${frame.type})`);
    }

    let reasm = ctrlReassemblers.get(frame.type);
    if (!reasm) {
      reasm = new ChunkReassembler(16 * 1024);
      ctrlReassemblers.set(frame.type, reasm);
    }
    const full = reasm.push(frame.payload, frame.fin);
    if (!full) return;
    ctrlReassemblers.delete(frame.type);

    const payload = decodeJsonPayload(full);

    if (frame.type === MSG.AUTH_CHALLENGE) {
      if (authenticated || pendingAuth) {
        teardown("error", "Host sent duplicate authentication challenge", { authFailed: true });
        return;
      }
      if (payload?.type !== undefined && payload.type !== "auth-challenge") {
        teardown("error", "Host sent invalid authentication challenge", { authFailed: true });
        return;
      }
      const hostNonce = typeof payload?.hostNonce === "string" ? payload.hostNonce : "";
      if (!NONCE_HEX_RE.test(hostNonce)) {
        teardown("error", "Host sent invalid authentication challenge", { authFailed: true });
        return;
      }
      const viewerDtlsFp = extractDtlsFingerprintFromSdp(pc?.localDescription?.sdp);
      const hostDtlsFp = extractDtlsFingerprintFromSdp(pc?.remoteDescription?.sdp);
      if (!viewerDtlsFp || !hostDtlsFp) {
        teardown("error", "Authentication failed (missing WebRTC DTLS fingerprint)", { authFailed: true });
        return;
      }

      setState("authenticating", null);
      const viewerNonce = randomHex(32);
      pendingAuth = { hostNonce, viewerNonce, hostDtlsFp, viewerDtlsFp };
      const viewerProof = await computeAuthProof(secret, {
        roomId: effectiveRoomId,
        hostNonce,
        viewerNonce,
        hostDtlsFp,
        viewerDtlsFp,
        role: "viewer",
      });
      if (closed) return;
      const respFrames = encodeJsonFrames(MSG.AUTH_RESPONSE, 0, {
        type: "auth-response",
        viewerNonce,
        proof: viewerProof,
      });
      await sendFramesWithBackpressure(ctrlDc, respFrames);
      return;
    }

    if (frame.type === MSG.AUTH_OK) {
      const authCtx = pendingAuth;
      pendingAuth = null;
      if (!authCtx || authenticated) {
        teardown(
          "error",
          "Authentication failed, remote host does not match share link (possible room hijack or MITM)",
          { authFailed: true }
        );
        return;
      }
      if (payload?.type !== undefined && payload.type !== "auth-ok") {
        teardown(
          "error",
          "Authentication failed, remote host does not match share link (possible room hijack or MITM)",
          { authFailed: true }
        );
        return;
      }
      const hostProof = typeof payload?.hostProof === "string" ? payload.hostProof : "";
      const currentViewerFp = extractDtlsFingerprintFromSdp(pc?.localDescription?.sdp);
      const currentHostFp = extractDtlsFingerprintFromSdp(pc?.remoteDescription?.sdp);
      const fpStable =
        Boolean(currentViewerFp && currentHostFp) &&
        currentViewerFp === authCtx.viewerDtlsFp &&
        currentHostFp === authCtx.hostDtlsFp;

      // Mutual authentication + DTLS channel binding: verify host matches BOTH secret AND exact DTLS endpoints
      const hostValid =
        fpStable &&
        (await verifyAuthProof(
          secret,
          {
            roomId: effectiveRoomId,
            hostNonce: authCtx.hostNonce,
            viewerNonce: authCtx.viewerNonce,
            hostDtlsFp: authCtx.hostDtlsFp,
            viewerDtlsFp: authCtx.viewerDtlsFp,
            role: "host",
          },
          hostProof
        ));
      if (closed) return;
      if (!hostValid) {
        teardown(
          "error",
          "Authentication failed, remote host does not match share link (possible room hijack or MITM)",
          { authFailed: true }
        );
        return;
      }
      authenticated = true;
      maybeMarkLive();
      return;
    }

    if (frame.type === MSG.AUTH_FAIL) {
      teardown("error", payload?.reason || "Authentication rejected by host", { authFailed: true });
      return;
    }

    if (frame.type === MSG.PONG) {
      clearLivenessProbe();
      if (typeof payload?.ts === "number") {
        const delta = Math.max(0, Date.now() - payload.ts);
        emitStats(mode || "P2P Direct", delta);
      }
      return;
    }

    if (frame.type === MSG.BYE) {
      handleInBandBye(payload?.reason);
      return;
    }
  }

  async function handleHttpFrame(raw) {
    if (closed || !authenticated) return;
    const frame = decodeFrame(raw);
    const { type, fin, streamId, payload } = frame;
    const entry = pendingHttp.get(streamId);
    if (!entry) return;

    if (type === MSG.HTTP_ERR) {
      let errReasm = entry.errReasm;
      if (!errReasm) {
        errReasm = new ChunkReassembler(16 * 1024);
        entry.errReasm = errReasm;
      }
      const full = errReasm.push(payload, fin);
      if (!full) return;
      clearTimeout(entry.timer);
      pendingHttp.delete(streamId);
      let errObj = null;
      try {
        errObj = decodeJsonPayload(full);
      } catch {}
      const status = Number(errObj?.status) || 502;
      const message = String(errObj?.message || "Host request error");
      // Return HTTP-level 4xx (like 403 Forbidden / 429) cleanly as an HTTP Response
      if (status >= 400 && status < 500) {
        entry.resolve({
          status,
          statusText: status === 403 ? "Forbidden" : "Error",
          headers: [["Content-Type", "text/plain; charset=utf-8"]],
          body: utf8Enc.encode(message),
        });
      } else {
        entry.reject(new Error(`HTTP ${status} (${message})`));
      }
      return;
    }

    if (type === MSG.HTTP_RES_HEAD) {
      if (!entry.headReasm) {
        entry.headReasm = new ChunkReassembler(MAX_HTTP_HEAD_BYTES);
      }
      const full = entry.headReasm.push(payload, fin);
      if (!full) return;
      entry.headReasm = null;
      entry.head = decodeJsonPayload(full);
      entry.bodyReasm = new ChunkReassembler(MAX_HTTP_RES_BODY_BYTES);
      return;
    }

    if (type === MSG.HTTP_RES_BODY) {
      if (!entry.head || !entry.bodyReasm) {
        clearTimeout(entry.timer);
        pendingHttp.delete(streamId);
        entry.reject(new Error("Received HTTP_RES_BODY before HTTP_RES_HEAD"));
        return;
      }
      let fullBody;
      try {
        fullBody = entry.bodyReasm.push(payload, fin);
      } catch (err) {
        clearTimeout(entry.timer);
        pendingHttp.delete(streamId);
        entry.reject(err);
        return;
      }
      if (!fullBody) return;

      clearTimeout(entry.timer);
      pendingHttp.delete(streamId);

      try {
        let finalBody = fullBody;
        if (entry.head.compressed === "gzip" && fullBody.byteLength > 0) {
          finalBody = await gunzipBytes(fullBody, MAX_HTTP_RES_BODY_BYTES);
        }

        const status = Number(entry.head.status) || 200;
        const statusText = String(entry.head.statusText || "");
        const rawHeaders = Array.isArray(entry.head.headers) ? entry.head.headers : [];
        const headers = rawHeaders.filter(
          (pair) => !(Array.isArray(pair) && String(pair[0] || "").trim().toLowerCase() === "set-cookie")
        );

        // Transparent ETag 304 hit from viewer cache
        if (status === 304 && entry.cacheHit) {
          const cachedCopy = new Uint8Array(entry.cacheHit.body.byteLength);
          cachedCopy.set(entry.cacheHit.body);
          entry.resolve({
            status: entry.cacheHit.status,
            statusText: entry.cacheHit.statusText,
            headers: entry.cacheHit.headers,
            body: cachedCopy,
          });
          return;
        }

        // Populate ETag cache for cacheable GET 200 responses
        if (entry.method === "GET" && status === 200) {
          const etag = getHeader(headers, "etag");
          const cacheCtrl = (getHeader(headers, "cache-control") || "").toLowerCase();
          if (etag && !cacheCtrl.includes("no-store")) {
            const cachedCopy = new Uint8Array(finalBody.byteLength);
            cachedCopy.set(finalBody);
            etagCache.set(entry.path, {
              etag,
              status,
              statusText,
              headers,
              body: cachedCopy,
            });
          }
        }

        entry.resolve({ status, statusText, headers, body: finalBody });
      } catch (err) {
        entry.reject(err);
      }
    }
  }

  function ensurePeerConnection() {
    if (pc || closed) return pc;
    const myEpoch = sessionEpoch;
    const createdPc = new PcCtor({ iceServers: activeIceServers });
    pc = createdPc;

    createdPc.onicecandidate = (ev) => {
      if (closed || myEpoch !== sessionEpoch || pc !== createdPc || !ev || !ev.candidate) return;
      const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
      sendPeerSignal({ type: "candidate", candidate: cand });
    };

    createdPc.oniceconnectionstatechange = () => {
      if (closed || myEpoch !== sessionEpoch || pc !== createdPc) return;
      const st = createdPc.iceConnectionState;
      if (st === "disconnected") {
        if (authenticated) setState("reconnecting", "Connection interrupted, reconnecting");
      } else if (st === "connected" || st === "completed") {
        if (authenticated && state === "reconnecting") setState("live", null);
      } else if (st === "failed" || st === "closed") {
        if (isClusterMode && !failoverInProgress) {
          triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "node-offline" });
        } else {
          teardown("offline", "Peer connection lost");
        }
      }
    };

    createdPc.onconnectionstatechange = () => {
      if (closed || myEpoch !== sessionEpoch || pc !== createdPc) return;
      const st = createdPc.connectionState;
      if (st === "failed" || st === "closed") {
        if (isClusterMode && !failoverInProgress) {
          triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "node-offline" });
        } else {
          teardown("offline", "Host connection closed");
        }
      }
    };

    createdPc.ondatachannel = (ev) => {
      const dc = ev?.channel;
      if (!dc || closed || myEpoch !== sessionEpoch || pc !== createdPc) return;
      dc.binaryType = "arraybuffer";

      if (dc.label === "ctrl") {
        if (ctrlDc) {
          try { dc.close(); } catch {}
          return;
        }
        ctrlDc = dc;
        dc.onmessage = (msgEv) => {
          if (closed || myEpoch !== sessionEpoch || ctrlDc !== dc) return;
          handleCtrlFrame(msgEv.data).catch((err) => {
            if (closed || myEpoch !== sessionEpoch || ctrlDc !== dc) return;
            teardown("error", `Control protocol error (${err?.message || err})`);
          });
        };
        dc.onclose = () => {
          if (!closed && myEpoch === sessionEpoch && ctrlDc === dc) {
            if (isClusterMode && authenticated && !failoverInProgress) {
              triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "node-offline" });
            } else {
              teardown("offline", "Host disconnected");
            }
          }
        };
        return;
      }

      if (dc.label === "http") {
        if (httpDc) {
          try { dc.close(); } catch {}
          return;
        }
        httpDc = dc;
        dc.onopen = () => {
          if (closed || myEpoch !== sessionEpoch || httpDc !== dc) return;
          maybeMarkLive();
        };
        dc.onmessage = (msgEv) => {
          if (closed || myEpoch !== sessionEpoch || httpDc !== dc) return;
          handleHttpFrame(msgEv.data).catch(() => {});
        };
        dc.onclose = () => {
          if (!closed && myEpoch === sessionEpoch && httpDc === dc) {
            if (isClusterMode && authenticated && !failoverInProgress) {
              triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "node-offline" });
            } else {
              teardown("offline", "Host HTTP channel closed");
            }
          }
        };
        if (dc.readyState === "open") maybeMarkLive();
        return;
      }

      try { dc.close(); } catch {}
    };
    return createdPc;
  }

  async function handleIncomingSignal(payload, myEpoch = sessionEpoch) {
    if (closed || myEpoch !== sessionEpoch || !payload || typeof payload !== "object") return;
    if (payload.type === "approval-pending") {
      if (authenticated || offerReceived || remoteDescSet || state === "waiting_approval") return;
      clearConnectTimer();
      connectTimer = setTimeout(() => {
        connectTimer = null;
        if (!closed && myEpoch === sessionEpoch && state === "waiting_approval") {
          teardown("offline", "No response from the host tab.", { reason: "timeout" });
        }
      }, APPROVAL_WAIT_TIMEOUT_MS);
      setState("waiting_approval", null, null);
      return;
    }
    if (payload.type === "approval-denied") {
      if (authenticated) return;
      const denyReason = typeof payload.reason === "string" ? payload.reason : "";
      if (denyReason === "declined") {
        teardown("denied", "The host declined this join request.", { reason: "declined" });
        return;
      }
      if (denyReason === "timeout") {
        teardown("offline", "No response from the host tab.", { reason: "timeout" });
        return;
      }
      if (denyReason === "reroute") {
        if (isClusterMode) {
          triggerClusterFailover({
            failedNodeId: activeTargetNodeId,
            reason: "reroute",
            remainingWebNodes: 1,
          });
          return;
        }
        teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
        return;
      }
      if (denyReason === "capacity" || (!denyReason && state !== "waiting_approval")) {
        if (isClusterMode && failoverAttempts === 0) {
          triggerClusterFailover({
            failedNodeId: activeTargetNodeId,
            reason: "capacity",
            remainingWebNodes: 1,
          });
          return;
        }
        teardown("offline", "Too many viewers are connected right now.", { reason: "capacity" });
        return;
      }
      teardown("denied", "The host declined this join request.", { reason: "declined" });
      return;
    }
    if (payload.type === "candidate" && payload.candidate) {
      if (!remoteDescSet) {
        if (pendingCandidates.length < 128) pendingCandidates.push(payload.candidate);
        return;
      }
      if (!pc) return;
      await pc.addIceCandidate(payload.candidate).catch(() => {});
      return;
    }
    if (payload.type !== "offer") {
      return;
    }
    if (state === "waiting_approval") {
      clearConnectTimer();
      if (Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0) {
        connectTimer = setTimeout(() => {
          connectTimer = null;
          if (!closed && myEpoch === sessionEpoch && state !== "live") {
            if (isClusterMode) {
              triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "timeout" });
            } else {
              teardown("offline", "Timed out connecting to host");
            }
          }
        }, connectTimeoutMs);
      }
      setState("connecting", null);
    }
    ensurePeerConnection();
    if (!pc) return;
    try {
      if (offerReceived || remoteDescSet || authenticated) {
        teardown("error", "Unexpected renegotiation offer");
        return;
      }
      if (typeof payload.sdp !== "string" || !extractDtlsFingerprintFromSdp(payload.sdp)) {
        teardown("error", "Host offer missing valid SHA-256 DTLS fingerprint");
        return;
      }
      offerReceived = true;
      await pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
      if (closed || myEpoch !== sessionEpoch || !pc) return;
      remoteDescSet = true;
      const queued = pendingCandidates.splice(0);
      for (const cand of queued) {
        if (closed || myEpoch !== sessionEpoch || !pc) return;
        await pc.addIceCandidate(cand).catch(() => {});
      }
      if (closed || myEpoch !== sessionEpoch || !pc) return;
      const answer = await pc.createAnswer();
      if (closed || myEpoch !== sessionEpoch || !pc) return;
      await pc.setLocalDescription(answer);
      if (closed || myEpoch !== sessionEpoch || !pc) return;
      sendPeerSignal({ type: "answer", sdp: pc.localDescription?.sdp || answer.sdp });
    } catch (err) {
      if (closed || myEpoch !== sessionEpoch) return;
      teardown("error", `WebRTC negotiation failed (${err?.message || err})`);
    }
  }

  function resolveZeroNodeRetryDelays() {
    if (Array.isArray(failoverZeroNodesDelaysMs) && failoverZeroNodesDelaysMs.length > 0) {
      return failoverZeroNodesDelaysMs;
    }
    if (
      failoverZeroNodesDelayMs !== undefined &&
      failoverZeroNodesDelayMs !== null &&
      failoverZeroNodesDelayMs !== CLUSTER_FAILOVER_ZERO_NODES_MS &&
      Number.isFinite(failoverZeroNodesDelayMs) &&
      failoverZeroNodesDelayMs >= 0
    ) {
      const base = failoverZeroNodesDelayMs;
      return [base, base * 2, Math.round((base * 10) / 3)];
    }
    return CLUSTER_ZERO_NODE_RETRY_DELAYS_MS;
  }

  function computeClusterFailoverDelay(attempt, reason, remainingWebNodes) {
    const normalBase =
      Number.isFinite(failoverReconnectDelayMs) && failoverReconnectDelayMs >= 0
        ? failoverReconnectDelayMs
        : CLUSTER_FAILOVER_RECONNECT_MS;
    const zeroDelays = resolveZeroNodeRetryDelays();
    const zeroBase =
      Number.isFinite(zeroDelays?.[0]) && zeroDelays[0] >= 0
        ? zeroDelays[0]
        : CLUSTER_FAILOVER_ZERO_NODES_MS;
    const isZeroPool =
      remainingWebNodes === 0 ||
      reason === "host-offline" ||
      reason === "no-nodes" ||
      reason === "timeout";
    const base = isZeroPool ? Math.max(normalBase, zeroBase) : normalBase;
    const cap = isZeroPool ? Math.max(base * 4, 8000) : Math.max(base * 16, 4000);
    return Math.min(cap, Math.round(base * Math.pow(2, Math.max(0, attempt - 1))));
  }

  function startCtrlLivenessProbe(myEpoch, failedNodeId, remainingWebNodes) {
    if (closed || myEpoch !== sessionEpoch || !authenticated) return;
    const handleProbeDead = () => {
      if (closed || myEpoch !== sessionEpoch || failoverInProgress) return;
      triggerClusterFailover({
        failedNodeId: failedNodeId || activeTargetNodeId,
        reason: "node-offline",
        remainingWebNodes,
      });
    };
    if (!ctrlDc || ctrlDc.readyState !== "open") {
      handleProbeDead();
      return;
    }
    if (livenessProbePending) return;
    livenessProbePending = true;
    const timeoutMs =
      Number.isFinite(livenessProbeTimeoutMs) && livenessProbeTimeoutMs > 0
        ? livenessProbeTimeoutMs
        : CLUSTER_LIVENESS_PROBE_TIMEOUT_MS;
    livenessProbeTimer = setTimeout(() => {
      livenessProbeTimer = null;
      if (!livenessProbePending || closed || myEpoch !== sessionEpoch) return;
      livenessProbePending = false;
      handleProbeDead();
    }, timeoutMs);
    livenessProbeTimer.unref?.();
    const pingFrames = encodeJsonFrames(MSG.PING, 0, { ts: Date.now() });
    sendFramesWithBackpressure(ctrlDc, pingFrames).catch(() => {
      if (!livenessProbePending || closed || myEpoch !== sessionEpoch) return;
      clearLivenessProbe();
      handleProbeDead();
    });
  }

  function handleClusterFailoverFrame(msg, myEpoch) {
    if (closed || myEpoch !== sessionEpoch) return;
    if (msg.failedNodeId && activeTargetNodeId && msg.failedNodeId !== activeTargetNodeId) {
      return;
    }
    const failedNodeId = msg.failedNodeId || activeTargetNodeId;
    const reason = typeof msg.reason === "string" ? msg.reason : "node-offline";
    const remainingWebNodes =
      typeof msg.remainingWebNodes === "number" ? msg.remainingWebNodes : null;

    if (reason === "host-stopped") {
      if (remainingWebNodes !== null && remainingWebNodes > 0) {
        triggerClusterFailover({ failedNodeId, reason: "reroute", remainingWebNodes });
      } else {
        teardown("offline", "The host stopped sharing this preview.", { reason: "host-stopped" });
      }
      return;
    }

    if (reason === "node-signal-lost") {
      if (authenticated && ctrlDc && ctrlDc.readyState === "open") {
        startCtrlLivenessProbe(myEpoch, failedNodeId, remainingWebNodes);
        return;
      }
      triggerClusterFailover({ failedNodeId, reason: "node-signal-lost", remainingWebNodes });
      return;
    }

    if (reason === "node-offline" && remainingWebNodes === 0 && !everLive) {
      teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
      return;
    }

    triggerClusterFailover({ failedNodeId, reason, remainingWebNodes });
  }

  function triggerClusterFailover({ failedNodeId = null, reason = "node-offline", remainingWebNodes = null } = {}) {
    if (!isClusterMode || closed) return;
    const nowMs = Date.now();
    if (!failoverWindowStart || nowMs - failoverWindowStart > CLUSTER_FAILOVER_WINDOW_MS) {
      failoverWindowStart = nowMs;
      failoverAttempts = 1;
    } else {
      failoverAttempts += 1;
    }

    const isZeroPoolRetry =
      remainingWebNodes === 0 && reason !== "reroute" && reason !== "node-replaced";
    let delay;
    if (isZeroPoolRetry && everLive) {
      zeroNodeRetryCount += 1;
      const zeroDelays = resolveZeroNodeRetryDelays();
      if (zeroNodeRetryCount > zeroDelays.length) {
        if (reason === "capacity") {
          teardown("offline", "Too many viewers are connected right now.", { reason: "capacity" });
        } else {
          teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
        }
        return;
      }
      delay = zeroDelays[zeroNodeRetryCount - 1];
    } else if (isZeroPoolRetry && reason === "capacity") {
      const zeroDelays = resolveZeroNodeRetryDelays();
      delay = zeroDelays[0];
    } else {
      if (failoverAttempts > CLUSTER_FAILOVER_MAX_ATTEMPTS) {
        teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
        return;
      }
      delay = computeClusterFailoverDelay(failoverAttempts, reason, remainingWebNodes);
    }

    failoverInProgress = true;
    clearFailoverTimer();
    sessionEpoch += 1;
    const failoverEpoch = sessionEpoch;
    detachAttemptResources();
    etagCache.clear();
    const reconnectMsg =
      reason === "capacity"
        ? "Finding an available tab."
        : reason === "reroute"
          ? "Switching to another available tab."
          : "Reconnecting to healthy node...";
    failAllPending(reconnectMsg);
    setState("reconnecting", reconnectMsg, reason);
    try {
      onClusterFailover?.({ failedNodeId, reason, remainingWebNodes });
    } catch {}

    failoverTimer = setTimeout(() => {
      failoverTimer = null;
      if (closed || failoverEpoch !== sessionEpoch) return;
      openSignalingAttempt(failoverEpoch, { preserveState: true });
    }, delay);
    failoverTimer.unref?.();
  }

  function scheduleClusterSignalReattach(myEpoch) {
    if (!isClusterMode || closed || !authenticated || myEpoch !== sessionEpoch) return;
    if (signalBgReconnectTimer) return;
    if (signalBgReconnectAttempts >= CLUSTER_SIGNAL_RECONNECT_MAX_ATTEMPTS) return;
    signalBgReconnectAttempts += 1;
    const base =
      Number.isFinite(signalReconnectDelayMs) && signalReconnectDelayMs >= 0
        ? signalReconnectDelayMs
        : CLUSTER_SIGNAL_RECONNECT_MS;
    const delay = Math.min(8000, Math.round(base * Math.pow(2, signalBgReconnectAttempts - 1)));
    signalBgReconnectTimer = setTimeout(() => {
      signalBgReconnectTimer = null;
      if (closed || !authenticated || myEpoch !== sessionEpoch || !activeTargetNodeId) return;
      openClusterSignalReattach(myEpoch);
    }, delay);
    signalBgReconnectTimer.unref?.();
  }

  function openClusterSignalReattach(myEpoch) {
    if (!isClusterMode || closed || !authenticated || myEpoch !== sessionEpoch || !activeTargetNodeId) return;
    let targetSignalUrl;
    try {
      targetSignalUrl = buildClusterSignalWsUrl(signalUrl || defaultSignalUrl(), {
        clusterId: effectiveRoomId,
        role: "viewer",
      });
    } catch {
      return;
    }

    let ws;
    try {
      ws = new WsCtor(targetSignalUrl);
    } catch {
      scheduleClusterSignalReattach(myEpoch);
      return;
    }
    signalWs = ws;

    ws.onopen = () => {
      if (closed || !authenticated || myEpoch !== sessionEpoch || signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      try {
        const knockToken = computeClusterViewerKnockToken(effectiveRoomId, secret);
        sendSignal({
          type: "cluster-viewer-join",
          knockToken,
          viewerSeedHex: resolvedSeedHex,
          reattach: true,
          currentTargetNodeId: activeTargetNodeId,
          ...(resolvedRequestedVariant ? { requestedVariant: resolvedRequestedVariant } : {}),
        });
      } catch {}
    };

    ws.onmessage = (ev) => {
      if (closed || myEpoch !== sessionEpoch || signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "cluster-reattached") {
        signalBgReconnectAttempts = 0;
        startClusterSignalKeepalive();
        return;
      }
      if (msg.type === "cluster-host-failover") {
        handleClusterFailoverFrame(msg, myEpoch);
        return;
      }
      if (msg.type === "error") {
        if (msg.code === "viewer_key_rotated" || msg.code === "unauthorized") {
          teardown("error", msg.message || "Viewer access revoked", { authFailed: true });
        }
      }
    };

    ws.onerror = () => {};

    ws.onclose = (ev) => {
      if (myEpoch !== sessionEpoch || signalWs !== ws) return;
      signalWs = null;
      clearSignalKeepalive();
      if (closed || !authenticated) return;
      if (ev?.code === 1008) {
        teardown("error", ev.reason || "Viewer access revoked", { authFailed: true });
        return;
      }
      scheduleClusterSignalReattach(myEpoch);
    };
  }

  function openSignalingAttempt(myEpoch, { preserveState = false } = {}) {
    if (closed || myEpoch !== sessionEpoch) return;
    if (!preserveState) {
      setState("connecting", null);
    }

    let targetSignalUrl;
    try {
      targetSignalUrl = isClusterMode
        ? buildClusterSignalWsUrl(signalUrl || defaultSignalUrl(), {
            clusterId: effectiveRoomId,
            role: "viewer",
          })
        : buildSignalWsUrl(signalUrl || defaultSignalUrl(), {
            roomId: effectiveRoomId,
            role: "viewer",
          });
    } catch (err) {
      const msg = err?.message || "Invalid signaling URL";
      teardown("error", msg);
      return;
    }

    if (Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0) {
      clearConnectTimer();
      connectTimer = setTimeout(() => {
        connectTimer = null;
        if (!closed && myEpoch === sessionEpoch && state !== "live") {
          if (isClusterMode) {
            triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "timeout" });
          } else {
            teardown("offline", "Timed out connecting to host");
          }
        }
      }, connectTimeoutMs);
    }

    let ws;
    try {
      ws = new WsCtor(targetSignalUrl);
    } catch (err) {
      teardown("error", `Unable to open signaling socket (${err?.message || err})`);
      return;
    }
    signalWs = ws;

    ws.onopen = () => {
      if (closed || myEpoch !== sessionEpoch || signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      void (async () => {
        try {
          if (isClusterMode) {
            const knockToken = computeClusterViewerKnockToken(effectiveRoomId, secret);
            if (closed || myEpoch !== sessionEpoch || signalWs !== ws) return;
            sendSignal({
              type: "cluster-viewer-join",
              knockToken,
              viewerSeedHex: resolvedSeedHex,
              ...(resolvedRequestedVariant ? { requestedVariant: resolvedRequestedVariant } : {}),
            });
          } else {
            const knockToken = await computeKnockToken(secret, effectiveRoomId);
            if (closed || myEpoch !== sessionEpoch || signalWs !== ws) return;
            sendSignal({ type: "viewer-join", roomId: effectiveRoomId, knockToken });
          }
        } catch (err) {
          if (!closed && myEpoch === sessionEpoch) {
            teardown("error", `Failed to prepare join request (${err?.message || err})`);
          }
        }
      })();
    };

    ws.onmessage = (ev) => {
      if (closed || myEpoch !== sessionEpoch || signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (isClusterMode) {
        if (msg.type === "cluster-joined") {
          if (typeof msg.targetNodeId === "string" && msg.targetNodeId) {
            activeTargetNodeId = msg.targetNodeId;
            activeVariant =
              typeof msg.variant === "string" && VALID_VARIANTS.includes(msg.variant)
                ? msg.variant
                : null;
            const cleanLabel = sanitizeClusterNodeLabel(msg.label);
            activeNodeLabel = cleanLabel || null;
          }
          if (msg.iceServers) {
            activeIceServers = mergeIceServers(msg.iceServers, baseIceServers);
          }
          try {
            onClusterTarget?.({
              targetNodeId: activeTargetNodeId,
              variant: activeVariant,
              label: activeNodeLabel,
              peerId: msg.peerId || null,
            });
          } catch {}
          return;
        }

        if (msg.type === "cluster-host-failover") {
          handleClusterFailoverFrame(msg, myEpoch);
          return;
        }

        if (msg.type === "signal" && activeTargetNodeId && msg.from === activeTargetNodeId) {
          if (msg.iceServers && !pc) {
            activeIceServers = mergeIceServers(msg.iceServers, activeIceServers);
          }
          void handleIncomingSignal(msg.payload, myEpoch);
          return;
        }

        if (msg.type === "host-offline") {
          if (!authenticated && !closed) {
            const offlineReason = msg.reason === "capacity" ? "capacity" : "no-nodes";
            if (offlineReason === "capacity") {
              if (everLive || failoverAttempts === 0) {
                triggerClusterFailover({
                  failedNodeId: activeTargetNodeId,
                  reason: "capacity",
                  remainingWebNodes: 0,
                });
              } else {
                teardown("offline", "Too many viewers are connected right now.", {
                  reason: "capacity",
                });
              }
              return;
            }
            if (everLive) {
              triggerClusterFailover({
                failedNodeId: activeTargetNodeId,
                reason: "no-nodes",
                remainingWebNodes: 0,
              });
            } else {
              teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
            }
          }
          return;
        }

        if (msg.type === "error") {
          if (msg.code === "viewer_key_rotated" || msg.code === "unauthorized") {
            teardown("error", msg.message || "Viewer access revoked", { authFailed: true });
            return;
          }
          if (!authenticated && !closed) {
            const isOffline = msg.code === "room_not_found";
            if (isOffline) {
              if (everLive) {
                triggerClusterFailover({
                  failedNodeId: activeTargetNodeId,
                  reason: "no-nodes",
                  remainingWebNodes: 0,
                });
              } else {
                teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
              }
            } else {
              teardown("error", msg.message || msg.code || "Signaling error");
            }
          }
          return;
        }
        return;
      }

      if (msg.type === "joined") {
        if (msg.iceServers) {
          activeIceServers = mergeIceServers(msg.iceServers, baseIceServers);
        }
        return;
      }

      if (msg.type === "signal" && msg.from === "host") {
        if (msg.iceServers && !pc) {
          activeIceServers = mergeIceServers(msg.iceServers, activeIceServers);
        }
        void handleIncomingSignal(msg.payload, myEpoch);
        return;
      }

      if (msg.type === "host-offline") {
        if (!authenticated && !closed) {
          teardown("offline", "Host tab closed or stopped sharing");
        }
        return;
      }

      if (msg.type === "error") {
        if (!authenticated && !closed) {
          const isOffline = msg.code === "room_not_found";
          teardown(isOffline ? "offline" : "error", msg.message || msg.code || "Signaling error");
        }
        return;
      }
    };

    ws.onerror = () => {
      if (myEpoch !== sessionEpoch || signalWs !== ws) return;
      if (!authenticated && !closed) {
        if (isClusterMode) {
          triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "signal-error" });
        } else {
          teardown("error", "Unable to reach signaling server");
        }
      }
    };

    ws.onclose = (ev) => {
      if (myEpoch !== sessionEpoch || signalWs !== ws) return;
      signalWs = null;
      clearSignalKeepalive();
      if (closed) return;
      if (isClusterMode) {
        if (ev?.code === 1008) {
          teardown("error", ev.reason || "Viewer access revoked", { authFailed: true });
          return;
        }
        if (authenticated) {
          // Keep live WebRTC tunnel active and reconnect signaling in the background for failover/reroute/rotation.
          scheduleClusterSignalReattach(myEpoch);
          return;
        }
        triggerClusterFailover({ failedNodeId: activeTargetNodeId, reason: "signal-closed" });
        return;
      }
      // Once WebRTC P2P is authenticated & live, signaling WS closing does NOT kill the P2P tunnel!
      if (!authenticated) {
        teardown("offline", "Disconnected from signaling server");
      }
    };
  }

  function connect() {
    if (isClusterMode) {
      if (!CLUSTER_ID_RE.test(effectiveRoomId)) {
        const err = new Error("Invalid cluster ID");
        setState("error", err.message);
        return Promise.reject(err);
      }
      resolvedSeedHex =
        typeof viewerSeedHex === "string" && /^[0-9a-fA-F]{16,128}$/.test(viewerSeedHex.trim())
          ? viewerSeedHex.trim().toLowerCase()
          : getOrCreateClusterViewerSeed(effectiveRoomId, storage);
    } else if (!ROOM_ID_RE.test(effectiveRoomId)) {
      const err = new Error("Invalid share room ID");
      setState("error", err.message);
      return Promise.reject(err);
    }
    if (typeof secret !== "string" || secret.length < 16) {
      clearRoomSecretStorage(effectiveRoomId, storage);
      const err = new Error("Missing or invalid share secret");
      setState("error", err.message);
      return Promise.reject(err);
    }

    clearFailoverTimer();
    clearSignalBgReconnect();
    clearLivenessProbe();
    everLive = false;
    failoverInProgress = false;
    failoverAttempts = 0;
    zeroNodeRetryCount = 0;
    failoverWindowStart = 0;
    signalBgReconnectAttempts = 0;
    stateReason = null;
    detachAttemptResources();

    if (connectReject) {
      const prevRej = connectReject;
      connectResolve = null;
      connectReject = null;
      prevRej(new Error("Superseded by reconnect"));
    }

    sessionEpoch += 1;
    const myEpoch = sessionEpoch;
    closed = false;
    activeVariant = null;
    activeNodeLabel = null;

    return new Promise((resolve, reject) => {
      connectResolve = resolve;
      connectReject = reject;
      openSignalingAttempt(myEpoch);
    });
  }

  async function httpRequest({ method = "GET", path = "/", headers = [], body = null }) {
    if (closed || !authenticated || !httpDc || httpDc.readyState !== "open") {
      throw new Error("Live Share P2P tunnel is not connected");
    }

    const pathCheck = validateSharePath(path);
    if (!pathCheck.ok) {
      return {
        status: 403,
        statusText: "Forbidden",
        headers: [["Content-Type", "text/plain; charset=utf-8"]],
        body: utf8Enc.encode(`Forbidden (${pathCheck.reason})`),
      };
    }

    const upperMethod = String(method || "GET").toUpperCase();
    const outHeaders = Array.isArray(headers) ? headers.map(([k, v]) => [k, v]) : [];
    let cacheHit = null;
    if (upperMethod === "GET" && !getHeader(outHeaders, "if-none-match")) {
      const hit = etagCache.get(pathCheck.path);
      if (hit) {
        cacheHit = hit;
        outHeaders.push(["If-None-Match", hit.etag]);
      }
    }

    const bodyBytes = body && body.byteLength ? toUint8Array(body) : null;
    const hasBody = Boolean(bodyBytes && bodyBytes.byteLength > 0);
    const streamId = nextStreamId++;
    if (nextStreamId > 0x7fffffff) nextStreamId = 1;

    return await new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (pendingHttp.delete(streamId)) {
          if (httpDc && httpDc.readyState === "open") {
            const abortFrames = encodeJsonFrames(MSG.HTTP_ABORT, streamId, { reason: "timeout" });
            sendFramesWithBackpressure(httpDc, abortFrames).catch(() => {});
          }
          reject(new Error("Timed out waiting for host response"));
        }
      }, HTTP_TIMEOUT_MS);

      pendingHttp.set(streamId, {
        resolve,
        reject,
        timer,
        headReasm: null,
        bodyReasm: null,
        errReasm: null,
        head: null,
        cacheHit,
        path: pathCheck.path,
        method: upperMethod,
      });

      (async () => {
        try {
          const headFrames = encodeJsonFrames(MSG.HTTP_REQ_HEAD, streamId, {
            method: upperMethod,
            path: pathCheck.path,
            headers: outHeaders,
            hasBody,
          });
          await sendFramesWithBackpressure(httpDc, headFrames);
          if (hasBody) {
            const bodyFrames = encodeChunkedFrames(MSG.HTTP_REQ_BODY, streamId, bodyBytes);
            await sendFramesWithBackpressure(httpDc, bodyFrames);
          }
        } catch (err) {
          if (pendingHttp.delete(streamId)) {
            clearTimeout(timer);
            reject(err);
          }
        }
      })();
    });
  }

  function openWebSocket({ path, protocols = [], clientPort }) {
    if (!clientPort) return;
    if (closed || !authenticated || !pc) {
      rejectWsClientPort(clientPort, "Live Share P2P tunnel is not connected", 1006);
      return;
    }

    const pathCheck = validateSharePath(path);
    if (!pathCheck.ok) {
      rejectWsClientPort(clientPort, `Forbidden (${pathCheck.reason})`, 1008);
      return;
    }

    const validProtos = validateWsProtocols(protocols);
    if (validProtos === null) {
      rejectWsClientPort(clientPort, "Invalid WebSocket protocol", 1008);
      return;
    }

    const wsId = nextWsId++;
    const dc = pc.createDataChannel(`ws:${wsId}`, { ordered: true });
    dc.binaryType = "arraybuffer";

    let wsClosed = false;
    let wsOpened = false;
    let sendChain = Promise.resolve();
    const reassembler = createWsFrameReassembler({ maxMessageBytes: MAX_WS_MSG_BYTES });

    const cleanup = (code = 1006, reason = "", wasClean = false) => {
      if (wsClosed) return;
      wsClosed = true;
      activeWsCleanups.delete(cleanup);
      reassembler.reset();
      try {
        clientPort.postMessage({ type: "close", code, reason, wasClean });
        clientPort.close();
      } catch {}
      try { dc.close(); } catch {}
    };

    activeWsCleanups.add(cleanup);

    const sendOpenHandshake = () => {
      if (wsClosed) return;
      try {
        dc.send(JSON.stringify({ type: "ws-open", path: pathCheck.path, protocols: validProtos }));
      } catch {
        cleanup(1006, "Failed to send ws-open", false);
      }
    };
    if (dc.readyState === "open") sendOpenHandshake();
    else dc.onopen = sendOpenHandshake;

    dc.onmessage = (ev) => {
      if (wsClosed) return;

      if (!wsOpened) {
        if (typeof ev.data !== "string") {
          cleanup(1002, "Unexpected binary frame before ws-opened", false);
          return;
        }
        let msg;
        try {
          msg = JSON.parse(ev.data);
        } catch {
          cleanup(1002, "Invalid ws-opened JSON", false);
          return;
        }
        if (msg?.type === "ws-opened") {
          wsOpened = true;
          clientPort.onmessage = (portEv) => {
            const m = portEv.data;
            if (!m || wsClosed) return;
            if (m.type === "send") {
              const opcode = m.binary ? WS_OP.BINARY : WS_OP.TEXT;
              const payloadBytes = m.binary ? toUint8Array(m.data) : utf8Enc.encode(String(m.data));
              const chunks = encodeWsChunks(opcode, payloadBytes);
              sendChain = sendChain
                .then(() => {
                  if (!wsClosed) return sendFramesWithBackpressure(dc, chunks);
                })
                .catch(() => cleanup(1006, "WebSocket send error", false));
            } else if (m.type === "close") {
              const code = m.code ?? 1000;
              const reason = m.reason || "";
              const closeChunk = encodeWsCloseChunk(code, reason);
              sendChain = sendChain
                .then(() => {
                  if (!wsClosed && dc.readyState === "open") {
                    return sendWithBackpressure(dc, closeChunk);
                  }
                })
                .catch(() => {})
                .finally(() => cleanup(code, reason, true));
            }
          };
          clientPort.start?.();
          clientPort.postMessage({ type: "open", protocol: msg.protocol || "" });
          return;
        }
        if (msg?.type === "ws-close") {
          cleanup(Number(msg.code) || 1006, String(msg.reason || ""), false);
          return;
        }
        cleanup(1002, "Unexpected WebSocket handshake message", false);
        return;
      }

      // Binary frames from Host
      if (typeof ev.data === "string") {
        cleanup(1002, "Unexpected text frame on WebSocket DataChannel", false);
        return;
      }

      let assembled;
      try {
        assembled = reassembler.push(ev.data);
      } catch (err) {
        cleanup(typeof err?.wsCode === "number" ? err.wsCode : 1002, String(err?.message || err), false);
        return;
      }
      if (!assembled) return;

      if (assembled.opcode === WS_OP.TEXT) {
        clientPort.postMessage({
          type: "message",
          binary: false,
          data: utf8Dec.decode(assembled.payload),
        });
      } else if (assembled.opcode === WS_OP.BINARY) {
        const buf =
          assembled.payload.byteOffset === 0 &&
          assembled.payload.byteLength === assembled.payload.buffer.byteLength
            ? assembled.payload.buffer
            : assembled.payload.buffer.slice(
                assembled.payload.byteOffset,
                assembled.payload.byteOffset + assembled.payload.byteLength
              );
        clientPort.postMessage({ type: "message", binary: true, data: buf }, [buf]);
      } else if (assembled.opcode === WS_OP.CLOSE) {
        const { code, reason } = decodeWsClosePayload(assembled.payload);
        cleanup(code, reason, true);
      }
    };

    dc.onclose = () => cleanup(1006, "WebSocket channel closed", false);
    dc.onerror = () => cleanup(1006, "WebSocket channel error", false);
  }

  function disconnect(reason = "Disconnected") {
    teardown("offline", reason);
  }

  return {
    connect,
    disconnect,
    httpRequest,
    openWebSocket,
    getState,
  };
}

// ============================================================================
// Service Worker Registration & Browser Viewer Shell Controller
// ============================================================================

async function ensureServiceWorkerReady(swUrl = "/sw.js") {
  const reg = await navigator.serviceWorker.register(swUrl, { scope: "/" });
  reg.update().catch(() => {});
  const readyReg = (await navigator.serviceWorker.ready) || reg;
  if (!navigator.serviceWorker.controller) {
    const activeWorker = readyReg?.active || reg?.active || null;
    const controlled = await new Promise((resolve) => {
      if (navigator.serviceWorker.controller) {
        resolve(true);
        return;
      }
      let settled = false;
      const finish = (ok) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
        resolve(ok);
      };
      const onControllerChange = () => {
        if (navigator.serviceWorker.controller) finish(true);
      };
      navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);
      const timer = setTimeout(
        () => finish(Boolean(navigator.serviceWorker.controller)),
        SW_CLAIM_TIMEOUT_MS
      );
      if (activeWorker && typeof activeWorker.postMessage === "function") {
        try {
          activeWorker.postMessage({ type: "phx-claim" });
        } catch {}
      }
    });

    if (!controlled && !navigator.serviceWorker.controller) {
      const now = Date.now();
      let recentlyReloaded = false;
      try {
        const prev = Number(sessionStorage.getItem(SW_CLAIM_RELOAD_KEY) || "0");
        if (Number.isFinite(prev) && prev > 0 && now - prev < SW_CLAIM_RELOAD_WINDOW_MS) {
          recentlyReloaded = true;
        }
      } catch {}

      if (!recentlyReloaded) {
        let recorded = false;
        try {
          sessionStorage.setItem(SW_CLAIM_RELOAD_KEY, String(now));
          recorded = true;
        } catch {}
        if (recorded) {
          window.location.reload();
          return new Promise(() => {});
        }
      }

      throw new Error(
        "Service Worker control could not be acquired. Please reload the page normally (not Shift+Reload)."
      );
    }
  }
  return reg;
}

function bootShareViewerPage() {
  const hairlineBar = document.getElementById("hairline-bar");
  const statusDot = document.getElementById("status-dot");
  const statusText = document.getElementById("status-text");
  const collapseBtn = document.getElementById("collapse-btn");
  const moreBtn = document.getElementById("more-btn");
  const detailsPopover = document.getElementById("details-popover");
  const detailsClusterSection = document.getElementById("details-cluster-section");
  const clusterSlotBadge = document.getElementById("cluster-slot-badge");
  const clusterNodeLabel = document.getElementById("cluster-node-label");
  const modeBadge = document.getElementById("mode-badge");
  const rttBadge = document.getElementById("rtt-badge");
  const reloadBtn = document.getElementById("reload-btn");
  const floatingPill = document.getElementById("floating-pill");
  const pillDot = document.getElementById("pill-dot");
  const viewerFrame = document.getElementById("viewer-frame");
  const overlay = document.getElementById("overlay");
  const overlayDot = document.getElementById("overlay-dot");
  const overlayTitle = document.getElementById("overlay-title");
  const overlayDetail = document.getElementById("overlay-detail");
  const overlayActions = document.getElementById("overlay-actions");
  const retryBtn = document.getElementById("retry-btn");
  const copyLinkBtn = document.getElementById("copy-link-btn");

  function setDotClass(el, kind) {
    el.classList.remove("live", "connecting", "offline");
    el.classList.add(kind);
  }

  function showOverlay(kind, title, detail, showRetry = false, { showCopyLink = false } = {}) {
    setDotClass(overlayDot, kind);
    overlayTitle.textContent = title;
    overlayDetail.textContent = detail;
    if (retryBtn) retryBtn.classList.toggle("hidden", !showRetry);
    if (copyLinkBtn) copyLinkBtn.classList.toggle("hidden", !showCopyLink);
    overlayActions.classList.toggle("hidden", !showRetry && !showCopyLink);
    overlay.classList.remove("hidden");
  }

  function hideOverlay() {
    overlay.classList.add("hidden");
  }

  function resetShareTitle() {
    document.title = DEFAULT_SHARE_TITLE;
  }

  function applyGuestTitle(rawTitle) {
    const clean = sanitizeGuestTitle(rawTitle);
    document.title = clean ? `phx.page | ${clean}` : DEFAULT_SHARE_TITLE;
  }

  function updateStatusUI(kind, label) {
    setDotClass(statusDot, kind);
    setDotClass(pillDot, kind);
    statusText.textContent = label;
    if (floatingPill) {
      const tip = label ? `Show preview bar (${label})` : "Show preview bar";
      floatingPill.setAttribute("aria-label", tip);
      floatingPill.title = tip;
    }
  }

  function formatVariantLabel(variant) {
    if (variant === "blue") return "Blue";
    if (variant === "green") return "Green";
    if (variant === "canary") return "Canary";
    if (variant === "primary") return "Primary";
    return "";
  }

  function formatConnectionModeLabel(rawMode) {
    if (rawMode === "Relay") return "TURN Relay";
    if (rawMode === "LAN") return "LAN";
    if (rawMode === "P2P Direct") return "P2P Direct";
    return typeof rawMode === "string" && rawMode.trim() ? rawMode.trim() : "Connecting";
  }

  function updateLatencyUI(rttMs) {
    if (!rttBadge) return;
    if (typeof rttMs === "number" && Number.isFinite(rttMs)) {
      rttBadge.textContent = `${rttMs} ms`;
      rttBadge.classList.remove("hidden");
    } else {
      rttBadge.textContent = "";
      rttBadge.classList.add("hidden");
    }
  }

  function updateConnectionUI(rawMode, kind = "connecting") {
    if (modeBadge) {
      modeBadge.classList.remove("direct", "relay", "offline");
      modeBadge.textContent = formatConnectionModeLabel(rawMode);
      if (kind === "direct" || kind === "relay" || kind === "offline") {
        modeBadge.classList.add(kind);
      }
    }
    if (kind === "connecting" || kind === "offline") {
      updateLatencyUI(null);
    }
  }

  function updateReloadButtonState(isLive) {
    if (reloadBtn) {
      reloadBtn.disabled = !isLive;
    }
  }

  function updateClusterRouteUI(state, variant, nodeLabel, fallbackText = "") {
    if (!detailsClusterSection) return;
    if (!isClusterMode) {
      detailsClusterSection.classList.add("hidden");
      return;
    }
    detailsClusterSection.classList.remove("hidden");
    const route = resolveClusterRouteDisplay({ state, variant, nodeLabel, fallbackText });
    const cleanVariant = route.variant;
    const cleanLabel = sanitizeClusterNodeLabel(route.nodeLabel);

    if (clusterSlotBadge) {
      clusterSlotBadge.classList.remove("variant-blue", "variant-green", "variant-canary", "variant-primary");
      if (cleanVariant) {
        clusterSlotBadge.classList.add(`variant-${cleanVariant}`);
        clusterSlotBadge.textContent = formatVariantLabel(cleanVariant);
        clusterSlotBadge.classList.remove("hidden");
      } else {
        clusterSlotBadge.textContent = "";
        clusterSlotBadge.classList.add("hidden");
      }
    }

    if (clusterNodeLabel) {
      const displayNode = cleanLabel || (!cleanVariant ? route.fallbackText : "");
      if (displayNode) {
        clusterNodeLabel.textContent = displayNode;
        clusterNodeLabel.title = displayNode;
        clusterNodeLabel.classList.remove("hidden");
      } else {
        clusterNodeLabel.textContent = "";
        clusterNodeLabel.title = "";
        clusterNodeLabel.classList.add("hidden");
      }
    }
  }

  // 1. Parse /c/<clusterId>, <clusterId>.<host>, /s/<roomId>, or query params and #k=...
  // Keep #k=... intact until we confirm Service Worker support so tapping
  // "Open in Safari / Browser" from an iOS/X in-app WebView preserves the key.
  const initialFullShareUrl = window.location.href;
  const runtimeCfg = (typeof window !== "undefined" && window.__PHX_CONFIG__) || {};
  const clusterShareBaseHost =
    typeof runtimeCfg.clusterShareBaseHost === "string" && runtimeCfg.clusterShareBaseHost.trim()
      ? runtimeCfg.clusterShareBaseHost.trim()
      : "phx.direct";
  const parsedLoc = parseClusterShareLocation(window.location, { clusterShareBaseHost });
  const isClusterMode = parsedLoc.mode === "cluster";
  const clusterId = isClusterMode ? parsedLoc.clusterId : "";
  const roomId = isClusterMode ? clusterId : parsedLoc.roomId;
  const requestedVariant = isClusterMode ? parsedLoc.requestedVariant : null;
  let secret = parsedLoc.viewerKey;
  const hasServiceWorker = typeof navigator !== "undefined" && "serviceWorker" in navigator;

  if (hasServiceWorker && window.location.hash) {
    try {
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
    } catch {}
  }

  // Prune stale phx_share_k_* keys for other rooms from sessionStorage on boot
  pruneShareSecretStorage(roomId);

  const secretStorageKey = roomId ? `phx_share_k_${roomId}` : null;
  if (secret && secretStorageKey) {
    try {
      sessionStorage.setItem(secretStorageKey, secret);
    } catch {}
  } else if (!secret && secretStorageKey) {
    try {
      secret = sessionStorage.getItem(secretStorageKey) || "";
    } catch {}
  }
  const clusterViewerSeedHex = isClusterMode ? getOrCreateClusterViewerSeed(clusterId) : null;

  copyLinkBtn?.addEventListener("click", async () => {
    const shareUrlToCopy =
      initialFullShareUrl.includes("#k=") || !secret
        ? initialFullShareUrl
        : `${window.location.origin}${window.location.pathname}${window.location.search}#k=${encodeURIComponent(secret)}`;
    let copied = false;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        await navigator.clipboard.writeText(shareUrlToCopy);
        copied = true;
      }
    } catch {}
    if (!copied) {
      try {
        const ta = document.createElement("textarea");
        ta.value = shareUrlToCopy;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        ta.style.fontSize = "16px";
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand("copy");
        document.body.removeChild(ta);
      } catch {}
    }
    if (copyLinkBtn) {
      copyLinkBtn.textContent = copied ? "Link copied" : "Copy failed";
      setTimeout(() => {
        if (copyLinkBtn) copyLinkBtn.textContent = "Copy share link";
      }, 2000);
    }
  });

  // Initialize popover state for single-tab vs cluster mode
  updateConnectionUI("Connecting", "connecting");
  updateClusterRouteUI("connecting", null, null, "Connecting...");
  updateReloadButtonState(false);

  // Details popover anchored right under the more button
  let detailsOpen = false;

  function positionDetailsPopover() {
    if (!moreBtn || !detailsPopover || !detailsOpen) return;
    const rect = moreBtn.getBoundingClientRect();
    const barBottom = hairlineBar ? hairlineBar.getBoundingClientRect().bottom : rect.bottom;
    const vw = window.innerWidth;
    const popW = detailsPopover.offsetWidth || Math.min(276, vw - 16);
    const maxRight = Math.max(8, vw - popW - 8);
    const right = Math.round(Math.max(8, Math.min(vw - rect.right, maxRight)));
    const top = Math.round(Math.max(rect.bottom, barBottom) + 6);
    detailsPopover.style.left = "auto";
    detailsPopover.style.right = `${right}px`;
    detailsPopover.style.top = `${top}px`;
  }

  function openDetailsPopover() {
    if (!moreBtn || !detailsPopover) return;
    detailsOpen = true;
    detailsPopover.classList.remove("hidden");
    moreBtn.setAttribute("aria-expanded", "true");
    positionDetailsPopover();
  }

  function closeDetailsPopover() {
    if (!detailsOpen) return;
    detailsOpen = false;
    detailsPopover?.classList.add("hidden");
    moreBtn?.setAttribute("aria-expanded", "false");
  }

  moreBtn?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (detailsOpen) {
      closeDetailsPopover();
    } else {
      openDetailsPopover();
    }
  });
  document.addEventListener("pointerdown", (ev) => {
    if (!detailsOpen) return;
    const target = ev.target;
    if (moreBtn?.contains(target) || detailsPopover?.contains(target)) return;
    closeDetailsPopover();
  });
  window.addEventListener("blur", () => {
    if (detailsOpen) closeDetailsPopover();
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && detailsOpen) {
      closeDetailsPopover();
      moreBtn?.focus();
    }
  });
  window.addEventListener("resize", positionDetailsPopover);

  // Collapse / expand subtle top hairline
  collapseBtn?.addEventListener("click", () => {
    closeDetailsPopover();
    hairlineBar?.classList.add("collapsed");
    floatingPill?.classList.remove("hidden");
  });
  floatingPill?.addEventListener("click", () => {
    hairlineBar?.classList.remove("collapsed");
    floatingPill?.classList.add("hidden");
  });

  const validIdentifier = isClusterMode
    ? Boolean(clusterId && CLUSTER_ID_RE.test(clusterId))
    : Boolean(roomId && ROOM_ID_RE.test(roomId));
  if (!validIdentifier) {
    updateConnectionUI("Offline", "offline");
    updateClusterRouteUI("offline", null, null, "No active node");
    updateStatusUI("offline", "Invalid link");
    showOverlay(
      "offline",
      "Invalid share link",
      isClusterMode
        ? "This cluster share URL is missing a valid cluster identifier."
        : "This Live Share URL is missing a valid room identifier.",
      false
    );
    return;
  }

  if (!secret) {
    updateConnectionUI("Offline", "offline");
    updateClusterRouteUI("offline", null, null, "No active node");
    updateStatusUI("offline", "Missing key");
    showOverlay(
      "offline",
      "Share secret missing",
      "The encryption secret (#k=...) was not found. Please reopen the full share link from the host.",
      false
    );
    return;
  }

  // 2. Service Worker availability check (distinguish in-app WebView vs plain HTTP)
  if (!hasServiceWorker) {
    updateConnectionUI("Offline", "offline");
    updateClusterRouteUI("offline", null, null, "No active node");
    const isSecure =
      window.isSecureContext === true ||
      window.location.protocol === "https:" ||
      window.location.hostname === "localhost" ||
      window.location.hostname === "127.0.0.1";
    if (isSecure) {
      updateStatusUI("connecting", "Open in browser");
      showOverlay(
        "connecting",
        "Open in Safari or browser",
        "This in-app browser disables Service Workers needed for peer-to-peer previews. Tap the menu button and choose Open in Browser, or copy this link into Safari or Chrome.",
        false,
        { showCopyLink: true }
      );
    } else {
      updateStatusUI("offline", "HTTPS required");
      showOverlay(
        "offline",
        "HTTPS required",
        "Live Share needs HTTPS or localhost for Service Worker support. Open this share link over HTTPS.",
        false,
        { showCopyLink: true }
      );
    }
    return;
  }

  // 3. Dedicated viewer hostToken for multi-tab SW isolation
  const viewerHostToken =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `v_${randomHex(16)}`;
  window.__PHX_HOST_TOKEN__ = viewerHostToken;

  let activeClient = null;
  let frameBooted = false;
  let pendingFailoverReloadPath = null;
  let swPingTimer = null;

  function captureCurrentFramePath() {
    try {
      const loc = viewerFrame?.contentWindow?.location;
      if (loc && loc.origin === window.location.origin) {
        const pathname = loc.pathname || "/";
        const sp = new URLSearchParams(loc.search || "");
        sp.delete("__vm");
        sp.delete("__host");
        const qs = sp.toString();
        const hash = loc.hash || "";
        return `${pathname}${qs ? `?${qs}` : ""}${hash}`;
      }
    } catch {}
    return "/";
  }

  function loadPreviewFrame(pathWithQueryAndHash = "/", { forceReload = false } = {}) {
    if (!viewerFrame) return;
    let nextSrc = `/?__vm=${SHARE_TARGET_PORT}&__host=${encodeURIComponent(viewerHostToken)}`;
    try {
      const u = new URL(pathWithQueryAndHash || "/", window.location.origin);
      u.searchParams.set("__vm", String(SHARE_TARGET_PORT));
      u.searchParams.set("__host", viewerHostToken);
      nextSrc = `${u.pathname}${u.search}${u.hash}`;
    } catch {}

    if (forceReload) {
      try {
        const curLoc = viewerFrame.contentWindow?.location;
        const curRel = curLoc ? `${curLoc.pathname}${curLoc.search}${curLoc.hash}` : "";
        if (curLoc && curRel === nextSrc) {
          curLoc.reload();
          frameBooted = true;
          return;
        }
      } catch {}
    }
    viewerFrame.src = nextSrc;
    frameBooted = true;
  }

  reloadBtn?.addEventListener("click", () => {
    closeDetailsPopover();
    if (!activeClient || activeClient.getState().state !== "live") return;
    try {
      if (viewerFrame?.contentWindow) {
        viewerFrame.contentWindow.location.reload();
        return;
      }
    } catch {}
    loadPreviewFrame();
  });

  // Wire Service Worker bridge messages (port 4000 ONLY!)
  const onSwMessage = async (event) => {
    if (event?.isTrusted !== true) return;
    if (typeof ServiceWorker !== "undefined" && !(event.source instanceof ServiceWorker)) return;
    if (event.origin && event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    if (msg.type === "phx-bridge-probe" || msg.type === "phx-probe-port") {
      const replyPort = event.ports?.[0];
      if (replyPort) {
        try {
          replyPort.postMessage({ role: "host", hostToken: viewerHostToken });
          replyPort.close();
        } catch {}
      }
      return;
    }

    if (msg.type === "phx-http-request") {
      const replyPort = event.ports?.[0];
      if (!replyPort) return;
      try {
        const targetPort = Number(msg.port);
        if (targetPort !== SHARE_TARGET_PORT) {
          replyPort.postMessage({ error: `Port ${targetPort} is not accessible in Live Share` });
          return;
        }
        if (!activeClient) {
          replyPort.postMessage({ error: "Live Share tunnel not connected" });
          return;
        }
        const res = await activeClient.httpRequest({
          method: msg.method,
          path: msg.path,
          headers: msg.headers,
          body: msg.body,
        });
        const bodyBuf =
          res.body.byteOffset === 0 && res.body.byteLength === res.body.buffer.byteLength
            ? res.body.buffer
            : res.body.buffer.slice(res.body.byteOffset, res.body.byteOffset + res.body.byteLength);
        replyPort.postMessage(
          { status: res.status, statusText: res.statusText, headers: res.headers, body: bodyBuf },
          [bodyBuf]
        );
      } catch (err) {
        try {
          replyPort.postMessage({ error: String(err?.message || err) });
        } catch {}
      } finally {
        try { replyPort.close(); } catch {}
      }
      return;
    }

    if (msg.type === "phx-ws-open") {
      const clientPort = event.ports?.[0];
      if (!clientPort) return;
      const targetPort = Number(msg.port);
      if (targetPort !== SHARE_TARGET_PORT) {
        rejectWsClientPort(clientPort, `Port ${targetPort} is not accessible in Live Share`, 1008);
        return;
      }
      if (!activeClient) {
        rejectWsClientPort(clientPort, "Live Share tunnel not connected", 1006);
        return;
      }
      activeClient.openWebSocket({
        path: msg.path,
        protocols: msg.protocols,
        clientPort,
      });
    }
  };

  // Wire direct postMessage from ws_shim.js inside #viewer-frame (port 4000 ONLY!)
  const onWindowMessage = (event) => {
    if (event?.isTrusted !== true) return;
    if (event.origin !== window.location.origin) return;
    const msg = event.data;
    if (!msg || typeof msg !== "object") return;

    const isValidFrameSource = Boolean(
      viewerFrame?.contentWindow && event.source === viewerFrame.contentWindow
    );
    const hasValidHostToken = Boolean(
      typeof msg.hostToken === "string" &&
        typeof viewerHostToken === "string" &&
        viewerHostToken.length > 0 &&
        msg.hostToken === viewerHostToken
    );

    if (msg.type === "phx-title-change") {
      if (!isValidFrameSource) return;
      if (Number(msg.port) !== SHARE_TARGET_PORT) return;
      if (!hasValidHostToken) return;
      applyGuestTitle(msg.title);
      return;
    }

    if (msg.type !== "phx-ws-open") return;
    const clientPort = event.ports?.[0];
    if (!clientPort) return;

    if (!isValidFrameSource) {
      rejectWsClientPort(clientPort, "Unauthorized WebSocket source", 1008);
      return;
    }
    if (!hasValidHostToken) {
      rejectWsClientPort(clientPort, "Missing or mismatched hostToken", 1008);
      return;
    }

    const targetPort = Number(msg.port);
    if (targetPort !== SHARE_TARGET_PORT) {
      rejectWsClientPort(clientPort, `Port ${targetPort} is not accessible in Live Share`, 1008);
      return;
    }
    if (!activeClient) {
      rejectWsClientPort(clientPort, "Live Share tunnel not connected", 1006);
      return;
    }
    activeClient.openWebSocket({
      path: msg.path,
      protocols: msg.protocols,
      clientPort,
    });
  };

  let deniedRetryCooldownTimer = null;

  function clearDeniedRetryCooldown() {
    if (deniedRetryCooldownTimer) {
      clearTimeout(deniedRetryCooldownTimer);
      deniedRetryCooldownTimer = null;
    }
    if (retryBtn) {
      retryBtn.disabled = false;
      retryBtn.textContent = "Retry Connection";
    }
  }

  function connectTunnel() {
    clearDeniedRetryCooldown();
    if (activeClient) {
      const oldClient = activeClient;
      activeClient = null;
      oldClient.disconnect("Reconnecting");
    }
    frameBooted = false;
    pendingFailoverReloadPath = null;
    resetShareTitle();
    updateConnectionUI("Connecting", "connecting");
    updateClusterRouteUI("connecting", null, null, "Connecting...");
    updateReloadButtonState(false);

    updateStatusUI("connecting", "Connecting...");
    showOverlay("connecting", "Connecting to Live Share", "Negotiating encrypted WebRTC DataChannel with host", false);

    const client = createP2pViewerClient({
      mode: isClusterMode ? "cluster" : "room",
      clusterId: isClusterMode ? clusterId : null,
      roomId: isClusterMode ? null : roomId,
      secret,
      requestedVariant,
      viewerSeedHex: clusterViewerSeedHex,
      onClusterTarget: ({ variant, label }) => {
        if (activeClient !== client) return;
        const curState = client.getState().state;
        updateClusterRouteUI(curState, variant, label);
      },
      onClusterFailover: ({ reason } = {}) => {
        if (activeClient !== client) return;
        if (frameBooted && pendingFailoverReloadPath === null) {
          pendingFailoverReloadPath = captureCurrentFramePath();
        }
        updateConnectionUI("Connecting", "connecting");
        updateClusterRouteUI("reconnecting", null, null, "Selecting node...");
        updateReloadButtonState(false);
        updateStatusUI("connecting", "Reconnecting...");
        const detail =
          reason === "capacity"
            ? "Finding an available tab."
            : "Switching to another available tab.";
        showOverlay("connecting", "Reconnecting...", detail, false);
      },
      onStateChange: (st) => {
        if (activeClient !== client) return;
        updateReloadButtonState(st.state === "live");
        if (st.state === "connecting") {
          updateConnectionUI("Connecting", "connecting");
          if (isClusterMode) {
            updateClusterRouteUI("connecting", null, null, "Connecting...");
          }
          updateStatusUI("connecting", "Connecting...");
          showOverlay("connecting", "Connecting to Live Share", "Negotiating encrypted WebRTC DataChannel with host", false);
        } else if (st.state === "waiting_approval") {
          updateConnectionUI("Connecting", "connecting");
          if (isClusterMode) {
            updateClusterRouteUI("connecting", null, null, "Connecting...");
          }
          updateStatusUI("connecting", "Waiting for host...");
          showOverlay(
            "connecting",
            "Waiting for host approval",
            "The host needs to admit you before the preview loads",
            false
          );
        } else if (st.state === "authenticating") {
          updateConnectionUI("Connecting", "connecting");
          if (isClusterMode) {
            updateClusterRouteUI("authenticating", null, null, "Authenticating...");
          }
          updateStatusUI("connecting", "Authenticating...");
          showOverlay("connecting", "Authenticating tunnel", "Verifying HMAC-SHA256 shared secret with host", false);
        } else if (st.state === "live") {
          updateStatusUI("live", "Live");
          if (st.mode) {
            updateConnectionUI(st.mode, st.mode === "Relay" ? "relay" : "direct");
          }
          if (typeof st.rttMs === "number" && Number.isFinite(st.rttMs)) {
            updateLatencyUI(st.rttMs);
          }
          if (isClusterMode) {
            updateClusterRouteUI("live", st.variant, st.nodeLabel);
          }
          hideOverlay();
          if (!frameBooted) {
            loadPreviewFrame("/");
          } else if (pendingFailoverReloadPath !== null) {
            const targetPath = pendingFailoverReloadPath;
            pendingFailoverReloadPath = null;
            loadPreviewFrame(targetPath, { forceReload: true });
          }
        } else if (st.state === "reconnecting") {
          resetShareTitle();
          updateConnectionUI("Connecting", "connecting");
          updateStatusUI("connecting", "Reconnecting...");
          if (isClusterMode) {
            updateClusterRouteUI("reconnecting", null, null, "Selecting node...");
            const reconnectDetail =
              st.reason === "capacity"
                ? "Finding an available tab."
                : st.reason === "no-nodes"
                  ? "Trying to reconnect to the host tab."
                  : "Switching to another available tab.";
            showOverlay("connecting", "Reconnecting...", reconnectDetail, false);
          }
        } else if (st.state === "denied") {
          resetShareTitle();
          updateConnectionUI("Offline", "offline");
          updateClusterRouteUI("denied", null, null, "No active node");
          updateStatusUI("offline", "Declined");
          showOverlay(
            "offline",
            "Join request declined",
            st.error || "The host declined this join request.",
            true
          );
          if (retryBtn) {
            retryBtn.disabled = true;
            retryBtn.textContent = "Retry in 3s";
            deniedRetryCooldownTimer = setTimeout(() => {
              deniedRetryCooldownTimer = null;
              if (retryBtn) {
                retryBtn.disabled = false;
                retryBtn.textContent = "Retry Connection";
              }
            }, 3000);
          }
        } else if (st.state === "offline") {
          resetShareTitle();
          updateConnectionUI("Offline", "offline");
          updateClusterRouteUI("offline", null, null, "No active node");
          let statusLabel = "Offline";
          let title = "Preview offline";
          let detail = st.error || "The host tab is currently offline.";
          if (st.reason === "host-stopped") {
            statusLabel = "Stopped";
            title = "Sharing stopped";
            detail = "The host stopped sharing this preview.";
          } else if (st.reason === "kicked") {
            statusLabel = "Disconnected";
            title = "Disconnected";
            detail = "The host removed this viewer session.";
          } else if (st.reason === "timeout") {
            statusLabel = "Timed out";
            title = "Approval timed out";
            detail = "No response from the host tab.";
          } else if (st.reason === "capacity") {
            statusLabel = "At capacity";
            title = "Preview at capacity";
            detail = "Too many viewers are connected right now.";
          }
          updateStatusUI("offline", statusLabel);
          showOverlay("offline", title, detail, true);
        } else if (st.state === "error") {
          resetShareTitle();
          updateConnectionUI("Offline", "offline");
          updateClusterRouteUI("error", null, null, "No active node");
          updateStatusUI("offline", "Error");
          showOverlay(
            "offline",
            "Connection failed",
            st.error || "Unable to connect to the host tab.",
            true
          );
        }
      },
      onStats: ({ mode, rttMs }) => {
        if (activeClient !== client) return;
        if (mode) {
          updateConnectionUI(mode, mode === "Relay" ? "relay" : "direct");
        }
        if (typeof rttMs === "number" && Number.isFinite(rttMs)) {
          updateLatencyUI(rttMs);
        }
      },
    });

    activeClient = client;
    client.connect().catch(() => {});
  }

  retryBtn?.addEventListener("click", () => {
    connectTunnel();
  });

  window.addEventListener("pagehide", () => {
    if (swPingTimer) clearInterval(swPingTimer);
    activeClient?.disconnect("Viewer closed");
  });

  // 4. Boot Service Worker -> Connect WebRTC Tunnel
  (async () => {
    try {
      updateStatusUI("connecting", "Connecting...");
      showOverlay("connecting", "Initializing preview bridge...", "Activating local Service Worker for Phoenix live preview.", false);
      await ensureServiceWorkerReady("/sw.js");

      navigator.serviceWorker.addEventListener("message", onSwMessage);
      navigator.serviceWorker.startMessages?.();
      window.addEventListener("message", onWindowMessage);

      const registerHost = () => {
        try {
          navigator.serviceWorker.controller?.postMessage({
            type: "phx-bridge-register",
            hostToken: viewerHostToken,
          });
        } catch {}
      };
      navigator.serviceWorker.addEventListener("controllerchange", registerHost);
      registerHost();
      swPingTimer = setInterval(registerHost, 15000);

      connectTunnel();
    } catch (err) {
      updateConnectionUI("Offline", "offline");
      updateClusterRouteUI("error", null, null, "No active node");
      updateReloadButtonState(false);
      updateStatusUI("offline", "Error");
      showOverlay(
        "offline",
        "Service Worker error",
        String(err?.message || err),
        false
      );
    }
  })();
}

if (typeof document !== "undefined" && document.getElementById("viewer-frame")) {
  bootShareViewerPage();
}
