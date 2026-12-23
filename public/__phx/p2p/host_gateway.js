// Host-Side WebRTC Live Share Gateway (Port 4000 ONLY, Standalone & Cluster Node Mode)

import {
  MAX_VIEWERS_PER_ROOM,
  DEFAULT_ICE_SERVERS,
  ROOM_ID_RE,
  generateRoomCredentials,
  randomHex,
  mergeIceServers,
} from "../../p2p_protocol.js";
import {
  HTTP_STREAM_TIMEOUT_MS,
  GUEST_HTTP_TIMEOUT_MS,
  createPeerHttpHandler,
} from "./guest_http_4000.js";
import {
  formatPeerShortId,
  normalizeDenyReason,
  normalizeByeReason,
  createPeerSessionManager,
} from "./peer_session.js";

const normalizeMode = (m, fb = "approval") =>
  m === "approval" || m === "secret" || m === "open" ? m : m === "public" ? "open" : fb;
import {
  SIGNAL_CONNECT_TIMEOUT_MS,
  SIGNAL_PING_INTERVAL_MS,
  SIGNAL_RECONNECT_DELAYS_MS,
  defaultSignalUrl,
  buildHostSignalWsUrl,
  buildStandaloneShareUrl,
  createStandaloneSignalAdapter,
} from "./standalone_signal_adapter.js";

const APPROVAL_WAIT_TIMEOUT_MS = 5 * 60 * 1000;
export const PREVIEW_RELOAD_DEBOUNCE_MS = 200;

export function createP2pHost({
  vm = null,
  getVm = null,
  signalUrl = null,
  iceServers = null,
  shareOrigin = null,
  approvalMode = "approval",
  onStateChange = null,
  onLog = null,
  WebSocketImpl = null,
  RTCPeerConnectionImpl = null,
  signalPingIntervalMs = SIGNAL_PING_INTERVAL_MS,
  signalReconnectDelaysMs = SIGNAL_RECONNECT_DELAYS_MS,
  signalConnectTimeoutMs = SIGNAL_CONNECT_TIMEOUT_MS,
  approvalWaitTimeoutMs = APPROVAL_WAIT_TIMEOUT_MS,
  httpStreamTimeoutMs = HTTP_STREAM_TIMEOUT_MS,
  guestHttpTimeoutMs = GUEST_HTTP_TIMEOUT_MS,
  previewReloadDebounceMs = PREVIEW_RELOAD_DEBOUNCE_MS,
} = {}) {
  let currentVm = vm;
  const resolveVm = () => (typeof getVm === "function" ? getVm() : currentVm);
  const WsCtor = WebSocketImpl || globalThis.WebSocket;
  const PcCtor = RTCPeerConnectionImpl || globalThis.RTCPeerConnection;
  const baseIceServers = mergeIceServers(iceServers, DEFAULT_ICE_SERVERS);
  let activeIceServers = baseIceServers;

  let currentApprovalMode = normalizeMode(approvalMode, "approval");
  let state = "off"; // "off" | "starting" | "live" | "error"
  let roomId = null;
  let secret = null;
  let clusterHostSigner = null; // { nodeCert, signHostAuth } | null
  let roomKnockHash = null;
  let roomHostToken = null;
  let shareUrl = null;
  let error = null;
  let externalTransport = null; // null | { sendSignal: (peerId, payload) => boolean | void }
  let stopping = false;
  let stopWithByePromise = null;
  let sessionGen = 0;
  let previewReloadTimer = null;
  let pendingPreviewReloadReason = "code-updated";

  const peers = new Map(); // peerId -> PeerSession
  const pendingPeers = new Map(); // peerId -> { peerId, shortId, iceServers, requestedAt, waitTimer }

  function log(msg) {
    try {
      onLog?.(msg);
    } catch {}
  }

  function authenticatedViewerCount() {
    let count = 0;
    for (const peer of peers.values()) {
      if (peer.authenticated && !peer.closed) count++;
    }
    return count;
  }

  function clearAllPendingPeers() {
    for (const entry of pendingPeers.values()) {
      if (entry.waitTimer) {
        clearTimeout(entry.waitTimer);
        entry.waitTimer = null;
      }
    }
    pendingPeers.clear();
  }

  function clearPreviewReloadTimer() {
    if (previewReloadTimer) {
      clearTimeout(previewReloadTimer);
      previewReloadTimer = null;
    }
  }

  function flushPreviewReload() {
    previewReloadTimer = null;
    if (stopping || state !== "live") return 0;
    const reason = pendingPreviewReloadReason || "code-updated";
    let sent = 0;
    for (const peer of peers.values()) {
      if (!peer.closed && peer.authenticated && peer.supportsPreviewReload === true) {
        sent += 1;
        void peer.sendPreviewReload(reason);
      }
    }
    return sent;
  }

  function notifyViewersReload(reason = "code-updated") {
    if (stopping || state !== "live") return false;
    pendingPreviewReloadReason =
      typeof reason === "string" && reason.trim() ? reason.trim().slice(0, 64) : "code-updated";
    clearPreviewReloadTimer();
    const delay =
      Number.isFinite(previewReloadDebounceMs) && previewReloadDebounceMs >= 0
        ? previewReloadDebounceMs
        : PREVIEW_RELOAD_DEBOUNCE_MS;
    previewReloadTimer = setTimeout(flushPreviewReload, delay);
    previewReloadTimer.unref?.();
    return true;
  }

  function getState() {
    const pendingList = [];
    for (const entry of pendingPeers.values()) {
      pendingList.push({ peerId: entry.peerId, shortId: entry.shortId, requestedAt: entry.requestedAt });
    }
    const activeList = [];
    for (const peer of peers.values()) {
      if (peer.authenticated && !peer.closed) {
        activeList.push({ peerId: peer.peerId, shortId: peer.shortId, connectedAt: peer.connectedAt || 0 });
      }
    }
    return {
      state,
      shareUrl,
      roomId,
      viewerCount: activeList.length,
      approvalMode: currentApprovalMode,
      pendingPeers: pendingList,
      activePeers: activeList,
      error,
    };
  }

  function emitState() {
    try {
      onStateChange?.(getState());
    } catch {}
  }

  function sendSignal(obj) {
    if (externalTransport) {
      if (!obj || obj.type !== "signal" || typeof obj.to !== "string") return false;
      try {
        return externalTransport.sendSignal(obj.to, obj.payload) !== false;
      } catch {
        return false;
      }
    }
    return standaloneSignal.send(obj);
  }

  const httpHandler = createPeerHttpHandler({ resolveVm, httpStreamTimeoutMs, guestHttpTimeoutMs });

  const peerSessions = createPeerSessionManager({
    PcCtor,
    peers,
    getRoomId: () => roomId,
    getSecret: () => secret,
    getAccessMode: () => (externalTransport ? currentApprovalMode : "secret"),
    getClusterHostSigner: () => (externalTransport ? clusterHostSigner : null),
    isLive: () => state === "live",
    emitState,
    sendSignal,
    resolveVm,
    httpHandler,
    log,
  });

  // Deduplicated peer-joined / peer-left lifecycle shared across standalone & cluster adapters
  function handlePeerJoined(peerId, { iceServers: peerIce = null, source = "standalone" } = {}) {
    if (typeof peerId !== "string") return false;
    if (peers.has(peerId) || pendingPeers.has(peerId)) return false;
    if (peers.size + pendingPeers.size >= MAX_VIEWERS_PER_ROOM) {
      log(
        source === "cluster"
          ? `[p2p-host] rejecting cluster viewer ${peerId} (node at capacity)`
          : `[p2p-host] rejecting peer ${peerId} (room at capacity)`
      );
      sendSignal({ type: "signal", to: peerId, payload: { type: "approval-denied", reason: "capacity" } });
      return false;
    }
    const resolvedIce = peerIce ? mergeIceServers(peerIce, baseIceServers) : activeIceServers;
    if (currentApprovalMode === "open" || currentApprovalMode === "secret") {
      peerSessions.createPeerSession(peerId, resolvedIce);
      if (source === "cluster") emitState();
      return true;
    }
    const cleanShort = formatPeerShortId(peerId);
    const entry = {
      peerId,
      shortId: cleanShort,
      iceServers: resolvedIce,
      requestedAt: Date.now(),
      waitTimer: null,
    };
    if (Number.isFinite(approvalWaitTimeoutMs) && approvalWaitTimeoutMs > 0) {
      entry.waitTimer = setTimeout(() => {
        entry.waitTimer = null;
        if (pendingPeers.get(peerId) === entry) {
          denyPeer(peerId, "timeout");
        }
      }, approvalWaitTimeoutMs);
      entry.waitTimer.unref?.();
    }
    pendingPeers.set(peerId, entry);
    sendSignal({ type: "signal", to: peerId, payload: { type: "approval-pending" } });
    if (source !== "cluster") {
      log(`[p2p-host] guest ${cleanShort} waiting for host approval`);
    }
    emitState();
    return true;
  }

  function handlePeerLeft(peerId) {
    if (typeof peerId !== "string") return;
    const pendingEntry = pendingPeers.get(peerId);
    if (pendingEntry) {
      if (pendingEntry.waitTimer) {
        clearTimeout(pendingEntry.waitTimer);
        pendingEntry.waitTimer = null;
      }
      pendingPeers.delete(peerId);
      emitState();
    }
    const peer = peers.get(peerId);
    // Decouple live authenticated peers from signaling lifetime
    if (peer && !peer.authenticated) {
      peer.close("Viewer disconnected from signaling");
    }
  }

  const standaloneSignal = createStandaloneSignalAdapter({
    WsCtor,
    signalPingIntervalMs,
    signalReconnectDelaysMs,
    signalConnectTimeoutMs,
    getSessionGen: () => sessionGen,
    isStopping: () => stopping,
    isLive: () => state === "live",
    getRoomContext: () => ({ roomId, roomKnockHash, roomHostToken }),
    setRoomKnockHash: (h) => { roomKnockHash = h; },
    getAuthenticatedViewerCount: authenticatedViewerCount,
    onRoomReady: ({ iceServers: nextIce }) => {
      if (nextIce) activeIceServers = mergeIceServers(nextIce, baseIceServers);
    },
    onPeerJoined: (peerId, opts) => {
      handlePeerJoined(peerId, { iceServers: opts?.iceServers || null, source: "standalone" });
    },
    onPeerLeft: handlePeerLeft,
    onSignal: (peerId, payload) => {
      void peerSessions.handleIncomingSignal(peerId, payload);
    },
    onLiveSignalDisconnected: () => {
      // Clean up unauthenticated pending/handshaking entries so they do not occupy room capacity.
      let changed = false;
      if (pendingPeers.size > 0) {
        clearAllPendingPeers();
        changed = true;
      }
      for (const peer of Array.from(peers.values())) {
        if (!peer.authenticated) {
          peer.close("Signaling disconnected");
          changed = true;
        }
      }
      if (changed) emitState();
    },
    log,
  });

  async function start() {
    if (!stopping && state === "live") {
      return { roomId, secret, shareUrl, viewerCount: authenticatedViewerCount() };
    }
    const pendingStart = standaloneSignal.getPendingStartPromise();
    if (!stopping && state === "starting" && pendingStart) {
      return pendingStart;
    }
    if (stopping && (state === "live" || state === "starting")) {
      stop();
    }

    const myGen = ++sessionGen;
    stopping = false;
    stopWithByePromise = null;
    externalTransport = null;
    standaloneSignal.clearTimers();
    standaloneSignal.resetReconnectAttempts();
    error = null;
    state = "starting";
    activeIceServers = baseIceServers;
    const creds = generateRoomCredentials();
    roomId = creds.roomId;
    secret = creds.secret;
    roomKnockHash = null;
    roomHostToken = randomHex(32);
    shareUrl = buildStandaloneShareUrl(shareOrigin, roomId, secret);
    emitState();

    const targetSignalUrl = buildHostSignalWsUrl(signalUrl || defaultSignalUrl(), roomId);
    return standaloneSignal.beginStart(myGen, {
      targetSignalUrl,
      roomId,
      secret,
      shareUrl,
      onBecameLive: () => {
        state = "live";
        error = null;
        emitState();
      },
      onStartFailed: (errMsg) => {
        clearPreviewReloadTimer();
        clearAllPendingPeers();
        peerSessions.closeAllPeers("Start failed");
        state = "error";
        error = errMsg;
        roomId = null;
        secret = null;
        roomKnockHash = null;
        roomHostToken = null;
        shareUrl = null;
        emitState();
      },
    });
  }

  function stop() {
    sessionGen++;
    stopping = true;
    stopWithByePromise = null;
    externalTransport = null;
    clearPreviewReloadTimer();
    const rej = standaloneSignal.closeForStop();
    clearAllPendingPeers();
    peerSessions.closeAllPeers("Host stopped sharing");
    activeIceServers = baseIceServers;
    state = "off";
    roomId = null;
    secret = null;
    roomKnockHash = null;
    roomHostToken = null;
    shareUrl = null;
    error = null;
    emitState();
    if (rej) {
      rej(new Error("Live share stopped"));
    }
  }

  async function kickPeer(peerId) {
    if (typeof peerId !== "string") return false;
    const peer = peers.get(peerId);
    if (!peer || peer.closed) return false;
    log(`[p2p-host] removing guest ${peer.shortId}`);
    return await peerSessions.sendByeAndClosePeer(peer, "kicked", "Removed by host");
  }

  function resolveStopPendingReason(byeReason, denyPendingReason) {
    if (
      denyPendingReason === "declined" ||
      denyPendingReason === "timeout" ||
      denyPendingReason === "capacity" ||
      denyPendingReason === "reroute"
    ) {
      return denyPendingReason;
    }
    return byeReason === "reroute" ? "reroute" : null;
  }

  function flushPendingAndUnauthPeersOnStop(pendingReason) {
    if (!pendingReason) {
      // Cancel pending wait timers immediately so timeouts never fire during BYE drain
      clearAllPendingPeers();
      return;
    }
    for (const entry of Array.from(pendingPeers.values())) {
      if (entry.waitTimer) {
        clearTimeout(entry.waitTimer);
        entry.waitTimer = null;
      }
      pendingPeers.delete(entry.peerId);
      sendSignal({ type: "signal", to: entry.peerId, payload: { type: "approval-denied", reason: pendingReason } });
    }
    if (pendingReason === "reroute" || pendingReason === "capacity") {
      for (const peer of Array.from(peers.values())) {
        if (!peer.closed && !peer.authenticated) {
          sendSignal({ type: "signal", to: peer.peerId, payload: { type: "approval-denied", reason: pendingReason } });
        }
      }
    }
  }

  function stopWithByeSync(reason = "host-stopped", { denyPendingReason = null } = {}) {
    const byeReason = normalizeByeReason(reason);
    if (stopping && state === "off") return;
    stopping = true;
    clearPreviewReloadTimer();
    flushPendingAndUnauthPeersOnStop(resolveStopPendingReason(byeReason, denyPendingReason));
    const closeReason = byeReason === "reroute" ? "Rerouting viewer" : "Host stopped sharing";
    for (const peer of Array.from(peers.values())) {
      peerSessions.sendByeSyncAndClosePeer(peer, byeReason, closeReason);
    }
    stop();
  }

  function stopWithBye(reason = "host-stopped", { denyPendingReason = null } = {}) {
    if (stopWithByePromise) return stopWithByePromise;
    const byeReason = normalizeByeReason(reason);
    if (stopping && state === "off") return Promise.resolve();
    const myGen = sessionGen;
    stopping = true;
    clearPreviewReloadTimer();
    flushPendingAndUnauthPeersOnStop(resolveStopPendingReason(byeReason, denyPendingReason));
    const closeReason = byeReason === "reroute" ? "Rerouting viewer" : "Host stopped sharing";
    const activeList = Array.from(peers.values());
    const op = (async () => {
      if (activeList.length > 0) {
        await Promise.all(
          activeList.map((peer) => peerSessions.sendByeAndClosePeer(peer, byeReason, closeReason))
        );
      }
      if (myGen === sessionGen) stop();
    })().finally(() => {
      if (stopWithByePromise === op) stopWithByePromise = null;
    });
    stopWithByePromise = op;
    return op;
  }

  async function rotate() {
    stop();
    return await start();
  }

  function admitPeer(peerId) {
    if (stopping || state !== "live" || typeof peerId !== "string") return false;
    if (!externalTransport && !standaloneSignal.isOpen()) return false;
    const entry = pendingPeers.get(peerId);
    if (!entry) return false;
    if (entry.waitTimer) {
      clearTimeout(entry.waitTimer);
      entry.waitTimer = null;
    }
    pendingPeers.delete(peerId);
    if (peers.size >= MAX_VIEWERS_PER_ROOM) {
      sendSignal({ type: "signal", to: peerId, payload: { type: "approval-denied", reason: "capacity" } });
      emitState();
      return false;
    }
    log(`[p2p-host] admitted guest ${entry.shortId}`);
    peerSessions.createPeerSession(peerId, entry.iceServers);
    emitState();
    return true;
  }

  function denyPeer(peerId, reason = "declined") {
    if (typeof peerId !== "string") return false;
    const entry = pendingPeers.get(peerId);
    if (!entry) return false;
    if (entry.waitTimer) {
      clearTimeout(entry.waitTimer);
      entry.waitTimer = null;
    }
    pendingPeers.delete(peerId);
    const denyReason = normalizeDenyReason(reason);
    sendSignal({ type: "signal", to: peerId, payload: { type: "approval-denied", reason: denyReason } });
    log(`[p2p-host] declined guest ${entry.shortId} (${denyReason})`);
    emitState();
    return true;
  }

  function admitAllPending(expectedPeerIds = null) {
    const ids = Array.isArray(expectedPeerIds)
      ? expectedPeerIds.filter((id) => typeof id === "string")
      : Array.from(pendingPeers.keys());
    let count = 0;
    for (const id of ids) {
      if (admitPeer(id)) count += 1;
    }
    return count;
  }

  function setApprovalMode(nextMode) {
    const normalized = normalizeMode(nextMode, "approval");
    if (normalized === currentApprovalMode) return currentApprovalMode;
    currentApprovalMode = normalized;
    if (normalized === "secret" && state === "live") {
      clearAllPendingPeers();
      for (const peer of Array.from(peers.values())) {
        if (!peer.closed && peer.authMode === "keyless") peer.close("Access tightened to secret link");
      }
      emitState();
    } else if (normalized === "open" && state === "live" && pendingPeers.size > 0) {
      admitAllPending();
    } else {
      emitState();
    }
    return currentApprovalMode;
  }

  function startClusterNodeMode({
    clusterId, secret: nextSecret, clusterHostSigner: nextSignerArg = null,
    iceServers: nextIceServers = null, shareUrl: nextShareUrl = null,
    approvalMode: nextApprovalMode = undefined, sendSignal: sendSignalFn = null,
  } = {}) {
    if (typeof clusterId !== "string" || !ROOM_ID_RE.test(clusterId)) throw new Error("Invalid clusterId for P2pHost cluster node mode");
    if (typeof nextSecret !== "string" || nextSecret.length < 16) throw new Error("Invalid cluster viewer secret for P2pHost cluster node mode");
    if (typeof sendSignalFn !== "function") throw new TypeError("P2pHost cluster node mode requires a sendSignal callback");
    const nextSigner = nextSignerArg?.nodeCert && typeof nextSignerArg?.signHostAuth === "function" ? nextSignerArg : null;
    if (!stopping && state === "live" && externalTransport && roomId === clusterId) {
      externalTransport = { sendSignal: sendSignalFn };
      secret = nextSecret;
      if (nextSigner) clusterHostSigner = nextSigner;
      shareUrl = typeof nextShareUrl === "string" && nextShareUrl ? nextShareUrl : shareUrl;
      error = null;
      if (nextApprovalMode !== undefined) currentApprovalMode = normalizeMode(nextApprovalMode, "open");
      if (nextIceServers) activeIceServers = mergeIceServers(nextIceServers, baseIceServers);
      emitState();
      return getState();
    }
    stop();
    sessionGen++;
    stopping = false;
    externalTransport = { sendSignal: sendSignalFn };
    roomId = clusterId;
    secret = nextSecret;
    clusterHostSigner = nextSigner;
    shareUrl = typeof nextShareUrl === "string" && nextShareUrl ? nextShareUrl : null;
    error = null;
    currentApprovalMode = normalizeMode(nextApprovalMode, "open");
    activeIceServers = nextIceServers
      ? mergeIceServers(nextIceServers, baseIceServers)
      : baseIceServers;
    state = "live";
    emitState();
    log(`[p2p-host] cluster node mode active (${clusterId})`);
    return getState();
  }

  function handleClusterPeerJoined(peerId, { iceServers: peerIce = null } = {}) {
    if (stopping || state !== "live" || !externalTransport || typeof peerId !== "string") {
      return false;
    }
    return handlePeerJoined(peerId, { iceServers: peerIce, source: "cluster" });
  }

  function handleClusterPeerLeft(peerId) {
    handlePeerLeft(peerId);
  }

  function handleClusterSignal(peerId, payload) {
    if (stopping || state !== "live" || !externalTransport || typeof peerId !== "string") return;
    void peerSessions.handleIncomingSignal(peerId, payload);
  }

  function updateIceServers(nextIceServers) {
    activeIceServers = mergeIceServers(nextIceServers, baseIceServers);
  }

  function updateClusterSecret(nextSecret, { shareUrl: nextShareUrl = undefined, closeExisting = false } = {}) {
    if (typeof nextSecret !== "string" || nextSecret.length < 16) {
      throw new Error("Invalid cluster viewer secret");
    }
    secret = nextSecret;
    if (nextShareUrl !== undefined) {
      shareUrl = typeof nextShareUrl === "string" && nextShareUrl ? nextShareUrl : null;
    }
    if (closeExisting) {
      clearAllPendingPeers();
      peerSessions.closeAllPeers("Cluster viewer key rotated");
    }
    emitState();
  }

  function disconnectAllPeers(reason = "Cluster peer disconnect") {
    clearPreviewReloadTimer();
    clearAllPendingPeers();
    peerSessions.closeAllPeers(reason);
    emitState();
  }

  function setVm(nextVm) {
    currentVm = nextVm;
  }

  return {
    start,
    stop,
    stopWithBye,
    stopWithByeSync,
    rotate,
    setVm,
    setApprovalMode,
    admitPeer,
    denyPeer,
    admitAllPending,
    kickPeer,
    startClusterNodeMode,
    handleClusterPeerJoined,
    handleClusterPeerLeft,
    handleClusterSignal,
    updateIceServers,
    updateClusterSecret,
    disconnectAllPeers,
    notifyViewersReload,
    getState,
  };
}
