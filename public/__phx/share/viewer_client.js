// Viewer-Side WebRTC P2P Client (:4000 ONLY, Standalone Room & Cluster Mode)

import {
  DEFAULT_ICE_SERVERS,
  ROOM_ID_RE,
  extractDtlsFingerprintFromSdp,
  buildSignalWsUrl,
  mergeIceServers,
  computeKnockToken,
} from "../../p2p_protocol.js";
import {
  CLUSTER_ID_RE,
  VALID_VARIANTS,
  computeClusterViewerKnockToken,
} from "../../cluster_crypto.js";
import { clearRoomSecretStorage } from "./etag_cache.js";
import {
  CLUSTER_FAILOVER_RECONNECT_MS,
  CLUSTER_FAILOVER_ZERO_NODES_MS,
  CLUSTER_LIVENESS_PROBE_TIMEOUT_MS,
  CLUSTER_SIGNAL_RECONNECT_MS,
  defaultShareSignalUrl,
  buildClusterSignalWsUrl,
  getOrCreateClusterViewerSeed,
  createClusterFailoverController,
} from "./cluster_failover.js";
import { createViewerChannelIO } from "./viewer_channel.js";

const CONNECT_TIMEOUT_MS = 20000;
const APPROVAL_WAIT_TIMEOUT_MS = 5 * 60 * 1000;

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
  onUpdateAvailable = null,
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

  // Shared mutable session state passed to failover & channelIO controllers
  const session = {
    state: "idle", // "idle" | "connecting" | "authenticating" | "live" | "reconnecting" | "offline" | "denied" | "error"
    error: null,
    stateReason: null,
    mode: null,
    rttMs: null,
    activeTargetNodeId: null,
    activeVariant: null,
    activeNodeLabel: null,
    resolvedSeedHex: null,
    activeIceServers: baseIceServers,
    signalWs: null,
    pc: null,
    ctrlDc: null,
    httpDc: null,
    authenticated: false,
    everLive: false,
    closed: false,
    epoch: 0,
  };

  let offerReceived = false;
  let remoteDescSet = false;
  const pendingCandidates = [];
  let connectTimer = null;
  let signalSettleTimer = null;
  let connectResolve = null;
  let connectReject = null;

  function clearConnectTimer() {
    if (connectTimer) {
      clearTimeout(connectTimer);
      connectTimer = null;
    }
  }

  function getState() {
    return {
      state: session.state,
      mode: session.mode,
      rttMs: session.rttMs,
      error: session.error,
      reason: session.stateReason,
      targetNodeId: session.activeTargetNodeId,
      variant: session.activeVariant,
      nodeLabel: session.activeNodeLabel,
    };
  }

  function setState(nextState, nextError = null, nextReason = null) {
    session.state = nextState;
    session.error = nextError;
    session.stateReason = nextReason;
    try { onStateChange?.(getState()); } catch {}
  }

  function emitStats(nextMode, nextRttMs) {
    session.mode = nextMode;
    session.rttMs = nextRttMs;
    try { onStats?.({ mode: session.mode, rttMs: session.rttMs }); } catch {}
  }

  function sendSignal(obj) {
    if (!session.signalWs || session.signalWs.readyState !== 1) return false;
    try {
      session.signalWs.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function sendPeerSignal(payload) {
    if (isClusterMode) {
      if (!session.activeTargetNodeId) return false;
      return sendSignal({ type: "signal", target: session.activeTargetNodeId, payload });
    }
    return sendSignal({ type: "signal", to: "host", payload });
  }

  function maybeMarkLive() {
    if (session.closed || !session.authenticated) return;
    if (!session.httpDc || session.httpDc.readyState !== "open") return;
    clearConnectTimer();
    session.everLive = true;
    failover.onMarkedLive();
    if (session.state !== "live") {
      setState("live", null, null);
      channelIO.startStatsPolling();
    }
    if (!isClusterMode && session.signalWs && !signalSettleTimer) {
      // Allow a brief window for late trickle-ICE candidates, then release the DO signaling slot.
      signalSettleTimer = setTimeout(() => {
        signalSettleTimer = null;
        if (session.closed || !session.authenticated) return;
        const ws = session.signalWs;
        session.signalWs = null;
        try { ws?.close(1000, "p2p-live"); } catch {}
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

  function closeHandle(obj, props) {
    if (!obj) return;
    for (const p of props) obj[p] = null;
    try { obj.close(); } catch {}
  }

  function detachAttemptResources() {
    clearConnectTimer();
    failover.clearAttemptTimers();
    channelIO.resetAttemptState();
    if (signalSettleTimer) {
      clearTimeout(signalSettleTimer);
      signalSettleTimer = null;
    }
    closeHandle(session.ctrlDc, ["onopen", "onmessage", "onclose"]);
    closeHandle(session.httpDc, ["onopen", "onmessage", "onclose"]);
    closeHandle(session.pc, ["onicecandidate", "oniceconnectionstatechange", "onconnectionstatechange", "ondatachannel"]);
    closeHandle(session.signalWs, ["onopen", "onmessage", "onerror", "onclose"]);
    session.ctrlDc = null;
    session.httpDc = null;
    session.pc = null;
    session.signalWs = null;
    session.authenticated = false;
    offerReceived = false;
    remoteDescSet = false;
    pendingCandidates.length = 0;
    session.activeTargetNodeId = null;
    session.activeIceServers = baseIceServers;
  }

  function teardown(nextState, reasonText, { authFailed = false, reason = null } = {}) {
    if (session.closed) return;
    session.closed = true;
    session.epoch += 1;
    failover.clearOnTeardown();
    if (authFailed) {
      clearRoomSecretStorage(effectiveRoomId, storage);
    }
    detachAttemptResources();
    channelIO.failAllPending(reasonText || "Connection closed");

    setState(nextState, reasonText || null, reason);
    if (connectReject) {
      const rej = connectReject;
      connectResolve = null;
      connectReject = null;
      rej(new Error(reasonText || "Connection failed"));
    }
  }

  const failover = createClusterFailoverController({
    session,
    isClusterMode,
    WsCtor,
    effectiveRoomId,
    secret,
    resolvedRequestedVariant,
    baseIceServers,
    signalUrl,
    failoverReconnectDelayMs,
    failoverZeroNodesDelayMs,
    failoverZeroNodesDelaysMs,
    livenessProbeTimeoutMs,
    signalReconnectDelayMs,
    sendSignal,
    detachAttemptResources,
    clearEtagCache: () => channelIO.clearEtagCache(),
    failAllPending: (msg) => channelIO.failAllPending(msg),
    setState,
    teardown,
    openSignalingAttempt,
    handleIncomingSignal,
    onClusterTarget,
    onClusterFailover,
    onUpdateAvailable,
  });

  const channelIO = createViewerChannelIO({
    session,
    isClusterMode,
    effectiveRoomId,
    secret,
    setState,
    emitStats,
    maybeMarkLive,
    clearLivenessProbe: () => failover.clearLivenessProbe(),
    triggerClusterFailover: (opts) => failover.trigger(opts),
    teardown,
  });

  function handleTransportLost(fallbackMsg, requireAuth = false) {
    if (isClusterMode && (!requireAuth || session.authenticated) && !failover.isInProgress()) {
      failover.trigger({ failedNodeId: session.activeTargetNodeId, reason: "node-offline" });
    } else {
      teardown("offline", fallbackMsg);
    }
  }

  function ensurePeerConnection() {
    if (session.pc || session.closed) return session.pc;
    const myEpoch = session.epoch;
    const createdPc = new PcCtor({ iceServers: session.activeIceServers });
    session.pc = createdPc;

    createdPc.onicecandidate = (ev) => {
      if (session.closed || myEpoch !== session.epoch || session.pc !== createdPc || !ev?.candidate) return;
      const cand = typeof ev.candidate.toJSON === "function" ? ev.candidate.toJSON() : ev.candidate;
      sendPeerSignal({ type: "candidate", candidate: cand });
    };

    createdPc.oniceconnectionstatechange = () => {
      if (session.closed || myEpoch !== session.epoch || session.pc !== createdPc) return;
      const st = createdPc.iceConnectionState;
      if (st === "disconnected") {
        if (session.authenticated) setState("reconnecting", "Connection interrupted, reconnecting");
      } else if (st === "connected" || st === "completed") {
        if (session.authenticated && session.state === "reconnecting") setState("live", null);
      } else if (st === "failed" || st === "closed") {
        handleTransportLost("Peer connection lost");
      }
    };

    createdPc.onconnectionstatechange = () => {
      if (session.closed || myEpoch !== session.epoch || session.pc !== createdPc) return;
      const st = createdPc.connectionState;
      if (st === "failed" || st === "closed") {
        handleTransportLost("Host connection closed");
      }
    };

    createdPc.ondatachannel = (ev) => {
      const dc = ev?.channel;
      if (!dc || session.closed || myEpoch !== session.epoch || session.pc !== createdPc) return;
      dc.binaryType = "arraybuffer";

      if (dc.label === "ctrl") {
        if (session.ctrlDc) { try { dc.close(); } catch {} return; }
        session.ctrlDc = dc;
        dc.onmessage = (msgEv) => {
          if (session.closed || myEpoch !== session.epoch || session.ctrlDc !== dc) return;
          channelIO.handleCtrlFrame(msgEv.data).catch((err) => {
            if (session.closed || myEpoch !== session.epoch || session.ctrlDc !== dc) return;
            teardown("error", `Control protocol error (${err?.message || err})`);
          });
        };
        dc.onclose = () => {
          if (!session.closed && myEpoch === session.epoch && session.ctrlDc === dc) {
            handleTransportLost("Host disconnected", true);
          }
        };
        return;
      }

      if (dc.label === "http") {
        if (session.httpDc) { try { dc.close(); } catch {} return; }
        session.httpDc = dc;
        dc.onopen = () => {
          if (session.closed || myEpoch !== session.epoch || session.httpDc !== dc) return;
          maybeMarkLive();
        };
        dc.onmessage = (msgEv) => {
          if (session.closed || myEpoch !== session.epoch || session.httpDc !== dc) return;
          channelIO.handleHttpFrame(msgEv.data).catch(() => {});
        };
        dc.onclose = () => {
          if (!session.closed && myEpoch === session.epoch && session.httpDc === dc) {
            handleTransportLost("Host HTTP channel closed", true);
          }
        };
        if (dc.readyState === "open") maybeMarkLive();
        return;
      }

      try { dc.close(); } catch {}
    };
    return createdPc;
  }

  function armConnectTimer(myEpoch) {
    if (!Number.isFinite(connectTimeoutMs) || connectTimeoutMs <= 0) return;
    clearConnectTimer();
    connectTimer = setTimeout(() => {
      connectTimer = null;
      if (!session.closed && myEpoch === session.epoch && session.state !== "live") {
        if (isClusterMode) {
          failover.trigger({ failedNodeId: session.activeTargetNodeId, reason: "timeout" });
        } else {
          teardown("offline", "Timed out connecting to host");
        }
      }
    }, connectTimeoutMs);
  }

  async function handleIncomingSignal(payload, myEpoch = session.epoch) {
    if (session.closed || myEpoch !== session.epoch || !payload || typeof payload !== "object") return;
    if (payload.type === "approval-pending") {
      if (session.authenticated || offerReceived || remoteDescSet || session.state === "waiting_approval") return;
      clearConnectTimer();
      connectTimer = setTimeout(() => {
        connectTimer = null;
        if (!session.closed && myEpoch === session.epoch && session.state === "waiting_approval") {
          teardown("offline", "No response from the host tab.", { reason: "timeout" });
        }
      }, APPROVAL_WAIT_TIMEOUT_MS);
      setState("waiting_approval", null, null);
      return;
    }
    if (payload.type === "approval-denied") {
      failover.handleApprovalDenied(payload);
      return;
    }
    if (payload.type === "candidate" && payload.candidate) {
      if (!remoteDescSet) {
        if (pendingCandidates.length < 128) pendingCandidates.push(payload.candidate);
        return;
      }
      if (!session.pc) return;
      await session.pc.addIceCandidate(payload.candidate).catch(() => {});
      return;
    }
    if (payload.type !== "offer") return;

    if (session.state === "waiting_approval") {
      armConnectTimer(myEpoch);
      setState("connecting", null);
    }
    ensurePeerConnection();
    if (!session.pc) return;
    try {
      if (offerReceived || remoteDescSet || session.authenticated) {
        teardown("error", "Unexpected renegotiation offer");
        return;
      }
      if (typeof payload.sdp !== "string" || !extractDtlsFingerprintFromSdp(payload.sdp)) {
        teardown("error", "Host offer missing valid SHA-256 DTLS fingerprint");
        return;
      }
      offerReceived = true;
      await session.pc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
      if (session.closed || myEpoch !== session.epoch || !session.pc) return;
      remoteDescSet = true;
      const queued = pendingCandidates.splice(0);
      for (const cand of queued) {
        if (session.closed || myEpoch !== session.epoch || !session.pc) return;
        await session.pc.addIceCandidate(cand).catch(() => {});
      }
      if (session.closed || myEpoch !== session.epoch || !session.pc) return;
      const answer = await session.pc.createAnswer();
      if (session.closed || myEpoch !== session.epoch || !session.pc) return;
      await session.pc.setLocalDescription(answer);
      if (session.closed || myEpoch !== session.epoch || !session.pc) return;
      sendPeerSignal({ type: "answer", sdp: session.pc.localDescription?.sdp || answer.sdp });
    } catch (err) {
      if (session.closed || myEpoch !== session.epoch) return;
      teardown("error", `WebRTC negotiation failed (${err?.message || err})`);
    }
  }

  function openSignalingAttempt(myEpoch, { preserveState = false } = {}) {
    if (session.closed || myEpoch !== session.epoch) return;
    if (!preserveState) setState("connecting", null);

    let targetSignalUrl;
    try {
      targetSignalUrl = isClusterMode
        ? buildClusterSignalWsUrl(signalUrl || defaultShareSignalUrl(), {
            clusterId: effectiveRoomId,
            role: "viewer",
          })
        : buildSignalWsUrl(signalUrl || defaultShareSignalUrl(), {
            roomId: effectiveRoomId,
            role: "viewer",
          });
    } catch (err) {
      teardown("error", err?.message || "Invalid signaling URL");
      return;
    }

    armConnectTimer(myEpoch);

    let ws;
    try {
      ws = new WsCtor(targetSignalUrl);
    } catch (err) {
      teardown("error", `Unable to open signaling socket (${err?.message || err})`);
      return;
    }
    session.signalWs = ws;

    ws.onopen = () => {
      if (session.closed || myEpoch !== session.epoch || session.signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      void (async () => {
        try {
          if (isClusterMode) {
            const knockToken =
              typeof secret === "string" && secret.length >= 16
                ? computeClusterViewerKnockToken(effectiveRoomId, secret)
                : "";
            if (session.closed || myEpoch !== session.epoch || session.signalWs !== ws) return;
            sendSignal({
              type: "cluster-viewer-join",
              ...(knockToken ? { knockToken } : {}),
              viewerSeedHex: session.resolvedSeedHex,
              ...(resolvedRequestedVariant ? { requestedVariant: resolvedRequestedVariant } : {}),
            });
          } else {
            const knockToken = await computeKnockToken(secret, effectiveRoomId);
            if (session.closed || myEpoch !== session.epoch || session.signalWs !== ws) return;
            sendSignal({ type: "viewer-join", roomId: effectiveRoomId, knockToken });
          }
        } catch (err) {
          if (!session.closed && myEpoch === session.epoch) {
            teardown("error", `Failed to prepare join request (${err?.message || err})`);
          }
        }
      })();
    };

    ws.onmessage = (ev) => {
      if (session.closed || myEpoch !== session.epoch || session.signalWs !== ws) return;
      let msg;
      try { msg = JSON.parse(String(ev.data)); } catch { return; }
      if (!msg || typeof msg !== "object") return;

      if (isClusterMode) {
        failover.handleClusterSignalMessage(msg, myEpoch);
        return;
      }

      if (msg.type === "joined") {
        if (msg.iceServers) session.activeIceServers = mergeIceServers(msg.iceServers, baseIceServers);
        return;
      }
      if (msg.type === "signal" && msg.from === "host") {
        if (msg.iceServers && !session.pc) {
          session.activeIceServers = mergeIceServers(msg.iceServers, session.activeIceServers);
        }
        void handleIncomingSignal(msg.payload, myEpoch);
        return;
      }
      if (msg.type === "host-offline") {
        if (!session.authenticated && !session.closed) {
          teardown("offline", "Host tab closed or stopped sharing");
        }
        return;
      }
      if (msg.type === "error" && !session.authenticated && !session.closed) {
        const isOffline = msg.code === "room_not_found";
        teardown(isOffline ? "offline" : "error", msg.message || msg.code || "Signaling error");
      }
    };

    ws.onerror = () => {
      if (myEpoch !== session.epoch || session.signalWs !== ws) return;
      if (!session.authenticated && !session.closed) {
        if (isClusterMode) {
          failover.trigger({ failedNodeId: session.activeTargetNodeId, reason: "signal-error" });
        } else {
          teardown("error", "Unable to reach signaling server");
        }
      }
    };

    ws.onclose = (ev) => {
      if (myEpoch !== session.epoch || session.signalWs !== ws) return;
      session.signalWs = null;
      failover.clearKeepalive();
      if (session.closed) return;
      if (isClusterMode) {
        if (ev?.code === 1008) {
          teardown("error", ev.reason || "Viewer access revoked", { authFailed: true });
          return;
        }
        if (session.authenticated) {
          // Keep live WebRTC tunnel active and reconnect signaling in the background for failover/reroute/rotation.
          failover.scheduleSignalReattach(myEpoch);
          return;
        }
        failover.trigger({ failedNodeId: session.activeTargetNodeId, reason: "signal-closed" });
        return;
      }
      // Once WebRTC P2P is authenticated & live, signaling WS closing does NOT kill the P2P tunnel!
      if (!session.authenticated) {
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
      session.resolvedSeedHex =
        typeof viewerSeedHex === "string" && /^[0-9a-fA-F]{16,128}$/.test(viewerSeedHex.trim())
          ? viewerSeedHex.trim().toLowerCase()
          : getOrCreateClusterViewerSeed(effectiveRoomId, storage);
    } else if (!ROOM_ID_RE.test(effectiveRoomId)) {
      const err = new Error("Invalid share room ID");
      setState("error", err.message);
      return Promise.reject(err);
    }
    const hasSecret = typeof secret === "string" && secret.length > 0;
    if ((!isClusterMode && (!hasSecret || secret.length < 16)) || (hasSecret && secret.length < 16)) {
      clearRoomSecretStorage(effectiveRoomId, storage);
      const err = new Error("Missing or invalid share secret");
      setState("error", err.message);
      return Promise.reject(err);
    }

    failover.resetOnConnect();
    session.everLive = false;
    session.stateReason = null;
    detachAttemptResources();

    if (connectReject) {
      const prevRej = connectReject;
      connectResolve = null;
      connectReject = null;
      prevRej(new Error("Superseded by reconnect"));
    }

    session.epoch += 1;
    const myEpoch = session.epoch;
    session.closed = false;
    session.activeVariant = null;
    session.activeNodeLabel = null;

    return new Promise((resolve, reject) => {
      connectResolve = resolve;
      connectReject = reject;
      openSignalingAttempt(myEpoch);
    });
  }

  function disconnect(reason = "Disconnected") {
    teardown("offline", reason);
  }

  function switchToLatestVersion() {
    if (!isClusterMode || session.closed) return false;
    failover.trigger({
      failedNodeId: session.activeTargetNodeId,
      reason: "reroute",
      remainingWebNodes: 1,
    });
    return true;
  }

  return {
    connect,
    disconnect,
    switchToLatestVersion,
    httpRequest: channelIO.httpRequest,
    openWebSocket: channelIO.openWebSocket,
    getState,
  };
}
