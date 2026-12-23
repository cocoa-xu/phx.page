// Cluster Viewer Routing Display, Failover Backoff, Liveness Probe, and Background WS Reattach

import {
  MSG,
  randomHex,
  mergeIceServers,
  encodeJsonFrames,
  sendFramesWithBackpressure,
} from "../../p2p_protocol.js";
import {
  VALID_VARIANTS,
  computeClusterViewerKnockToken,
} from "../../cluster_crypto.js";
import { defaultSignalUrl as _defaultSignalUrl } from "../shared/signal_url.js";

export const CLUSTER_SIGNAL_KEEPALIVE_MS = 25000;
export const CLUSTER_FAILOVER_RECONNECT_MS = 250;
export const CLUSTER_FAILOVER_ZERO_NODES_MS = 2000;
export const CLUSTER_ZERO_NODE_RETRY_DELAYS_MS = Object.freeze([1500, 3000, 5000]);
export const CLUSTER_LIVENESS_PROBE_TIMEOUT_MS = 2000;
export const CLUSTER_FAILOVER_WINDOW_MS = 90000;
export const CLUSTER_FAILOVER_MAX_ATTEMPTS = 6;
export const CLUSTER_SIGNAL_RECONNECT_MS = 1000;
export const CLUSTER_SIGNAL_RECONNECT_MAX_ATTEMPTS = 5;

export function defaultShareSignalUrl() {
  return _defaultSignalUrl(typeof window !== "undefined" ? window : null, { requireBrowser: true });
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

export function getOrCreateClusterViewerSeed(clusterId, storage = null) {
  const key = clusterId ? `phx_cluster_seed_${clusterId}` : null;
  const stores = [];
  if (storage) {
    stores.push(storage);
  } else if (typeof window !== "undefined") {
    try { if (window.localStorage) stores.push(window.localStorage); } catch {}
    try { if (window.sessionStorage) stores.push(window.sessionStorage); } catch {}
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

export function createClusterFailoverController({
  session,
  isClusterMode,
  WsCtor,
  effectiveRoomId,
  secret,
  resolvedRequestedVariant,
  baseIceServers,
  signalUrl,
  failoverReconnectDelayMs = CLUSTER_FAILOVER_RECONNECT_MS,
  failoverZeroNodesDelayMs = CLUSTER_FAILOVER_ZERO_NODES_MS,
  failoverZeroNodesDelaysMs = null,
  livenessProbeTimeoutMs = CLUSTER_LIVENESS_PROBE_TIMEOUT_MS,
  signalReconnectDelayMs = CLUSTER_SIGNAL_RECONNECT_MS,
  sendSignal,
  detachAttemptResources,
  clearEtagCache,
  failAllPending,
  setState,
  teardown,
  openSignalingAttempt,
  handleIncomingSignal,
  onClusterTarget = null,
  onClusterFailover = null,
  onUpdateAvailable = null,
}) {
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

  function clearKeepalive() {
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

  function clearBgReconnect() {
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

  function startKeepalive() {
    clearKeepalive();
    signalKeepaliveTimer = setInterval(() => {
      if (session.closed || !session.signalWs || session.signalWs.readyState !== 1) {
        clearKeepalive();
        return;
      }
      sendSignal({ type: "ping" });
    }, CLUSTER_SIGNAL_KEEPALIVE_MS);
    signalKeepaliveTimer.unref?.();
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

  function computeFailoverDelay(attempt, reason, remainingWebNodes) {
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
    if (session.closed || myEpoch !== session.epoch || !session.authenticated) return;
    const handleProbeDead = () => {
      if (session.closed || myEpoch !== session.epoch || failoverInProgress) return;
      trigger({
        failedNodeId: failedNodeId || session.activeTargetNodeId,
        reason: "node-offline",
        remainingWebNodes,
      });
    };
    if (!session.ctrlDc || session.ctrlDc.readyState !== "open") {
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
      if (!livenessProbePending || session.closed || myEpoch !== session.epoch) return;
      livenessProbePending = false;
      handleProbeDead();
    }, timeoutMs);
    livenessProbeTimer.unref?.();
    const pingFrames = encodeJsonFrames(MSG.PING, 0, { ts: Date.now() });
    sendFramesWithBackpressure(session.ctrlDc, pingFrames).catch(() => {
      if (!livenessProbePending || session.closed || myEpoch !== session.epoch) return;
      clearLivenessProbe();
      handleProbeDead();
    });
  }

  function handleFailoverFrame(msg, myEpoch) {
    if (session.closed || myEpoch !== session.epoch) return;
    if (msg.failedNodeId && session.activeTargetNodeId && msg.failedNodeId !== session.activeTargetNodeId) {
      return;
    }
    const failedNodeId = msg.failedNodeId || session.activeTargetNodeId;
    const reason = typeof msg.reason === "string" ? msg.reason : "node-offline";
    const remainingWebNodes =
      typeof msg.remainingWebNodes === "number" ? msg.remainingWebNodes : null;

    if (reason === "host-stopped") {
      if (remainingWebNodes !== null && remainingWebNodes > 0) {
        trigger({ failedNodeId, reason: "reroute", remainingWebNodes });
      } else {
        teardown("offline", "The host stopped sharing this preview.", { reason: "host-stopped" });
      }
      return;
    }

    if (reason === "node-signal-lost") {
      if (session.authenticated && session.ctrlDc && session.ctrlDc.readyState === "open") {
        startCtrlLivenessProbe(myEpoch, failedNodeId, remainingWebNodes);
        return;
      }
      trigger({ failedNodeId, reason: "node-signal-lost", remainingWebNodes });
      return;
    }

    if (reason === "node-offline" && remainingWebNodes === 0 && !session.everLive) {
      teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
      return;
    }

    trigger({ failedNodeId, reason, remainingWebNodes });
  }

  function trigger({ failedNodeId = null, reason = "node-offline", remainingWebNodes = null } = {}) {
    if (!isClusterMode || session.closed) return;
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
    if (isZeroPoolRetry && session.everLive) {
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
      delay = resolveZeroNodeRetryDelays()[0];
    } else {
      if (failoverAttempts > CLUSTER_FAILOVER_MAX_ATTEMPTS) {
        teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
        return;
      }
      delay = computeFailoverDelay(failoverAttempts, reason, remainingWebNodes);
    }

    failoverInProgress = true;
    clearFailoverTimer();
    session.epoch += 1;
    const failoverEpoch = session.epoch;
    detachAttemptResources();
    clearEtagCache();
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
      if (session.closed || failoverEpoch !== session.epoch) return;
      openSignalingAttempt(failoverEpoch, { preserveState: true });
    }, delay);
    failoverTimer.unref?.();
  }

  function handleApprovalDenied(payload) {
    if (session.authenticated) return;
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
        trigger({ failedNodeId: session.activeTargetNodeId, reason: "reroute", remainingWebNodes: 1 });
        return;
      }
      teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
      return;
    }
    if (denyReason === "capacity" || (!denyReason && session.state !== "waiting_approval")) {
      if (isClusterMode && failoverAttempts === 0) {
        trigger({ failedNodeId: session.activeTargetNodeId, reason: "capacity", remainingWebNodes: 1 });
        return;
      }
      teardown("offline", "Too many viewers are connected right now.", { reason: "capacity" });
      return;
    }
    teardown("denied", "The host declined this join request.", { reason: "declined" });
  }

  function scheduleSignalReattach(myEpoch) {
    if (!isClusterMode || session.closed || !session.authenticated || myEpoch !== session.epoch) return;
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
      if (session.closed || !session.authenticated || myEpoch !== session.epoch || !session.activeTargetNodeId) return;
      openSignalReattach(myEpoch);
    }, delay);
    signalBgReconnectTimer.unref?.();
  }

  function openSignalReattach(myEpoch) {
    if (!isClusterMode || session.closed || !session.authenticated || myEpoch !== session.epoch || !session.activeTargetNodeId) {
      return;
    }
    let targetSignalUrl;
    try {
      targetSignalUrl = buildClusterSignalWsUrl(signalUrl || defaultShareSignalUrl(), {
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
      scheduleSignalReattach(myEpoch);
      return;
    }
    session.signalWs = ws;

    ws.onopen = () => {
      if (session.closed || !session.authenticated || myEpoch !== session.epoch || session.signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      try {
        const knockToken =
          typeof secret === "string" && secret.length >= 16
            ? computeClusterViewerKnockToken(effectiveRoomId, secret)
            : "";
        sendSignal({
          type: "cluster-viewer-join",
          ...(knockToken ? { knockToken } : {}),
          viewerSeedHex: session.resolvedSeedHex,
          reattach: true,
          currentTargetNodeId: session.activeTargetNodeId,
          ...(resolvedRequestedVariant ? { requestedVariant: resolvedRequestedVariant } : {}),
        });
      } catch {}
    };

    ws.onmessage = (ev) => {
      if (session.closed || myEpoch !== session.epoch || session.signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "cluster-reattached") {
        signalBgReconnectAttempts = 0;
        startKeepalive();
        return;
      }
      if (msg.type === "cluster-host-failover") {
        handleFailoverFrame(msg, myEpoch);
        return;
      }
      if (msg.type === "cluster-update-available") {
        try {
          onUpdateAvailable?.({ policyEpoch: Number(msg.policyEpoch) || 0 });
        } catch {}
        return;
      }
      if (msg.type === "error" && (msg.code === "viewer_key_rotated" || msg.code === "unauthorized" || msg.code === "secret_required")) {
        teardown("error", msg.message || "Viewer access revoked", {
          authFailed: true,
          reason: msg.code === "secret_required" ? "secret_required" : null,
        });
      }
    };

    ws.onerror = () => {};
    ws.onclose = (ev) => {
      if (myEpoch !== session.epoch || session.signalWs !== ws) return;
      session.signalWs = null;
      clearKeepalive();
      if (session.closed || !session.authenticated) return;
      if (ev?.code === 1008) {
        teardown("error", ev.reason || "Viewer access revoked", { authFailed: true });
        return;
      }
      scheduleSignalReattach(myEpoch);
    };
  }

  function handleClusterSignalMessage(msg, myEpoch) {
    if (msg.type === "cluster-joined") {
      if (typeof msg.targetNodeId === "string" && msg.targetNodeId) {
        session.activeTargetNodeId = msg.targetNodeId;
        session.activeVariant =
          typeof msg.variant === "string" && VALID_VARIANTS.includes(msg.variant)
            ? msg.variant
            : null;
        session.activeNodeLabel = sanitizeClusterNodeLabel(msg.label) || null;
      }
      if (msg.iceServers) {
        session.activeIceServers = mergeIceServers(msg.iceServers, baseIceServers);
      }
      try {
        onClusterTarget?.({
          targetNodeId: session.activeTargetNodeId,
          variant: session.activeVariant,
          label: session.activeNodeLabel,
          peerId: msg.peerId || null,
        });
      } catch {}
      return;
    }

    if (msg.type === "cluster-host-failover") {
      handleFailoverFrame(msg, myEpoch);
      return;
    }

    if (msg.type === "cluster-update-available") {
      try {
        onUpdateAvailable?.({ policyEpoch: Number(msg.policyEpoch) || 0 });
      } catch {}
      return;
    }

    if (msg.type === "signal" && session.activeTargetNodeId && msg.from === session.activeTargetNodeId) {
      if (msg.iceServers && !session.pc) {
        session.activeIceServers = mergeIceServers(msg.iceServers, session.activeIceServers);
      }
      void handleIncomingSignal(msg.payload, myEpoch);
      return;
    }

    if (msg.type === "host-offline") {
      if (!session.authenticated && !session.closed) {
        const offlineReason = msg.reason === "capacity" ? "capacity" : "no-nodes";
        if (offlineReason === "capacity") {
          if (session.everLive || failoverAttempts === 0) {
            trigger({ failedNodeId: session.activeTargetNodeId, reason: "capacity", remainingWebNodes: 0 });
          } else {
            teardown("offline", "Too many viewers are connected right now.", { reason: "capacity" });
          }
          return;
        }
        if (session.everLive) {
          trigger({ failedNodeId: session.activeTargetNodeId, reason: "no-nodes", remainingWebNodes: 0 });
        } else {
          teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
        }
      }
      return;
    }

    if (msg.type === "error") {
      if (msg.code === "secret_required") {
        teardown("error", msg.message || "This preview requires a secret share link (#k=...).", {
          authFailed: true,
          reason: "secret_required",
        });
        return;
      }
      if (msg.code === "viewer_key_rotated" || msg.code === "unauthorized") {
        teardown("error", msg.message || "Viewer access revoked", { authFailed: true });
        return;
      }
      if (!session.authenticated && !session.closed) {
        if (msg.code === "room_not_found") {
          if (session.everLive) {
            trigger({ failedNodeId: session.activeTargetNodeId, reason: "no-nodes", remainingWebNodes: 0 });
          } else {
            teardown("offline", "The host tab is currently offline.", { reason: "no-nodes" });
          }
        } else {
          teardown("error", msg.message || msg.code || "Signaling error");
        }
      }
    }
  }

  return {
    isInProgress: () => failoverInProgress,
    clearKeepalive,
    clearLivenessProbe,
    clearAttemptTimers: () => {
      clearKeepalive();
      clearBgReconnect();
      clearLivenessProbe();
    },
    clearOnTeardown: () => {
      failoverInProgress = false;
      clearFailoverTimer();
      clearLivenessProbe();
    },
    resetOnConnect: () => {
      clearFailoverTimer();
      clearBgReconnect();
      clearLivenessProbe();
      failoverInProgress = false;
      failoverAttempts = 0;
      zeroNodeRetryCount = 0;
      failoverWindowStart = 0;
      signalBgReconnectAttempts = 0;
    },
    onMarkedLive: () => {
      clearLivenessProbe();
      failoverInProgress = false;
      failoverAttempts = 0;
      zeroNodeRetryCount = 0;
      signalBgReconnectAttempts = 0;
      if (isClusterMode && session.signalWs && !signalKeepaliveTimer) {
        startKeepalive();
      }
    },
    handleApprovalDenied,
    handleClusterSignalMessage,
    trigger,
    scheduleSignalReattach,
  };
}
