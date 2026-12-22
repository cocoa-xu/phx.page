// Standalone 1-to-N Live Share Signaling WebSocket Lifecycle Adapter

import { computeKnockToken, hashKnockToken } from "../../p2p_protocol.js";
import {
  buildSignalWsUrl,
  defaultSignalUrl as _defaultSignalUrl,
  defaultShareOrigin as _defaultShareOrigin,
} from "../shared/signal_url.js";

export const SIGNAL_CONNECT_TIMEOUT_MS = 10000;
export const SIGNAL_PING_INTERVAL_MS = 25000;
export const SIGNAL_RECONNECT_DELAYS_MS = Object.freeze([2000, 5000, 10000, 10000, 10000]);

export function defaultSignalUrl() {
  return _defaultSignalUrl(typeof window !== "undefined" ? window : null, { requireBrowser: true });
}

export function defaultShareOrigin() {
  return _defaultShareOrigin(typeof window !== "undefined" ? window : null);
}

export function buildHostSignalWsUrl(baseUrl, roomId) {
  if (typeof baseUrl !== "string" || !baseUrl.trim()) {
    throw new Error("Invalid signaling URL");
  }
  return buildSignalWsUrl(baseUrl.trim(), { room: roomId, role: "host" });
}

export function buildStandaloneShareUrl(shareOrigin, roomId, secret) {
  const currentOrigin =
    typeof window !== "undefined" && window.location?.origin
      ? window.location.origin.replace(/\/+$/, "")
      : "http://localhost:8080";
  const origin = (shareOrigin || defaultShareOrigin()).replace(/\/+$/, "");
  const useShortPath = origin !== currentOrigin;
  return useShortPath
    ? `${origin}/s/${encodeURIComponent(roomId)}#k=${encodeURIComponent(secret)}`
    : `${origin}/share.html?room=${encodeURIComponent(roomId)}#k=${encodeURIComponent(secret)}`;
}

export function createStandaloneSignalAdapter({
  WsCtor,
  signalPingIntervalMs = SIGNAL_PING_INTERVAL_MS,
  signalReconnectDelaysMs = SIGNAL_RECONNECT_DELAYS_MS,
  signalConnectTimeoutMs = SIGNAL_CONNECT_TIMEOUT_MS,
  getSessionGen,
  isStopping,
  isLive,
  getRoomContext,
  setRoomKnockHash,
  getAuthenticatedViewerCount,
  onRoomReady,
  onPeerJoined,
  onPeerLeft,
  onSignal,
  onLiveSignalDisconnected,
  log,
}) {
  let signalWs = null;
  let signalPingTimer = null;
  let signalConnectTimer = null;
  let signalReconnectTimer = null;
  let signalReconnectAttempt = 0;
  let signalMissedPongs = 0;
  let signalReadySince = 0;
  let startPromise = null;
  let startRejectFn = null;

  function clearSignalPingTimer() {
    if (signalPingTimer) {
      clearInterval(signalPingTimer);
      signalPingTimer = null;
    }
  }

  function clearSignalConnectTimer() {
    if (signalConnectTimer) {
      clearTimeout(signalConnectTimer);
      signalConnectTimer = null;
    }
  }

  function clearSignalReconnectTimer() {
    if (signalReconnectTimer) {
      clearTimeout(signalReconnectTimer);
      signalReconnectTimer = null;
    }
  }

  function clearTimers() {
    clearSignalPingTimer();
    clearSignalConnectTimer();
    clearSignalReconnectTimer();
  }

  function resetReconnectAttempts() {
    signalReconnectAttempt = 0;
  }

  function isOpen() {
    return Boolean(signalWs && signalWs.readyState === 1);
  }

  function getPendingStartPromise() {
    return startPromise;
  }

  function send(obj) {
    if (!signalWs || signalWs.readyState !== 1) return false;
    try {
      signalWs.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function startSignalPing(ws, myGen, onDead = null) {
    clearSignalPingTimer();
    if (!Number.isFinite(signalPingIntervalMs) || signalPingIntervalMs <= 0) return;
    signalMissedPongs = 0;
    signalPingTimer = setInterval(() => {
      if (myGen !== getSessionGen() || isStopping() || signalWs !== ws || ws.readyState !== 1) {
        clearSignalPingTimer();
        return;
      }
      if (signalMissedPongs >= 2) {
        clearSignalPingTimer();
        log("[p2p-host] signaling socket missed 2 pongs, reconnecting");
        try { ws.close(4000, "Ping timeout"); } catch {}
        onDead?.();
        return;
      }
      signalMissedPongs += 1;
      send({ type: "ping" });
    }, signalPingIntervalMs);
    signalPingTimer.unref?.();
  }

  function scheduleSignalReconnect(myGen, targetSignalUrl) {
    const { roomId } = getRoomContext();
    if (myGen !== getSessionGen() || isStopping() || !isLive() || !roomId) return;
    clearSignalReconnectTimer();
    const delays = Array.isArray(signalReconnectDelaysMs)
      ? signalReconnectDelaysMs
      : SIGNAL_RECONNECT_DELAYS_MS;
    if (signalReconnectAttempt >= delays.length) {
      log(
        `[p2p-host] signaling reconnect retries exhausted; keeping ${getAuthenticatedViewerCount()} authenticated viewer(s) active`
      );
      return;
    }
    const delayMs = delays[signalReconnectAttempt++];
    log(
      `[p2p-host] scheduling signaling reconnect attempt ${signalReconnectAttempt}/${delays.length} in ${delayMs}ms`
    );
    signalReconnectTimer = setTimeout(() => {
      signalReconnectTimer = null;
      const ctx = getRoomContext();
      if (myGen !== getSessionGen() || isStopping() || !isLive() || !ctx.roomId) return;
      attach(myGen, targetSignalUrl, { isReconnect: true });
    }, delayMs);
    signalReconnectTimer.unref?.();
  }

  function attach(myGen, targetSignalUrl, { isReconnect = false, onReady = null, onFail = null } = {}) {
    clearSignalPingTimer();
    clearSignalConnectTimer();
    let ready = false;
    let closeHandled = false;
    const ws = new WsCtor(targetSignalUrl);
    signalWs = ws;

    const connectTimer = setTimeout(() => {
      if (signalConnectTimer === connectTimer) signalConnectTimer = null;
      if (myGen !== getSessionGen() || ready || closeHandled) return;
      try { ws.close(); } catch {}
      if (!isReconnect) {
        onFail?.("Timed out connecting to signaling server");
      } else {
        handleClosed();
      }
    }, signalConnectTimeoutMs);
    if (isReconnect) connectTimer.unref?.();
    signalConnectTimer = connectTimer;

    const handleClosed = () => {
      if (closeHandled) return;
      closeHandled = true;
      clearTimeout(connectTimer);
      if (signalConnectTimer === connectTimer) signalConnectTimer = null;
      if (signalWs === ws) {
        clearSignalPingTimer();
        signalWs = null;
      }
      if (myGen !== getSessionGen()) return;
      if (signalReadySince > 0 && Date.now() - signalReadySince >= 10000) {
        signalReconnectAttempt = 0;
      }
      signalReadySince = 0;
      if (!isReconnect && !ready) {
        onFail?.("Signaling server closed before room became ready");
        return;
      }
      // Once sharing is live, signaling disconnect NEVER kills authenticated P2P viewers!
      if (!isStopping() && isLive()) {
        onLiveSignalDisconnected?.();
        log(
          `[p2p-host] signaling disconnected while live; keeping ${getAuthenticatedViewerCount()} authenticated viewer(s) active`
        );
        scheduleSignalReconnect(myGen, targetSignalUrl);
      }
    };

    ws.onopen = () => {
      if (myGen !== getSessionGen() || isStopping() || signalWs !== ws) {
        try { ws.close(); } catch {}
        return;
      }
      const { roomId, roomKnockHash, roomHostToken } = getRoomContext();
      startSignalPing(ws, myGen, handleClosed);
      send({
        type: "host-open",
        roomId,
        ...(roomKnockHash ? { knockHash: roomKnockHash } : {}),
        ...(roomHostToken ? { hostToken: roomHostToken } : {}),
      });
    };

    ws.onmessage = (ev) => {
      if (myGen !== getSessionGen() || isStopping() || signalWs !== ws) return;
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (!msg || typeof msg !== "object") return;

      if (msg.type === "pong") {
        signalMissedPongs = 0;
        return;
      }

      const { roomId } = getRoomContext();
      if (msg.type === "room-ready" && msg.roomId === roomId) {
        clearTimeout(connectTimer);
        if (signalConnectTimer === connectTimer) signalConnectTimer = null;
        ready = true;
        signalReadySince = Date.now();
        signalMissedPongs = 0;
        onRoomReady?.({ iceServers: msg.iceServers || null, isReconnect });
        if (!isReconnect) {
          signalReconnectAttempt = 0;
          onReady?.();
        } else {
          log(`[p2p-host] signaling reconnected for live share room (${roomId})`);
        }
        return;
      }

      if (msg.type === "peer-joined" && typeof msg.peerId === "string") {
        if (!ready) return;
        onPeerJoined?.(msg.peerId, { iceServers: msg.iceServers || null });
        return;
      }

      if (msg.type === "peer-left" && typeof msg.peerId === "string") {
        onPeerLeft?.(msg.peerId);
        return;
      }

      if (msg.type === "signal" && typeof msg.from === "string") {
        if (!ready) return;
        onSignal?.(msg.from, msg.payload);
        return;
      }

      if (msg.type === "error") {
        const errMsg = msg.message || msg.code || "Signaling error";
        log(`[p2p-host] signaling error (${errMsg})`);
        if (!isReconnect && !ready) {
          onFail?.(errMsg);
        }
      }
    };

    ws.onerror = () => {
      if (myGen !== getSessionGen()) return;
      if (!isReconnect && !ready) {
        onFail?.("Failed to connect to signaling server");
      }
    };

    ws.onclose = () => {
      handleClosed();
    };

    return { ws, connectTimer };
  }

  function closeSocket(wsToClose) {
    const target = wsToClose || signalWs;
    if (target && signalWs === target) {
      signalWs = null;
    }
    try { target?.close(); } catch {}
  }

  function beginStart(myGen, { targetSignalUrl, roomId, secret, shareUrl, onBecameLive, onStartFailed }) {
    startPromise = new Promise((resolve, reject) => {
      let settled = false;
      let attached = null;

      startRejectFn = (err) => {
        if (attached?.connectTimer) clearTimeout(attached.connectTimer);
        if (settled) return;
        settled = true;
        startRejectFn = null;
        reject(err);
      };

      const failStart = (errMsg) => {
        if (attached?.connectTimer) clearTimeout(attached.connectTimer);
        if (myGen !== getSessionGen() || settled) return;
        settled = true;
        startRejectFn = null;
        clearTimers();
        closeSocket(attached?.ws || null);
        onStartFailed(errMsg);
        reject(new Error(errMsg));
      };

      void (async () => {
        try {
          const knockToken = await computeKnockToken(secret, roomId);
          const knockHash = await hashKnockToken(knockToken);
          if (myGen !== getSessionGen() || settled || isStopping()) return;
          setRoomKnockHash(knockHash);
          attached = attach(myGen, targetSignalUrl, {
            isReconnect: false,
            onReady: () => {
              if (myGen !== getSessionGen() || settled) return;
              settled = true;
              startRejectFn = null;
              onBecameLive();
              log(`[p2p-host] live share room ready (${roomId})`);
              resolve({ roomId, secret, shareUrl, viewerCount: 0 });
            },
            onFail: failStart,
          });
        } catch (err) {
          failStart(err?.message || "Failed to initialize room signaling");
        }
      })();
    }).finally(() => {
      if (myGen === getSessionGen()) {
        startPromise = null;
        startRejectFn = null;
      }
    });

    return startPromise;
  }

  function closeForStop() {
    clearTimers();
    signalReconnectAttempt = 0;
    const rej = startRejectFn;
    startRejectFn = null;
    startPromise = null;
    const ws = signalWs;
    signalWs = null;
    if (ws) {
      try {
        if (ws.readyState === 1) {
          ws.send(JSON.stringify({ type: "host-close" }));
        }
      } catch {}
      try {
        ws.close(1000, "Host stopped sharing");
      } catch {}
    }
    return rej;
  }

  return {
    isOpen,
    getPendingStartPromise,
    send,
    clearTimers,
    resetReconnectAttempts,
    beginStart,
    closeForStop,
  };
}
