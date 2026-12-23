// Share Viewer Service Worker Registration & HostToken IPC Message Bridge (:4000 ONLY)

import { SHARE_TARGET_PORT } from "../../p2p_protocol.js";
import { rejectWsClientPort } from "./etag_cache.js";

export const SW_CLAIM_TIMEOUT_MS = 1500;
export const SW_CLAIM_RELOAD_KEY = "phx_share_sw_claim_reload_ts";
export const SW_CLAIM_RELOAD_WINDOW_MS = 10000;
export const PREVIEW_RELOAD_MIN_INTERVAL_MS = 1000;

const previewReloadListeners = new Map();

export function registerPreviewReloadListener(roomId, listener) {
  if (!roomId || typeof listener !== "function") return () => {};
  let set = previewReloadListeners.get(roomId);
  if (!set) {
    set = new Set();
    previewReloadListeners.set(roomId, set);
  }
  set.add(listener);
  return () => {
    set.delete(listener);
    if (set.size === 0) previewReloadListeners.delete(roomId);
  };
}

export function dispatchPreviewReload(roomId, payload) {
  const set = roomId ? previewReloadListeners.get(roomId) : null;
  if (!set) return false;
  let called = false;
  for (const fn of Array.from(set)) {
    called = true;
    try { fn(payload); } catch {}
  }
  return called;
}

export function createPreviewReloadThrottler({
  isBlocked,
  onReload,
  minIntervalMs = PREVIEW_RELOAD_MIN_INTERVAL_MS,
  now = () => Date.now(),
} = {}) {
  let lastReloadAt = -Infinity;
  let timer = null;
  let pendingPayload = null;

  function clear() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    pendingPayload = null;
  }

  function fire(payload) {
    if (typeof isBlocked === "function" && isBlocked()) return false;
    lastReloadAt = now();
    try {
      return onReload?.(payload) !== false;
    } catch {
      return false;
    }
  }

  function push(rawPayload) {
    if (typeof isBlocked === "function" && isBlocked()) {
      clear();
      return;
    }
    const payload = {
      reason:
        typeof rawPayload?.reason === "string" && rawPayload.reason.trim()
          ? rawPayload.reason.trim().slice(0, 64)
          : "code-updated",
      ts:
        typeof rawPayload?.ts === "number" && Number.isFinite(rawPayload.ts)
          ? rawPayload.ts
          : now(),
    };
    const minGap =
      Number.isFinite(minIntervalMs) && minIntervalMs >= 0
        ? minIntervalMs
        : PREVIEW_RELOAD_MIN_INTERVAL_MS;
    const elapsed = now() - lastReloadAt;
    if (elapsed >= minGap && !timer) {
      fire(payload);
      return;
    }
    pendingPayload = payload;
    if (timer) return;
    const waitMs = Math.max(0, minGap - Math.max(0, elapsed));
    timer = setTimeout(() => {
      timer = null;
      const queued = pendingPayload;
      pendingPayload = null;
      if (queued) fire(queued);
    }, waitMs);
    timer.unref?.();
  }

  return { push, clear };
}

export function captureFrameRelativePath(viewerFrame) {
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

export function navigateViewerFrame(
  viewerFrame,
  viewerHostToken,
  pathWithQueryAndHash = "/",
  { forceReload = false } = {}
) {
  if (!viewerFrame) return false;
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
        return true;
      }
    } catch {}
  }
  viewerFrame.src = nextSrc;
  return true;
}

export async function ensureServiceWorkerReady(swUrl = "/sw.js") {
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

export function createShareSwBridge({
  viewerHostToken,
  viewerFrame,
  roomId = null,
  getActiveClient,
  onGuestTitle,
  onPreviewReload = null,
}) {
  let swPingTimer = null;
  let unsubPreviewReload = null;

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
        const activeClient = getActiveClient();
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
      const activeClient = getActiveClient();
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
      onGuestTitle?.(msg.title);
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
    const activeClient = getActiveClient();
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

  const registerHost = () => {
    try {
      navigator.serviceWorker.controller?.postMessage({
        type: "phx-bridge-register",
        hostToken: viewerHostToken,
      });
    } catch {}
  };

  function start() {
    navigator.serviceWorker.addEventListener("message", onSwMessage);
    navigator.serviceWorker.startMessages?.();
    window.addEventListener("message", onWindowMessage);
    navigator.serviceWorker.addEventListener("controllerchange", registerHost);
    if (roomId && typeof onPreviewReload === "function") {
      unsubPreviewReload?.();
      unsubPreviewReload = registerPreviewReloadListener(roomId, onPreviewReload);
    }
    registerHost();
    swPingTimer = setInterval(registerHost, 15000);
  }

  function stop() {
    if (swPingTimer) {
      clearInterval(swPingTimer);
      swPingTimer = null;
    }
    if (unsubPreviewReload) {
      unsubPreviewReload();
      unsubPreviewReload = null;
    }
  }

  return {
    start,
    stop,
    onSwMessage,
    onWindowMessage,
  };
}
