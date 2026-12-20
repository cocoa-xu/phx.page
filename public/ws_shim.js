// Multi-port WebSocket shim for Phoenix (:4000) & LiveDebugger (:4007) iframes.
(() => {
  const scriptEl = document.currentScript;
  const TARGET_PORT = Number((scriptEl && scriptEl.dataset && scriptEl.dataset.targetPort) || 4000);
  const attrDebuggerToken =
    scriptEl && scriptEl.dataset && typeof scriptEl.dataset.debuggerToken === "string"
      ? scriptEl.dataset.debuggerToken.trim()
      : "";
  const attrHostToken =
    scriptEl && scriptEl.dataset && typeof scriptEl.dataset.hostToken === "string"
      ? scriptEl.dataset.hostToken.trim()
      : "";

  // Strip sensitive capability attributes immediately BEFORE the re-entry guard
  // so duplicate/re-inserted script tags never leave tokens readable in the DOM
  try {
    scriptEl?.removeAttribute?.("data-debugger-token");
    scriptEl?.removeAttribute?.("data-host-token");
  } catch {}

  if (window.__PHX_POC_WS_SHIM__) return;
  window.__PHX_POC_WS_SHIM__ = true;

  // Closure-private LiveDebugger capability token (port 4007 ONLY)
  const debuggerToken = (() => {
    if (TARGET_PORT !== 4007) return null;
    if (attrDebuggerToken) return attrDebuggerToken;
    try {
      const fromUrl = new URLSearchParams(window.location.search).get("__dbg");
      if (fromUrl) return fromUrl;
    } catch {}
    return null;
  })();

  const initialHostToken = (() => {
    if (attrHostToken) return attrHostToken;
    try {
      const fromUrl = new URLSearchParams(window.location.search).get("__host");
      if (fromUrl) return fromUrl;
    } catch {}
    return null;
  })();

  const getHostToken = () => {
    try {
      if (
        window.parent !== window &&
        typeof window.parent.__PHX_HOST_TOKEN__ === "string" &&
        window.parent.__PHX_HOST_TOKEN__
      ) {
        return window.parent.__PHX_HOST_TOKEN__;
      }
    } catch {}
    return initialHostToken;
  };

  // Self-heal SW clientToPort map on load, visibility restore, controller change, and SW restart probe
  if (TARGET_PORT === 4000 || TARGET_PORT === 4007) {
    const registerClientPort = () => {
      try {
        const hostToken = getHostToken();
        navigator.serviceWorker?.controller?.postMessage({
          type: "phx-client-port",
          port: TARGET_PORT,
          ...(hostToken ? { hostToken } : {}),
          ...(debuggerToken ? { debuggerToken } : {}),
        });
      } catch {}
    };
    registerClientPort();
    navigator.serviceWorker?.addEventListener?.("controllerchange", registerClientPort);
    document.addEventListener("visibilitychange", () => {
      if (document.visibilityState === "visible") {
        registerClientPort();
      }
    });
    navigator.serviceWorker?.addEventListener?.("message", (ev) => {
      if (ev?.isTrusted !== true) return;
      if (typeof ServiceWorker !== "undefined" && !(ev.source instanceof ServiceWorker)) return;
      if (ev.origin && ev.origin !== window.location.origin) return;
      const msg = ev.data;
      if (msg && msg.type === "phx-probe-port") {
        const replyPort = ev.ports && ev.ports[0];
        if (replyPort) {
          const hostToken = getHostToken();
          try {
            replyPort.postMessage({
              role: "guest",
              port: TARGET_PORT,
              ...(hostToken ? { hostToken } : {}),
              ...(debuggerToken ? { debuggerToken } : {}),
            });
            replyPort.close();
          } catch {}
        }
      }
    });
    navigator.serviceWorker?.startMessages?.();
  }

  const NativeWebSocket = window.WebSocket;
  const activeSockets = new Set();
  const CONNECTING = 0;
  const OPEN = 1;
  const CLOSING = 2;
  const CLOSED = 3;

  function resolveWsPath(urlInput) {
    try {
      const u = new URL(String(urlInput), window.location.href);
      if (u.host !== window.location.host) return null;
      return u.pathname + u.search;
    } catch {
      return null;
    }
  }

  class PocVmWebSocket extends EventTarget {
    static CONNECTING = CONNECTING;
    static OPEN = OPEN;
    static CLOSING = CLOSING;
    static CLOSED = CLOSED;

    CONNECTING = CONNECTING;
    OPEN = OPEN;
    CLOSING = CLOSING;
    CLOSED = CLOSED;

    constructor(url, protocols) {
      const guestPath = resolveWsPath(url);
      if (guestPath === null) {
        return new NativeWebSocket(url, protocols);
      }

      super();
      this.url = new URL(String(url), window.location.href).href;
      this.readyState = CONNECTING;
      this.bufferedAmount = 0;
      this.extensions = "";
      this.protocol = "";
      this.binaryType = "blob";

      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;

      const protoList = Array.isArray(protocols)
        ? protocols
        : typeof protocols === "string"
        ? [protocols]
        : [];

      const mc = new MessageChannel();
      this._port = mc.port1;
      this._port.onmessage = (ev) => this._handleBridgeMessage(ev.data);
      this._port.start();
      activeSockets.add(this);

      const hostToken = getHostToken();
      const openMsg = {
        type: "phx-ws-open",
        port: TARGET_PORT,
        path: guestPath,
        protocols: protoList,
        origin: `http://127.0.0.1:${TARGET_PORT}`,
        ...(hostToken ? { hostToken } : {}),
        ...(debuggerToken ? { debuggerToken } : {}),
      };

      if (window.parent !== window) {
        window.parent.postMessage(openMsg, window.location.origin, [mc.port2]);
      } else if (navigator.serviceWorker && navigator.serviceWorker.controller) {
        navigator.serviceWorker.controller.postMessage(openMsg, [mc.port2]);
      }
    }

    _emit(type, ev) {
      const handler = this["on" + type];
      if (typeof handler === "function") {
        try {
          handler.call(this, ev);
        } catch (err) {
          console.error(`[phx-ws:${TARGET_PORT}] on${type} error:`, err);
        }
      }
      this.dispatchEvent(ev);
    }

    _handleBridgeMessage(msg) {
      if (!msg || typeof msg !== "object") return;
      if (msg.type === "open") {
        if (this.readyState !== CONNECTING) return;
        this.protocol = msg.protocol || "";
        this.readyState = OPEN;
        this._emit("open", new Event("open"));
      } else if (msg.type === "message") {
        if (this.readyState !== OPEN && this.readyState !== CLOSING) return;
        let payload = msg.data;
        if (msg.binary) {
          const buf =
            payload instanceof ArrayBuffer
              ? payload
              : payload.buffer.slice(payload.byteOffset, payload.byteOffset + payload.byteLength);
          payload = this.binaryType === "arraybuffer" ? buf : new Blob([buf]);
        }
        this._emit("message", new MessageEvent("message", { data: payload, origin: window.location.origin }));
      } else if (msg.type === "error") {
        this._emit("error", new Event("error"));
      } else if (msg.type === "close") {
        if (this.readyState === CLOSED) return;
        this.readyState = CLOSED;
        activeSockets.delete(this);
        try {
          this._port.close();
        } catch {}
        this._emit(
          "close",
          new CloseEvent("close", {
            code: msg.code ?? 1000,
            reason: msg.reason ?? "",
            wasClean: Boolean(msg.wasClean),
          })
        );
      }
    }

    send(data) {
      if (this.readyState === CONNECTING) {
        throw new DOMException("WebSocket is still in CONNECTING state.", "InvalidStateError");
      }
      if (this.readyState !== OPEN) return;
      if (typeof data === "string") {
        this._port.postMessage({ type: "send", binary: false, data });
      } else if (data instanceof ArrayBuffer) {
        const copy = data.slice(0);
        this._port.postMessage({ type: "send", binary: true, data: copy }, [copy]);
      } else if (ArrayBuffer.isView(data)) {
        const copy = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        this._port.postMessage({ type: "send", binary: true, data: copy }, [copy]);
      } else if (data instanceof Blob) {
        data.arrayBuffer().then((buf) => {
          if (this.readyState === OPEN) {
            this._port.postMessage({ type: "send", binary: true, data: buf }, [buf]);
          }
        });
      }
    }

    close(code = 1000, reason = "") {
      if (this.readyState === CLOSING || this.readyState === CLOSED) return;
      this.readyState = CLOSING;
      activeSockets.delete(this);
      try {
        this._port.postMessage({ type: "close", code, reason });
      } catch {}
    }
  }

  window.addEventListener("pagehide", () => {
    for (const ws of Array.from(activeSockets)) {
      try {
        ws.close(1001, "pagehide");
      } catch {}
    }
    activeSockets.clear();
  });

  window.WebSocket = PocVmWebSocket;

  // Live <title> passthrough to parent shell (port 4000 iframe ONLY, 100ms trailing throttle)
  if (TARGET_PORT === 4000 && window.parent !== window) {
    const TITLE_THROTTLE_MS = 100;
    let lastSentAt = 0;
    let lastSentTitle = null;
    let pendingTitleTimer = null;
    let titleObserver = null;
    let observedTarget = null;
    let observedHead = null;

    const sendTitleNow = () => {
      const nextTitle = String(document.title || "");
      if (nextTitle === lastSentTitle) return;
      lastSentTitle = nextTitle;
      lastSentAt = Date.now();
      try {
        const hostToken = getHostToken();
        window.parent.postMessage(
          {
            type: "phx-title-change",
            port: TARGET_PORT,
            title: nextTitle,
            ...(hostToken ? { hostToken } : {}),
          },
          window.location.origin
        );
      } catch {}
    };

    const scheduleTitleSync = (allowEmptyInitial = false) => {
      const nextTitle = String(document.title || "");
      if (lastSentTitle === null && !nextTitle && !allowEmptyInitial) return;
      if (nextTitle === lastSentTitle) return;
      const now = Date.now();
      const elapsed = now - lastSentAt;
      if (elapsed >= TITLE_THROTTLE_MS) {
        if (pendingTitleTimer !== null) {
          clearTimeout(pendingTitleTimer);
          pendingTitleTimer = null;
        }
        sendTitleNow();
        return;
      }
      if (pendingTitleTimer === null) {
        pendingTitleTimer = setTimeout(() => {
          pendingTitleTimer = null;
          sendTitleNow();
        }, TITLE_THROTTLE_MS - elapsed);
      }
    };

    const attachTitleObserver = () => {
      if (typeof MutationObserver !== "function") return;
      const head = document.head;
      if (head) {
        if (observedHead === head && titleObserver) return;
        try { titleObserver?.disconnect(); } catch {}
        observedHead = head;
        observedTarget = head;
        titleObserver = new MutationObserver(() => {
          scheduleTitleSync(false);
        });
        try {
          titleObserver.observe(head, {
            childList: true,
            subtree: true,
            characterData: true,
          });
        } catch {}
        return;
      }
      const root = document.documentElement;
      if (root && observedTarget !== root) {
        try { titleObserver?.disconnect(); } catch {}
        observedTarget = root;
        titleObserver = new MutationObserver(() => {
          if (document.head) attachTitleObserver();
          scheduleTitleSync(false);
        });
        try {
          titleObserver.observe(root, { childList: true });
        } catch {}
      }
    };

    attachTitleObserver();
    if (document.title) {
      scheduleTitleSync(false);
    }

    const onDocReady = () => {
      attachTitleObserver();
      scheduleTitleSync(true);
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", onDocReady, { once: true });
    } else {
      onDocReady();
    }
    window.addEventListener("load", onDocReady, { once: true });

    window.addEventListener("pagehide", () => {
      if (pendingTitleTimer !== null) {
        clearTimeout(pendingTitleTimer);
        pendingTitleTimer = null;
      }
      try { titleObserver?.disconnect(); } catch {}
      titleObserver = null;
      observedTarget = null;
      observedHead = null;
    });
  }
})();
