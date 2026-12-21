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

  const SAFE_TOKEN_RE = /^[A-Za-z0-9_-]{8,128}$/;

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

    // Tag same-origin native HTML form submissions on port 4000 so Safari and Firefox preserve VM routing
    const BLOCKED_FORM_EXACT_PATHS = new Set([
      "/ide.html",
      "/index.html",
      "/favicon.svg",
      "/og-image.png",
      "/app.js",
      "/app.css",
      "/bridge.js",
      "/browser_fs.js",
      "/annotator.js",
      "/agent.js",
      "/ui_dropdown.js",
      "/dock_layout.js",
      "/editor_workbench.js",
      "/tm_highlight.js",
      "/live_debugger_bridge.js",
      "/ld_bridge.js",
      "/expert_lsp.js",
      "/cdp_client.js",
      "/export_import.js",
      "/llm_bridge.js",
      "/opfs_snap_cache.js",
      "/zstd_worker.js",
      "/ws_shim.js",
      "/sw.js",
      "/share",
      "/share.html",
      "/terms",
      "/terms.html",
      "/share_viewer.js",
      "/p2p_protocol.js",
      "/p2p_host.js",
      "/cluster_crypto.js",
      "/cluster_store.js",
      "/cluster_manager.js",
      "/cluster_mesh.js",
      "/cluster_console.js",
      "/env_panel.js",
      "/vendor/pqc_core.min.mjs",
      "/qr_svg.js",
      "/runtime_config.js",
      "/terminal_panel.js",
      "/hex_picker.js",
      "/workspace_db.js",
      "/pkg_proxy.js",
      "/db_viewer.js",
      "/preview_nav.js",
    ]);
    const BLOCKED_FORM_PREFIXES = [
      "/__vm",
      "/__signal",
      "/__pkg",
      "/__git",
      "/unkernel",
      "/vendor",
      "/dist",
      "/distros",
    ];
    const SHARE_ROOM_PATH_RE = /^\/s\/[a-z0-9_-]{12,64}\/?$/;
    const SHARE_CLUSTER_PATH_RE = /^\/c\/[a-z2-7]{26}\/?$/;
    const CTRL_CHAR_RE = /[\x00-\x1f\x7f]/;

    const matchesBlockedFormPathNormalized = (rawPath) => {
      const collapsed = String(rawPath || "")
        .replace(/\\/g, "/")
        .replace(/\/+/g, "/")
        .toLowerCase();
      const segs = collapsed
        .split("/")
        .filter(Boolean)
        .map((seg) => seg.split(";")[0]);
      const cleanPath = segs.length > 0 ? `/${segs.join("/")}` : "/";
      if (BLOCKED_FORM_EXACT_PATHS.has(cleanPath)) return true;
      if (SHARE_ROOM_PATH_RE.test(cleanPath) || SHARE_CLUSTER_PATH_RE.test(cleanPath)) return true;
      for (const prefix of BLOCKED_FORM_PREFIXES) {
        if (cleanPath === prefix || cleanPath.startsWith(`${prefix}/`)) return true;
      }
      for (const seg of segs) {
        if (seg === "." || seg === ".." || seg === "tidewave") return true;
      }
      return false;
    };

    const isBlockedFormActionPath = (pathname) => {
      const raw = String(pathname || "").split("?")[0].split("#")[0];
      if (!raw.startsWith("/") || raw.startsWith("//")) return true;
      if (matchesBlockedFormPathNormalized(raw)) return true;
      let current = raw;
      let converged = false;
      for (let pass = 0; pass < 4; pass++) {
        let next;
        try {
          next = decodeURIComponent(current);
        } catch {
          return true;
        }
        if (matchesBlockedFormPathNormalized(next)) return true;
        if (next === current) {
          converged = true;
          break;
        }
        current = next;
      }
      if (!converged) {
        try {
          if (decodeURIComponent(current) !== current) return true;
        } catch {
          return true;
        }
      }
      return false;
    };

    const tagNameGetter =
      typeof Element !== "undefined"
        ? Object.getOwnPropertyDescriptor(Element.prototype, "tagName")?.get
        : null;
    const nativeGetAttr =
      typeof Element !== "undefined" && typeof Element.prototype.getAttribute === "function"
        ? Element.prototype.getAttribute
        : null;
    const nativeSetAttr =
      typeof Element !== "undefined" && typeof Element.prototype.setAttribute === "function"
        ? Element.prototype.setAttribute
        : null;
    const nativeHasAttr =
      typeof Element !== "undefined" && typeof Element.prototype.hasAttribute === "function"
        ? Element.prototype.hasAttribute
        : null;
    const nativeRemoveAttr =
      typeof Element !== "undefined" && typeof Element.prototype.removeAttribute === "function"
        ? Element.prototype.removeAttribute
        : null;
    const nativeAddEventListener =
      typeof EventTarget !== "undefined" && typeof EventTarget.prototype.addEventListener === "function"
        ? EventTarget.prototype.addEventListener
        : null;
    const nativeRemoveEventListener =
      typeof EventTarget !== "undefined" && typeof EventTarget.prototype.removeEventListener === "function"
        ? EventTarget.prototype.removeEventListener
        : null;
    const nativeDocQuerySelector =
      typeof Document !== "undefined" && typeof Document.prototype.querySelector === "function"
        ? Document.prototype.querySelector
        : null;

    const getFormAttr = (el, name) => {
      if (!el) return null;
      if (nativeGetAttr && typeof Element !== "undefined" && el instanceof Element) {
        return nativeGetAttr.call(el, name);
      }
      return typeof el.getAttribute === "function" ? el.getAttribute(name) : null;
    };

    const setFormAttr = (el, name, val) => {
      if (!el) return;
      if (nativeSetAttr && typeof Element !== "undefined" && el instanceof Element) {
        nativeSetAttr.call(el, name, val);
        return;
      }
      if (typeof el.setAttribute === "function") {
        el.setAttribute(name, val);
      }
    };

    const hasFormAttr = (el, name) => {
      if (!el) return false;
      if (nativeHasAttr && typeof Element !== "undefined" && el instanceof Element) {
        return Boolean(nativeHasAttr.call(el, name));
      }
      if (typeof el.hasAttribute === "function") {
        return Boolean(el.hasAttribute(name));
      }
      return getFormAttr(el, name) !== null;
    };

    const removeFormAttr = (el, name) => {
      if (!el) return;
      if (nativeRemoveAttr && typeof Element !== "undefined" && el instanceof Element) {
        nativeRemoveAttr.call(el, name);
        return;
      }
      if (typeof el.removeAttribute === "function") {
        el.removeAttribute(name);
      }
    };

    const addFormListener = (el, type, fn, opts) => {
      if (!el) return;
      if (nativeAddEventListener && typeof EventTarget !== "undefined" && el instanceof EventTarget) {
        nativeAddEventListener.call(el, type, fn, opts);
        return;
      }
      if (typeof el.addEventListener === "function") {
        el.addEventListener(type, fn, opts);
      }
    };

    const removeFormListener = (el, type, fn, opts) => {
      if (!el) return;
      if (
        nativeRemoveEventListener &&
        typeof EventTarget !== "undefined" &&
        el instanceof EventTarget
      ) {
        nativeRemoveEventListener.call(el, type, fn, opts);
        return;
      }
      if (typeof el.removeEventListener === "function") {
        el.removeEventListener(type, fn, opts);
      }
    };

    // Window bubble listener runs after element and document listeners and skips prevented or LiveView phx-submit forms
    window.addEventListener(
      "submit",
      (ev) => {
        if (!ev || ev.defaultPrevented) return;
        const form = ev.target;
        const isFormEl =
          typeof HTMLFormElement !== "undefined"
            ? form instanceof HTMLFormElement
            : String(
                tagNameGetter && typeof Element !== "undefined" && form instanceof Element
                  ? tagNameGetter.call(form)
                  : form?.tagName || ""
              ).toUpperCase() === "FORM";
        if (!form || !isFormEl) return;
        if (hasFormAttr(form, "phx-submit") && !hasFormAttr(form, "phx-trigger-action")) return;

        const submitter = ev.submitter || null;
        const rawMethod = (
          (submitter ? getFormAttr(submitter, "formmethod") : null) ||
          getFormAttr(form, "method") ||
          "get"
        )
          .trim()
          .toLowerCase();
        if (rawMethod === "dialog") return;

        const submitterTarget = submitter
          ? String(getFormAttr(submitter, "formtarget") || "").trim()
          : "";
        const formTarget = String(getFormAttr(form, "target") || "").trim();
        let rawTarget = submitterTarget || formTarget;
        if (!rawTarget) {
          const baseEl =
            nativeDocQuerySelector &&
            typeof Document !== "undefined" &&
            document instanceof Document
              ? nativeDocQuerySelector.call(document, "base[target]")
              : typeof document.querySelector === "function"
                ? document.querySelector("base[target]")
                : null;
          rawTarget = String(getFormAttr(baseEl, "target") || "").trim();
        }
        rawTarget = rawTarget.toLowerCase();
        if (rawTarget && rawTarget !== "_self") return;

        const useSubmitterAction = Boolean(submitter && hasFormAttr(submitter, "formaction"));
        const rawAction = useSubmitterAction
          ? getFormAttr(submitter, "formaction")
          : getFormAttr(form, "action");
        if (rawAction !== null && CTRL_CHAR_RE.test(String(rawAction))) return;

        const trimmedAction = rawAction === null ? "" : String(rawAction).trim();
        let resolved;
        try {
          if (!trimmedAction) {
            resolved = new URL(window.location.href);
          } else {
            const baseHref =
              typeof document.baseURI === "string" && document.baseURI
                ? document.baseURI
                : window.location.href;
            resolved = new URL(trimmedAction, baseHref);
          }
        } catch {
          return;
        }

        if (resolved.protocol !== "http:" && resolved.protocol !== "https:") return;
        if (resolved.origin !== window.location.origin) return;
        if (resolved.username || resolved.password) return;
        if (!resolved.pathname.startsWith("/") || resolved.pathname.startsWith("//")) return;
        if (resolved.searchParams.has("__dbg")) return;
        const existingVmParams = resolved.searchParams.getAll("__vm");
        if (existingVmParams.length > 0) {
          const inheritedOwnVm4000ForGet =
            rawMethod !== "post" &&
            !trimmedAction &&
            existingVmParams.every((v) => v === "4000");
          if (!inheritedOwnVm4000ForGet) return;
        }
        if (isBlockedFormActionPath(resolved.pathname)) return;

        const rawHostToken = getHostToken();
        const safeHostToken =
          typeof rawHostToken === "string" && SAFE_TOKEN_RE.test(rawHostToken)
            ? rawHostToken
            : null;
        const existingHostParams = resolved.searchParams.getAll("__host");
        if (
          existingHostParams.length > 0 &&
          (!safeHostToken || existingHostParams.some((v) => v !== safeHostToken))
        ) {
          return;
        }

        if (rawMethod === "post") {
          resolved.searchParams.set("__vm", "4000");
          if (safeHostToken) {
            resolved.searchParams.set("__host", safeHostToken);
          }
          const safePathname = "/" + resolved.pathname.replace(/^\/+/, "");
          const taggedUrl = resolved.origin + safePathname + resolved.search + resolved.hash;
          const targetEl = useSubmitterAction ? submitter : form;
          const attrName = useSubmitterAction ? "formaction" : "action";
          const hadAttr = hasFormAttr(targetEl, attrName);
          const prevAttr = hadAttr ? getFormAttr(targetEl, attrName) : null;
          setFormAttr(targetEl, attrName, taggedUrl);
          setTimeout(() => {
            try {
              if (getFormAttr(targetEl, attrName) === taggedUrl) {
                if (hadAttr) {
                  setFormAttr(targetEl, attrName, prevAttr);
                } else {
                  removeFormAttr(targetEl, attrName);
                }
              }
            } catch {}
          }, 0);
          return;
        }

        // GET and default-method forms serialize FormData into the query string, so inject via formdata event without mutating action
        const canAttachFormData =
          (nativeAddEventListener && typeof EventTarget !== "undefined" && form instanceof EventTarget) ||
          typeof form.addEventListener === "function";
        if (canAttachFormData) {
          const onFormData = (fe) => {
            try {
              const fd = fe && fe.formData;
              if (!fd || typeof fd.has !== "function" || typeof fd.set !== "function") return;
              if (fd.has("__vm") || fd.has("__dbg")) return;
              if (fd.has("__host")) {
                const existingFdHosts =
                  typeof fd.getAll === "function" ? fd.getAll("__host") : [fd.get?.("__host")];
                if (!safeHostToken || existingFdHosts.some((v) => v !== safeHostToken)) {
                  return;
                }
              }
              fd.set("__vm", "4000");
              if (safeHostToken) {
                fd.set("__host", safeHostToken);
              }
            } catch {}
          };
          addFormListener(form, "formdata", onFormData, { once: true });
          setTimeout(() => {
            try {
              removeFormListener(form, "formdata", onFormData);
            } catch {}
          }, 0);
        }
      },
      false
    );
  }
})();
