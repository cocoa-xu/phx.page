// Live Preview navigation, isolated route history, local URL bar, and guest iframe guards.

import {
  normalizePreviewRouteInput,
  formatPreviewLocalUrl,
  extractSafePreviewPath,
  createPreviewHistory,
} from "../../../preview_nav.js";
import { copyTextWithFallback } from "../../shared/clipboard_download.js";

export function createPreviewNavController(ctx) {
  const doc = ctx.doc;
  const hostWin = ctx.win;
  const nav = ctx.nav;

  const previewFrame = ctx.$("preview-frame");
  const debuggerFrame = ctx.$("debugger-frame");
  const previewUrlForm = ctx.$("preview-url-form");
  const previewUrlInput = ctx.$("preview-url-input");
  const btnPreviewBack = ctx.$("btn-preview-back");
  const btnPreviewForward = ctx.$("btn-preview-forward");
  const btnPreviewCopyUrl = ctx.$("btn-preview-copy-url");
  const btnReloadFrame = ctx.$("btn-reload-frame");

  const previewHistory = createPreviewHistory("/");
  // Keyed on per-document win.history rather than contentWindow WindowProxy
  const previewObservedHistories = new WeakSet();
  let previewPendingNavKind = null;
  let previewUrlCopyTimer = null;
  let previewUrlInvalidTimer = null;

  function getHostHref() {
    return hostWin?.location?.href || "https://phx.page/";
  }

  function getHostOrigin() {
    return hostWin?.location?.origin || "";
  }

  function buildGuestFrameUrl(port, extraParams = {}) {
    const params = new URLSearchParams();
    params.set("__vm", String(port));
    const bridge = ctx.state.bridge;
    const hostToken = bridge?.getHostToken?.() || hostWin?.__PHX_HOST_TOKEN__ || "";
    if (hostToken) {
      params.set("__host", hostToken);
    }
    if (Number(port) === 4007) {
      const debuggerToken = bridge?.getDebuggerToken?.() || "";
      if (debuggerToken) {
        params.set("__dbg", debuggerToken);
      }
    }
    if (extraParams && typeof extraParams === "object") {
      for (const [key, value] of Object.entries(extraParams)) {
        if (value !== undefined && value !== null) {
          params.set(key, String(value));
        }
      }
    }
    return `/?${params.toString()}`;
  }

  function isPreviewFrameParkedOrUnloaded() {
    if (!previewFrame) return true;
    const navUrl = previewFrame.dataset?.navUrl || "";
    if (navUrl === "about:blank") return true;
    if (!navUrl) {
      const attr = previewFrame.getAttribute("src") || "";
      return !attr || attr === "about:blank";
    }
    return false;
  }

  function isPreviewFrameLoadedDocumentBlank() {
    if (isPreviewFrameParkedOrUnloaded()) return true;
    try {
      if (previewFrame.contentWindow?.location?.href === "about:blank") return true;
    } catch {}
    return false;
  }

  function replaceFrameUrl(frameEl, url) {
    if (!frameEl || !url) return;
    const resolvedUrl =
      url === "about:blank" ? "about:blank" : new URL(url, getHostHref()).href;
    if (frameEl.dataset) {
      frameEl.dataset.navUrl = resolvedUrl;
    }
    try {
      const win = frameEl.contentWindow;
      if (win && win.location && typeof win.location.replace === "function") {
        win.location.replace(resolvedUrl);
        return;
      }
    } catch {}
    frameEl.src = resolvedUrl;
  }

  function navigatePreviewFrame(url) {
    replaceFrameUrl(previewFrame, url);
  }

  function applyGuestOverscrollGuard(frameEl) {
    if (!frameEl) return;
    try {
      const gDoc = frameEl.contentDocument;
      if (!gDoc || gDoc.location?.href === "about:blank") return;
      if (gDoc.getElementById("phx-ide-overscroll-guard")) return;
      const style = gDoc.createElement("style");
      style.id = "phx-ide-overscroll-guard";
      style.textContent = "html, body { overscroll-behavior-x: none !important; }";
      (gDoc.head || gDoc.documentElement)?.appendChild(style);
    } catch {}
  }

  function buildGuestRouteUrl(port, cleanPath = "/", extraParams = {}) {
    const norm = normalizePreviewRouteInput(typeof cleanPath === "string" ? cleanPath : "/");
    const safePath = norm.ok ? norm.path : "/";
    const hostOrigin = getHostOrigin();
    const u = new URL(safePath, hostOrigin || getHostHref());
    if (extraParams && typeof extraParams === "object") {
      for (const [key, value] of Object.entries(extraParams)) {
        if (value !== undefined && value !== null) {
          u.searchParams.set(key, String(value));
        }
      }
    }
    // Pin reserved SW routing parameters LAST so extraParams can never override them
    u.searchParams.delete("__vm");
    u.searchParams.delete("__host");
    u.searchParams.delete("__dbg");
    u.searchParams.set("__vm", String(port));
    const bridge = ctx.state.bridge;
    const hostToken = bridge?.getHostToken?.() || hostWin?.__PHX_HOST_TOKEN__ || "";
    if (hostToken) {
      u.searchParams.set("__host", hostToken);
    }
    if (Number(port) === 4007) {
      const debuggerToken = bridge?.getDebuggerToken?.() || "";
      if (debuggerToken) {
        u.searchParams.set("__dbg", debuggerToken);
      }
    }
    if (hostOrigin && u.origin !== hostOrigin) {
      return buildGuestFrameUrl(port, extraParams);
    }
    return `${u.pathname}${u.search}${u.hash}`;
  }

  function clearPreviewUrlInvalid() {
    if (previewUrlInvalidTimer) {
      clearTimeout(previewUrlInvalidTimer);
      previewUrlInvalidTimer = null;
    }
    previewUrlForm?.classList.remove("is-invalid");
    if (previewUrlInput) {
      previewUrlInput.title = "Enter a local Phoenix route on port 4000 and press Enter";
    }
  }

  function flashPreviewUrlInvalid(reason) {
    clearPreviewUrlInvalid();
    previewUrlForm?.classList.add("is-invalid");
    const msg = String(reason || "Only local port 4000 routes are supported");
    if (previewUrlInput) {
      previewUrlInput.title = msg;
    }
    ctx.actions.logVm?.(`[preview] ${msg}`);
    previewUrlInvalidTimer = setTimeout(() => {
      previewUrlInvalidTimer = null;
      clearPreviewUrlInvalid();
    }, 2400);
  }

  function syncPreviewAddressBarUi({ forceInput = false } = {}) {
    if (btnPreviewBack) btnPreviewBack.disabled = !previewHistory.canBack();
    if (btnPreviewForward) btnPreviewForward.disabled = !previewHistory.canForward();
    const fullUrl = formatPreviewLocalUrl(previewHistory.current());
    if (previewUrlInput && (forceInput || doc?.activeElement !== previewUrlInput)) {
      previewUrlInput.value = fullUrl;
    }
  }

  function navigatePreviewToLocalPath(rawPath, { navKind = "goto", cacheBust = false } = {}) {
    const norm = normalizePreviewRouteInput(rawPath);
    if (!norm.ok) {
      flashPreviewUrlInvalid(norm.error);
      return false;
    }
    clearPreviewUrlInvalid();
    previewPendingNavKind = navKind;
    if (navKind === "goto") {
      previewHistory.push(norm.path);
    }
    syncPreviewAddressBarUi({ forceInput: true });
    ctx.state.annotatorInstance?.clear();
    navigatePreviewFrame(buildGuestRouteUrl(4000, norm.path, cacheBust ? { _t: Date.now() } : {}));
    return true;
  }

  function attachPreviewRouteObserver(frameEl) {
    if (!frameEl) return;
    try {
      const win = frameEl.contentWindow;
      if (!win || win.location?.href === "about:blank") return;
      const expectedOrigin = getHostOrigin();
      const path = extractSafePreviewPath(win.location, expectedOrigin);
      if (path) {
        if (
          previewPendingNavKind === "back" ||
          previewPendingNavKind === "forward" ||
          previewPendingNavKind === "reload" ||
          previewPendingNavKind === "goto"
        ) {
          previewHistory.replace(path);
        } else {
          previewHistory.push(path);
        }
        syncPreviewAddressBarUi();
      }
      const hist = win.history;
      if (hist && !previewObservedHistories.has(hist)) {
        previewObservedHistories.add(hist);
        if (typeof hist.pushState === "function" && typeof hist.replaceState === "function") {
          const origPushState = hist.pushState.bind(hist);
          const origReplaceState = hist.replaceState.bind(hist);
          try {
            hist.pushState = function wrappedPreviewPushState(...args) {
              const ret = origPushState(...args);
              try {
                const p = extractSafePreviewPath(win.location, getHostOrigin());
                if (p && p !== previewHistory.current()) {
                  previewHistory.push(p);
                  syncPreviewAddressBarUi();
                }
              } catch {}
              return ret;
            };
            hist.replaceState = function wrappedPreviewReplaceState(...args) {
              const ret = origReplaceState(...args);
              try {
                const p = extractSafePreviewPath(win.location, getHostOrigin());
                if (p && p !== previewHistory.current()) {
                  previewHistory.replace(p);
                  syncPreviewAddressBarUi();
                }
              } catch {}
              return ret;
            };
          } catch {}
        }
        const onGuestLocationChange = () => {
          try {
            const p = extractSafePreviewPath(win.location, getHostOrigin());
            if (p) {
              if (previewPendingNavKind) {
                previewHistory.replace(p);
                previewPendingNavKind = null;
              } else if (p !== previewHistory.current()) {
                previewHistory.push(p);
              }
              syncPreviewAddressBarUi();
            }
          } catch {}
        };
        win.addEventListener("popstate", onGuestLocationChange);
        win.addEventListener("hashchange", onGuestLocationChange);
      }
    } catch {
    } finally {
      // Always release the pending navigation latch on every load so a blank or failed load never leaks it
      previewPendingNavKind = null;
    }
  }

  function reloadPreviewFramePreservingPath() {
    if (!previewFrame) return;
    try {
      const win = previewFrame.contentWindow;
      const safePath = extractSafePreviewPath(win?.location, getHostOrigin());
      if (safePath) {
        previewPendingNavKind = "reload";
        navigatePreviewFrame(buildGuestRouteUrl(4000, safePath, { _t: Date.now() }));
        return;
      }
    } catch {}
    previewPendingNavKind = "reload";
    navigatePreviewFrame(buildGuestRouteUrl(4000, previewHistory.current(), { _t: Date.now() }));
  }

  function isPreviewShowingPlugDebuggerAction(frameEl = previewFrame) {
    if (!frameEl) return false;
    try {
      const gDoc = frameEl.contentDocument;
      if (!gDoc || typeof gDoc.querySelector !== "function") return false;
      return Boolean(gDoc.querySelector('form[action*="/__plug__/debugger/action"]'));
    } catch {
      return false;
    }
  }

  function refreshStalePlugDebuggerPreviewIfNeeded(expectedGen, expectedVm) {
    if (!previewFrame || expectedGen !== ctx.state.bootGen || ctx.state.vm !== expectedVm) {
      return false;
    }
    if (isPreviewShowingPlugDebuggerAction(previewFrame)) {
      ctx.actions.logVm?.("[security] Reloading stale Plug.Debugger preview after session secret rotation");
      reloadPreviewFramePreservingPath();
      return true;
    }
    let readyState = "";
    try {
      readyState = String(previewFrame.contentDocument?.readyState || "");
    } catch {
      readyState = "";
    }
    const docLoading =
      ctx.state.previewInitialLoadGen !== expectedGen ||
      isPreviewFrameLoadedDocumentBlank() ||
      readyState !== "complete";
    if (docLoading) {
      const onPreviewLoad = () => {
        if (expectedGen !== ctx.state.bootGen || ctx.state.vm !== expectedVm) {
          previewFrame.removeEventListener("load", onPreviewLoad);
          return;
        }
        if (isPreviewFrameLoadedDocumentBlank()) {
          return;
        }
        previewFrame.removeEventListener("load", onPreviewLoad);
        if (isPreviewShowingPlugDebuggerAction(previewFrame)) {
          ctx.actions.logVm?.("[security] Reloading stale Plug.Debugger preview after session secret rotation");
          reloadPreviewFramePreservingPath();
        }
      };
      previewFrame.addEventListener("load", onPreviewLoad);
    }
    return false;
  }

  function resetPreviewHistory(rawPath = "/") {
    previewPendingNavKind = null;
    previewHistory.reset(rawPath);
    syncPreviewAddressBarUi({ forceInput: true });
  }

  function getPreviewCurrentPath() {
    return previewHistory.current();
  }

  previewFrame?.addEventListener("load", () => {
    applyGuestOverscrollGuard(previewFrame);
    attachPreviewRouteObserver(previewFrame);
    if (!ctx.state.vm || isPreviewFrameLoadedDocumentBlank()) return;
    if (ctx.state.previewBootPhase === "loading") {
      ctx.actions.hidePreviewBootOverlay?.();
    }
    ctx.state.previewInitialLoadGen = ctx.state.bootGen;
  });

  debuggerFrame?.addEventListener("load", () => applyGuestOverscrollGuard(debuggerFrame));

  btnReloadFrame?.addEventListener("click", () => {
    if (!ctx.state.vm && ctx.state.previewBootPhase === "error") {
      hostWin?.location?.reload();
      return;
    }
    ctx.state.annotatorInstance?.clear();
    if (isPreviewFrameLoadedDocumentBlank()) {
      previewPendingNavKind = "reload";
      navigatePreviewFrame(buildGuestRouteUrl(4000, previewHistory.current(), { _t: Date.now() }));
    } else {
      reloadPreviewFramePreservingPath();
    }
  });

  btnPreviewBack?.addEventListener("click", () => {
    const target = previewHistory.peekBack();
    if (!target) return;
    if (!normalizePreviewRouteInput(target).ok) return;
    previewHistory.back();
    navigatePreviewToLocalPath(target, { navKind: "back" });
  });

  btnPreviewForward?.addEventListener("click", () => {
    const target = previewHistory.peekForward();
    if (!target) return;
    if (!normalizePreviewRouteInput(target).ok) return;
    previewHistory.forward();
    navigatePreviewToLocalPath(target, { navKind: "forward" });
  });

  previewUrlForm?.addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (!previewUrlInput) return;
    const ok = navigatePreviewToLocalPath(previewUrlInput.value, { navKind: "goto" });
    if (ok) {
      previewUrlInput.blur();
    }
  });

  previewUrlInput?.addEventListener("focus", () => {
    clearPreviewUrlInvalid();
    try {
      previewUrlInput.select();
    } catch {}
  });

  previewUrlInput?.addEventListener("input", () => {
    clearPreviewUrlInvalid();
  });

  previewUrlInput?.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      clearPreviewUrlInvalid();
      syncPreviewAddressBarUi({ forceInput: true });
      previewUrlInput.blur();
    }
  });

  previewUrlInput?.addEventListener("blur", () => {
    clearPreviewUrlInvalid();
    syncPreviewAddressBarUi({ forceInput: true });
  });

  btnPreviewCopyUrl?.addEventListener("click", async () => {
    const fullUrl = formatPreviewLocalUrl(previewHistory.current());
    const copied = await copyTextWithFallback(fullUrl, {
      fallbackInput: previewUrlInput,
      nav,
      doc,
    });
    if (!copied) return;
    if (previewUrlCopyTimer) {
      clearTimeout(previewUrlCopyTimer);
      previewUrlCopyTimer = null;
    }
    btnPreviewCopyUrl.classList.add("is-copied");
    btnPreviewCopyUrl.querySelector(".preview-copy-ic")?.classList.add("hidden");
    btnPreviewCopyUrl.querySelector(".preview-check-ic")?.classList.remove("hidden");
    btnPreviewCopyUrl.title = "Copied local URL";
    previewUrlCopyTimer = setTimeout(() => {
      previewUrlCopyTimer = null;
      btnPreviewCopyUrl.classList.remove("is-copied");
      btnPreviewCopyUrl.querySelector(".preview-copy-ic")?.classList.remove("hidden");
      btnPreviewCopyUrl.querySelector(".preview-check-ic")?.classList.add("hidden");
      btnPreviewCopyUrl.title = "Copy local URL";
    }, 1600);
  });

  syncPreviewAddressBarUi({ forceInput: true });

  const api = {
    previewHistory,
    buildGuestFrameUrl,
    isPreviewFrameParkedOrUnloaded,
    isPreviewFrameLoadedDocumentBlank,
    replaceFrameUrl,
    navigatePreviewFrame,
    applyGuestOverscrollGuard,
    buildGuestRouteUrl,
    clearPreviewUrlInvalid,
    flashPreviewUrlInvalid,
    syncPreviewAddressBarUi,
    navigatePreviewToLocalPath,
    attachPreviewRouteObserver,
    reloadPreviewFramePreservingPath,
    isPreviewShowingPlugDebuggerAction,
    refreshStalePlugDebuggerPreviewIfNeeded,
    resetPreviewHistory,
    getPreviewCurrentPath,
  };

  ctx.register(api);
  return api;
}
