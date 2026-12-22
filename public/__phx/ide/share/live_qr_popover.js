// Desktop hover and keyboard-focus QR popover for active Live Preview URLs.
// Preserves content scrubbing on clearContent and scoped capture-scroll dismissal.

import { copyTextWithFallback } from "../../shared/clipboard_download.js";

const LIVE_QR_HOVER_CLOSE_DELAY_MS = 160;
const LIVE_QR_HOVER_MARGIN = 8;
const LIVE_QR_HOVER_GAP = 8;

export function createLiveQrPopoverController(ctx, shareState = null) {
  let liveQrHoverPopoverEl = null;
  let liveQrHoverFrameEl = null;
  let liveQrHoverUrlEl = null;
  let liveQrHoverCopyBtn = null;
  let liveQrHoverAnchorEl = null;
  let liveQrHoverCloseTimer = null;
  let liveQrHoverCopyTimer = null;
  let liveQrHoverRenderedUrl = null;
  let liveQrHoverQrPromise = null;
  let liveQrHoverOpen = false;
  let liveQrHoverPointerInside = false;
  let liveQrHoverOpenedByKeyboard = false;
  let liveQrLastInputWasPointer = false;

  function supportsDesktopLiveQrHover() {
    return Boolean(ctx.win?.matchMedia?.("(hover: hover) and (pointer: fine)")?.matches);
  }

  function getActiveP2pLiveUrl() {
    const getSnap =
      shareState?.getCurrentShareStateSnapshot || ctx.actions.getCurrentShareStateSnapshot;
    const project = shareState?.deriveShareProjection || ctx.actions.deriveShareProjection;
    if (typeof getSnap !== "function" || typeof project !== "function") return "";
    const proj = project(getSnap());
    if (proj.state === "live" && typeof proj.shareUrl === "string" && proj.shareUrl) {
      return proj.shareUrl;
    }
    return "";
  }

  function ensureQrSvgRenderer() {
    if (ctx.state.p2pRenderQrSvg) return Promise.resolve(ctx.state.p2pRenderQrSvg);
    if (!liveQrHoverQrPromise) {
      const loader = ctx.modules?.getQrSvgModule
        ? ctx.modules.getQrSvgModule()
        : import("../../../qr_svg.js");
      liveQrHoverQrPromise = loader
        .then((qrMod) => {
          ctx.state.p2pRenderQrSvg = qrMod.renderQrSvg;
          return ctx.state.p2pRenderQrSvg;
        })
        .catch((err) => {
          liveQrHoverQrPromise = null;
          throw err;
        });
    }
    return liveQrHoverQrPromise;
  }

  function clearLiveQrHoverCloseTimer() {
    if (liveQrHoverCloseTimer) {
      clearTimeout(liveQrHoverCloseTimer);
      liveQrHoverCloseTimer = null;
    }
  }

  function resetLiveQrHoverCopyFeedback() {
    if (liveQrHoverCopyTimer) {
      clearTimeout(liveQrHoverCopyTimer);
      liveQrHoverCopyTimer = null;
    }
    if (liveQrHoverCopyBtn) {
      liveQrHoverCopyBtn.textContent = "Copy link";
    }
  }

  function setLiveQrHoverPlaceholder(label) {
    if (!liveQrHoverFrameEl || !ctx.doc) return;
    liveQrHoverRenderedUrl = null;
    liveQrHoverFrameEl.classList.add("is-empty");
    const span = ctx.doc.createElement("span");
    span.className = "live-qr-hover-placeholder";
    span.textContent = label;
    liveQrHoverFrameEl.replaceChildren(span);
  }

  function hideLiveQrHoverPopover({ clearContent = false } = {}) {
    clearLiveQrHoverCloseTimer();
    resetLiveQrHoverCopyFeedback();
    liveQrHoverOpen = false;
    ctx.state.liveQrHoverOpen = false;
    liveQrHoverPointerInside = false;
    liveQrHoverOpenedByKeyboard = false;
    liveQrHoverAnchorEl = null;
    if (liveQrHoverPopoverEl) {
      liveQrHoverPopoverEl.classList.add("hidden");
    }
    if (clearContent) {
      liveQrHoverRenderedUrl = null;
      if (liveQrHoverUrlEl) {
        liveQrHoverUrlEl.textContent = "";
        liveQrHoverUrlEl.removeAttribute("title");
      }
      setLiveQrHoverPlaceholder("Not sharing");
    }
  }

  function scheduleCloseLiveQrHoverPopover() {
    clearLiveQrHoverCloseTimer();
    liveQrHoverCloseTimer = setTimeout(() => {
      liveQrHoverCloseTimer = null;
      if (liveQrHoverPointerInside) return;
      const active = ctx.doc?.activeElement;
      if (
        active &&
        ((liveQrHoverPopoverEl && liveQrHoverPopoverEl.contains(active)) ||
          (liveQrHoverOpenedByKeyboard &&
            liveQrHoverAnchorEl &&
            liveQrHoverAnchorEl.contains(active)))
      ) {
        return;
      }
      hideLiveQrHoverPopover();
    }, LIVE_QR_HOVER_CLOSE_DELAY_MS);
  }

  function renderLiveQrHoverUrl(url) {
    if (!liveQrHoverPopoverEl || !liveQrHoverFrameEl || !liveQrHoverUrlEl) return;
    liveQrHoverUrlEl.textContent = url;
    liveQrHoverUrlEl.title = url;
    if (liveQrHoverRenderedUrl === url && !liveQrHoverFrameEl.classList.contains("is-empty")) {
      return;
    }
    const renderWith = (renderFn) => {
      if (!liveQrHoverFrameEl) return;
      if (getActiveP2pLiveUrl() !== url) return;
      try {
        const svg = renderFn(url, { size: 148, fg: "#09090b", bg: "#ffffff" });
        liveQrHoverFrameEl.classList.remove("is-empty");
        liveQrHoverFrameEl.replaceChildren(svg);
        liveQrHoverRenderedUrl = url;
      } catch {
        setLiveQrHoverPlaceholder("QR unavailable");
      }
    };
    if (ctx.state.p2pRenderQrSvg) {
      renderWith(ctx.state.p2pRenderQrSvg);
    } else {
      setLiveQrHoverPlaceholder("Generating QR...");
      void ensureQrSvgRenderer()
        .then((renderFn) => {
          if (renderFn && liveQrHoverOpen) renderWith(renderFn);
        })
        .catch(() => {
          if (liveQrHoverOpen) setLiveQrHoverPlaceholder("QR unavailable");
        });
    }
  }

  function positionLiveQrHoverPopover(anchorEl) {
    if (!liveQrHoverPopoverEl || !anchorEl || !anchorEl.isConnected) return;
    const vw = ctx.win?.innerWidth || ctx.doc?.documentElement?.clientWidth || 1280;
    const vh = ctx.win?.innerHeight || ctx.doc?.documentElement?.clientHeight || 800;
    const rect = anchorEl.getBoundingClientRect();
    if (rect.width <= 0 && rect.height <= 0) {
      hideLiveQrHoverPopover();
      return;
    }
    const popRect = liveQrHoverPopoverEl.getBoundingClientRect();
    const popW = popRect.width > 0 ? popRect.width : 214;
    const popH = popRect.height > 0 ? popRect.height : 264;

    let left = rect.left + rect.width / 2 - popW / 2;
    left = Math.max(LIVE_QR_HOVER_MARGIN, Math.min(left, vw - LIVE_QR_HOVER_MARGIN - popW));

    const spaceBelow = vh - rect.bottom - LIVE_QR_HOVER_GAP - LIVE_QR_HOVER_MARGIN;
    const spaceAbove = rect.top - LIVE_QR_HOVER_GAP - LIVE_QR_HOVER_MARGIN;
    const openAbove = spaceBelow < popH && spaceAbove > spaceBelow;
    let top = openAbove
      ? rect.top - LIVE_QR_HOVER_GAP - popH
      : rect.bottom + LIVE_QR_HOVER_GAP;
    top = Math.max(LIVE_QR_HOVER_MARGIN, Math.min(top, vh - LIVE_QR_HOVER_MARGIN - popH));

    liveQrHoverPopoverEl.style.left = `${Math.round(left)}px`;
    liveQrHoverPopoverEl.style.top = `${Math.round(top)}px`;
  }

  function ensureLiveQrHoverPopover() {
    if (liveQrHoverPopoverEl) return liveQrHoverPopoverEl;
    const doc = ctx.doc;
    if (!doc || !doc.body) return null;

    const pop = doc.createElement("div");
    pop.id = "live-qr-hover-popover";
    pop.className = "live-qr-hover-popover hidden";
    pop.setAttribute("role", "dialog");
    pop.setAttribute("aria-label", "Live Preview QR code");

    const frame = doc.createElement("div");
    frame.className = "live-qr-hover-frame is-empty";

    const copyWrap = doc.createElement("div");
    copyWrap.className = "live-qr-hover-copy";

    const titleEl = doc.createElement("div");
    titleEl.className = "live-qr-hover-title";
    titleEl.textContent = "Scan to join Live Preview";

    const urlEl = doc.createElement("div");
    urlEl.className = "live-qr-hover-url";

    copyWrap.append(titleEl, urlEl);

    const actions = doc.createElement("div");
    actions.className = "live-qr-hover-actions";

    const copyBtn = doc.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn sm primary live-qr-hover-copy-btn";
    copyBtn.textContent = "Copy link";
    copyBtn.addEventListener("click", async () => {
      const url = getActiveP2pLiveUrl();
      if (!url) return;
      const copied = await copyTextWithFallback(url, { nav: ctx.nav, doc: ctx.doc });
      if (!copied) return;
      resetLiveQrHoverCopyFeedback();
      copyBtn.textContent = "Copied";
      liveQrHoverCopyTimer = setTimeout(() => {
        liveQrHoverCopyTimer = null;
        if (liveQrHoverCopyBtn) liveQrHoverCopyBtn.textContent = "Copy link";
      }, 1600);
    });

    const manageBtn = doc.createElement("button");
    manageBtn.type = "button";
    manageBtn.className = "btn sm live-qr-hover-manage-btn";
    manageBtn.textContent = "Manage";
    manageBtn.addEventListener("click", () => {
      hideLiveQrHoverPopover();
      void ctx.actions.openP2pShareModal?.({ autoStart: false });
    });

    actions.append(copyBtn, manageBtn);
    pop.append(frame, copyWrap, actions);

    pop.addEventListener("pointerenter", () => {
      liveQrHoverPointerInside = true;
      clearLiveQrHoverCloseTimer();
    });
    pop.addEventListener("pointerleave", () => {
      liveQrHoverPointerInside = false;
      scheduleCloseLiveQrHoverPopover();
    });
    pop.addEventListener("focusin", () => {
      clearLiveQrHoverCloseTimer();
    });
    pop.addEventListener("focusout", () => {
      scheduleCloseLiveQrHoverPopover();
    });

    doc.body.appendChild(pop);
    liveQrHoverPopoverEl = pop;
    liveQrHoverFrameEl = frame;
    liveQrHoverUrlEl = urlEl;
    liveQrHoverCopyBtn = copyBtn;
    return pop;
  }

  function showLiveQrHoverPopover(anchorEl, { byKeyboard = false } = {}) {
    if (!anchorEl || !anchorEl.isConnected || anchorEl.classList.contains("hidden")) return;
    if (!supportsDesktopLiveQrHover()) return;
    if (
      ctx.stores.modalManager?.isAnyModalOpen?.() ||
      ctx.actions.isAnyOtherModalOpen?.() ||
      ctx.actions.isShortcutsModalOpen?.() ||
      ctx.actions.isMachinePopoverOpen?.() ||
      ctx.state.exportDropdownOpen
    ) {
      return;
    }
    const liveUrl = getActiveP2pLiveUrl();
    if (!liveUrl) return;

    clearLiveQrHoverCloseTimer();
    const pop = ensureLiveQrHoverPopover();
    if (!pop) return;
    liveQrHoverAnchorEl = anchorEl;
    liveQrHoverOpenedByKeyboard = Boolean(byKeyboard);
    liveQrHoverOpen = true;
    ctx.state.liveQrHoverOpen = true;
    renderLiveQrHoverUrl(liveUrl);
    pop.classList.remove("hidden");
    positionLiveQrHoverPopover(anchorEl);
  }

  function bindLiveQrHoverTrigger(el) {
    if (!el) return;
    el.addEventListener("pointerenter", (ev) => {
      if (ev.pointerType && ev.pointerType !== "mouse" && ev.pointerType !== "pen") return;
      liveQrHoverPointerInside = true;
      showLiveQrHoverPopover(el, { byKeyboard: false });
    });
    el.addEventListener("pointerleave", () => {
      liveQrHoverPointerInside = false;
      scheduleCloseLiveQrHoverPopover();
    });
    el.addEventListener("focus", () => {
      const keyboardFocus = !liveQrLastInputWasPointer || Boolean(el.matches?.(":focus-visible"));
      if (keyboardFocus) {
        showLiveQrHoverPopover(el, { byKeyboard: true });
      }
    });
    el.addEventListener("blur", () => {
      scheduleCloseLiveQrHoverPopover();
    });
  }

  function syncLiveQrHoverForShareState({ state, liveUrl, modalOpen = false } = {}) {
    if (state !== "live" || !liveUrl) {
      hideLiveQrHoverPopover({ clearContent: true });
    } else if (modalOpen) {
      hideLiveQrHoverPopover();
    } else if (liveQrHoverOpen) {
      renderLiveQrHoverUrl(liveUrl);
      if (liveQrHoverAnchorEl) positionLiveQrHoverPopover(liveQrHoverAnchorEl);
    }
  }

  bindLiveQrHoverTrigger(ctx.$("btn-preview-share-copy"));
  bindLiveQrHoverTrigger(ctx.$("btn-p2p-live-pill"));

  const doc = ctx.doc;
  const win = ctx.win;

  const onDocPointerDown = (ev) => {
    liveQrLastInputWasPointer = true;
    if (!liveQrHoverOpen) return;
    const t = ev.target;
    if (
      (liveQrHoverPopoverEl && liveQrHoverPopoverEl.contains(t)) ||
      (liveQrHoverAnchorEl && liveQrHoverAnchorEl.contains(t))
    ) {
      return;
    }
    hideLiveQrHoverPopover();
  };

  const onDocKeyDown = (ev) => {
    liveQrLastInputWasPointer = false;
    if (ev.key === "Escape" && liveQrHoverOpen) {
      ev.stopPropagation();
      hideLiveQrHoverPopover();
    }
  };

  const onWinScroll = (ev) => {
    if (!liveQrHoverOpen) return;
    const t = ev.target;
    const NodeCtor = win?.Node || (typeof Node !== "undefined" ? Node : null);
    const isNode = Boolean(NodeCtor && t instanceof NodeCtor);
    if (liveQrHoverPopoverEl && isNode && liveQrHoverPopoverEl.contains(t)) {
      return;
    }
    if (
      t === doc ||
      t === win ||
      (liveQrHoverAnchorEl && isNode && typeof t.contains === "function" && t.contains(liveQrHoverAnchorEl))
    ) {
      hideLiveQrHoverPopover();
    }
  };

  const onWinResize = () => {
    if (liveQrHoverOpen) hideLiveQrHoverPopover();
  };

  const onWinBlur = () => {
    if (liveQrHoverOpen) hideLiveQrHoverPopover();
  };

  doc?.addEventListener?.("pointerdown", onDocPointerDown, true);
  doc?.addEventListener?.("keydown", onDocKeyDown);
  win?.addEventListener?.("scroll", onWinScroll, { capture: true, passive: true });
  win?.addEventListener?.("resize", onWinResize, { passive: true });
  win?.addEventListener?.("blur", onWinBlur);

  function destroy() {
    hideLiveQrHoverPopover({ clearContent: true });
    doc?.removeEventListener?.("pointerdown", onDocPointerDown, true);
    doc?.removeEventListener?.("keydown", onDocKeyDown);
    win?.removeEventListener?.("scroll", onWinScroll, { capture: true });
    win?.removeEventListener?.("resize", onWinResize);
    win?.removeEventListener?.("blur", onWinBlur);
  }

  ctx.register({
    supportsDesktopLiveQrHover,
    getActiveP2pLiveUrl,
    ensureQrSvgRenderer,
    hideLiveQrHoverPopover,
    showLiveQrHoverPopover,
    bindLiveQrHoverTrigger,
    syncLiveQrHoverForShareState,
  });

  return {
    supportsDesktopLiveQrHover,
    getActiveP2pLiveUrl,
    ensureQrSvgRenderer,
    clearLiveQrHoverCloseTimer,
    resetLiveQrHoverCopyFeedback,
    hideLiveQrHoverPopover,
    scheduleCloseLiveQrHoverPopover,
    setLiveQrHoverPlaceholder,
    renderLiveQrHoverUrl,
    positionLiveQrHoverPopover,
    ensureLiveQrHoverPopover,
    showLiveQrHoverPopover,
    bindLiveQrHoverTrigger,
    syncLiveQrHoverForShareState,
    destroy,
  };
}
