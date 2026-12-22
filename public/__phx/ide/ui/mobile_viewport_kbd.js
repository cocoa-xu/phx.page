// Responsive mobile viewport queries, virtual keyboard lifecycle,
// and focus or orientation or visualViewport listeners.

const MOBILE_TEXT_INPUT_TYPES = new Set([
  "",
  "text",
  "search",
  "url",
  "email",
  "tel",
  "password",
  "number",
]);

function bindMediaQueryChange(mql, handler) {
  if (!mql) return;
  if (typeof mql.addEventListener === "function") {
    mql.addEventListener("change", handler);
  } else if (typeof mql.addListener === "function") {
    mql.addListener(handler);
  }
}

export function createMobileViewportKbd(ctx, callbacks = {}) {
  const doc = ctx.doc;
  const win = ctx.win;
  const nav = ctx.nav;

  const mobilePhoneMql =
    win && typeof win.matchMedia === "function" ? win.matchMedia("(max-width: 768px)") : null;
  const mobileTabletMql =
    win && typeof win.matchMedia === "function" ? win.matchMedia("(max-width: 1024px)") : null;
  const mobileCoarseMql =
    win && typeof win.matchMedia === "function"
      ? win.matchMedia("(hover: none) and (pointer: coarse)")
      : null;

  let mobileBaselineViewportHeight = 0;
  let mobileBaselineOrientation = "";
  let mobileTextInputFocused = false;
  let mobileFocusOutTimer = null;
  let mobileKbdSawShrink = false;
  let mobileKbdDismissedWhileFocused = false;

  const scheduleRaf = (fn) => {
    if (typeof win?.requestAnimationFrame === "function") return win.requestAnimationFrame(fn);
    if (typeof requestAnimationFrame === "function") return requestAnimationFrame(fn);
    return 0;
  };

  function clearMobileKbdFocusState() {
    if (mobileFocusOutTimer) {
      clearTimeout(mobileFocusOutTimer);
      mobileFocusOutTimer = null;
    }
    mobileTextInputFocused = false;
    mobileKbdSawShrink = false;
    mobileKbdDismissedWhileFocused = false;
  }

  function isTextEditableElement(el) {
    if (!el || el.nodeType !== 1 || !Boolean(el.isConnected)) return false;
    if (el.disabled || el.readOnly) return false;
    const tag = (el.tagName || "").toUpperCase();
    if (tag === "TEXTAREA") return true;
    if (tag === "INPUT") {
      const type = String(el.getAttribute("type") || el.type || "text").toLowerCase().trim();
      return MOBILE_TEXT_INPUT_TYPES.has(type);
    }
    if (el.isContentEditable || el.getAttribute("contenteditable") === "true") {
      return true;
    }
    if (typeof el.classList?.contains === "function" && el.classList.contains("cm-content")) {
      return true;
    }
    if (typeof el.closest === "function" && el.closest('[contenteditable="true"], .cm-content')) {
      return true;
    }
    return false;
  }

  function isPhoneViewport() {
    if (mobilePhoneMql) return Boolean(mobilePhoneMql.matches);
    return Boolean(win && win.innerWidth <= 768);
  }

  function isCompactViewport() {
    if (mobileTabletMql) return Boolean(mobileTabletMql.matches);
    return Boolean(win && win.innerWidth <= 1024);
  }

  function isCoarseTouchDevice() {
    if (!win) return false;
    if (typeof win.matchMedia === "function") {
      return Boolean(win.matchMedia("(hover: none) and (pointer: coarse)")?.matches);
    }
    const hasTouch = (nav && Number(nav.maxTouchPoints) > 0) || "ontouchstart" in win;
    return Boolean(hasTouch && isCompactViewport());
  }

  function isMobileModeActive() {
    return ctx.state.mobileActiveMode !== "desktop";
  }

  function isMobileSplitMode(mode = ctx.state.mobileActiveMode) {
    return mode === "split-v" || mode === "split-h";
  }

  function resolveEffectiveMobileLayoutMode() {
    if (!isCompactViewport()) return "desktop";
    const saved = ctx.actions.readSavedMobileLayoutMode?.() || "";
    if (isPhoneViewport()) {
      return saved || "single";
    }
    if (saved === "single" || saved === "split-v" || saved === "split-h") {
      return saved;
    }
    return "desktop";
  }

  function handleMobileViewportResize() {
    if (!win) return;
    const mobileActive = isMobileModeActive();
    const vv = win.visualViewport;
    const wasKbdOpen = Boolean(doc?.body?.classList?.contains("mobile-kbd-open"));
    const orientKey = (win.innerWidth || 0) > (win.innerHeight || 0) ? "landscape" : "portrait";
    if (orientKey !== mobileBaselineOrientation) {
      mobileBaselineOrientation = orientKey;
      mobileBaselineViewportHeight = 0;
    }
    const activeEditable = isTextEditableElement(doc?.activeElement);
    if (!mobileFocusOutTimer) {
      mobileTextInputFocused = activeEditable;
    }
    const isFocusedEditable =
      activeEditable || (Boolean(mobileFocusOutTimer) && mobileTextInputFocused);
    if (!isFocusedEditable) {
      mobileKbdSawShrink = false;
      mobileKbdDismissedWhileFocused = false;
    }
    let kbdOpen = false;
    let pinchZoomed = false;
    if (mobileActive) {
      const coarseTouch = isCoarseTouchDevice();
      const coarseOrCompact = isCompactViewport() || coarseTouch;
      if (vv && Number.isFinite(vv.height) && vv.height > 0) {
        const scale = Number.isFinite(vv.scale) && vv.scale > 0 ? vv.scale : 1;
        const isPinchZoomed = scale > 1.05;
        pinchZoomed = isPinchZoomed;
        if (isPinchZoomed) {
          // Keep full layout height while manually pinch-zoomed so panning stays intact
          doc?.documentElement?.style.removeProperty("--mobile-vh");
          doc?.documentElement?.style.removeProperty("--mobile-vv-top");
        } else {
          doc?.documentElement?.style.setProperty("--mobile-vh", `${Math.round(vv.height)}px`);
        }
        const effectiveHeight = isPinchZoomed ? vv.height * scale : vv.height;
        const innerH = win.innerHeight || 0;
        const vvDeltaFromInner = innerH - effectiveHeight;
        if (!isFocusedEditable && !isPinchZoomed && vvDeltaFromInner <= 120) {
          const currentUnfocusedHeight = Math.max(innerH, Math.round(vv.height));
          if (currentUnfocusedHeight > 0) {
            mobileBaselineViewportHeight = currentUnfocusedHeight;
          }
        }
        const baselineHeight = Math.max(mobileBaselineViewportHeight || 0, innerH);
        const viewportShrunk =
          !isPinchZoomed &&
          coarseOrCompact &&
          (vvDeltaFromInner > 120 || baselineHeight - vv.height > 120);
        if (isFocusedEditable && !isPinchZoomed) {
          if (viewportShrunk) {
            mobileKbdSawShrink = true;
            mobileKbdDismissedWhileFocused = false;
          } else if (mobileKbdSawShrink) {
            mobileKbdDismissedWhileFocused = true;
          }
        }
        kbdOpen =
          (isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused) || viewportShrunk;
        if (isPinchZoomed) kbdOpen = false;
      } else {
        doc?.documentElement?.style.removeProperty("--mobile-vh");
        doc?.documentElement?.style.removeProperty("--mobile-vv-top");
        if (!isFocusedEditable && (win.innerHeight || 0) > 0) {
          mobileBaselineViewportHeight = win.innerHeight;
        }
        kbdOpen = isFocusedEditable && coarseTouch && !mobileKbdDismissedWhileFocused;
      }
    } else {
      doc?.documentElement?.style.removeProperty("--mobile-vh");
      doc?.documentElement?.style.removeProperty("--mobile-vv-top");
      if (!isFocusedEditable && (win.innerHeight || 0) > 0) {
        mobileBaselineViewportHeight = win.innerHeight;
      }
    }
    if (
      mobileActive &&
      !pinchZoomed &&
      kbdOpen &&
      vv &&
      Number.isFinite(vv.height) &&
      vv.height > 0
    ) {
      const vvOffsetTop = Number.isFinite(vv.offsetTop) ? Math.max(0, Math.round(vv.offsetTop)) : 0;
      doc?.documentElement?.style.setProperty("--mobile-vv-top", `${vvOffsetTop}px`);
    } else {
      doc?.documentElement?.style.removeProperty("--mobile-vv-top");
    }
    doc?.body?.classList?.toggle("mobile-kbd-open", kbdOpen);
    if (wasKbdOpen && !kbdOpen && !pinchZoomed) {
      scheduleRaf(() => {
        if (!doc?.body?.classList?.contains("mobile-kbd-open")) {
          try {
            win.scrollTo(0, 0);
          } catch {}
        }
      });
    }
    callbacks.scheduleMobileLayoutRefresh?.();
  }

  function syncResponsiveLayoutMode() {
    const effective = resolveEffectiveMobileLayoutMode();
    if (
      effective !== ctx.state.mobileActiveMode ||
      (effective !== "desktop" && !doc?.body?.classList.contains("mobile-mode"))
    ) {
      ctx.actions.applyMobileLayoutMode?.(effective, { persist: false });
    } else {
      if (!isCompactViewport() && ctx.state.mobileMenuSheetOpen) {
        callbacks.setMobileMenuSheetOpen?.(false);
      }
      if (!isMobileModeActive() && !isPhoneViewport() && ctx.state.mobileAiOptionsSheetOpen) {
        callbacks.setMobileAiOptionsSheetOpen?.(false);
      }
      callbacks.syncMobileBackdrop?.();
      callbacks.syncMobileLayoutControls?.();
      callbacks.syncMobileTabBar?.();
      callbacks.syncAgentPromptPlaceholder?.();
    }
  }

  function bindViewportListeners() {
    bindMediaQueryChange(mobilePhoneMql, syncResponsiveLayoutMode);
    bindMediaQueryChange(mobileTabletMql, syncResponsiveLayoutMode);
    bindMediaQueryChange(mobileCoarseMql, () => callbacks.syncAgentPromptPlaceholder?.());

    win?.visualViewport?.addEventListener("resize", handleMobileViewportResize);
    win?.visualViewport?.addEventListener("scroll", handleMobileViewportResize);
    win?.addEventListener("orientationchange", () => {
      mobileBaselineViewportHeight = 0;
      mobileBaselineOrientation = "";
      handleMobileViewportResize();
    });
    doc?.addEventListener("focusin", (ev) => {
      if (mobileFocusOutTimer) {
        clearTimeout(mobileFocusOutTimer);
        mobileFocusOutTimer = null;
      }
      mobileTextInputFocused = isTextEditableElement(ev.target);
      mobileKbdSawShrink = false;
      mobileKbdDismissedWhileFocused = false;
      if (isMobileModeActive()) {
        handleMobileViewportResize();
      }
    });
    doc?.addEventListener("focusout", () => {
      if (mobileFocusOutTimer) {
        clearTimeout(mobileFocusOutTimer);
      }
      mobileFocusOutTimer = setTimeout(() => {
        mobileFocusOutTimer = null;
        mobileTextInputFocused = isTextEditableElement(doc?.activeElement);
        if (!mobileTextInputFocused) {
          mobileKbdSawShrink = false;
          mobileKbdDismissedWhileFocused = false;
        }
        if (isMobileModeActive()) {
          handleMobileViewportResize();
        }
      }, 80);
    });
    win?.addEventListener("blur", () => {
      clearMobileKbdFocusState();
      if (isMobileModeActive()) {
        handleMobileViewportResize();
      }
      ctx.actions.syncMobileSplitFocusFromActiveElement?.();
      scheduleRaf(() => ctx.actions.syncMobileSplitFocusFromActiveElement?.());
    });
  }

  return {
    clearMobileKbdFocusState,
    isTextEditableElement,
    isCoarseTouchDevice,
    isPhoneViewport,
    isCompactViewport,
    isMobileModeActive,
    isMobileSplitMode,
    resolveEffectiveMobileLayoutMode,
    handleMobileViewportResize,
    syncResponsiveLayoutMode,
    bindViewportListeners,
  };
}
