// Mobile split-screen slot state machine and dock bridge.

import {
  VALID_MOBILE_LAYOUT_MODES,
  MOBILE_SECONDARY_PANELS,
  ensureMobileState,
  panelIdToLogicalKey,
  isSecondaryMobilePanel,
  getDefaultMobileSplitKeys,
} from "../dock/mobile_split.js";
import { createMobileSplitStorage } from "./mobile_split_storage.js";

export { panelIdToLogicalKey, isSecondaryMobilePanel, getDefaultMobileSplitKeys };

export function createMobileSplitBridge(ctx) {
  const doc = ctx.doc;
  const m = ensureMobileState(ctx);
  const s = createMobileSplitStorage(ctx);
  s.hydrateSavedMobileSplitPrefs();

  const previewFrame = ctx.$("preview-frame");
  const debuggerFrame = ctx.$("debugger-frame");
  const explorerPane = ctx.$("explorer-pane");

  const getDock = () => ctx.state.dock;
  const clearMobileKbdFocusState = () => ctx.actions.clearMobileKbdFocusState?.();
  const handleMobileViewportResize = () => ctx.actions.handleMobileViewportResize?.();
  const isMobileModeActive = () =>
    typeof ctx.actions.isMobileModeActive === "function"
      ? Boolean(ctx.actions.isMobileModeActive())
      : ctx.state.mobileActiveMode !== "desktop";
  const isMobileSplitMode = (mode = ctx.state.mobileActiveMode) =>
    typeof ctx.actions.isMobileSplitMode === "function"
      ? Boolean(ctx.actions.isMobileSplitMode(mode))
      : mode === "split-v" || mode === "split-h";

  function trackDynamicPanel(panelId) {
    if (panelId?.startsWith("file:")) m.lastFilePanelId = panelId;
    else if (panelId?.startsWith("term:")) m.lastTermPanelId = panelId;
  }

  function commitMobileSplit(mode, primaryPanelId, secondaryPanelId, { persistPair = false } = {}) {
    const dock = getDock();
    if (!dock || !primaryPanelId || !secondaryPanelId || primaryPanelId === secondaryPanelId) {
      return null;
    }
    trackDynamicPanel(primaryPanelId);
    trackDynamicPanel(secondaryPanelId);

    m.mobileSplitPrimaryPanelId = primaryPanelId;
    m.mobileSplitSecondaryPanelId = secondaryPanelId;
    if (secondaryPanelId !== "preview") {
      m.mobileSecondaryPanelId = secondaryPanelId;
    } else if (primaryPanelId !== "preview") {
      m.mobileSecondaryPanelId = primaryPanelId;
    }

    if (persistPair) {
      const pKey = panelIdToLogicalKey(primaryPanelId);
      const sKey = panelIdToLogicalKey(secondaryPanelId);
      if (pKey && sKey && pKey !== sKey) {
        s.saveMobileSplitPair(pKey, sKey);
      }
    }

    let applied = null;
    m.mobileApplyingLayout = true;
    try {
      applied = dock.setMobileSplit(s.buildMobileSplitSpec(mode, primaryPanelId, secondaryPanelId));
    } finally {
      m.mobileApplyingLayout = false;
    }
    if (applied) {
      m.mobileSplitPrimaryPanelId = applied.primaryPanelId;
      m.mobileSplitSecondaryPanelId = applied.secondaryPanelId;
      m.mobileSplitFocusedSlot = applied.focusedSlot === "secondary" ? "secondary" : "primary";
      m.mobileSplitCollapsedSlot = applied.collapsedSlot || null;
      const focusedPanelId =
        m.mobileSplitFocusedSlot === "secondary" ? applied.secondaryPanelId : applied.primaryPanelId;
      s.blurUnfocusedMobileSplitIframes(focusedPanelId);
    }
    ctx.actions.syncMobileTabBar?.();
    ctx.actions.syncMobileToolsSheet?.();
    if (ctx.state.mobilePanePickerOpen) {
      ctx.actions.syncMobilePanePickerSheet?.();
    }
    ctx.actions.scheduleMobileLayoutRefresh?.();
    return applied;
  }

  function assignMobileSplitSlot(
    slot,
    panelOrKey,
    { persistPair = true, expandIfCollapsed = true, allowSwap = true } = {}
  ) {
    const dock = getDock();
    if (!dock || !isMobileSplitMode() || !panelOrKey) return false;
    const targetSlot = slot === "secondary" ? "secondary" : "primary";
    const otherSlot = targetSlot === "primary" ? "secondary" : "primary";
    const targetKey = panelIdToLogicalKey(panelOrKey);
    if (!targetKey) return false;

    const isConcreteDynamic =
      typeof panelOrKey === "string" &&
      (panelOrKey.startsWith("file:") || panelOrKey.startsWith("term:"));

    if (targetKey === "code" && !isConcreteDynamic) {
      const existingCode = s.resolveMobileCodePanelId();
      if (!existingCode) {
        void s.ensureMobileCodeFileOpen({ focus: false }).then((openedId) => {
          if (openedId && isMobileSplitMode()) {
            assignMobileSplitSlot(targetSlot, openedId, { persistPair, expandIfCollapsed, allowSwap });
          }
        });
        return true;
      }
      return assignMobileSplitSlot(targetSlot, existingCode, {
        persistPair,
        expandIfCollapsed,
        allowSwap,
      });
    }

    if (targetKey === "terminal" && !isConcreteDynamic) {
      const existingTerm = s.resolveMobileTerminalPanelId();
      if (!existingTerm) {
        void ctx.actions
          .openNewTerminalPanel?.({
            open: true,
            focus: true,
            mobileSplitSlot: targetSlot,
            allowSwap,
            persistPair,
            expandIfCollapsed,
          })
          ?.catch((err) => ctx.actions.logVm?.(`[terminal] Failed to open terminal (${err.message})`));
        return true;
      }
      return assignMobileSplitSlot(targetSlot, existingTerm, {
        persistPair,
        expandIfCollapsed,
        allowSwap,
      });
    }

    const nextPanelId = isConcreteDynamic ? panelOrKey : s.resolveMobilePanelIdForKey(targetKey);
    if (!nextPanelId) return false;

    let cur = dock.getMobileSplit();
    if (!cur) {
      const defaults = s.getEffectiveMobileSplitKeys(ctx.state.mobileActiveMode);
      const pInit =
        s.resolveMobilePanelIdForKey(defaults.primaryKey) || s.pickFallbackMobilePanelId(null);
      const sInit =
        s.resolveMobilePanelIdForKey(defaults.secondaryKey, pInit) ||
        s.pickFallbackMobilePanelId(pInit);
      cur = { primaryPanelId: pInit, secondaryPanelId: sInit };
    }

    const curPrimary = cur.primaryPanelId;
    const curSecondary = cur.secondaryPanelId;
    const targetCurId = targetSlot === "primary" ? curPrimary : curSecondary;
    const otherCurId = otherSlot === "primary" ? curPrimary : curSecondary;
    const targetCurKey = panelIdToLogicalKey(targetCurId);
    const otherCurKey = panelIdToLogicalKey(otherCurId);

    let nextPrimary = curPrimary;
    let nextSecondary = curSecondary;
    let nextFocus = targetSlot;
    let shouldPersist = persistPair;

    if (targetKey === targetCurKey) {
      if (targetSlot === "primary") nextPrimary = nextPanelId;
      else nextSecondary = nextPanelId;
      if (expandIfCollapsed && m.mobileSplitCollapsedSlot === targetSlot) {
        m.mobileSplitCollapsedSlot = null;
      }
      shouldPersist = false;
    } else if (targetKey === otherCurKey) {
      if (allowSwap) {
        if (targetSlot === "primary") {
          nextPrimary = nextPanelId;
          nextSecondary = targetCurId;
        } else {
          nextSecondary = nextPanelId;
          nextPrimary = targetCurId;
        }
        if (expandIfCollapsed && m.mobileSplitCollapsedSlot === targetSlot) {
          m.mobileSplitCollapsedSlot = null;
        }
      } else {
        if (otherSlot === "primary") nextPrimary = nextPanelId;
        else nextSecondary = nextPanelId;
        nextFocus = otherSlot;
        if (expandIfCollapsed && m.mobileSplitCollapsedSlot === otherSlot) {
          m.mobileSplitCollapsedSlot = null;
        }
        shouldPersist = false;
      }
    } else {
      if (targetSlot === "primary") nextPrimary = nextPanelId;
      else nextSecondary = nextPanelId;
      if (expandIfCollapsed && m.mobileSplitCollapsedSlot === targetSlot) {
        m.mobileSplitCollapsedSlot = null;
      }
    }

    if (nextPrimary === nextSecondary) {
      if (targetSlot === "primary") {
        nextSecondary = s.pickFallbackMobilePanelId(nextPrimary);
      } else {
        nextPrimary = s.pickFallbackMobilePanelId(nextSecondary);
      }
    }

    m.mobileSplitFocusedSlot = nextFocus;
    return Boolean(
      commitMobileSplit(ctx.state.mobileActiveMode, nextPrimary, nextSecondary, {
        persistPair: shouldPersist,
      })
    );
  }

  function swapMobileSplitPanes() {
    const dock = getDock();
    if (!dock || !isMobileSplitMode() || m.mobileSplitCollapsedSlot) return false;
    const cur = dock.getMobileSplit();
    if (!cur) return false;
    m.mobileSplitFocusedSlot = m.mobileSplitFocusedSlot === "primary" ? "secondary" : "primary";
    return Boolean(
      commitMobileSplit(ctx.state.mobileActiveMode, cur.secondaryPanelId, cur.primaryPanelId, {
        persistPair: true,
      })
    );
  }

  function collapseMobileSplitPane(slot) {
    const dock = getDock();
    if (!dock || !isMobileSplitMode()) return false;
    if (slot !== "primary" && slot !== "secondary") return false;
    if (m.mobileSplitCollapsedSlot !== null) return false;
    const cur = dock.getMobileSplit();
    if (!cur) return false;
    m.mobileSplitCollapsedSlot = slot;
    m.mobileSplitFocusedSlot = slot === "primary" ? "secondary" : "primary";
    return Boolean(
      commitMobileSplit(ctx.state.mobileActiveMode, cur.primaryPanelId, cur.secondaryPanelId, {
        persistPair: false,
      })
    );
  }

  function restoreMobileSplitPane(slot) {
    const dock = getDock();
    if (!dock || !isMobileSplitMode()) return false;
    const cur = dock.getMobileSplit();
    if (!cur) return false;
    m.mobileSplitCollapsedSlot = null;
    m.mobileSplitFocusedSlot = slot === "secondary" ? "secondary" : "primary";
    return Boolean(
      commitMobileSplit(ctx.state.mobileActiveMode, cur.primaryPanelId, cur.secondaryPanelId, {
        persistPair: false,
      })
    );
  }

  function closeMobileSplitPane(slot) {
    const dock = getDock();
    if (!dock || !isMobileSplitMode()) return false;
    const cur = dock.getMobileSplit();
    const remainingId =
      slot === "primary"
        ? cur?.secondaryPanelId || m.mobileSplitSecondaryPanelId
        : cur?.primaryPanelId || m.mobileSplitPrimaryPanelId;
    m.mobileSplitCollapsedSlot = null;
    m.mobileSinglePanelId = remainingId || "preview";
    applyMobileLayoutMode("single", { persist: true });
    return true;
  }

  function focusMobileSplitSlotForPanel(panelId) {
    const dock = getDock();
    if (!dock || !isMobileSplitMode() || !panelId) return;
    const split = dock.getMobileSplit();
    if (!split) return;
    const slot =
      split.primaryPanelId === panelId
        ? "primary"
        : split.secondaryPanelId === panelId
          ? "secondary"
          : null;
    if (!slot || split.collapsedSlot === slot || split.focusedSlot === slot) return;
    m.mobileSplitFocusedSlot = slot;
    s.blurUnfocusedMobileSplitIframes(panelId);
    m.mobileApplyingLayout = true;
    try {
      dock.setMobileSplit({ ...split, focusedSlot: slot });
    } finally {
      m.mobileApplyingLayout = false;
    }
    ctx.actions.syncMobileTabBar?.();
    ctx.actions.syncMobileToolsSheet?.();
  }

  function syncMobileSplitFocusFromActiveElement() {
    if (
      !isMobileSplitMode() ||
      doc?.hidden ||
      ctx.state.mobilePanePickerOpen ||
      ctx.state.mobileToolsSheetOpen ||
      ctx.state.mobileMenuSheetOpen ||
      ctx.state.mobileExplorerOpen ||
      ctx.actions.isMachinePopoverOpen?.()
    ) {
      return;
    }
    if (ctx.state.exportDropdownOpen) return;
    if (ctx.state.mobileAiOptionsSheetOpen) return;
    const ae = doc?.activeElement;
    if (ae === previewFrame) {
      focusMobileSplitSlotForPanel("preview");
    } else if (ae === debuggerFrame) {
      focusMobileSplitSlotForPanel("debugger");
    }
  }

  function showMobilePanel(panelId, opts = {}) {
    const dock = getDock();
    if (!dock || !isMobileModeActive() || !panelId) return false;
    clearMobileKbdFocusState();
    if (panelId.startsWith("file:")) {
      m.lastFilePanelId = panelId;
    } else if (panelId.startsWith("term:")) {
      m.lastTermPanelId = panelId;
    }

    if (ctx.state.mobileActiveMode === "single") {
      m.mobileApplyingLayout = true;
      try {
        m.mobileSinglePanelId = panelId;
        if (panelId !== "preview") {
          m.mobileSecondaryPanelId = panelId;
        }
        dock.setMaximized(panelId, { transient: true });
      } finally {
        m.mobileApplyingLayout = false;
      }
      handleMobileViewportResize();
      ctx.actions.syncMobileTabBar?.();
      ctx.actions.syncMobileToolsSheet?.();
      ctx.actions.scheduleMobileLayoutRefresh?.();
      return true;
    }

    const targetSlot =
      opts.slot === "primary" || opts.slot === "secondary" ? opts.slot : m.mobileSplitFocusedSlot;
    const ok = assignMobileSplitSlot(targetSlot, panelId, {
      persistPair: opts.persistPair !== false,
      expandIfCollapsed: opts.expandIfCollapsed !== false,
      allowSwap: Boolean(opts.allowSwap),
    });
    handleMobileViewportResize();
    return ok;
  }

  function applyMobileLayoutMode(nextMode, { persist = false } = {}) {
    const dock = getDock();
    const mode = VALID_MOBILE_LAYOUT_MODES.has(nextMode) ? nextMode : "desktop";
    if (persist) {
      s.saveMobileLayoutMode(mode);
    }
    if (mode !== "desktop") {
      m.lastNonDesktopMobileMode = mode;
    }

    const prevMode = ctx.state.mobileActiveMode;
    ctx.state.mobileActiveMode = mode;
    ctx.actions.closeMobileSheetsAndDrawer?.();

    if (mode === "desktop") {
      clearMobileKbdFocusState();
      m.mobileSplitCollapsedSlot = null;
      doc?.body?.classList.remove(
        "mobile-mode",
        "mobile-mode-single",
        "mobile-mode-split-v",
        "mobile-mode-split-h",
        "mobile-explorer-open",
        "mobile-kbd-open"
      );
      doc?.documentElement?.style.removeProperty("--mobile-vh");
      doc?.documentElement?.style.removeProperty("--mobile-vv-top");
      m.mobileApplyingLayout = true;
      try {
        dock?.setMobileSplit(null);
        if (!doc?.body?.classList.contains("stage-fullscreen")) {
          dock?.setMaximized(null);
        }
      } finally {
        m.mobileApplyingLayout = false;
      }
      ctx.actions.applySidebarFromDock?.();
      ctx.actions.syncMobileTabBar?.();
      ctx.actions.syncMobileLayoutControls?.();
      ctx.actions.syncAgentPromptPlaceholder?.();
      ctx.actions.scheduleMobileLayoutRefresh?.();
      return;
    }

    doc?.body?.classList.add("mobile-mode");
    doc?.body?.classList.toggle("mobile-mode-single", mode === "single");
    doc?.body?.classList.toggle("mobile-mode-split-v", mode === "split-v");
    doc?.body?.classList.toggle("mobile-mode-split-h", mode === "split-h");
    if (explorerPane) {
      explorerPane.style.width = "";
    }

    let pendingCodeSlot = null;
    let pendingCodeFallbackId = null;
    let pendingTermSlot = null;
    let pendingTermFallbackId = null;

    m.mobileApplyingLayout = true;
    try {
      if (mode === "single") {
        m.mobileSplitCollapsedSlot = null;
        if (prevMode === "desktop" && !m.mobileSinglePanelId) {
          m.mobileSinglePanelId = "preview";
        }
        const target =
          m.mobileSinglePanelId &&
          (m.mobileSinglePanelId === "preview" ||
            MOBILE_SECONDARY_PANELS.has(m.mobileSinglePanelId) ||
            dock?.isPanelOpen(m.mobileSinglePanelId))
            ? m.mobileSinglePanelId
            : "preview";
        m.mobileSinglePanelId = target;
        dock?.setMobileSplit(null);
        dock?.setMaximized(target, { transient: true });
      } else {
        if (prevMode !== mode) {
          m.mobileSplitCollapsedSlot = null;
        }
        const desired = s.getEffectiveMobileSplitKeys(mode);
        let primaryId = s.resolveMobilePanelIdForKey(desired.primaryKey);
        let secondaryId = s.resolveMobilePanelIdForKey(desired.secondaryKey, primaryId);

        if (!primaryId) {
          primaryId = s.pickFallbackMobilePanelId(secondaryId);
          if (desired.primaryKey === "code") {
            pendingCodeSlot = "primary";
            pendingCodeFallbackId = primaryId;
          } else if (desired.primaryKey === "terminal") {
            pendingTermSlot = "primary";
            pendingTermFallbackId = primaryId;
          }
        }
        if (!secondaryId) {
          secondaryId = s.pickFallbackMobilePanelId(primaryId);
          if (desired.secondaryKey === "code") {
            pendingCodeSlot = "secondary";
            pendingCodeFallbackId = secondaryId;
          } else if (desired.secondaryKey === "terminal") {
            pendingTermSlot = "secondary";
            pendingTermFallbackId = secondaryId;
          }
        }

        m.mobileSplitPrimaryPanelId = primaryId;
        m.mobileSplitSecondaryPanelId = secondaryId;
        const applied = dock?.setMobileSplit(s.buildMobileSplitSpec(mode, primaryId, secondaryId));
        if (applied) {
          m.mobileSplitPrimaryPanelId = applied.primaryPanelId;
          m.mobileSplitSecondaryPanelId = applied.secondaryPanelId;
          m.mobileSplitFocusedSlot = applied.focusedSlot === "secondary" ? "secondary" : "primary";
          m.mobileSplitCollapsedSlot = applied.collapsedSlot || null;
        }
      }
    } finally {
      m.mobileApplyingLayout = false;
    }

    if (pendingCodeSlot) {
      const expectedSlot = pendingCodeSlot;
      const expectedFallback = pendingCodeFallbackId;
      void s.ensureMobileCodeFileOpen({ focus: false }).then((openedId) => {
        if (!openedId || !isMobileSplitMode()) return;
        const cur = getDock()?.getMobileSplit?.();
        const curSlotId = expectedSlot === "primary" ? cur?.primaryPanelId : cur?.secondaryPanelId;
        if (curSlotId === expectedFallback) {
          assignMobileSplitSlot(expectedSlot, openedId, {
            persistPair: false,
            expandIfCollapsed: false,
            allowSwap: false,
          });
        }
      });
    }
    if (pendingTermSlot) {
      const expectedSlot = pendingTermSlot;
      const expectedFallback = pendingTermFallbackId;
      void ctx.actions
        .openNewTerminalPanel?.({ open: true, focus: false })
        ?.then((openedId) => {
          if (!openedId || !isMobileSplitMode()) return;
          const cur = getDock()?.getMobileSplit?.();
          const curSlotId = expectedSlot === "primary" ? cur?.primaryPanelId : cur?.secondaryPanelId;
          if (curSlotId === expectedFallback) {
            assignMobileSplitSlot(expectedSlot, openedId, {
              persistPair: false,
              expandIfCollapsed: false,
              allowSwap: false,
            });
          }
        })
        .catch(() => {});
    }

    handleMobileViewportResize();
    ctx.actions.syncMobileTabBar?.();
    ctx.actions.syncMobileToolsSheet?.();
    ctx.actions.syncMobileLayoutControls?.();
    ctx.actions.syncAgentPromptPlaceholder?.();
    ctx.actions.scheduleMobileLayoutRefresh?.();
  }

  function syncMobileSplitStateFromSpec(spec) {
    m.mobileSplitPrimaryPanelId = spec.primaryPanelId;
    m.mobileSplitSecondaryPanelId = spec.secondaryPanelId;
    m.mobileSplitFocusedSlot = spec.focusedSlot === "secondary" ? "secondary" : "primary";
    m.mobileSplitCollapsedSlot = spec.collapsedSlot || null;
    trackDynamicPanel(spec.primaryPanelId);
    trackDynamicPanel(spec.secondaryPanelId);
    ctx.actions.syncMobileTabBar?.();
    ctx.actions.syncMobileToolsSheet?.();
    if (ctx.state.mobilePanePickerOpen) ctx.actions.syncMobilePanePickerSheet?.();
  }

  function recoverMobileSplitAfterRemoval() {
    const dock = getDock();
    if (!dock || !isMobileSplitMode()) return;
    const isAvailable = (id) =>
      Boolean(
        id &&
          (id === "preview" || MOBILE_SECONDARY_PANELS.has(id) || dock.isPanelOpen(id))
      );
    let nextPrimary = isAvailable(m.mobileSplitPrimaryPanelId) ? m.mobileSplitPrimaryPanelId : null;
    let nextSecondary = isAvailable(m.mobileSplitSecondaryPanelId)
      ? m.mobileSplitSecondaryPanelId
      : null;
    if (!nextPrimary) {
      if (m.mobileSplitCollapsedSlot === "primary") m.mobileSplitCollapsedSlot = null;
      nextPrimary =
        (nextSecondary !== "preview" ? "preview" : null) ||
        s.pickFallbackMobilePanelId(nextSecondary);
    }
    if (!nextSecondary || nextSecondary === nextPrimary) {
      if (m.mobileSplitCollapsedSlot === "secondary") m.mobileSplitCollapsedSlot = null;
      const openCode = s.resolveMobileCodePanelId();
      nextSecondary =
        (openCode && openCode !== nextPrimary ? openCode : null) ||
        s.pickFallbackMobilePanelId(nextPrimary);
    }
    commitMobileSplit(ctx.state.mobileActiveMode, nextPrimary, nextSecondary, { persistPair: false });
  }

  const { hydrateSavedMobileSplitPrefs: _hydrate, ...storageActions } = s;

  const api = {
    ...storageActions,
    panelIdToLogicalKey,
    isSecondaryMobilePanel,
    getDefaultMobileSplitKeys,
    commitMobileSplit,
    assignMobileSplitSlot,
    swapMobileSplitPanes,
    collapseMobileSplitPane,
    restoreMobileSplitPane,
    closeMobileSplitPane,
    focusMobileSplitSlotForPanel,
    syncMobileSplitFocusFromActiveElement,
    showMobilePanel,
    applyMobileLayoutMode,
    syncMobileSplitStateFromSpec,
    recoverMobileSplitAfterRemoval,
  };

  ctx.register(api);
  return api;
}
