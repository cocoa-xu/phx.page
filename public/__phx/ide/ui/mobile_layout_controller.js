// Mobile bottom sheets, explorer drawer, bottom tab bar, sheet listeners,
// and responsive viewport or virtual keyboard controller composition.

import { closeAllDropdowns } from "../../../ui_dropdown.js";
import {
  VALID_MOBILE_LAYOUT_MODES,
  VALID_MOBILE_PANEL_KEYS,
  ensureMobileState,
  panelIdToLogicalKey,
  isSecondaryMobilePanel,
} from "./mobile_split_storage.js";
import { createMobileViewportKbd } from "./mobile_viewport_kbd.js";

const AGENT_PROMPT_PLACEHOLDER_DESKTOP =
  "Ask AI to inspect Tidewave or edit picked elements... (Cmd+Enter to send)";
const AGENT_PROMPT_PLACEHOLDER_MOBILE =
  "Ask AI to inspect Tidewave or edit picked elements...";

export function createMobileLayoutController(ctx) {
  const doc = ctx.doc;
  const win = ctx.win;
  const m = ensureMobileState(ctx);

  const agentPromptEl = ctx.$("agent-prompt");
  const composerPickersEl = doc?.querySelector?.(".composer-pickers") || null;
  const providerDropdownEl = ctx.$("provider-dropdown");
  const modelDropdownEl = ctx.$("model-dropdown");
  const reasoningDropdownEl = ctx.$("reasoning-dropdown");
  const btnAiMobileModel = ctx.$("btn-ai-mobile-model");
  const btnMobileMoreMenu = ctx.$("btn-mobile-more-menu");
  const mpMobileLayoutTile = ctx.$("mp-mobile-layout-tile");
  const mpLayoutSegmentedEl = ctx.$("mp-layout-segmented");
  const btnMpMobileLayout = ctx.$("btn-mp-mobile-layout");
  const btnMobileCloseExplorer = ctx.$("btn-mobile-close-explorer");
  const mobileTabbarEl = ctx.$("mobile-tabbar");
  const mobileTabPreviewBtn = ctx.$("mobile-tab-preview");
  const mobileTabCodeBtn = ctx.$("mobile-tab-code");
  const mobileTabMoreBtn = ctx.$("mobile-tab-more");
  const mobileTabMoreDot = ctx.$("mobile-tab-more-dot");
  const mobileSheetBackdropEl = ctx.$("mobile-sheet-backdrop");
  const mobileToolsSheetEl = ctx.$("mobile-tools-sheet");
  const btnMobileToolsClose = ctx.$("btn-mobile-tools-close");
  const mobileToolsListEl = ctx.$("mobile-tools-list");
  const mobileMenuSheetEl = ctx.$("mobile-menu-sheet");
  const btnMobileMenuClose = ctx.$("btn-mobile-menu-close");
  const mobileLayoutSegmentedEl = ctx.$("mobile-layout-segmented");
  const btnMobileMenuCluster = ctx.$("btn-mobile-menu-cluster");
  const btnMobileMenuNetwork = ctx.$("btn-mobile-menu-network");
  const btnMobileMenuMachine = ctx.$("btn-mobile-menu-machine");
  const btnMobileMenuImport = ctx.$("btn-mobile-menu-import");
  const btnMobileMenuShortcuts = ctx.$("btn-mobile-menu-shortcuts");
  const mobilePanePickerSheetEl = ctx.$("mobile-pane-picker-sheet");
  const mobilePanePickerTitleEl = ctx.$("mobile-pane-picker-title");
  const btnMobilePanePickerClose = ctx.$("btn-mobile-pane-picker-close");
  const mobilePanePickerListEl = ctx.$("mobile-pane-picker-list");
  const btnMobilePanePickerFullscreen = ctx.$("btn-mobile-pane-picker-fullscreen");
  const mobileAiOptionsSheetEl = ctx.$("mobile-ai-options-sheet");
  const btnMobileAiOptionsClose = ctx.$("btn-mobile-ai-options-close");
  const btnMobileAiOptionsSettings = ctx.$("btn-mobile-ai-options-settings");
  const btnMobileAiOptionsDone = ctx.$("btn-mobile-ai-options-done");
  const mobileAiSlotProviderEl = ctx.$("mobile-ai-slot-provider");
  const mobileAiSlotModelEl = ctx.$("mobile-ai-slot-model");
  const mobileAiSlotReasoningEl = ctx.$("mobile-ai-slot-reasoning");
  const btnClusterConsole = ctx.$("btn-cluster-console");
  const btnShortcuts = ctx.$("btn-shortcuts");
  const fileTreeEl = ctx.$("file-tree");

  const scheduleRaf = (fn) => {
    if (typeof win?.requestAnimationFrame === "function") return win.requestAnimationFrame(fn);
    if (typeof requestAnimationFrame === "function") return requestAnimationFrame(fn);
    return 0;
  };

  const vp = createMobileViewportKbd(ctx, {
    scheduleMobileLayoutRefresh: () => scheduleMobileLayoutRefresh(),
    setMobileMenuSheetOpen: (open) => setMobileMenuSheetOpen(open),
    setMobileAiOptionsSheetOpen: (open) => setMobileAiOptionsSheetOpen(open),
    syncMobileBackdrop: () => syncMobileBackdrop(),
    syncMobileLayoutControls: () => syncMobileLayoutControls(),
    syncMobileTabBar: () => syncMobileTabBar(),
    syncAgentPromptPlaceholder: () => syncAgentPromptPlaceholder(),
  });

  function syncAgentPromptPlaceholder() {
    if (!agentPromptEl) return;
    const compactOrTouch =
      vp.isMobileModeActive() || vp.isPhoneViewport() || vp.isCoarseTouchDevice();
    agentPromptEl.placeholder = compactOrTouch
      ? AGENT_PROMPT_PLACEHOLDER_MOBILE
      : AGENT_PROMPT_PLACEHOLDER_DESKTOP;
  }

  function restoreComposerDropdownsToFooter() {
    if (!composerPickersEl) return;
    if (providerDropdownEl && providerDropdownEl.parentNode !== composerPickersEl) {
      composerPickersEl.appendChild(providerDropdownEl);
    }
    if (modelDropdownEl && modelDropdownEl.parentNode !== composerPickersEl) {
      composerPickersEl.appendChild(modelDropdownEl);
    }
    if (reasoningDropdownEl && reasoningDropdownEl.parentNode !== composerPickersEl) {
      composerPickersEl.appendChild(reasoningDropdownEl);
    }
  }

  function mountComposerDropdownsInMobileSheet() {
    if (
      mobileAiSlotProviderEl &&
      providerDropdownEl &&
      providerDropdownEl.parentNode !== mobileAiSlotProviderEl
    ) {
      mobileAiSlotProviderEl.appendChild(providerDropdownEl);
    }
    if (
      mobileAiSlotModelEl &&
      modelDropdownEl &&
      modelDropdownEl.parentNode !== mobileAiSlotModelEl
    ) {
      mobileAiSlotModelEl.appendChild(modelDropdownEl);
    }
    if (
      mobileAiSlotReasoningEl &&
      reasoningDropdownEl &&
      reasoningDropdownEl.parentNode !== mobileAiSlotReasoningEl
    ) {
      mobileAiSlotReasoningEl.appendChild(reasoningDropdownEl);
    }
  }

  function syncMobileBackdrop() {
    if (!mobileSheetBackdropEl) return;
    const machineOpenMobile =
      (vp.isMobileModeActive() || vp.isPhoneViewport()) &&
      Boolean(ctx.actions.isMachinePopoverOpen?.());
    const shareOpenMobile =
      (vp.isMobileModeActive() || vp.isPhoneViewport()) && Boolean(ctx.state.exportDropdownOpen);
    const menuOpenCompact = vp.isCompactViewport() && Boolean(ctx.state.mobileMenuSheetOpen);
    const aiOptionsOpenMobile =
      (vp.isMobileModeActive() || vp.isPhoneViewport()) &&
      Boolean(ctx.state.mobileAiOptionsSheetOpen);
    const anyOverlay =
      ctx.state.mobileExplorerOpen ||
      ctx.state.mobileToolsSheetOpen ||
      ctx.state.mobilePanePickerOpen ||
      aiOptionsOpenMobile ||
      menuOpenCompact ||
      machineOpenMobile ||
      shareOpenMobile;
    mobileSheetBackdropEl.classList.toggle("hidden", !anyOverlay);
  }

  function closeOtherMobileOverlays(except) {
    closeAllDropdowns();
    if (except !== "explorer") setMobileExplorerOpen(false);
    if (except !== "tools") setMobileToolsSheetOpen(false);
    if (except !== "menu") setMobileMenuSheetOpen(false);
    if (except !== "picker") setMobilePanePickerOpen(false);
    if (except !== "ai") setMobileAiOptionsSheetOpen(false);
    ctx.actions.setMachinePopoverOpen?.(false);
  }

  function setMobileAiOptionsSheetOpen(open) {
    const next = Boolean(open) && (vp.isMobileModeActive() || vp.isPhoneViewport());
    if (next) {
      closeOtherMobileOverlays("ai");
      mountComposerDropdownsInMobileSheet();
    } else {
      if (ctx.state.mobileAiOptionsSheetOpen) {
        closeAllDropdowns();
      }
      restoreComposerDropdownsToFooter();
    }
    ctx.state.mobileAiOptionsSheetOpen = next;
    mobileAiOptionsSheetEl?.classList.toggle("hidden", !next);
    btnAiMobileModel?.setAttribute("aria-expanded", next ? "true" : "false");
    ctx.actions.syncMobileAiModelTrigger?.();
    syncMobileBackdrop();
  }

  function setMobileExplorerOpen(open) {
    const next = Boolean(open) && vp.isMobileModeActive();
    if (next) {
      closeOtherMobileOverlays("explorer");
    }
    ctx.state.mobileExplorerOpen = next;
    doc?.body?.classList.toggle("mobile-explorer-open", next);
    syncMobileBackdrop();
  }

  function setMobileToolsSheetOpen(open) {
    const next = Boolean(open) && vp.isMobileModeActive();
    if (next) {
      closeOtherMobileOverlays("tools");
      syncMobileToolsSheet();
    }
    ctx.state.mobileToolsSheetOpen = next;
    mobileToolsSheetEl?.classList.toggle("hidden", !next);
    mobileTabMoreBtn?.setAttribute("aria-expanded", next ? "true" : "false");
    syncMobileBackdrop();
    syncMobileTabBar();
  }

  function setMobileMenuSheetOpen(open) {
    const next = Boolean(open) && vp.isCompactViewport();
    if (next) {
      closeOtherMobileOverlays("menu");
      syncMobileLayoutControls();
    }
    ctx.state.mobileMenuSheetOpen = next;
    mobileMenuSheetEl?.classList.toggle("hidden", !next);
    btnMobileMoreMenu?.setAttribute("aria-expanded", next ? "true" : "false");
    syncMobileBackdrop();
  }

  function getMobileSplitSlotTitle(slot, mode = ctx.state.mobileActiveMode) {
    if (mode === "split-h") {
      return slot === "secondary" ? "Right pane" : "Left pane";
    }
    return slot === "secondary" ? "Bottom pane" : "Top pane";
  }

  function syncMobilePanePickerSheet() {
    if (!mobilePanePickerSheetEl || !mobilePanePickerListEl) return;
    if (mobilePanePickerTitleEl) {
      mobilePanePickerTitleEl.textContent = getMobileSplitSlotTitle(
        m.mobilePanePickerSlot,
        ctx.state.mobileActiveMode
      );
    }
    const split = ctx.state.dock?.getMobileSplit?.();
    const primaryId = split?.primaryPanelId || m.mobileSplitPrimaryPanelId;
    const secondaryId = split?.secondaryPanelId || m.mobileSplitSecondaryPanelId;
    const currentKey = panelIdToLogicalKey(
      m.mobilePanePickerSlot === "secondary" ? secondaryId : primaryId
    );
    const otherKey = panelIdToLogicalKey(
      m.mobilePanePickerSlot === "secondary" ? primaryId : secondaryId
    );
    mobilePanePickerListEl
      .querySelectorAll(".mobile-pane-picker-item[data-picker-panel]")
      .forEach((btn) => {
        const key = btn.dataset.pickerPanel;
        const isActive = key === currentKey;
        const isSwap = !isActive && key === otherKey;
        btn.classList.toggle("active", isActive);
        btn.classList.toggle("is-swap", isSwap);
        btn.setAttribute("aria-current", isActive ? "true" : "false");
        const badge = btn.querySelector(".mobile-pane-picker-badge");
        if (badge) {
          if (isActive) {
            badge.textContent = "Active";
            badge.className = "mobile-pane-picker-badge is-active";
          } else if (isSwap) {
            badge.textContent = "Swap";
            badge.className = "mobile-pane-picker-badge is-swap";
          } else {
            badge.textContent = "";
            badge.className = "mobile-pane-picker-badge hidden";
          }
        }
      });
  }

  function setMobilePanePickerOpen(open, slot = null) {
    const next = Boolean(open) && vp.isMobileSplitMode();
    if (next) {
      if (slot === "primary" || slot === "secondary") {
        m.mobilePanePickerSlot = slot;
      }
      closeOtherMobileOverlays("picker");
      syncMobilePanePickerSheet();
    }
    ctx.state.mobilePanePickerOpen = next;
    mobilePanePickerSheetEl?.classList.toggle("hidden", !next);
    syncMobileBackdrop();
  }

  function hideAllMobileSheets() {
    mobileToolsSheetEl?.classList.add("hidden");
    mobileMenuSheetEl?.classList.add("hidden");
    mobilePanePickerSheetEl?.classList.add("hidden");
    mobileAiOptionsSheetEl?.classList.add("hidden");
  }

  function closeMobileSheetsAndDrawer() {
    const hadAiSheetOpen = Boolean(ctx.state.mobileAiOptionsSheetOpen);
    ctx.state.mobileExplorerOpen = false;
    ctx.state.mobileToolsSheetOpen = false;
    ctx.state.mobileMenuSheetOpen = false;
    ctx.state.mobilePanePickerOpen = false;
    ctx.state.mobileAiOptionsSheetOpen = false;
    if (hadAiSheetOpen) {
      closeAllDropdowns();
    }
    restoreComposerDropdownsToFooter();
    doc?.body?.classList.remove("mobile-explorer-open");
    hideAllMobileSheets();
    mobileTabMoreBtn?.setAttribute("aria-expanded", "false");
    btnMobileMoreMenu?.setAttribute("aria-expanded", "false");
    btnAiMobileModel?.setAttribute("aria-expanded", "false");
    syncMobileBackdrop();
    syncMobileTabBar();
  }

  function isAnyMobileSheetOpen() {
    return Boolean(
      ctx.state.mobileMenuSheetOpen ||
        ctx.state.mobileToolsSheetOpen ||
        ctx.state.mobilePanePickerOpen ||
        ctx.state.mobileAiOptionsSheetOpen
    );
  }

  function syncMobileTabBar() {
    if (!mobileTabbarEl) return;
    const active = vp.isMobileModeActive();
    mobileTabbarEl.classList.toggle("hidden", !active);
    if (!active) return;

    const currentId = ctx.actions.getActiveMobileContentPanelId?.() || "preview";
    const previewActive = currentId === "preview";
    const codeActive = typeof currentId === "string" && currentId.startsWith("file:");
    const moreActive = isSecondaryMobilePanel(currentId);

    mobileTabPreviewBtn?.classList.toggle("active", previewActive);
    mobileTabPreviewBtn?.setAttribute("aria-pressed", previewActive ? "true" : "false");
    mobileTabCodeBtn?.classList.toggle("active", codeActive);
    mobileTabCodeBtn?.setAttribute("aria-pressed", codeActive ? "true" : "false");
    mobileTabMoreBtn?.classList.toggle(
      "active",
      moreActive || Boolean(ctx.state.mobileToolsSheetOpen)
    );
    mobileTabMoreDot?.classList.toggle("hidden", !moreActive);
  }

  function syncMobileToolsSheet() {
    if (!mobileToolsListEl) return;
    const currentId = ctx.actions.getActiveMobileContentPanelId?.() || "preview";
    mobileToolsListEl.querySelectorAll(".mobile-tool-item[data-mobile-panel]").forEach((btn) => {
      const target = btn.dataset.mobilePanel;
      const isActive =
        target === "terminal"
          ? typeof currentId === "string" && currentId.startsWith("term:")
          : currentId === target;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-current", isActive ? "true" : "false");
    });
  }

  function syncMobileLayoutControls() {
    const compact = vp.isCompactViewport();
    if (mpMobileLayoutTile) {
      mpMobileLayoutTile.classList.toggle("hidden", !compact);
    }
    if (btnMpMobileLayout) {
      btnMpMobileLayout.classList.toggle(
        "hidden",
        !(compact && ctx.state.mobileActiveMode === "desktop")
      );
    }
    for (const container of [mobileLayoutSegmentedEl, mpLayoutSegmentedEl]) {
      if (!container) continue;
      container.querySelectorAll(".mobile-layout-opt[data-layout-mode]").forEach((btn) => {
        const active = btn.dataset.layoutMode === ctx.state.mobileActiveMode;
        btn.classList.toggle("active", active);
        btn.setAttribute("aria-checked", active ? "true" : "false");
      });
    }
  }

  function scheduleMobileLayoutRefresh() {
    scheduleRaf(() => {
      ctx.state.dock?.syncPortals();
      ctx.state.annotatorInstance?.syncCanvasSize();
      for (const entry of ctx.state.terminalSessions.values()) {
        entry?.session?.fit?.();
      }
    });
  }

  vp.bindViewportListeners();

  btnMobilePanePickerClose?.addEventListener("click", () => {
    setMobilePanePickerOpen(false);
  });

  mobilePanePickerListEl?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.(".mobile-pane-picker-item[data-picker-panel]");
    if (!btn) return;
    const targetKey = btn.dataset.pickerPanel;
    const slot = m.mobilePanePickerSlot;
    setMobilePanePickerOpen(false);
    if (!targetKey || !VALID_MOBILE_PANEL_KEYS.has(targetKey)) return;
    ctx.actions.assignMobileSplitSlot?.(slot, targetKey, {
      persistPair: true,
      expandIfCollapsed: true,
      allowSwap: true,
    });
  });

  btnMobilePanePickerFullscreen?.addEventListener("click", () => {
    const split = ctx.state.dock?.getMobileSplit?.();
    const targetId =
      m.mobilePanePickerSlot === "secondary"
        ? split?.secondaryPanelId || m.mobileSplitSecondaryPanelId
        : split?.primaryPanelId || m.mobileSplitPrimaryPanelId;
    setMobilePanePickerOpen(false);
    m.mobileSplitCollapsedSlot = null;
    m.mobileSinglePanelId = targetId || "preview";
    ctx.actions.applyMobileLayoutMode?.("single", { persist: true });
  });

  mobileTabPreviewBtn?.addEventListener("click", () => {
    closeMobileSheetsAndDrawer();
    ctx.actions.showMobilePanel?.("preview");
  });

  mobileTabCodeBtn?.addEventListener("click", () => {
    closeMobileSheetsAndDrawer();
    const codeId = ctx.actions.resolveMobileCodePanelId?.();
    if (codeId) {
      ctx.actions.showMobilePanel?.(codeId);
    } else {
      void ctx.actions.ensureMobileCodeFileOpen?.({ focus: true })?.then((openedId) => {
        if (openedId && vp.isMobileModeActive()) {
          ctx.actions.showMobilePanel?.(openedId);
        }
      });
    }
  });

  mobileTabMoreBtn?.addEventListener("click", () => {
    setMobileToolsSheetOpen(!ctx.state.mobileToolsSheetOpen);
  });

  btnMobileToolsClose?.addEventListener("click", () => {
    setMobileToolsSheetOpen(false);
  });

  mobileToolsListEl?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.(".mobile-tool-item[data-mobile-panel]");
    if (!btn) return;
    const target = btn.dataset.mobilePanel;
    setMobileToolsSheetOpen(false);
    if (!target) return;
    if (target === "terminal") {
      void ctx.actions
        .openOrFocusTerminal?.()
        ?.catch((err) => ctx.actions.logVm?.(`[terminal] Failed to open terminal (${err.message})`));
      return;
    }
    ctx.actions.showMobilePanel?.(target);
  });

  btnMobileMoreMenu?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setMobileMenuSheetOpen(!ctx.state.mobileMenuSheetOpen);
  });

  btnMobileMenuClose?.addEventListener("click", () => setMobileMenuSheetOpen(false));
  btnMobileCloseExplorer?.addEventListener("click", () => setMobileExplorerOpen(false));

  btnAiMobileModel?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setMobileAiOptionsSheetOpen(!ctx.state.mobileAiOptionsSheetOpen);
  });

  btnMobileAiOptionsClose?.addEventListener("click", () => setMobileAiOptionsSheetOpen(false));
  btnMobileAiOptionsDone?.addEventListener("click", () => setMobileAiOptionsSheetOpen(false));

  btnMobileAiOptionsSettings?.addEventListener("click", () => {
    setMobileAiOptionsSheetOpen(false);
    ctx.actions.openAiSettingsModal?.(ctx.state.currentProvider);
  });

  mobileSheetBackdropEl?.addEventListener("click", () => {
    closeMobileSheetsAndDrawer();
    if (ctx.actions.isMachinePopoverOpen?.()) {
      ctx.actions.setMachinePopoverOpen?.(false);
    }
    ctx.state.exportDropdown?.close?.();
  });

  for (const segEl of [mobileLayoutSegmentedEl, mpLayoutSegmentedEl]) {
    segEl?.addEventListener("click", (ev) => {
      const btn = ev.target?.closest?.(".mobile-layout-opt[data-layout-mode]");
      if (!btn) return;
      const mode = btn.dataset.layoutMode;
      if (!VALID_MOBILE_LAYOUT_MODES.has(mode)) return;
      setMobileMenuSheetOpen(false);
      ctx.actions.setMachinePopoverOpen?.(false);
      ctx.actions.applyMobileLayoutMode?.(mode, { persist: true });
    });
  }

  btnMpMobileLayout?.addEventListener("click", () => {
    ctx.actions.setMachinePopoverOpen?.(false);
    const preferred =
      m.lastNonDesktopMobileMode && m.lastNonDesktopMobileMode !== "desktop"
        ? m.lastNonDesktopMobileMode
        : vp.isPhoneViewport()
          ? "single"
          : "split-h";
    ctx.actions.applyMobileLayoutMode?.(preferred, { persist: true });
  });

  btnMobileMenuCluster?.addEventListener("click", () => {
    setMobileMenuSheetOpen(false);
    btnClusterConsole?.click();
  });

  btnMobileMenuNetwork?.addEventListener("click", () => {
    setMobileMenuSheetOpen(false);
    void ctx.actions.openNetworkSettingsModal?.();
  });

  btnMobileMenuMachine?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setMobileMenuSheetOpen(false);
    ctx.actions.setMachinePopoverOpen?.(true);
  });

  btnMobileMenuImport?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    setMobileMenuSheetOpen(false);
    const trigger = ctx.$("export-dropdown")?.querySelector(".cdd-trigger");
    trigger?.click();
  });

  btnMobileMenuShortcuts?.addEventListener("click", () => {
    setMobileMenuSheetOpen(false);
    btnShortcuts?.click();
  });

  fileTreeEl?.addEventListener("click", (ev) => {
    if (!ctx.state.mobileExplorerOpen) return;
    const row = ev.target?.closest?.(".tree-file");
    if (!row) return;
    if (ev.target?.closest?.(".tree-more-btn, .tree-inline-input")) return;
    setMobileExplorerOpen(false);
  });

  const api = {
    clearMobileKbdFocusState: vp.clearMobileKbdFocusState,
    isTextEditableElement: vp.isTextEditableElement,
    isCoarseTouchDevice: vp.isCoarseTouchDevice,
    isPhoneViewport: vp.isPhoneViewport,
    isCompactViewport: vp.isCompactViewport,
    isMobileModeActive: vp.isMobileModeActive,
    isMobileSplitMode: vp.isMobileSplitMode,
    resolveEffectiveMobileLayoutMode: vp.resolveEffectiveMobileLayoutMode,
    handleMobileViewportResize: vp.handleMobileViewportResize,
    syncResponsiveLayoutMode: vp.syncResponsiveLayoutMode,
    syncAgentPromptPlaceholder,
    restoreComposerDropdownsToFooter,
    mountComposerDropdownsInMobileSheet,
    syncMobileBackdrop,
    setMobileAiOptionsSheetOpen,
    setMobileExplorerOpen,
    setMobileToolsSheetOpen,
    setMobileMenuSheetOpen,
    syncMobilePanePickerSheet,
    setMobilePanePickerOpen,
    hideAllMobileSheets,
    closeMobileSheetsAndDrawer,
    isAnyMobileSheetOpen,
    syncMobileTabBar,
    syncMobileToolsSheet,
    syncMobileLayoutControls,
    scheduleMobileLayoutRefresh,
  };

  ctx.register(api);
  return api;
}
