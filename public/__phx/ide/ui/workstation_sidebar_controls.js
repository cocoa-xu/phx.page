// Workstation sidebar splitter, stage fullscreen, panel focus helpers,
// panel toggle chips, and layout reset toolbar listeners.

import {
  MIN_SIDEBAR_RATIO,
  MAX_SIDEBAR_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "../../../dock_layout.js";
import { DEFAULT_ENTRY_FILE, ensureMobileState } from "./mobile_split_storage.js";

export function createWorkstationSidebarControls(ctx) {
  const doc = ctx.doc;
  const win = ctx.win;
  const m = ensureMobileState(ctx);

  const explorerPane = ctx.$("explorer-pane");
  const dragSidebar = ctx.$("drag-sidebar");
  const agentPromptEl = ctx.$("agent-prompt");
  const btnStageFullscreen = ctx.$("btn-stage-fullscreen");
  const btnToggleSidebar = ctx.$("btn-toggle-sidebar");
  const btnResetLayout = ctx.$("btn-reset-layout");
  const mpPanelsGrid = ctx.$("mp-panels-grid");
  const btnMpTerminalChip = ctx.$("btn-mp-terminal-chip");

  const getDock = () => ctx.state.dock;
  const scheduleRaf = (fn) => {
    if (typeof win?.requestAnimationFrame === "function") return win.requestAnimationFrame(fn);
    if (typeof requestAnimationFrame === "function") return requestAnimationFrame(fn);
    return 0;
  };
  const cancelRaf = (id) => {
    if (typeof win?.cancelAnimationFrame === "function") win.cancelAnimationFrame(id);
    else if (typeof cancelAnimationFrame === "function") cancelAnimationFrame(id);
  };
  const isMobileModeActive = () =>
    typeof ctx.actions.isMobileModeActive === "function"
      ? Boolean(ctx.actions.isMobileModeActive())
      : ctx.state.mobileActiveMode !== "desktop";

  function syncFullscreenButton(isFs) {
    if (!btnStageFullscreen) return;
    const active = Boolean(isFs);
    btnStageFullscreen.classList.toggle("active", active);
    btnStageFullscreen.setAttribute("aria-pressed", active ? "true" : "false");
    btnStageFullscreen.title = active
      ? "Exit Fullscreen Preview (Esc)"
      : "Fullscreen Preview (Cmd+Shift+F)";
    btnStageFullscreen.setAttribute(
      "aria-label",
      active ? "Exit Fullscreen Preview" : "Fullscreen Preview"
    );
  }

  function computeSidebarWidthPx(ratio) {
    const vw = Math.max(320, win?.innerWidth || 1280);
    const minPx = Math.max(120, Math.round(vw * MIN_SIDEBAR_RATIO));
    const maxPx = Math.min(480, Math.max(minPx, Math.round(vw * MAX_SIDEBAR_RATIO)));
    const target = Math.round(vw * ratio);
    return Math.max(minPx, Math.min(maxPx, target));
  }

  function applySidebarFromDock() {
    const dock = getDock();
    if (!dock) return;
    if (isMobileModeActive()) {
      dock.syncPortals();
      return;
    }
    const { sidebarOpen, sidebarRatio } = dock.getSidebarState();
    explorerPane?.classList.toggle("collapsed", !sidebarOpen);
    dragSidebar?.classList.toggle("collapsed", !sidebarOpen);
    if (sidebarOpen && explorerPane) {
      explorerPane.style.width = `${computeSidebarWidthPx(sidebarRatio)}px`;
    }
    btnToggleSidebar?.setAttribute("aria-expanded", sidebarOpen ? "true" : "false");
    dock.syncPortals();
  }

  function toggleExplorerSidebar() {
    const dock = getDock();
    if (!dock) return;
    if (isMobileModeActive()) {
      ctx.actions.setMobileExplorerOpen?.(!ctx.state.mobileExplorerOpen);
      return;
    }
    const { sidebarOpen } = dock.getSidebarState();
    dock.setSidebarState({ sidebarOpen: !sidebarOpen });
    applySidebarFromDock();
    scheduleRaf(() => ctx.state.annotatorInstance?.syncCanvasSize());
  }

  function syncPanelToggleChips() {
    const dock = getDock();
    if (!dock || !mpPanelsGrid) return;
    const openCount = dock.getOpenPanels().length;
    mpPanelsGrid.querySelectorAll(".mp-panel-chip[data-panel]").forEach((btn) => {
      const panelId = btn.dataset.panel;
      if (!panelId) return;
      const isOpen = dock.isPanelOpen(panelId);
      const lockedLast = isOpen && openCount <= 1;
      btn.classList.toggle("active", isOpen);
      btn.setAttribute("aria-pressed", isOpen ? "true" : "false");
      btn.disabled = lockedLast;
      const label =
        btn.querySelector(".mp-panel-tile-label")?.textContent?.trim() || btn.textContent.trim();
      if (panelId === "preview" && isOpen) {
        btn.title = "Focus Live Preview";
      } else if (lockedLast) {
        btn.title = "At least one panel must stay open";
      } else {
        btn.title = isOpen ? `Hide ${label}` : `Show ${label}`;
      }
    });
    if (btnMpTerminalChip) {
      const hasTerm = dock.getDynamicPanelIds("term:").length > 0;
      btnMpTerminalChip.classList.toggle("active", hasTerm);
      btnMpTerminalChip.setAttribute("aria-pressed", hasTerm ? "true" : "false");
    }
  }

  function setStageFullscreen(on, targetPanelId = null) {
    const dock = getDock();
    const active = Boolean(on);
    if (active) {
      ctx.actions.closeMobileSheetsAndDrawer?.();
      const target =
        targetPanelId ||
        (dock?.isPanelVisible("preview")
          ? "preview"
          : dock?.isPanelOpen(ctx.state.lastActivePanelId)
            ? ctx.state.lastActivePanelId
            : dock?.isPanelOpen("preview")
              ? "preview"
              : dock?.getOpenPanels()[0] || "preview");
      doc?.body?.classList.add("stage-fullscreen");
      m.mobileApplyingLayout = true;
      try {
        dock?.setMaximized(target, { transient: isMobileModeActive() });
      } finally {
        m.mobileApplyingLayout = false;
      }
      syncFullscreenButton(true);
    } else {
      const wasFullscreen = Boolean(doc?.body?.classList.contains("stage-fullscreen"));
      doc?.body?.classList.remove("stage-fullscreen");
      syncFullscreenButton(false);
      if (isMobileModeActive()) {
        if (wasFullscreen) {
          m.mobileApplyingLayout = true;
          try {
            ctx.actions.applyMobileLayoutMode?.(ctx.state.mobileActiveMode, { persist: false });
          } finally {
            m.mobileApplyingLayout = false;
          }
        }
        dock?.syncPortals();
        scheduleRaf(() => {
          dock?.syncPortals();
          ctx.state.annotatorInstance?.syncCanvasSize();
        });
        return;
      }
      if (dock?.getMaximized()) {
        dock.setMaximized(null);
      }
      applySidebarFromDock();
    }
    dock?.syncPortals();
    scheduleRaf(() => {
      dock?.syncPortals();
      ctx.state.annotatorInstance?.syncCanvasSize();
    });
  }

  function toggleStageFullscreen(targetPanelId = null) {
    setStageFullscreen(!doc?.body?.classList.contains("stage-fullscreen"), targetPanelId);
  }

  function focusEditorPanel() {
    const dock = getDock();
    setStageFullscreen(false);
    if (isMobileModeActive()) {
      ctx.actions.closeMobileSheetsAndDrawer?.();
      const codeId = ctx.actions.resolveMobileCodePanelId?.();
      if (codeId) {
        ctx.actions.showMobilePanel?.(codeId);
      } else {
        void ctx.actions.ensureMobileCodeFileOpen?.({ focus: true })?.then((openedId) => {
          if (openedId && isMobileModeActive()) ctx.actions.showMobilePanel?.(openedId);
        });
      }
      return;
    }
    const maxId = dock?.getMaximized();
    if (maxId && !maxId.startsWith("file:")) {
      dock.setMaximized(null);
    }
  }

  function focusStaticPanel(panelId, afterFocus = null) {
    const dock = getDock();
    setStageFullscreen(false);
    if (isMobileModeActive()) {
      ctx.actions.closeMobileSheetsAndDrawer?.();
      ctx.actions.showMobilePanel?.(panelId);
      if (afterFocus) afterFocus();
      return;
    }
    if (dock?.getMaximized() && dock.getMaximized() !== panelId) {
      dock.setMaximized(null);
    }
    dock?.openPanel(panelId);
    dock?.activatePanel(panelId);
    if (afterFocus) afterFocus();
  }

  function focusAgentPanel() {
    focusStaticPanel("agent", () => scheduleRaf(() => agentPromptEl?.focus()));
  }

  function focusLogsPanel() {
    focusStaticPanel("logs");
  }

  function focusDatabasePanel() {
    focusStaticPanel("database");
  }

  function focusEnvPanel() {
    focusStaticPanel("env");
  }

  function bindSidebarDragAndToolbarListeners({ restoreAllPendingDockPanels }) {
    let activeSidebarDragCleanup = null;
    dragSidebar?.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0 || !explorerPane) return;
      ev.preventDefault();
      activeSidebarDragCleanup?.();

      const pointerId = ev.pointerId;
      const startX = ev.clientX;
      const startW = explorerPane.getBoundingClientRect().width;
      let lastW = startW;
      let finished = false;
      let dragPortalRaf = 0;

      try {
        dragSidebar.setPointerCapture?.(pointerId);
      } catch {}

      doc?.body?.classList.add("resizing", "resizing-col");
      dragSidebar.classList.add("dragging");

      const scheduleDragPortalSync = () => {
        if (dragPortalRaf) return;
        dragPortalRaf = scheduleRaf(() => {
          dragPortalRaf = 0;
          if (!finished) getDock()?.syncPortals();
        });
      };

      const onMove = (mEv) => {
        if (finished || mEv.pointerId !== pointerId) return;
        const vw = Math.max(320, win?.innerWidth || 1280);
        const minPx = Math.max(120, Math.round(vw * MIN_SIDEBAR_RATIO));
        const maxPx = Math.min(480, Math.max(minPx, Math.round(vw * MAX_SIDEBAR_RATIO)));
        lastW = Math.max(minPx, Math.min(maxPx, startW + (mEv.clientX - startX)));
        explorerPane.style.width = `${lastW}px`;
        scheduleDragPortalSync();
      };
      const finish = () => {
        if (finished) return;
        finished = true;
        if (dragPortalRaf) {
          cancelRaf(dragPortalRaf);
          dragPortalRaf = 0;
        }
        activeSidebarDragCleanup = null;
        try {
          if (dragSidebar.hasPointerCapture?.(pointerId)) {
            dragSidebar.releasePointerCapture(pointerId);
          }
        } catch {}
        doc?.body?.classList.remove("resizing", "resizing-col");
        dragSidebar.classList.remove("dragging");
        win?.removeEventListener("pointermove", onMove);
        win?.removeEventListener("pointerup", onPointerEnd);
        win?.removeEventListener("pointercancel", onPointerEnd);
        win?.removeEventListener("blur", finish);
        dragSidebar.removeEventListener("lostpointercapture", finish);
        const vw = Math.max(320, win?.innerWidth || 1280);
        const dock = getDock();
        dock?.setSidebarState({ sidebarRatio: lastW / vw });
        dock?.syncPortals();
        ctx.state.annotatorInstance?.syncCanvasSize();
      };
      const onPointerEnd = (endEv) => {
        if (finished || endEv.pointerId !== pointerId) return;
        finish();
      };

      activeSidebarDragCleanup = finish;
      win?.addEventListener("pointermove", onMove);
      win?.addEventListener("pointerup", onPointerEnd);
      win?.addEventListener("pointercancel", onPointerEnd);
      win?.addEventListener("blur", finish);
      dragSidebar.addEventListener("lostpointercapture", finish);
    });

    btnToggleSidebar?.addEventListener("click", () => {
      toggleExplorerSidebar();
    });

    win?.addEventListener(
      "resize",
      () => {
        ctx.actions.syncResponsiveLayoutMode?.();
        applySidebarFromDock();
        ctx.actions.handleMobileViewportResize?.();
      },
      { passive: true }
    );

    mpPanelsGrid?.querySelectorAll(".mp-panel-chip[data-panel]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const panelId = btn.dataset.panel;
        const dock = getDock();
        if (!panelId || !dock) return;
        if (isMobileModeActive()) {
          ctx.actions.setMachinePopoverOpen?.(false);
          ctx.actions.showMobilePanel?.(panelId);
          return;
        }
        if (panelId === "preview" && dock.isPanelOpen("preview")) {
          dock.activatePanel("preview");
        } else {
          dock.togglePanel(panelId);
        }
        syncPanelToggleChips();
      });
    });

    btnMpTerminalChip?.addEventListener("click", () => {
      ctx.actions.setMachinePopoverOpen?.(false);
      void ctx.actions
        .openOrFocusTerminal?.()
        ?.catch((err) => ctx.actions.logVm?.(`[terminal] Failed to open terminal (${err.message})`));
    });

    btnResetLayout?.addEventListener("click", () => {
      const dock = getDock();
      if (!dock) return;
      setStageFullscreen(false);
      const inMobileMode = isMobileModeActive();
      const preservedSinglePanelId = m.mobileSinglePanelId;
      if (inMobileMode) {
        ctx.actions.saveMobileSplitRatio?.(DEFAULT_MOBILE_SPLIT_RATIO);
        ctx.actions.clearSavedMobileSplitPair?.();
        m.mobileSplitCollapsedSlot = null;
        m.mobileSplitFocusedSlot = "primary";
        m.mobileApplyingLayout = true;
        try {
          dock.resetLayout();
        } finally {
          m.mobileApplyingLayout = false;
        }
      } else {
        dock.resetLayout();
      }
      applySidebarFromDock();
      syncPanelToggleChips();
      ctx.actions.setMachinePopoverOpen?.(false);
      if (inMobileMode) {
        m.mobileSinglePanelId = preservedSinglePanelId || "preview";
        ctx.actions.applyMobileLayoutMode?.(ctx.state.mobileActiveMode, { persist: false });
      }
      if (ctx.state.vm) {
        ctx.modules
          .getWorkbench()
          .then(async (wb) => {
            await restoreAllPendingDockPanels(wb);
            if (dock.getDynamicPanelIds("file:").length === 0) {
              const available = wb.getAllFiles();
              const target = available.includes(DEFAULT_ENTRY_FILE)
                ? DEFAULT_ENTRY_FILE
                : available[0];
              if (target) await wb.openFile(target, { focus: false });
            }
          })
          .catch(() => {});
      }
    });
  }

  return {
    syncFullscreenButton,
    computeSidebarWidthPx,
    applySidebarFromDock,
    toggleExplorerSidebar,
    syncPanelToggleChips,
    setStageFullscreen,
    toggleStageFullscreen,
    focusEditorPanel,
    focusAgentPanel,
    focusLogsPanel,
    focusDatabasePanel,
    focusEnvPanel,
    bindSidebarDragAndToolbarListeners,
  };
}
