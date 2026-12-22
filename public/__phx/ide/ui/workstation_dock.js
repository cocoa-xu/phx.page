// Workstation dock layout initialization, zero-reload iframe portal wiring,
// pending dynamic panel restoration, and sidebar or Env controller composition.

import { createDockLayout, DEFAULT_DOCK_STORAGE_KEY } from "../../../dock_layout.js";
import { DEFAULT_ENTRY_PANEL_ID, ensureMobileState } from "./mobile_split_storage.js";
import {
  buildDatabaseTabIcon,
  buildEnvTabIcon,
  resolveClusterNodeSlot,
  createEnvPanelController,
} from "./workstation_env_state.js";
import { createWorkstationSidebarControls } from "./workstation_sidebar_controls.js";

export { buildDatabaseTabIcon, buildEnvTabIcon, resolveClusterNodeSlot };

export function createWorkstationDefaultLayout() {
  return {
    type: "split",
    id: "root",
    dir: "row",
    ratio: 0.48,
    first: {
      type: "split",
      id: "left-col",
      dir: "col",
      ratio: 0.62,
      first: {
        type: "leaf",
        id: "leaf-files",
        tabs: [DEFAULT_ENTRY_PANEL_ID],
        activeTab: DEFAULT_ENTRY_PANEL_ID,
      },
      second: {
        type: "leaf",
        id: "leaf-agent",
        tabs: ["agent"],
        activeTab: "agent",
      },
    },
    second: {
      type: "leaf",
      id: "leaf-stage",
      tabs: ["preview", "debugger", "database", "env", "logs"],
      activeTab: "preview",
    },
  };
}

export function createWorkstationDockController(ctx) {
  const doc = ctx.doc;
  const win = ctx.win;
  const m = ensureMobileState(ctx);
  const envCtrl = createEnvPanelController(ctx);
  const sidebarCtrl = createWorkstationSidebarControls(ctx);

  const dockRootEl = ctx.$("dock-root");
  const dockPortalHostEl = ctx.$("dock-portal-host");
  const panelPreviewEl = ctx.$("panel-preview");
  const panelDebuggerEl = ctx.$("panel-debugger");
  const panelDatabaseEl = ctx.$("panel-database");
  const panelEnvEl = ctx.$("panel-env");
  const agentZone = ctx.$("agent-zone");
  const agentHeaderToolsEl = ctx.$("agent-header-tools");
  const panelLogsEl = ctx.$("panel-logs");
  const logsHeaderToolsEl = ctx.$("logs-header-tools");
  const previewHeaderToolsEl = ctx.$("preview-header-tools");

  const scheduleRaf = (fn) => {
    if (typeof win?.requestAnimationFrame === "function") return win.requestAnimationFrame(fn);
    if (typeof requestAnimationFrame === "function") return requestAnimationFrame(fn);
    return 0;
  };
  const isMobileModeActive = () =>
    typeof ctx.actions.isMobileModeActive === "function"
      ? Boolean(ctx.actions.isMobileModeActive())
      : ctx.state.mobileActiveMode !== "desktop";
  const isMobileSplitMode = () =>
    typeof ctx.actions.isMobileSplitMode === "function"
      ? Boolean(ctx.actions.isMobileSplitMode())
      : ctx.state.mobileActiveMode === "split-v" || ctx.state.mobileActiveMode === "split-h";

  let dock = null;

  async function restoreAllPendingDockPanels(wb, { skipWaitWorkspaceInit = false } = {}) {
    if (!dock) return { restored: [], pruned: [] };
    const pending = dock.getPendingDynamicPanelIds();
    if (pending.length === 0) return { restored: [], pruned: [] };
    return dock.restorePendingDynamicPanels(async (panelId) => {
      if (panelId.startsWith("file:")) {
        return wb.restoreFilePanel(panelId);
      }
      if (panelId.startsWith("term:")) {
        const opened = await ctx.actions.openNewTerminalPanel?.({
          preferredId: panelId,
          open: false,
          focus: false,
          skipWaitWorkspaceInit,
        });
        return Boolean(opened);
      }
      return null;
    });
  }

  function routeMobileDynamicPanelActivation(panelId) {
    if (isMobileSplitMode()) {
      const cur = dock?.getMobileSplit?.();
      if (cur && cur.primaryPanelId === panelId) {
        if (cur.collapsedSlot === "primary") {
          ctx.actions.restoreMobileSplitPane?.("primary");
        } else {
          ctx.actions.focusMobileSplitSlotForPanel?.(panelId);
        }
      } else if (cur && cur.secondaryPanelId === panelId) {
        if (cur.collapsedSlot === "secondary") {
          ctx.actions.restoreMobileSplitPane?.("secondary");
        } else {
          ctx.actions.focusMobileSplitSlotForPanel?.(panelId);
        }
      } else {
        ctx.actions.showMobilePanel?.(panelId, { allowSwap: false });
      }
    } else {
      ctx.actions.showMobilePanel?.(panelId);
    }
  }

  // Keep #panel-preview and #panel-debugger permanently inside #dock-portal-host via portalEl
  dock = createDockLayout({
    container: dockRootEl,
    portalHost: dockPortalHostEl,
    storageKey: DEFAULT_DOCK_STORAGE_KEY,
    defaultLayoutFactory: createWorkstationDefaultLayout,
    onNewTerminal: ({ targetLeafId, slot } = {}) => {
      void ctx.actions
        .openNewTerminalPanel?.({
          targetLeafId,
          focus: true,
          mobileSplitSlot: slot || null,
          allowSwap: false,
        })
        ?.catch((err) => ctx.actions.logVm?.(`[terminal] Failed to open terminal (${err.message})`));
    },
    onMobileFilesToggle: ({ slot } = {}) => {
      if (slot === "primary" || slot === "secondary") {
        m.mobileSplitFocusedSlot = slot;
      }
      ctx.actions.setMobileExplorerOpen?.(!ctx.state.mobileExplorerOpen);
    },
    onMobileSplitRatioChange: (ratio) => {
      ctx.actions.saveMobileSplitRatio?.(ratio);
    },
    onMobileSplitPickerOpen: ({ slot } = {}) => {
      ctx.actions.setMobilePanePickerOpen?.(true, slot);
    },
    onMobileSplitSwap: () => {
      ctx.actions.swapMobileSplitPanes?.();
    },
    onMobileSplitCollapse: (slot) => {
      ctx.actions.collapseMobileSplitPane?.(slot);
    },
    onMobileSplitRestore: (slot) => {
      ctx.actions.restoreMobileSplitPane?.(slot);
    },
    onMobileSplitClose: (slot) => {
      ctx.actions.closeMobileSplitPane?.(slot);
    },
    onMobileSplitFocus: (slot, info) => {
      if (slot === "primary" || slot === "secondary") {
        m.mobileSplitFocusedSlot = slot;
        const focusedPanelId =
          info?.panelId ||
          (slot === "secondary" ? m.mobileSplitSecondaryPanelId : m.mobileSplitPrimaryPanelId);
        ctx.actions.blurUnfocusedMobileSplitIframes?.(focusedPanelId);
        ctx.actions.syncMobileTabBar?.();
        ctx.actions.syncMobileToolsSheet?.();
      }
    },
    onMobileSplitChange: (spec) => {
      if (m.mobileApplyingLayout) return;
      if (spec) {
        ctx.actions.syncMobileSplitStateFromSpec?.(spec);
        return;
      }
      if (isMobileSplitMode() && !doc?.body?.classList.contains("stage-fullscreen")) {
        ctx.actions.recoverMobileSplitAfterRemoval?.();
      }
    },
    panels: {
      agent: {
        title: "AI Agent",
        el: agentZone,
        headerToolsEl: agentHeaderToolsEl,
        closable: true,
        defaultPlacement: { anchorPanelId: "preview", position: "left", ratio: 0.48 },
      },
      preview: {
        title: "Live Preview",
        portalEl: panelPreviewEl,
        headerToolsEl: previewHeaderToolsEl,
        closable: false,
        onVisibilityChange: (visible) => {
          if (visible) {
            scheduleRaf(() => ctx.state.annotatorInstance?.syncCanvasSize());
          }
        },
      },
      debugger: {
        title: "LiveDebugger",
        portalEl: panelDebuggerEl,
        closable: true,
        defaultPlacement: { anchorPanelId: "preview", position: "center" },
        onActivate: () => ctx.actions.ensureDebuggerLoaded?.(),
        onVisibilityChange: (visible) => {
          if (visible) ctx.actions.ensureDebuggerLoaded?.();
        },
      },
      database: {
        title: "Database",
        el: panelDatabaseEl,
        icon: buildDatabaseTabIcon,
        closable: true,
        defaultPlacement: { anchorPanelId: "preview", position: "center" },
        onActivate: () => {
          void ctx.actions.ensureDatabaseViewerMounted?.(false)?.catch(() => {});
        },
        onVisibilityChange: (visible) => {
          ctx.actions.handleDatabasePanelVisibility?.(visible);
        },
      },
      env: {
        title: "Env",
        el: panelEnvEl,
        icon: buildEnvTabIcon,
        closable: true,
        defaultPlacement: { anchorPanelId: "preview", position: "center" },
        onActivate: () => {
          void envCtrl.ensureEnvPanelMounted().catch(() => {});
        },
        onVisibilityChange: (visible) => {
          envCtrl.handleEnvPanelVisibility(visible);
        },
      },
      logs: {
        title: "Logs",
        el: panelLogsEl,
        headerToolsEl: logsHeaderToolsEl,
        closable: true,
        defaultPlacement: { anchorPanelId: "preview", position: "center" },
      },
    },
    onLayoutChange: ({ reason }) => {
      sidebarCtrl.syncPanelToggleChips();
      if (reason === "reset" || reason === "sidebar") {
        sidebarCtrl.applySidebarFromDock();
      }
      scheduleRaf(() => {
        dock?.syncPortals();
        ctx.state.annotatorInstance?.syncCanvasSize();
      });
    },
    onActivePanelChange: ({ panelId }) => {
      if (!panelId) return;
      ctx.state.lastActivePanelId = panelId;
      if (panelId.startsWith("file:")) {
        m.lastFilePanelId = panelId;
      } else if (panelId.startsWith("term:")) {
        m.lastTermPanelId = panelId;
      }
      if (isMobileModeActive() && !m.mobileApplyingLayout) {
        if (panelId.startsWith("file:")) {
          ctx.actions.setMobileExplorerOpen?.(false);
          routeMobileDynamicPanelActivation(panelId);
        } else if (panelId.startsWith("term:")) {
          routeMobileDynamicPanelActivation(panelId);
        }
      }
    },
    onMaximizeChange: (panelId) => {
      if (!panelId && doc?.body?.classList.contains("stage-fullscreen")) {
        doc.body.classList.remove("stage-fullscreen");
        sidebarCtrl.syncFullscreenButton(false);
        if (isMobileModeActive()) {
          ctx.actions.applyMobileLayoutMode?.(ctx.state.mobileActiveMode, { persist: false });
        } else {
          sidebarCtrl.applySidebarFromDock();
        }
      } else if (
        isMobileModeActive() &&
        ctx.state.mobileActiveMode === "single" &&
        !m.mobileApplyingLayout
      ) {
        if (panelId) {
          m.mobileSinglePanelId = panelId;
          if (panelId !== "preview") m.mobileSecondaryPanelId = panelId;
          ctx.actions.syncMobileTabBar?.();
          ctx.actions.syncMobileToolsSheet?.();
        } else {
          const fallback = ctx.actions.resolveMobileCodePanelId?.() || "preview";
          m.mobileSinglePanelId = fallback;
          ctx.actions.showMobilePanel?.(fallback);
        }
      }
      scheduleRaf(() => {
        dock?.syncPortals();
        ctx.state.annotatorInstance?.syncCanvasSize();
      });
    },
  });

  ctx.state.dock = dock;
  ctx.$("dock-initial-panels")?.remove();
  sidebarCtrl.applySidebarFromDock();
  sidebarCtrl.syncPanelToggleChips();
  ctx.actions.syncResponsiveLayoutMode?.();
  doc?.body?.classList.add("dock-ready");

  if (dock?.isPanelVisible("env")) {
    void envCtrl.ensureEnvPanelMounted().catch(() => {});
  }

  if (typeof ResizeObserver !== "undefined" && panelPreviewEl) {
    const previewResizeObserver = new ResizeObserver(() => {
      ctx.state.annotatorInstance?.syncCanvasSize();
    });
    previewResizeObserver.observe(panelPreviewEl);
  }

  sidebarCtrl.bindSidebarDragAndToolbarListeners({ restoreAllPendingDockPanels });

  const api = {
    dock,
    createWorkstationDefaultLayout,
    buildDatabaseTabIcon,
    buildEnvTabIcon,
    syncFullscreenButton: sidebarCtrl.syncFullscreenButton,
    computeSidebarWidthPx: sidebarCtrl.computeSidebarWidthPx,
    applySidebarFromDock: sidebarCtrl.applySidebarFromDock,
    toggleExplorerSidebar: sidebarCtrl.toggleExplorerSidebar,
    syncPanelToggleChips: sidebarCtrl.syncPanelToggleChips,
    setStageFullscreen: sidebarCtrl.setStageFullscreen,
    toggleStageFullscreen: sidebarCtrl.toggleStageFullscreen,
    focusEditorPanel: sidebarCtrl.focusEditorPanel,
    focusAgentPanel: sidebarCtrl.focusAgentPanel,
    focusLogsPanel: sidebarCtrl.focusLogsPanel,
    focusDatabasePanel: sidebarCtrl.focusDatabasePanel,
    focusEnvPanel: sidebarCtrl.focusEnvPanel,
    resolveClusterNodeSlot,
    buildEnvPanelState: envCtrl.buildEnvPanelState,
    ensureEnvPanelMounted: envCtrl.ensureEnvPanelMounted,
    handleEnvPanelVisibility: envCtrl.handleEnvPanelVisibility,
    restoreAllPendingDockPanels,
  };

  ctx.register(api);
  return api;
}
