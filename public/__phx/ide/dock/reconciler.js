// DOM tree reconciliation orchestration, pending panel pruning, and createDockLayout public API.

import { ensureDockStyles } from "./icons.js";
import {
  SCHEMA_VERSION,
  DEFAULT_DYNAMIC_PREFIXES,
  isPlainObject,
  isValidIdString,
  normalizeDynamicPrefixes,
  createDefaultLayout,
  cloneTree,
  collectPanelIds,
  findLeafByPanel,
} from "./tree_model.js";
import { removePanelAllowEmpty } from "./tree_ops.js";
import {
  getDefaultStorage,
  saveLayout,
  resolveInitialDockState,
} from "./persistence.js";
import { createPortalSyncController } from "./portal_sync.js";
import { createDragDropController } from "./drag_drop.js";
import { createTabBarController } from "./tab_bar.js";
import { createMobileSplitController } from "./mobile_split.js";
import { createDynamicPanelController } from "./dynamic_panels.js";
import { createLayoutActions } from "./layout_actions.js";
import { createDockLeafTracker, createTreeDomHelper } from "./tree_dom.js";

export function createDockLayout({
  container,
  portalHost = null,
  overlayHost = null,
  panels = {},
  storageKey = null,
  storage = undefined,
  defaultLayoutFactory = createDefaultLayout,
  initialLayout = null,
  sidebarOpen: initialSidebarOpen = undefined,
  sidebarRatio: initialSidebarRatio = undefined,
  injectStyles = true,
  dynamicPrefixes = DEFAULT_DYNAMIC_PREFIXES,
  onNewTerminal = null,
  onRestoreDynamicPanel = null,
  onLayoutChange = null,
  onActivePanelChange = null,
  onMaximizeChange = null,
  onMobileSplitChange = null,
  onMobileSplitRatioChange = null,
  onMobileFilesToggle = null,
  onMobileSplitPickerOpen = null,
  onMobileSplitSwap = null,
  onMobileSplitCollapse = null,
  onMobileSplitRestore = null,
  onMobileSplitClose = null,
  onMobileSplitFocus = null,
  getMobileSplitPanelLabel = null,
} = {}) {
  if (!container) throw new Error("createDockLayout requires a container element");

  const resolvedStorage = storage === undefined ? getDefaultStorage() : storage;
  const doc = container.ownerDocument || (typeof document !== "undefined" ? document : null);
  const win = doc?.defaultView || (typeof window !== "undefined" ? window : null);
  if (!doc) throw new Error("createDockLayout requires a Document");

  if (injectStyles) ensureDockStyles(doc);

  const resolvedDynamicPrefixes = normalizeDynamicPrefixes(dynamicPrefixes);
  const panelRegistry = new Map();
  for (const [id, desc] of Object.entries(panels)) {
    if (isValidIdString(id) && isPlainObject(desc)) {
      panelRegistry.set(id, { ...desc });
    }
  }

  const init = resolveInitialDockState({
    initialLayout,
    storageKey,
    resolvedStorage,
    defaultLayoutFactory,
    validPanelIds: new Set(panelRegistry.keys()),
    resolvedDynamicPrefixes,
    initialSidebarOpen,
    initialSidebarRatio,
  });

  const state = {
    tree: init.tree,
    sidebarOpen: init.sidebarOpen,
    sidebarRatio: init.sidebarRatio,
    maximizedPanelId: null,
    maximizedTransient: false,
    mobileSplit: null,
    destroyed: false,
    lastActiveLeafId: null,
    maximizedLeafDom: null,
  };

  const lastActiveLeafByKind = new Map();
  const pendingDynamicIds = new Set();
  const closingPanels = new Set();
  const panelFocusCleanups = new Map();
  const leafDomMap = new Map();
  const portalSlotEls = new Map();
  const portalLastRects = new Map();
  const visiblePanels = new Set();

  // Root DOM scaffold
  container.classList.add("dock-root");

  const treeHostEl = doc.createElement("div");
  treeHostEl.className = "dock-tree";

  const maximizeLayerEl = doc.createElement("div");
  maximizeLayerEl.className = "dock-maximize-layer dock-hidden";

  const mobileSplitLayerEl = doc.createElement("div");
  mobileSplitLayerEl.className = "dock-mobile-split-layer dock-hidden";

  const parkEl = doc.createElement("div");
  parkEl.className = "dock-park";
  parkEl.setAttribute("aria-hidden", "true");

  container.appendChild(treeHostEl);
  container.appendChild(maximizeLayerEl);
  container.appendChild(mobileSplitLayerEl);
  container.appendChild(parkEl);

  const leafTracker = createDockLeafTracker({ state, panelRegistry, lastActiveLeafByKind });

  function save() {
    if (!storageKey) return false;
    if (doc.body?.classList?.contains("mobile-mode")) return false;
    return saveLayout(
      storageKey,
      { tree: state.tree, sidebarOpen: state.sidebarOpen, sidebarRatio: state.sidebarRatio },
      resolvedStorage
    );
  }

  function getOpenPanels() {
    return collectPanelIds(state.tree);
  }

  function getClosedPanels() {
    const openSet = new Set(collectPanelIds(state.tree));
    const closed = [];
    for (const id of panelRegistry.keys()) {
      if (!openSet.has(id)) closed.push(id);
    }
    return closed;
  }

  function emitLayoutChange(reason) {
    if (typeof onLayoutChange !== "function") return;
    onLayoutChange({
      reason,
      tree: cloneTree(state.tree),
      openPanels: getOpenPanels(),
      closedPanels: getClosedPanels(),
      maximizedPanelId: state.maximizedPanelId,
      sidebarOpen: state.sidebarOpen,
      sidebarRatio: state.sidebarRatio,
    });
  }

  function canClosePanel(panelId) {
    const desc = panelRegistry.get(panelId);
    if (!desc || desc.closable === false) return false;
    return collectPanelIds(state.tree).length > 1;
  }

  let mobileSplitCtrl;
  let dynamicPanels;
  let layoutActions;

  const portalSync = createPortalSyncController({
    doc,
    win,
    container,
    portalHost,
    state,
    panelRegistry,
    portalSlotEls,
    portalLastRects,
    visiblePanels,
    onMobilePortalFocus: (target) => mobileSplitCtrl.handlePortalTargetFocus(target),
  });

  const dragDrop = createDragDropController({
    doc,
    win,
    container,
    overlayHost,
    state,
    panelRegistry,
    leafDomMap,
    callbacks: {
      schedulePortalSync: () => portalSync.schedulePortalSync(),
      syncPortals: () => portalSync.syncPortals(),
      save,
      emitLayoutChange,
      movePanel: (panelId, targetLeafId, zone, opts) =>
        layoutActions.movePanel(panelId, targetLeafId, zone, opts),
    },
  });

  const tabBar = createTabBarController({
    doc,
    win,
    parkEl,
    state,
    panelRegistry,
    leafDomMap,
    portalSlotEls,
    callbacks: {
      inferPanelKind: leafTracker.inferPanelKind,
      recordActiveLeaf: leafTracker.recordActiveLeaf,
      canClosePanel,
      startTabDrag: (ev, panelId, sourceLeafId, tabEl) =>
        dragDrop.startTabDrag(ev, panelId, sourceLeafId, tabEl),
      activatePanel: (panelId) => layoutActions.activatePanel(panelId),
      closePanel: (panelId) => layoutActions.closePanel(panelId),
      setMaximized: (panelId, opts) => layoutActions.setMaximized(panelId, opts),
      toggleMaximized: (panelId) => layoutActions.toggleMaximized(panelId),
      setMobileSplit: (spec) => mobileSplitCtrl.setMobileSplit(spec),
      focusMobileSplitSlot: (slot) => mobileSplitCtrl.focusSlot(slot),
      onMobileFilesToggle,
      onNewTerminal,
    },
  });

  const treeDom = createTreeDomHelper({
    doc,
    parkEl,
    state,
    panelRegistry,
    callbacks: {
      startSplitterDrag: (...args) => dragDrop.startSplitterDrag(...args),
      handleSplitterKeydown: (...args) => dragDrop.handleSplitterKeydown(...args),
      createLeafElement: (leafId, isMax) => tabBar.createLeafElement(leafId, isMax),
      updateLeafDom: (dom, leafNode, activeContentEls, activeToolsEls, viewOpts) =>
        tabBar.updateLeafDom(dom, leafNode, activeContentEls, activeToolsEls, viewOpts),
      syncPortals: () => portalSync.syncPortals(),
      save,
      emitLayoutChange,
    },
  });

  mobileSplitCtrl = createMobileSplitController({
    doc,
    win,
    mobileSplitLayerEl,
    state,
    panelRegistry,
    callbacks: {
      inferPanelKind: leafTracker.inferPanelKind,
      getMobileSplitPanelLabel,
      onMobileFilesToggle,
      onNewTerminal,
      onMobileSplitPickerOpen,
      onMobileSplitSwap,
      onMobileSplitCollapse,
      onMobileSplitRestore,
      onMobileSplitClose,
      onMobileSplitFocus,
      onMobileSplitChange,
      onMobileSplitRatioChange,
      onMaximizeChange,
      createLeafElement: (leafId, isMax) => tabBar.createLeafElement(leafId, isMax),
      updateLeafDom: (dom, leafNode, activeContentEls, activeToolsEls, viewOpts) =>
        tabBar.updateLeafDom(dom, leafNode, activeContentEls, activeToolsEls, viewOpts),
      rescueRegisteredNodesIn: treeDom.rescueRegisteredNodesIn,
      setMaximized: (panelId, opts) => layoutActions.setMaximized(panelId, opts),
      schedulePortalSync: () => portalSync.schedulePortalSync(),
      syncPortals: () => portalSync.syncPortals(),
      render: () => render(),
      emitLayoutChange,
    },
  });

  function prunePendingPanel(panelId) {
    const desc = panelRegistry.get(panelId);
    if (!desc?.pending) return;
    pendingDynamicIds.delete(panelId);
    dynamicPanels.detachPanelFocusTracking(panelId);
    if (desc.portalEl && desc.portalEl.parentNode) desc.portalEl.remove();
    panelRegistry.delete(panelId);
    portalSlotEls.delete(panelId);
    portalLastRects.delete(panelId);
    visiblePanels.delete(panelId);
    if (state.tree && findLeafByPanel(state.tree, panelId)) {
      state.tree = removePanelAllowEmpty(state.tree, panelId);
    }
    if (state.maximizedPanelId === panelId) {
      state.maximizedPanelId = null;
      state.maximizedTransient = false;
      onMaximizeChange?.(null);
    }
    mobileSplitCtrl.reconcileAfterRemoval(panelId);
  }

  dynamicPanels = createDynamicPanelController({
    doc,
    treeHostEl,
    maximizeLayerEl,
    mobileSplitLayerEl,
    parkEl,
    state,
    panelRegistry,
    pendingDynamicIds,
    closingPanels,
    panelFocusCleanups,
    leafDomMap,
    portalSlotEls,
    portalLastRects,
    visiblePanels,
    resolvedDynamicPrefixes,
    defaultLayoutFactory,
    callbacks: {
      inferPanelKind: leafTracker.inferPanelKind,
      leafHasKind: leafTracker.leafHasKind,
      recordActiveLeaf: leafTracker.recordActiveLeaf,
      getActiveLeafId: leafTracker.getActiveLeafId,
      getPortalHost: () => portalSync.getPortalHost(),
      hidePortalElement: (panelId, portalEl) => portalSync.hidePortalElement(panelId, portalEl),
      focusMobileSplitSlot: (slot) => mobileSplitCtrl.focusSlot(slot),
      handleMobileSplitPanelRenamed: (oldId, newId) => mobileSplitCtrl.handlePanelRenamed(oldId, newId),
      reconcileMobileSplitAfterRemoval: (panelId) => mobileSplitCtrl.reconcileAfterRemoval(panelId),
      prunePendingPanel,
      render: () => render(),
      save,
      emitLayoutChange,
      onActivePanelChange,
      onMaximizeChange,
    },
  });

  layoutActions = createLayoutActions({
    doc,
    state,
    panelRegistry,
    storageKey,
    storage: resolvedStorage,
    defaultLayoutFactory,
    resolvedDynamicPrefixes,
    callbacks: {
      recordActiveLeaf: leafTracker.recordActiveLeaf,
      canClosePanel,
      closeDynamicPanel: (panelId, opts) => dynamicPanels.closeDynamicPanel(panelId, opts),
      reconcileDynamicPanelsForTree: (nextTree) => dynamicPanels.reconcileDynamicPanelsForTree(nextTree),
      reconcileMobileSplitAfterRemoval: (panelId) => mobileSplitCtrl.reconcileAfterRemoval(panelId),
      clearMobileSplitSilent: () => mobileSplitCtrl.clearSilent(),
      schedulePortalSync: () => portalSync.schedulePortalSync(),
      render: () => render(),
      save,
      emitLayoutChange,
      onActivePanelChange,
      onMaximizeChange,
      onMobileSplitChange,
    },
  });

  function render() {
    if (state.destroyed) return;

    leafDomMap.clear();
    portalSlotEls.clear();
    const activeContentEls = new Set();
    const activeToolsEls = new Set();

    mobileSplitCtrl.validateBeforeRender();

    const hasValidTransientMax = Boolean(
      state.maximizedPanelId && state.maximizedTransient && panelRegistry.has(state.maximizedPanelId)
    );
    if (!state.tree && !state.mobileSplit && !hasValidTransientMax) {
      treeDom.rescueRegisteredNodesIn(treeHostEl);
      if (state.maximizedLeafDom) treeDom.rescueRegisteredNodesIn(state.maximizedLeafDom.el);
      if (mobileSplitCtrl.hasDom()) treeDom.rescueRegisteredNodesIn(mobileSplitLayerEl);
      treeHostEl.replaceChildren();
      maximizeLayerEl.classList.add("dock-hidden");
      mobileSplitLayerEl.classList.add("dock-hidden");
      treeHostEl.classList.remove("dock-hidden");
      if (state.maximizedPanelId) {
        state.maximizedPanelId = null;
        state.maximizedTransient = false;
        onMaximizeChange?.(null);
      }
      treeDom.parkInactiveElements(activeContentEls, activeToolsEls);
      portalSync.refreshObservedPortalSlots();
      portalSync.syncPortals();
      portalSync.notifyVisibilityTransitions();
      return;
    }

    if (state.maximizedPanelId) {
      const inTree = Boolean(state.tree && findLeafByPanel(state.tree, state.maximizedPanelId));
      const validTransient = Boolean(state.maximizedTransient && panelRegistry.has(state.maximizedPanelId));
      if (!inTree && !validTransient) {
        state.maximizedPanelId = null;
        state.maximizedTransient = false;
        onMaximizeChange?.(null);
      }
    }

    if (state.mobileSplit) {
      treeHostEl.classList.add("dock-hidden");
      maximizeLayerEl.classList.add("dock-hidden");
      if (state.maximizedLeafDom) treeDom.rescueRegisteredNodesIn(state.maximizedLeafDom.el);
      mobileSplitCtrl.renderSplitLayer(activeContentEls, activeToolsEls);
    } else if (state.maximizedPanelId) {
      mobileSplitLayerEl.classList.add("dock-hidden");
      if (mobileSplitCtrl.hasDom()) treeDom.rescueRegisteredNodesIn(mobileSplitLayerEl);
      const useTransientLeaf =
        state.maximizedTransient || Boolean(doc.body?.classList?.contains("mobile-mode"));
      const maxLeaf = useTransientLeaf
        ? mobileSplitCtrl.buildTransientLeaf(state.maximizedPanelId, "dock-max-transient")
        : findLeafByPanel(state.tree, state.maximizedPanelId);
      treeHostEl.classList.add("dock-hidden");
      maximizeLayerEl.classList.remove("dock-hidden");

      if (!state.maximizedLeafDom) {
        state.maximizedLeafDom = tabBar.createLeafElement(maxLeaf.id, true);
        maximizeLayerEl.appendChild(state.maximizedLeafDom.el);
      }
      tabBar.updateLeafDom(state.maximizedLeafDom, maxLeaf, activeContentEls, activeToolsEls, true);
    } else {
      maximizeLayerEl.classList.add("dock-hidden");
      mobileSplitLayerEl.classList.add("dock-hidden");
      if (state.maximizedLeafDom) treeDom.rescueRegisteredNodesIn(state.maximizedLeafDom.el);
      if (mobileSplitCtrl.hasDom()) treeDom.rescueRegisteredNodesIn(mobileSplitLayerEl);
      treeHostEl.classList.remove("dock-hidden");
      treeDom.reconcileNode(treeHostEl, state.tree, activeContentEls, activeToolsEls);
    }

    treeDom.parkInactiveElements(activeContentEls, activeToolsEls);
    portalSync.refreshObservedPortalSlots();
    portalSync.syncPortals();
    portalSync.notifyVisibilityTransitions();
  }

  function destroy() {
    if (state.destroyed) return;
    state.destroyed = true;

    dragDrop.destroy();
    mobileSplitCtrl.destroy();
    tabBar.destroy();

    for (const cleanup of panelFocusCleanups.values()) cleanup();
    panelFocusCleanups.clear();

    portalSync.destroy();

    treeDom.rescueRegisteredNodesIn(treeHostEl);
    treeDom.rescueRegisteredNodesIn(maximizeLayerEl);
    treeDom.rescueRegisteredNodesIn(mobileSplitLayerEl);

    // Clean up dynamically owned portal elements while keeping static portals in #dock-portal-host
    for (const desc of panelRegistry.values()) {
      if ((desc.dynamic || desc.pending) && desc.portalEl && desc.portalEl.parentNode) {
        desc.portalEl.remove();
      }
    }

    treeHostEl.remove();
    maximizeLayerEl.remove();
    mobileSplitLayerEl.remove();
    parkEl.remove();
    container.classList.remove("dock-root");

    leafDomMap.clear();
    portalSlotEls.clear();
    portalLastRects.clear();
    visiblePanels.clear();
    pendingDynamicIds.clear();
    lastActiveLeafByKind.clear();
  }

  if (state.tree) {
    for (const id of collectPanelIds(state.tree)) {
      if (!panelRegistry.has(id)) dynamicPanels.registerPendingPlaceholder(id);
    }
  }

  if (typeof onRestoreDynamicPanel === "function" && pendingDynamicIds.size > 0) {
    void dynamicPanels.restorePendingDynamicPanels(onRestoreDynamicPanel);
  } else {
    render();
  }

  return {
    getLayout: () => cloneTree(state.tree),
    getState: () => ({
      v: SCHEMA_VERSION,
      tree: cloneTree(state.tree),
      sidebarOpen: state.sidebarOpen,
      sidebarRatio: state.sidebarRatio,
      maximizedPanelId: state.maximizedPanelId,
    }),
    setLayout: layoutActions.setLayout,
    resetLayout: layoutActions.resetLayout,
    activatePanel: layoutActions.activatePanel,
    focusPanel: layoutActions.openPanel,
    openPanel: layoutActions.openPanel,
    closePanel: layoutActions.closePanel,
    closeOtherPanels: tabBar.closeOtherPanels,
    closePanelsToRight: tabBar.closePanelsToRight,
    closePanelsToLeft: tabBar.closePanelsToLeft,
    closeAllPanelsInLeaf: tabBar.closeAllPanelsInLeaf,
    togglePanel: layoutActions.togglePanel,
    movePanel: layoutActions.movePanel,
    registerDynamicPanel: dynamicPanels.registerDynamicPanel,
    openDynamicPanel: dynamicPanels.openDynamicPanel,
    updateDynamicPanel: dynamicPanels.updateDynamicPanel,
    renameDynamicPanel: dynamicPanels.renameDynamicPanel,
    closeDynamicPanel: dynamicPanels.closeDynamicPanel,
    unregisterDynamicPanel: dynamicPanels.unregisterDynamicPanel,
    getDynamicPanelIds: dynamicPanels.getDynamicPanelIds,
    getPendingDynamicPanelIds: dynamicPanels.getPendingDynamicPanelIds,
    restorePendingDynamicPanels: dynamicPanels.restorePendingDynamicPanels,
    getActiveLeafId: leafTracker.getActiveLeafId,
    getPanelLeafId: leafTracker.getPanelLeafId,
    isPanelOpen: (panelId) => Boolean(findLeafByPanel(state.tree, panelId)),
    isPanelVisible: (panelId) => visiblePanels.has(panelId),
    getOpenPanels,
    getClosedPanels,
    getVisiblePanels: () => Array.from(visiblePanels),
    setMaximized: layoutActions.setMaximized,
    toggleMaximized: layoutActions.toggleMaximized,
    getMaximized: () => state.maximizedPanelId,
    setMobileSplit: mobileSplitCtrl.setMobileSplit,
    getMobileSplit: mobileSplitCtrl.getMobileSplit,
    setSidebarState: layoutActions.setSidebarState,
    getSidebarState: layoutActions.getSidebarState,
    updatePanelMeta: (panelId, patch = {}) => dynamicPanels.updateDynamicPanel(panelId, patch),
    registerPanel: layoutActions.registerPanel,
    syncPortals: portalSync.syncPortals,
    save,
    destroy,
  };
}
