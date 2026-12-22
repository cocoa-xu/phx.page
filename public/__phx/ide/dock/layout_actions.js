// Standard dock panel, maximize, layout, and sidebar controller actions.

import {
  clampRatio,
  isPlainObject,
  isValidIdString,
  findLeafByPanel,
  sanitizeTree,
} from "./tree_model.js";
import {
  movePanelInTree,
  removePanelFromTree,
  activatePanelInTree,
  openPanelInTree,
} from "./tree_ops.js";
import {
  MIN_SIDEBAR_RATIO,
  MAX_SIDEBAR_RATIO,
  normalizeFallbackState,
  clearLayout,
} from "./persistence.js";

export function createLayoutActions({
  doc,
  state,
  panelRegistry,
  storageKey,
  storage,
  defaultLayoutFactory,
  resolvedDynamicPrefixes,
  callbacks,
}) {
  function getValidPanelIds() {
    return new Set(panelRegistry.keys());
  }

  function activatePanel(panelId) {
    if (state.destroyed || !panelRegistry.has(panelId)) return false;
    const res = activatePanelInTree(state.tree, panelId);
    if (!res.leafId) return false;
    const changed = res.changed;
    state.tree = res.tree;
    callbacks.recordActiveLeaf(res.leafId, panelId);
    if (changed) {
      callbacks.render();
      callbacks.save();
      callbacks.emitLayoutChange("activate");
    }
    const desc = panelRegistry.get(panelId);
    desc?.onActivate?.({ panelId, leafId: res.leafId });
    callbacks.onActivePanelChange?.({ panelId, leafId: res.leafId });
    return true;
  }

  function openPanel(panelId, opts = {}) {
    if (state.destroyed || !panelRegistry.has(panelId)) return false;
    const desc = panelRegistry.get(panelId);
    const wasOpen = Boolean(findLeafByPanel(state.tree, panelId));
    const res = openPanelInTree(state.tree, panelId, {
      targetLeafId: opts.targetLeafId ?? null,
      position: opts.position ?? null,
      ratio: opts.ratio ?? null,
      defaultPlacement: desc?.defaultPlacement ?? null,
    });
    if (!res.leafId) return false;
    state.tree = res.tree;
    callbacks.recordActiveLeaf(res.leafId, panelId);
    let unmaximized = false;
    let maxSwitched = false;
    if (state.maximizedPanelId && state.maximizedPanelId !== panelId) {
      if (state.maximizedTransient || doc.body?.classList?.contains("mobile-mode")) {
        state.maximizedPanelId = panelId;
        maxSwitched = true;
      } else {
        state.maximizedPanelId = null;
        state.maximizedTransient = false;
        unmaximized = true;
      }
    }
    if (res.changed || !wasOpen || unmaximized || maxSwitched) {
      callbacks.render();
      if (unmaximized) {
        callbacks.onMaximizeChange?.(null);
      } else if (maxSwitched) {
        callbacks.onMaximizeChange?.(state.maximizedPanelId);
      }
      if (res.changed || !wasOpen) {
        callbacks.save();
      }
      callbacks.emitLayoutChange(wasOpen ? (unmaximized || maxSwitched ? "maximize" : "activate") : "open");
    }
    desc?.onActivate?.({ panelId, leafId: res.leafId });
    callbacks.onActivePanelChange?.({ panelId, leafId: res.leafId });
    return true;
  }

  function closePanel(panelId) {
    if (state.destroyed || !callbacks.canClosePanel(panelId)) return false;
    const desc = panelRegistry.get(panelId);
    if (desc?.dynamic || desc?.isDynamic) {
      return callbacks.closeDynamicPanel(panelId, { destroy: true, force: false });
    }
    const res = removePanelFromTree(state.tree, panelId);
    if (!res.changed) return false;
    state.tree = res.tree;
    if (state.maximizedPanelId === panelId) {
      state.maximizedPanelId = null;
      state.maximizedTransient = false;
      callbacks.onMaximizeChange?.(null);
    }
    callbacks.reconcileMobileSplitAfterRemoval(panelId);
    callbacks.render();
    callbacks.save();
    callbacks.emitLayoutChange("close");
    return true;
  }

  function togglePanel(panelId, opts = {}) {
    if (state.destroyed || !panelRegistry.has(panelId)) return false;
    if (findLeafByPanel(state.tree, panelId)) {
      if (!callbacks.canClosePanel(panelId)) return true;
      closePanel(panelId);
      return false;
    }
    openPanel(panelId, opts);
    return true;
  }

  function movePanel(panelId, targetLeafId, zone, opts = {}) {
    if (state.destroyed) return false;
    const res = movePanelInTree(state.tree, panelId, targetLeafId, zone, opts);
    if (!res.changed) return false;
    state.tree = res.tree;
    const movedLeaf = findLeafByPanel(state.tree, panelId);
    if (movedLeaf) callbacks.recordActiveLeaf(movedLeaf.id, panelId);
    callbacks.render();
    callbacks.save();
    callbacks.emitLayoutChange("move");
    if (movedLeaf) {
      const desc = panelRegistry.get(panelId);
      desc?.onActivate?.({ panelId, leafId: movedLeaf.id });
      callbacks.onActivePanelChange?.({ panelId, leafId: movedLeaf.id });
    }
    return true;
  }

  function setMaximized(panelId, { transient = false } = {}) {
    if (state.destroyed) return null;
    if (panelId === null || panelId === undefined) {
      if (state.maximizedPanelId === null) return null;
      state.maximizedPanelId = null;
      state.maximizedTransient = false;
      callbacks.render();
      callbacks.onMaximizeChange?.(null);
      callbacks.emitLayoutChange("maximize");
      return null;
    }

    if (!panelRegistry.has(panelId)) return state.maximizedPanelId;

    const useTransient = Boolean(transient);
    const hadMobileSplit = state.mobileSplit !== null;
    if (hadMobileSplit) {
      callbacks.clearMobileSplitSilent();
    }

    if (!useTransient) {
      if (!findLeafByPanel(state.tree, panelId)) {
        const opened = openPanelInTree(state.tree, panelId, {
          defaultPlacement: panelRegistry.get(panelId)?.defaultPlacement ?? null,
        });
        if (!opened.leafId) return state.maximizedPanelId;
        state.tree = opened.tree;
        callbacks.save();
      } else {
        const activated = activatePanelInTree(state.tree, panelId);
        if (activated.changed) {
          state.tree = activated.tree;
          callbacks.save();
        }
      }
    }

    const alreadySame =
      state.maximizedPanelId === panelId &&
      state.maximizedTransient === useTransient &&
      !hadMobileSplit;
    if (alreadySame) return state.maximizedPanelId;

    state.maximizedPanelId = panelId;
    state.maximizedTransient = useTransient;
    callbacks.render();
    if (hadMobileSplit) {
      callbacks.onMobileSplitChange?.(null);
    }
    callbacks.onMaximizeChange?.(state.maximizedPanelId);
    callbacks.emitLayoutChange("maximize");
    const leaf = findLeafByPanel(state.tree, panelId);
    if (leaf) callbacks.recordActiveLeaf(leaf.id, panelId);
    panelRegistry.get(panelId)?.onActivate?.({ panelId, leafId: leaf?.id || null });
    return state.maximizedPanelId;
  }

  function toggleMaximized(panelId) {
    if (state.maximizedPanelId && (!panelId || state.maximizedPanelId === panelId)) {
      return setMaximized(null);
    }
    return setMaximized(panelId);
  }

  function setLayout(treeOrState, { persist = true, reason = "setLayout" } = {}) {
    if (state.destroyed) return false;
    const rawTree =
      isPlainObject(treeOrState) && (treeOrState.type === "leaf" || treeOrState.type === "split")
        ? treeOrState
        : isPlainObject(treeOrState)
          ? treeOrState.tree
          : null;
    const clean = sanitizeTree(rawTree, getValidPanelIds(), {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    if (!clean) return false;

    state.tree = clean;
    if (isPlainObject(treeOrState) && !treeOrState.type) {
      if (typeof treeOrState.sidebarOpen === "boolean") {
        state.sidebarOpen = treeOrState.sidebarOpen;
      }
      if (typeof treeOrState.sidebarRatio === "number") {
        state.sidebarRatio = clampRatio(
          treeOrState.sidebarRatio,
          MIN_SIDEBAR_RATIO,
          MAX_SIDEBAR_RATIO,
          state.sidebarRatio
        );
      }
    }
    const wasMax = Boolean(state.maximizedPanelId && !findLeafByPanel(state.tree, state.maximizedPanelId));
    if (wasMax) {
      state.maximizedPanelId = null;
    }
    callbacks.reconcileDynamicPanelsForTree(state.tree);
    callbacks.render();
    if (wasMax) {
      callbacks.onMaximizeChange?.(null);
    }
    if (persist) callbacks.save();
    callbacks.emitLayoutChange(reason);
    return true;
  }

  function resetLayout({ persist = true } = {}) {
    if (state.destroyed) return false;
    if (storageKey && persist) {
      clearLayout(storageKey, storage);
    }
    const normalized = normalizeFallbackState(defaultLayoutFactory(), getValidPanelIds(), {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    state.tree = normalized.tree;
    state.sidebarOpen = normalized.sidebarOpen;
    state.sidebarRatio = normalized.sidebarRatio;
    const wasMax = state.maximizedPanelId !== null;
    const wasMobileSplit = state.mobileSplit !== null;
    state.maximizedPanelId = null;
    state.maximizedTransient = false;
    if (wasMobileSplit) {
      callbacks.clearMobileSplitSilent();
    }
    callbacks.reconcileDynamicPanelsForTree(state.tree);
    callbacks.render();
    if (wasMax) callbacks.onMaximizeChange?.(null);
    if (wasMobileSplit) callbacks.onMobileSplitChange?.(null);
    if (persist) callbacks.save();
    callbacks.emitLayoutChange("reset");
    return true;
  }

  function getSidebarState() {
    return { sidebarOpen: state.sidebarOpen, sidebarRatio: state.sidebarRatio };
  }

  function setSidebarState(next = {}, { persist = true } = {}) {
    if (state.destroyed || !isPlainObject(next)) return getSidebarState();
    let changed = false;
    if (typeof next.sidebarOpen === "boolean" && next.sidebarOpen !== state.sidebarOpen) {
      state.sidebarOpen = next.sidebarOpen;
      changed = true;
    }
    if (typeof next.sidebarRatio === "number" && Number.isFinite(next.sidebarRatio)) {
      const clamped = clampRatio(
        next.sidebarRatio,
        MIN_SIDEBAR_RATIO,
        MAX_SIDEBAR_RATIO,
        state.sidebarRatio
      );
      if (Math.abs(clamped - state.sidebarRatio) > 1e-9) {
        state.sidebarRatio = clamped;
        changed = true;
      }
    }
    if (changed) {
      if (persist) callbacks.save();
      callbacks.schedulePortalSync();
      callbacks.emitLayoutChange("sidebar");
    }
    return getSidebarState();
  }

  function registerPanel(panelId, descriptor) {
    if (state.destroyed || !isValidIdString(panelId) || !isPlainObject(descriptor)) return false;
    panelRegistry.set(panelId, { ...descriptor });
    callbacks.render();
    return true;
  }

  return {
    activatePanel,
    openPanel,
    closePanel,
    togglePanel,
    movePanel,
    setMaximized,
    toggleMaximized,
    setLayout,
    resetLayout,
    setSidebarState,
    getSidebarState,
    registerPanel,
  };
}
