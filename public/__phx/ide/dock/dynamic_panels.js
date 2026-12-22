// Dynamic panel registration, opening, metadata patching, atomic renaming, and closing.

import {
  SPLIT_ZONES,
  isPlainObject,
  isValidIdString,
  normalizeSplitDirToZone,
  collectPanelIds,
  findLeafById,
  findLeafByPanel,
  renamePanelInTree,
} from "./tree_model.js";
import {
  movePanelInTree,
  removePanelFromTree,
  activatePanelInTree,
  openPanelInTree,
} from "./tree_ops.js";
import {
  resolveDynamicPlacement,
  findFallbackStaticPanelId,
  attachPanelFocusTracking,
  createDynamicRestoreController,
} from "./dynamic_restore.js";

export function createDynamicPanelController({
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
  callbacks,
}) {
  function detachPanelFocusTracking(panelId) {
    const cleanup = panelFocusCleanups.get(panelId);
    if (cleanup) {
      cleanup();
      panelFocusCleanups.delete(panelId);
    }
  }

  function registerDynamicPanel(spec) {
    if (state.destroyed || !isPlainObject(spec) || !isValidIdString(spec.id)) return false;
    const {
      id,
      title = id,
      icon = null,
      iconEl = null,
      badge = null,
      tooltip = null,
      closable = true,
      dirty = false,
      kind = null,
      contentEl = null,
      portalEl = null,
      el = null,
      headerToolsEl = null,
      defaultPlacement = null,
      onActivate = null,
      onClose = null,
      onMountResize = null,
      onVisibilityChange = null,
    } = spec;

    const mountedEl = contentEl || portalEl || el || null;
    const prevDesc = panelRegistry.get(id);
    const wasPending = Boolean(prevDesc?.pending);

    if (prevDesc) {
      detachPanelFocusTracking(id);
      if (prevDesc.portalEl && prevDesc.portalEl !== mountedEl && (prevDesc.dynamic || prevDesc.pending)) {
        if (prevDesc.portalEl.parentNode) prevDesc.portalEl.remove();
      }
      if (
        prevDesc.headerToolsEl &&
        prevDesc.headerToolsEl !== headerToolsEl &&
        prevDesc.headerToolsEl.parentNode === parkEl
      ) {
        prevDesc.headerToolsEl.remove();
      }
      portalLastRects.delete(id);
    }

    const resolvedKind = kind || callbacks.inferPanelKind(id) || "file";
    const idHolder = { id };

    if (mountedEl) {
      const host = callbacks.getPortalHost();
      mountedEl.classList.add("dock-portal-panel");
      mountedEl.setAttribute("data-panel-id", id);
      mountedEl.setAttribute("data-dynamic-panel", "1");
      if (mountedEl.parentNode !== host) host.appendChild(mountedEl);
      if (!findLeafByPanel(state.tree, id)) callbacks.hidePortalElement(id, mountedEl);
      attachPanelFocusTracking({ state, panelFocusCleanups, callbacks, idHolder, el: mountedEl });
    }

    panelRegistry.set(id, {
      id,
      title,
      icon,
      iconEl: iconEl ?? icon ?? null,
      badge,
      tooltip: tooltip ?? null,
      closable: closable !== false,
      dirty: Boolean(dirty),
      kind: resolvedKind,
      portalEl: mountedEl,
      headerToolsEl: headerToolsEl || null,
      defaultPlacement: defaultPlacement || null,
      onActivate: typeof onActivate === "function" ? onActivate : null,
      onClose: typeof onClose === "function" ? onClose : null,
      onMountResize: typeof onMountResize === "function" ? onMountResize : null,
      onVisibilityChange: typeof onVisibilityChange === "function" ? onVisibilityChange : null,
      dynamic: true,
      pending: false,
      idHolder,
    });

    pendingDynamicIds.delete(id);

    if (wasPending || findLeafByPanel(state.tree, id)) {
      callbacks.render();
    }
    return true;
  }

  function openDynamicPanel(
    specOrId,
    {
      targetLeafId = null,
      preferredGroupKind = null,
      splitDir = null,
      position = null,
      focus = true,
      ratio = null,
    } = {}
  ) {
    if (state.destroyed) return null;

    let panelId = null;
    if (typeof specOrId === "string") {
      panelId = specOrId;
    } else if (isPlainObject(specOrId) && isValidIdString(specOrId.id)) {
      panelId = specOrId.id;
      const existing = panelRegistry.get(panelId);
      if (!existing || existing.pending || specOrId.contentEl || specOrId.portalEl || specOrId.el) {
        registerDynamicPanel(specOrId);
      } else {
        updateDynamicPanel(panelId, specOrId);
      }
    }

    if (!isValidIdString(panelId) || !panelRegistry.has(panelId)) return null;
    const desc = panelRegistry.get(panelId);
    const kind = preferredGroupKind || desc.kind || callbacks.inferPanelKind(panelId);
    const splitZone = normalizeSplitDirToZone(splitDir || position);
    const existingLeaf = findLeafByPanel(state.tree, panelId);

    // Case 1 already open in the tree
    if (existingLeaf) {
      let changed = false;
      let finalLeafId = existingLeaf.id;

      if (splitZone && SPLIT_ZONES.has(splitZone)) {
        const resolvedTarget =
          targetLeafId && findLeafById(state.tree, targetLeafId) ? targetLeafId : existingLeaf.id;
        if (resolvedTarget !== existingLeaf.id || existingLeaf.tabs.length > 1) {
          const moved = movePanelInTree(state.tree, panelId, resolvedTarget, splitZone, {
            ratio: typeof ratio === "number" ? ratio : 0.5,
          });
          if (moved.changed) {
            state.tree = moved.tree;
            changed = true;
            finalLeafId = findLeafByPanel(state.tree, panelId)?.id || finalLeafId;
          }
        }
      } else if (targetLeafId && targetLeafId !== existingLeaf.id && findLeafById(state.tree, targetLeafId)) {
        const moved = movePanelInTree(state.tree, panelId, targetLeafId, "center");
        if (moved.changed) {
          state.tree = moved.tree;
          changed = true;
          finalLeafId = targetLeafId;
        }
      }

      let unmaximized = false;
      let maxSwitched = false;
      if (focus) {
        const act = activatePanelInTree(state.tree, panelId);
        if (act.changed) {
          state.tree = act.tree;
          changed = true;
        }
        finalLeafId = act.leafId || finalLeafId;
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
        callbacks.recordActiveLeaf(finalLeafId, panelId);
      }

      if (changed || unmaximized || maxSwitched) {
        callbacks.render();
        if (unmaximized) callbacks.onMaximizeChange?.(null);
        else if (maxSwitched) callbacks.onMaximizeChange?.(state.maximizedPanelId);
        if (changed) callbacks.save();
        callbacks.emitLayoutChange(changed ? (splitZone ? "move" : "activate") : "maximize");
      }

      if (focus) {
        desc?.onActivate?.({ panelId, leafId: finalLeafId });
        callbacks.onActivePanelChange?.({ panelId, leafId: finalLeafId });
      }
      return finalLeafId;
    }

    // Case 2 not yet open in tree
    let resolvedTargetLeafId =
      targetLeafId && state.tree && findLeafById(state.tree, targetLeafId) ? targetLeafId : null;
    let resolvedPosition = null;
    let resolvedRatio = typeof ratio === "number" ? ratio : null;
    let resolvedDefaultPlacement = null;

    if (splitZone && SPLIT_ZONES.has(splitZone)) {
      if (!resolvedTargetLeafId) {
        resolvedTargetLeafId = (kind ? callbacks.getActiveLeafId(kind) : null) || callbacks.getActiveLeafId();
      }
      resolvedPosition = splitZone;
      if (resolvedRatio === null) resolvedRatio = 0.5;
    } else if (resolvedTargetLeafId) {
      resolvedPosition = "center";
    } else {
      const sameKindLeafId = kind ? callbacks.getActiveLeafId(kind) : null;
      if (sameKindLeafId) {
        resolvedTargetLeafId = sameKindLeafId;
        resolvedPosition = "center";
      } else if (state.tree) {
        const plan = resolveDynamicPlacement(state.tree, kind, desc, callbacks.leafHasKind);
        resolvedTargetLeafId = plan.targetLeafId;
        resolvedPosition = plan.position;
        if (resolvedRatio === null) resolvedRatio = plan.ratio;
        resolvedDefaultPlacement = plan.defaultPlacement;
      }
    }

    const res = openPanelInTree(state.tree, panelId, {
      targetLeafId: resolvedTargetLeafId,
      position: resolvedPosition,
      ratio: resolvedRatio,
      defaultPlacement: resolvedDefaultPlacement,
      activate: focus,
    });
    if (!res.leafId) return null;

    state.tree = res.tree;
    let unmaximized = false;
    let maxSwitched = false;
    if (focus && state.maximizedPanelId && state.maximizedPanelId !== panelId) {
      if (state.maximizedTransient || doc.body?.classList?.contains("mobile-mode")) {
        state.maximizedPanelId = panelId;
        maxSwitched = true;
      } else {
        state.maximizedPanelId = null;
        state.maximizedTransient = false;
        unmaximized = true;
      }
    }
    if (focus) callbacks.recordActiveLeaf(res.leafId, panelId);

    callbacks.render();
    if (unmaximized) callbacks.onMaximizeChange?.(null);
    else if (maxSwitched) callbacks.onMaximizeChange?.(state.maximizedPanelId);
    callbacks.save();
    callbacks.emitLayoutChange("open");

    if (focus) {
      desc?.onActivate?.({ panelId, leafId: res.leafId });
      callbacks.onActivePanelChange?.({ panelId, leafId: res.leafId });
    }
    return res.leafId;
  }

  function updateDynamicPanel(panelId, patch = {}) {
    if (state.destroyed || !panelRegistry.has(panelId) || !isPlainObject(patch)) return false;
    const desc = panelRegistry.get(panelId);
    let needsFullRender = false;

    if (typeof patch.title === "string" && patch.title !== desc.title) desc.title = patch.title;
    if (typeof patch.dirty === "boolean") desc.dirty = patch.dirty;
    if ("tooltip" in patch) desc.tooltip = patch.tooltip ?? null;
    if ("badge" in patch && patch.badge !== desc.badge) {
      desc.badge = patch.badge;
      needsFullRender = true;
    }
    if ("icon" in patch) {
      desc.icon = patch.icon;
      desc.iconEl = patch.icon;
      needsFullRender = true;
    }
    if ("iconEl" in patch) {
      desc.iconEl = patch.iconEl;
      needsFullRender = true;
    }
    if (typeof patch.closable === "boolean" && patch.closable !== desc.closable) {
      desc.closable = patch.closable;
      needsFullRender = true;
    }
    if ("headerToolsEl" in patch && patch.headerToolsEl !== desc.headerToolsEl) {
      desc.headerToolsEl = patch.headerToolsEl;
      needsFullRender = true;
    }
    if (typeof patch.kind === "string" && patch.kind !== desc.kind) {
      desc.kind = patch.kind;
      needsFullRender = true;
    }
    if (typeof patch.onActivate === "function") desc.onActivate = patch.onActivate;
    if (typeof patch.onClose === "function") desc.onClose = patch.onClose;
    if (typeof patch.onMountResize === "function") desc.onMountResize = patch.onMountResize;
    if (typeof patch.onVisibilityChange === "function") desc.onVisibilityChange = patch.onVisibilityChange;

    if (needsFullRender) {
      callbacks.render();
      return true;
    }

    // Fast in-place tab update without re-rendering tree
    const tabTitle = desc.title || panelId;
    const tabTooltip = desc.tooltip || tabTitle;
    const isDirty = Boolean(desc.dirty);
    const updateTabsIn = (rootEl) => {
      if (!rootEl) return;
      rootEl.querySelectorAll(".dock-tab").forEach((tabEl) => {
        if (tabEl.getAttribute("data-panel-id") !== panelId) return;
        tabEl.classList.toggle("dock-tab-dirty", isDirty);
        tabEl.title = tabTooltip;
        const titleNode = tabEl.querySelector(".dock-tab-title");
        if (titleNode) {
          titleNode.textContent = tabTitle;
          titleNode.title = tabTooltip;
        }
        const closeBtn = tabEl.querySelector(".dock-tab-close");
        if (closeBtn) {
          const lbl = `Close ${tabTitle}`;
          closeBtn.title = lbl;
          closeBtn.setAttribute("aria-label", lbl);
        }
      });
    };
    updateTabsIn(treeHostEl);
    updateTabsIn(maximizeLayerEl);
    updateTabsIn(mobileSplitLayerEl);
    return true;
  }

  function renameDynamicPanel(oldId, newId, patch = {}) {
    if (state.destroyed || !isValidIdString(oldId) || !isValidIdString(newId)) return false;
    if (!panelRegistry.has(oldId)) return false;
    if (oldId === newId) return updateDynamicPanel(oldId, patch);
    if (panelRegistry.has(newId)) return false;

    const desc = panelRegistry.get(oldId);
    desc.id = newId;
    if (typeof patch.title === "string") desc.title = patch.title;
    if ("tooltip" in patch) desc.tooltip = patch.tooltip ?? null;
    if ("icon" in patch) {
      desc.icon = patch.icon;
      desc.iconEl = patch.icon;
    }
    if ("iconEl" in patch) desc.iconEl = patch.iconEl;
    if ("badge" in patch) desc.badge = patch.badge;
    if (typeof patch.dirty === "boolean") desc.dirty = patch.dirty;

    // Atomically swap registry, focus holder, and portal indices without detaching DOM
    panelRegistry.delete(oldId);
    panelRegistry.set(newId, desc);

    if (desc.idHolder) desc.idHolder.id = newId;
    if (panelFocusCleanups.has(oldId)) {
      const fn = panelFocusCleanups.get(oldId);
      panelFocusCleanups.delete(oldId);
      panelFocusCleanups.set(newId, fn);
    }
    if (desc.portalEl) desc.portalEl.setAttribute("data-panel-id", newId);
    if (portalSlotEls.has(oldId)) {
      const slot = portalSlotEls.get(oldId);
      portalSlotEls.delete(oldId);
      portalSlotEls.set(newId, slot);
      slot.setAttribute("data-portal-for", newId);
    }
    for (const dom of leafDomMap.values()) {
      if (dom.renderedPortalFor === oldId) dom.renderedPortalFor = newId;
    }
    if (state.maximizedLeafDom && state.maximizedLeafDom.renderedPortalFor === oldId) {
      state.maximizedLeafDom.renderedPortalFor = newId;
    }
    callbacks.handleMobileSplitPanelRenamed(oldId, newId);
    if (portalLastRects.has(oldId)) {
      const rect = portalLastRects.get(oldId);
      portalLastRects.delete(oldId);
      portalLastRects.set(newId, rect);
    }
    if (visiblePanels.has(oldId)) {
      visiblePanels.delete(oldId);
      visiblePanels.add(newId);
    }
    if (state.maximizedPanelId === oldId) state.maximizedPanelId = newId;
    if (pendingDynamicIds.has(oldId)) {
      pendingDynamicIds.delete(oldId);
      pendingDynamicIds.add(newId);
    }

    const renamed = renamePanelInTree(state.tree, oldId, newId);
    if (renamed.changed) state.tree = renamed.tree;

    callbacks.render();
    callbacks.save();
    callbacks.emitLayoutChange("rename");
    return true;
  }

  let restoreCtrl;

  function unregisterDynamicPanel(panelId) {
    if (state.destroyed || !panelRegistry.has(panelId)) return false;
    const desc = panelRegistry.get(panelId);
    const isDyn = restoreCtrl.isDynamicPanelDescriptor(panelId, desc);

    detachPanelFocusTracking(panelId);
    pendingDynamicIds.delete(panelId);

    if (state.tree && findLeafByPanel(state.tree, panelId)) {
      const open = collectPanelIds(state.tree);
      if (open.length > 1) {
        const res = removePanelFromTree(state.tree, panelId);
        if (res.changed) state.tree = res.tree;
      } else {
        state.tree = null;
      }
    }

    if (desc?.portalEl && isDyn && desc.portalEl.parentNode) desc.portalEl.remove();
    if (desc?.el && isDyn && desc.el.parentNode) desc.el.remove();
    if (desc?.headerToolsEl && isDyn && desc.headerToolsEl.parentNode) desc.headerToolsEl.remove();

    panelRegistry.delete(panelId);
    portalSlotEls.delete(panelId);
    portalLastRects.delete(panelId);
    visiblePanels.delete(panelId);

    if (state.maximizedPanelId === panelId) {
      state.maximizedPanelId = null;
      state.maximizedTransient = false;
      callbacks.onMaximizeChange?.(null);
    }
    callbacks.reconcileMobileSplitAfterRemoval(panelId);
    return true;
  }

  function closeDynamicPanel(panelId, { destroy = true, force = false } = {}) {
    if (state.destroyed || !panelRegistry.has(panelId)) return false;
    if (closingPanels.has(panelId)) return false;

    const desc = panelRegistry.get(panelId);
    const isOpen = Boolean(state.tree && findLeafByPanel(state.tree, panelId));

    if (isOpen) {
      const openIds = collectPanelIds(state.tree);
      if (openIds.length <= 1) {
        if (!force) return false;
        const fallbackId = findFallbackStaticPanelId(panelRegistry, panelId);
        state.tree = fallbackId
          ? { type: "leaf", id: "leaf-fallback", tabs: [fallbackId], activeTab: fallbackId }
          : null;
      } else {
        const res = removePanelFromTree(state.tree, panelId);
        if (!res.changed) return false;
        state.tree = res.tree;
      }
    }

    closingPanels.add(panelId);
    try {
      if (state.maximizedPanelId === panelId) {
        state.maximizedPanelId = null;
        state.maximizedTransient = false;
        callbacks.onMaximizeChange?.(null);
      }
      callbacks.reconcileMobileSplitAfterRemoval(panelId);

      if (visiblePanels.has(panelId)) {
        visiblePanels.delete(panelId);
        try {
          desc?.onVisibilityChange?.(false, { panelId, leafId: null });
        } catch (err) {
          console.error(`[dock] onVisibilityChange(false) error for ${panelId}`, err);
        }
      }

      pendingDynamicIds.delete(panelId);

      if (typeof desc?.onClose === "function") {
        try {
          desc.onClose(panelId);
        } catch (err) {
          console.error(`[dock] onClose error for ${panelId}`, err);
        }
      }

      if (destroy) unregisterDynamicPanel(panelId);
    } finally {
      closingPanels.delete(panelId);
    }

    callbacks.render();
    callbacks.save();
    callbacks.emitLayoutChange("close");
    return true;
  }

  restoreCtrl = createDynamicRestoreController({
    doc,
    state,
    panelRegistry,
    pendingDynamicIds,
    closingPanels,
    visiblePanels,
    resolvedDynamicPrefixes,
    defaultLayoutFactory,
    callbacks: {
      getPortalHost: callbacks.getPortalHost,
      hidePortalElement: callbacks.hidePortalElement,
      registerDynamicPanel,
      unregisterDynamicPanel,
      prunePendingPanel: callbacks.prunePendingPanel,
      render: callbacks.render,
      save: callbacks.save,
      emitLayoutChange: callbacks.emitLayoutChange,
    },
  });

  return {
    detachPanelFocusTracking,
    registerPendingPlaceholder: restoreCtrl.registerPendingPlaceholder,
    registerDynamicPanel,
    openDynamicPanel,
    updateDynamicPanel,
    renameDynamicPanel,
    reconcileDynamicPanelsForTree: restoreCtrl.reconcileDynamicPanelsForTree,
    unregisterDynamicPanel,
    closeDynamicPanel,
    getDynamicPanelIds: restoreCtrl.getDynamicPanelIds,
    getPendingDynamicPanelIds: restoreCtrl.getPendingDynamicPanelIds,
    restorePendingDynamicPanels: restoreCtrl.restorePendingDynamicPanels,
  };
}
