// Sole owner of mobile split rendering and re-exported pure mobile split state/storage helpers.

import {
  clampRatio,
  isPlainObject,
  isValidIdString,
  collectPanelIds,
  findLeafByPanel,
} from "./tree_model.js";
import {
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "./persistence.js";
import {
  resolveMobileSplitLabel,
  createMobilePaneBar,
  createMobileCollapsedBar,
  updateMobilePaneBar,
  updateMobileCollapsedBar,
  createMobileSplitterController,
} from "./mobile_split_dom.js";

export {
  DEFAULT_ENTRY_FILE,
  DEFAULT_ENTRY_PANEL_ID,
  MOBILE_LAYOUT_STORAGE_KEY,
  MOBILE_SPLIT_RATIO_STORAGE_KEY,
  MOBILE_SPLIT_PRIMARY_STORAGE_KEY,
  MOBILE_SPLIT_SECONDARY_STORAGE_KEY,
  VALID_MOBILE_LAYOUT_MODES,
  VALID_MOBILE_PANEL_KEYS,
  MOBILE_SECONDARY_PANELS,
  ensureMobileState,
  clampMobileSplitRatio,
  panelIdToLogicalKey,
  isSecondaryMobilePanel,
  getDefaultMobileSplitKeys,
  readSavedMobileLayoutMode,
  saveMobileLayoutMode,
  readSavedMobileSplitRatio,
  saveMobileSplitRatio,
  readSavedMobileSplitPair,
  saveMobileSplitPair,
  clearSavedMobileSplitPair,
  getEffectiveMobileSplitKeys,
  hydrateSavedMobileSplitPrefs,
  resolveMobileCodePanelId,
  resolveMobileTerminalPanelId,
  resolveMobilePanelIdForKey,
  pickFallbackMobilePanelId,
  getActiveMobileContentPanelId,
  buildMobileSplitSpec,
  blurUnfocusedMobileSplitIframes,
} from "./mobile_split_state.js";

export function createMobileSplitController({
  doc,
  win,
  mobileSplitLayerEl,
  state,
  panelRegistry,
  callbacks,
}) {
  let mobileSplitDom = null;

  const resolveLabel = (panelId) =>
    resolveMobileSplitLabel(
      panelId,
      panelRegistry,
      callbacks.inferPanelKind,
      callbacks.getMobileSplitPanelLabel
    );

  function buildTransientLeaf(panelId, fallbackLeafId) {
    const realLeaf = findLeafByPanel(state.tree, panelId);
    const kind = callbacks.inferPanelKind(panelId);
    if (kind === "file" || kind === "terminal") {
      const sameKind = state.tree
        ? collectPanelIds(state.tree).filter((tid) => callbacks.inferPanelKind(tid) === kind)
        : [];
      const tabs = sameKind.includes(panelId) ? sameKind : [panelId, ...sameKind];
      return {
        id: realLeaf ? realLeaf.id : fallbackLeafId,
        tabs,
        activeTab: panelId,
      };
    }
    return {
      id: realLeaf ? realLeaf.id : fallbackLeafId,
      tabs: [panelId],
      activeTab: panelId,
    };
  }

  function syncFocusDom() {
    const ms = state.mobileSplit;
    if (!ms || !mobileSplitDom) return;
    const collapsed = ms.collapsedSlot || null;
    let focused = ms.focusedSlot === "secondary" ? "secondary" : "primary";
    if (collapsed && focused === collapsed) {
      focused = collapsed === "primary" ? "secondary" : "primary";
    }
    mobileSplitLayerEl.setAttribute("data-mobile-split-focused", focused);
    const pFocused = focused === "primary" && collapsed !== "primary";
    const sFocused = focused === "secondary" && collapsed !== "secondary";
    mobileSplitDom.primaryPaneEl.classList.toggle("dock-mobile-pane-focused", pFocused);
    mobileSplitDom.secondaryPaneEl.classList.toggle("dock-mobile-pane-focused", sFocused);
    mobileSplitDom.primaryBar.pickerBtnEl.classList.toggle("focused", pFocused);
    mobileSplitDom.secondaryBar.pickerBtnEl.classList.toggle("focused", sFocused);
  }

  function focusSlot(slot) {
    const ms = state.mobileSplit;
    if (state.destroyed || !ms) return;
    if (slot !== "primary" && slot !== "secondary") return;
    if (ms.collapsedSlot === slot || ms.focusedSlot === slot) return;
    state.mobileSplit = { ...ms, focusedSlot: slot };
    syncFocusDom();
    const panelId = slot === "secondary" ? state.mobileSplit.secondaryPanelId : state.mobileSplit.primaryPanelId;
    callbacks.onMobileSplitFocus?.(slot, { panelId, ...state.mobileSplit });
  }

  function handlePortalTargetFocus(target) {
    const ms = state.mobileSplit;
    if (!ms || !target) return;
    const checkSlot = (slot, panelId) => {
      if (!panelId || ms.collapsedSlot === slot) return false;
      const desc = panelRegistry.get(panelId);
      if (desc?.portalEl && desc.portalEl.contains(target)) {
        focusSlot(slot);
        return true;
      }
      return false;
    };
    if (!checkSlot("primary", ms.primaryPanelId)) {
      checkSlot("secondary", ms.secondaryPanelId);
    }
  }

  function applyRatioToDom(ratio) {
    if (!mobileSplitDom) return;
    const collapsed = state.mobileSplit?.collapsedSlot || null;
    const r = clampRatio(
      ratio,
      MIN_MOBILE_SPLIT_RATIO,
      MAX_MOBILE_SPLIT_RATIO,
      DEFAULT_MOBILE_SPLIT_RATIO
    );
    if (collapsed === "primary") {
      mobileSplitDom.primaryPaneEl.style.flex = "";
      mobileSplitDom.secondaryPaneEl.style.flex = "1 1 0%";
    } else if (collapsed === "secondary") {
      mobileSplitDom.primaryPaneEl.style.flex = "1 1 0%";
      mobileSplitDom.secondaryPaneEl.style.flex = "";
    } else {
      mobileSplitDom.primaryPaneEl.style.flex = `${r} 1 0%`;
      mobileSplitDom.secondaryPaneEl.style.flex = `${1 - r} 1 0%`;
      mobileSplitDom.splitterEl.setAttribute("aria-valuenow", String(Math.round(r * 100)));
    }
  }

  const splitterCtrl = createMobileSplitterController({
    doc,
    win,
    mobileSplitLayerEl,
    state,
    getMobileSplitDom: () => mobileSplitDom,
    applyRatioToDom,
    schedulePortalSync: () => callbacks.schedulePortalSync(),
    syncPortals: () => callbacks.syncPortals(),
    onMobileSplitRatioChange: callbacks.onMobileSplitRatioChange,
  });

  function ensureMobileSplitDom() {
    if (mobileSplitDom) return mobileSplitDom;

    const collapsedHandlers = {
      onExpandClick: (slot) => {
        if (state.destroyed || !state.mobileSplit) return;
        if (typeof callbacks.onMobileSplitRestore === "function") {
          callbacks.onMobileSplitRestore(slot, { ...state.mobileSplit });
          return;
        }
        setMobileSplit({ ...state.mobileSplit, collapsedSlot: null, focusedSlot: slot });
      },
      onCloseClick: (slot) => {
        if (state.destroyed || !state.mobileSplit) return;
        const remainingSlot = slot === "primary" ? "secondary" : "primary";
        const remainingPanelId =
          remainingSlot === "primary"
            ? state.mobileSplit.primaryPanelId
            : state.mobileSplit.secondaryPanelId;
        if (typeof callbacks.onMobileSplitClose === "function") {
          callbacks.onMobileSplitClose(slot, {
            remainingSlot,
            remainingPanelId,
            ...state.mobileSplit,
          });
          return;
        }
        callbacks.setMaximized(remainingPanelId, { transient: true });
      },
    };

    const paneBarHandlers = {
      onSwapClick: () => {
        if (state.destroyed || !state.mobileSplit || state.mobileSplit.collapsedSlot) return;
        if (typeof callbacks.onMobileSplitSwap === "function") {
          callbacks.onMobileSplitSwap({ ...state.mobileSplit });
          return;
        }
        const nextFocus = state.mobileSplit.focusedSlot === "primary" ? "secondary" : "primary";
        setMobileSplit({
          ...state.mobileSplit,
          primaryPanelId: state.mobileSplit.secondaryPanelId,
          secondaryPanelId: state.mobileSplit.primaryPanelId,
          focusedSlot: nextFocus,
        });
      },
      onCollapseClick: (slot) => {
        if (state.destroyed || !state.mobileSplit || state.mobileSplit.collapsedSlot) return;
        if (typeof callbacks.onMobileSplitCollapse === "function") {
          callbacks.onMobileSplitCollapse(slot, { ...state.mobileSplit });
          return;
        }
        setMobileSplit({
          ...state.mobileSplit,
          collapsedSlot: slot,
          focusedSlot: slot === "primary" ? "secondary" : "primary",
        });
      },
      onPickerClick: (slot) => {
        if (state.destroyed || !state.mobileSplit) return;
        focusSlot(slot);
        const panelId =
          slot === "secondary"
            ? state.mobileSplit.secondaryPanelId
            : state.mobileSplit.primaryPanelId;
        callbacks.onMobileSplitPickerOpen?.({
          slot,
          panelId,
          direction: state.mobileSplit.direction,
        });
      },
    };

    const primaryCollapsedBar = createMobileCollapsedBar(doc, "primary", collapsedHandlers);
    const secondaryCollapsedBar = createMobileCollapsedBar(doc, "secondary", collapsedHandlers);

    const primaryPaneEl = doc.createElement("div");
    primaryPaneEl.className = "dock-mobile-split-pane dock-mobile-split-primary";
    primaryPaneEl.setAttribute("data-mobile-split-slot", "primary");

    const splitterEl = doc.createElement("div");
    splitterEl.className = "dock-mobile-splitter dock-mobile-splitter-vertical";
    splitterEl.setAttribute("role", "separator");
    splitterEl.setAttribute("tabindex", "0");
    splitterEl.setAttribute("aria-valuemin", String(Math.round(MIN_MOBILE_SPLIT_RATIO * 100)));
    splitterEl.setAttribute("aria-valuemax", String(Math.round(MAX_MOBILE_SPLIT_RATIO * 100)));
    splitterEl.title = "Drag to resize split panes";

    const pillEl = doc.createElement("span");
    pillEl.className = "dock-mobile-splitter-pill";
    pillEl.setAttribute("aria-hidden", "true");
    splitterEl.appendChild(pillEl);

    const secondaryPaneEl = doc.createElement("div");
    secondaryPaneEl.className = "dock-mobile-split-pane dock-mobile-split-secondary";
    secondaryPaneEl.setAttribute("data-mobile-split-slot", "secondary");

    const primaryBar = createMobilePaneBar(doc, "primary", paneBarHandlers);
    const secondaryBar = createMobilePaneBar(doc, "secondary", paneBarHandlers);
    const primaryLeafDom = callbacks.createLeafElement("mobile-split-primary", false);
    const secondaryLeafDom = callbacks.createLeafElement("mobile-split-secondary", false);

    primaryPaneEl.appendChild(primaryBar.el);
    primaryPaneEl.appendChild(primaryLeafDom.el);
    secondaryPaneEl.appendChild(secondaryBar.el);
    secondaryPaneEl.appendChild(secondaryLeafDom.el);

    primaryPaneEl.addEventListener("pointerdown", () => focusSlot("primary"), { passive: true });
    primaryPaneEl.addEventListener("focusin", () => focusSlot("primary"));
    secondaryPaneEl.addEventListener("pointerdown", () => focusSlot("secondary"), { passive: true });
    secondaryPaneEl.addEventListener("focusin", () => focusSlot("secondary"));

    mobileSplitLayerEl.appendChild(primaryCollapsedBar.el);
    mobileSplitLayerEl.appendChild(primaryPaneEl);
    mobileSplitLayerEl.appendChild(splitterEl);
    mobileSplitLayerEl.appendChild(secondaryPaneEl);
    mobileSplitLayerEl.appendChild(secondaryCollapsedBar.el);

    splitterEl.addEventListener("pointerdown", splitterCtrl.startDrag);
    splitterEl.addEventListener("dblclick", (ev) => {
      if (state.destroyed || !state.mobileSplit || state.mobileSplit.collapsedSlot) return;
      ev.preventDefault();
      state.mobileSplit = { ...state.mobileSplit, ratio: DEFAULT_MOBILE_SPLIT_RATIO };
      applyRatioToDom(DEFAULT_MOBILE_SPLIT_RATIO);
      callbacks.syncPortals();
      callbacks.onMobileSplitRatioChange?.(state.mobileSplit.ratio, { ...state.mobileSplit });
    });
    splitterEl.addEventListener("keydown", splitterCtrl.handleKeydown);

    mobileSplitDom = {
      primaryCollapsedBar,
      secondaryCollapsedBar,
      primaryPaneEl,
      splitterEl,
      secondaryPaneEl,
      primaryBar,
      secondaryBar,
      primaryLeafDom,
      secondaryLeafDom,
    };
    return mobileSplitDom;
  }

  function reconcileAfterRemoval(removedPanelId) {
    const ms = state.mobileSplit;
    if (!ms) return;
    if (ms.primaryPanelId !== removedPanelId && ms.secondaryPanelId !== removedPanelId) return;
    const kind = callbacks.inferPanelKind(removedPanelId);
    const otherId = ms.primaryPanelId === removedPanelId ? ms.secondaryPanelId : ms.primaryPanelId;
    let replacement = null;
    if (kind && state.tree) {
      replacement =
        collectPanelIds(state.tree).find(
          (tid) =>
            tid !== removedPanelId &&
            tid !== otherId &&
            callbacks.inferPanelKind(tid) === kind &&
            panelRegistry.has(tid)
        ) || null;
    }
    if (replacement) {
      state.mobileSplit =
        ms.primaryPanelId === removedPanelId
          ? { ...ms, primaryPanelId: replacement }
          : { ...ms, secondaryPanelId: replacement };
    } else {
      splitterCtrl.cancel();
      state.mobileSplit = null;
    }
    callbacks.onMobileSplitChange?.(state.mobileSplit ? { ...state.mobileSplit } : null);
  }

  function validateBeforeRender() {
    const ms = state.mobileSplit;
    if (!ms) return;
    const valid =
      panelRegistry.has(ms.primaryPanelId) &&
      panelRegistry.has(ms.secondaryPanelId) &&
      ms.primaryPanelId !== ms.secondaryPanelId;
    if (!valid) {
      splitterCtrl.cancel();
      state.mobileSplit = null;
      callbacks.onMobileSplitChange?.(null);
    }
  }

  function renderSplitLayer(activeContentEls, activeToolsEls) {
    const ms = state.mobileSplit;
    const splitDom = ensureMobileSplitDom();
    const dir = ms.direction === "horizontal" ? "horizontal" : "vertical";
    const collapsedSlot = ms.collapsedSlot || null;

    mobileSplitLayerEl.className = `dock-mobile-split-layer dock-mobile-split-${dir}`;
    mobileSplitLayerEl.setAttribute("data-mobile-split-dir", dir);
    mobileSplitLayerEl.setAttribute("data-mobile-split-collapsed", collapsedSlot || "");
    splitDom.splitterEl.className = `dock-mobile-splitter dock-mobile-splitter-${dir}${collapsedSlot ? " dock-hidden" : ""}`;
    splitDom.splitterEl.setAttribute("aria-orientation", dir === "horizontal" ? "vertical" : "horizontal");

    const primaryCollapsed = collapsedSlot === "primary";
    const secondaryCollapsed = collapsedSlot === "secondary";

    splitDom.primaryPaneEl.classList.toggle("dock-hidden", primaryCollapsed);
    splitDom.secondaryPaneEl.classList.toggle("dock-hidden", secondaryCollapsed);
    splitDom.primaryPaneEl.setAttribute("data-active-panel", ms.primaryPanelId);
    splitDom.primaryPaneEl.setAttribute("data-active-kind", callbacks.inferPanelKind(ms.primaryPanelId) || "");
    splitDom.secondaryPaneEl.setAttribute("data-active-panel", ms.secondaryPanelId);
    splitDom.secondaryPaneEl.setAttribute("data-active-kind", callbacks.inferPanelKind(ms.secondaryPanelId) || "");

    if (primaryCollapsed) {
      updateMobileCollapsedBar(doc, splitDom.primaryCollapsedBar, "primary", dir, ms.primaryPanelId, resolveLabel);
      callbacks.rescueRegisteredNodesIn(splitDom.primaryPaneEl);
    } else {
      splitDom.primaryCollapsedBar.el.classList.add("dock-hidden");
    }

    if (secondaryCollapsed) {
      updateMobileCollapsedBar(doc, splitDom.secondaryCollapsedBar, "secondary", dir, ms.secondaryPanelId, resolveLabel);
      callbacks.rescueRegisteredNodesIn(splitDom.secondaryPaneEl);
    } else {
      splitDom.secondaryCollapsedBar.el.classList.add("dock-hidden");
    }

    applyRatioToDom(ms.ratio);

    const barHelpers = {
      resolveLabel,
      inferPanelKind: callbacks.inferPanelKind,
      onMobileFilesToggle: callbacks.onMobileFilesToggle,
      onNewTerminal: callbacks.onNewTerminal,
      focusSlot,
    };

    if (!primaryCollapsed) {
      const primaryLeaf = buildTransientLeaf(ms.primaryPanelId, "mobile-split-primary");
      updateMobilePaneBar(doc, splitDom.primaryBar, "primary", dir, ms.primaryPanelId, primaryLeaf.id, collapsedSlot, barHelpers);
      callbacks.updateLeafDom(splitDom.primaryLeafDom, primaryLeaf, activeContentEls, activeToolsEls, {
        isMaximizedView: false,
        isMobileSplit: true,
        forcedActivePanelId: ms.primaryPanelId,
        mobileToolsHostEl: splitDom.primaryBar.toolsEl,
      });
    }

    if (!secondaryCollapsed) {
      const secondaryLeaf = buildTransientLeaf(ms.secondaryPanelId, "mobile-split-secondary");
      updateMobilePaneBar(doc, splitDom.secondaryBar, "secondary", dir, ms.secondaryPanelId, secondaryLeaf.id, collapsedSlot, barHelpers);
      callbacks.updateLeafDom(splitDom.secondaryLeafDom, secondaryLeaf, activeContentEls, activeToolsEls, {
        isMaximizedView: false,
        isMobileSplit: true,
        forcedActivePanelId: ms.secondaryPanelId,
        mobileToolsHostEl: splitDom.secondaryBar.toolsEl,
      });
    }

    syncFocusDom();
  }

  function setMobileSplit(spec) {
    if (state.destroyed) return null;
    if (spec === null || spec === undefined) {
      if (state.mobileSplit === null) return null;
      splitterCtrl.cancel();
      state.mobileSplit = null;
      callbacks.render();
      callbacks.onMobileSplitChange?.(null);
      callbacks.emitLayoutChange("mobile-split");
      return null;
    }

    if (!isPlainObject(spec)) return state.mobileSplit ? { ...state.mobileSplit } : null;
    const direction = spec.direction === "horizontal" ? "horizontal" : "vertical";
    const primaryPanelId = isValidIdString(spec.primaryPanelId) ? spec.primaryPanelId : null;
    const secondaryPanelId = isValidIdString(spec.secondaryPanelId) ? spec.secondaryPanelId : null;
    if (
      !primaryPanelId ||
      !secondaryPanelId ||
      primaryPanelId === secondaryPanelId ||
      !panelRegistry.has(primaryPanelId) ||
      !panelRegistry.has(secondaryPanelId)
    ) {
      return state.mobileSplit ? { ...state.mobileSplit } : null;
    }

    const ratio = clampRatio(
      spec.ratio,
      MIN_MOBILE_SPLIT_RATIO,
      MAX_MOBILE_SPLIT_RATIO,
      state.mobileSplit?.ratio ?? DEFAULT_MOBILE_SPLIT_RATIO
    );
    const collapsedSlot =
      spec.collapsedSlot === "primary" || spec.collapsedSlot === "secondary"
        ? spec.collapsedSlot
        : null;
    let focusedSlot =
      spec.focusedSlot === "primary" || spec.focusedSlot === "secondary"
        ? spec.focusedSlot
        : state.mobileSplit?.focusedSlot === "secondary"
          ? "secondary"
          : "primary";
    if (collapsedSlot && focusedSlot === collapsedSlot) {
      focusedSlot = collapsedSlot === "primary" ? "secondary" : "primary";
    }

    const prevPrimary = state.mobileSplit?.primaryPanelId || null;
    const prevSecondary = state.mobileSplit?.secondaryPanelId || null;
    const prevCollapsed = state.mobileSplit?.collapsedSlot || null;
    const hadMaximized = state.maximizedPanelId !== null;

    if (
      state.mobileSplit &&
      !hadMaximized &&
      state.mobileSplit.direction === direction &&
      state.mobileSplit.primaryPanelId === primaryPanelId &&
      state.mobileSplit.secondaryPanelId === secondaryPanelId &&
      state.mobileSplit.collapsedSlot === collapsedSlot &&
      Math.abs(state.mobileSplit.ratio - ratio) <= 1e-6
    ) {
      if (state.mobileSplit.focusedSlot !== focusedSlot) {
        state.mobileSplit = { ...state.mobileSplit, focusedSlot };
        syncFocusDom();
        callbacks.onMobileSplitChange?.({ ...state.mobileSplit });
      }
      return { ...state.mobileSplit };
    }

    if (collapsedSlot) splitterCtrl.cancel();
    if (hadMaximized) {
      state.maximizedPanelId = null;
      state.maximizedTransient = false;
    }

    state.mobileSplit = {
      direction,
      primaryPanelId,
      secondaryPanelId,
      ratio,
      focusedSlot,
      collapsedSlot,
    };
    callbacks.render();
    if (hadMaximized) callbacks.onMaximizeChange?.(null);

    // L1 fire onActivate only for panels newly becoming visible in an expanded slot
    const wasPrimaryVis = Boolean(prevPrimary && prevCollapsed !== "primary");
    const wasSecondaryVis = Boolean(prevSecondary && prevCollapsed !== "secondary");
    const wasVisibleInSplit = (id) =>
      (wasPrimaryVis && id === prevPrimary) || (wasSecondaryVis && id === prevSecondary);
    if (collapsedSlot !== "primary" && !wasVisibleInSplit(primaryPanelId)) {
      const pLeaf = findLeafByPanel(state.tree, primaryPanelId);
      panelRegistry.get(primaryPanelId)?.onActivate?.({
        panelId: primaryPanelId,
        leafId: pLeaf?.id || "mobile-split-primary",
      });
    }
    if (collapsedSlot !== "secondary" && !wasVisibleInSplit(secondaryPanelId)) {
      const sLeaf = findLeafByPanel(state.tree, secondaryPanelId);
      panelRegistry.get(secondaryPanelId)?.onActivate?.({
        panelId: secondaryPanelId,
        leafId: sLeaf?.id || "mobile-split-secondary",
      });
    }

    callbacks.onMobileSplitChange?.({ ...state.mobileSplit });
    callbacks.emitLayoutChange("mobile-split");
    return { ...state.mobileSplit };
  }

  function handlePanelRenamed(oldId, newId) {
    if (mobileSplitDom) {
      if (mobileSplitDom.primaryLeafDom.renderedPortalFor === oldId) {
        mobileSplitDom.primaryLeafDom.renderedPortalFor = newId;
      }
      if (mobileSplitDom.secondaryLeafDom.renderedPortalFor === oldId) {
        mobileSplitDom.secondaryLeafDom.renderedPortalFor = newId;
      }
    }
    if (state.mobileSplit) {
      if (state.mobileSplit.primaryPanelId === oldId) {
        state.mobileSplit = { ...state.mobileSplit, primaryPanelId: newId };
      }
      if (state.mobileSplit.secondaryPanelId === oldId) {
        state.mobileSplit = { ...state.mobileSplit, secondaryPanelId: newId };
      }
    }
  }

  function clearSilent() {
    splitterCtrl.cancel();
    state.mobileSplit = null;
  }

  return {
    buildTransientLeaf,
    focusSlot,
    handlePortalTargetFocus,
    setMobileSplit,
    getMobileSplit: () => (state.mobileSplit ? { ...state.mobileSplit } : null),
    reconcileAfterRemoval,
    validateBeforeRender,
    renderSplitLayer,
    handlePanelRenamed,
    hasDom: () => Boolean(mobileSplitDom),
    clearSilent,
    destroy: () => splitterCtrl.cancel(),
  };
}
