// Split DOM creation, node parking/rescue, active-leaf tracking, and binary tree reconciliation.

import {
  MIN_SPLIT_RATIO,
  MAX_SPLIT_RATIO,
  clampRatio,
  isValidIdString,
  findLeafById,
  findLeafByPanel,
  findFirstLeaf,
  findFirstLeafMatching,
} from "./tree_model.js";
import { setSplitRatioInTree } from "./tree_ops.js";

export function createDockLeafTracker({ state, panelRegistry, lastActiveLeafByKind }) {
  function inferPanelKind(panelId) {
    const desc = panelRegistry.get(panelId);
    if (desc && typeof desc.kind === "string" && desc.kind.length > 0) return desc.kind;
    if (typeof panelId === "string") {
      if (panelId.startsWith("file:")) return "file";
      if (panelId.startsWith("term:")) return "terminal";
    }
    return null;
  }

  function leafHasKind(leaf, kind) {
    return Boolean(
      leaf && Array.isArray(leaf.tabs) && leaf.tabs.some((tid) => inferPanelKind(tid) === kind)
    );
  }

  function recordActiveLeaf(leafId, panelId = null) {
    if (!leafId || !state.tree || !findLeafById(state.tree, leafId)) return;
    state.lastActiveLeafId = leafId;
    const kind = panelId ? inferPanelKind(panelId) : null;
    if (kind) lastActiveLeafByKind.set(kind, leafId);
  }

  function getActiveLeafId(preferredKind = null) {
    if (!state.tree) return null;
    if (preferredKind) {
      const remembered = lastActiveLeafByKind.get(preferredKind);
      if (remembered) {
        const leaf = findLeafById(state.tree, remembered);
        if (leaf && leafHasKind(leaf, preferredKind)) return leaf.id;
      }
      if (state.lastActiveLeafId) {
        const leaf = findLeafById(state.tree, state.lastActiveLeafId);
        if (leaf && leafHasKind(leaf, preferredKind)) return leaf.id;
      }
      const matching = findFirstLeafMatching(state.tree, (leaf) => leafHasKind(leaf, preferredKind));
      return matching ? matching.id : null;
    }
    if (state.lastActiveLeafId && findLeafById(state.tree, state.lastActiveLeafId)) {
      return state.lastActiveLeafId;
    }
    return findFirstLeaf(state.tree)?.id || null;
  }

  function getPanelLeafId(panelId) {
    if (!state.tree || !isValidIdString(panelId)) return null;
    return findLeafByPanel(state.tree, panelId)?.id || null;
  }

  return {
    inferPanelKind,
    leafHasKind,
    recordActiveLeaf,
    getActiveLeafId,
    getPanelLeafId,
  };
}

export function createTreeDomHelper({
  doc,
  parkEl,
  state,
  panelRegistry,
  callbacks,
}) {
  function parkElementIfOwned(el) {
    if (!el || !el.parentNode) {
      if (el) parkEl.appendChild(el);
      return;
    }
    if (el.parentNode !== parkEl) parkEl.appendChild(el);
  }

  function rescueRegisteredNodesIn(subtreeEl) {
    if (!subtreeEl) return;
    for (const desc of panelRegistry.values()) {
      if (desc.el && !desc.portalEl && subtreeEl.contains(desc.el)) {
        parkEl.appendChild(desc.el);
      }
      if (desc.headerToolsEl && subtreeEl.contains(desc.headerToolsEl)) {
        parkEl.appendChild(desc.headerToolsEl);
      }
    }
  }

  function parkInactiveElements(activeContentEls, activeToolsEls) {
    for (const desc of panelRegistry.values()) {
      if (desc.el && !desc.portalEl && !activeContentEls.has(desc.el)) {
        parkElementIfOwned(desc.el);
      }
      if (desc.headerToolsEl && !activeToolsEls.has(desc.headerToolsEl)) {
        parkElementIfOwned(desc.headerToolsEl);
      }
    }
  }

  function createSplitElement(splitNode) {
    const splitEl = doc.createElement("div");
    const firstSlot = doc.createElement("div");
    firstSlot.className = "dock-split-child dock-split-first";

    const splitterEl = doc.createElement("div");
    splitterEl.setAttribute("role", "separator");
    splitterEl.setAttribute("tabindex", "0");
    splitterEl.setAttribute("aria-valuemin", String(Math.round(MIN_SPLIT_RATIO * 100)));
    splitterEl.setAttribute("aria-valuemax", String(Math.round(MAX_SPLIT_RATIO * 100)));
    splitterEl.title = "Drag to resize (double-click to reset 50/50)";

    const secondSlot = doc.createElement("div");
    secondSlot.className = "dock-split-child dock-split-second";

    splitEl.appendChild(firstSlot);
    splitEl.appendChild(splitterEl);
    splitEl.appendChild(secondSlot);

    const dom = {
      el: splitEl,
      firstSlot,
      splitterEl,
      secondSlot,
      splitId: splitNode.id,
      dir: splitNode.dir,
    };

    splitterEl.addEventListener("pointerdown", (ev) => {
      callbacks.startSplitterDrag(ev, dom.splitId, dom.dir, splitEl, splitterEl, firstSlot, secondSlot);
    });
    splitterEl.addEventListener("dblclick", (ev) => {
      ev.preventDefault();
      const res = setSplitRatioInTree(state.tree, dom.splitId, 0.5);
      if (res.changed) {
        state.tree = res.tree;
        firstSlot.style.flex = "0.5 1 0%";
        secondSlot.style.flex = "0.5 1 0%";
        splitterEl.setAttribute("aria-valuenow", "50");
        callbacks.syncPortals();
        callbacks.save();
        callbacks.emitLayoutChange("resize");
      }
    });
    splitterEl.addEventListener("keydown", (ev) => {
      callbacks.handleSplitterKeydown(ev, dom.splitId, dom.dir, firstSlot, secondSlot, splitterEl);
    });

    splitEl._dockType = "split";
    splitEl._dockId = splitNode.id;
    splitEl._dockSplitDom = dom;
    return dom;
  }

  function reconcileNode(slotEl, node, activeContentEls, activeToolsEls) {
    const existing = slotEl.firstElementChild;

    if (node.type === "leaf") {
      let leafDom;
      if (existing && existing._dockType === "leaf" && existing._dockId === node.id) {
        leafDom = existing._dockLeafDom;
      } else {
        if (existing) {
          rescueRegisteredNodesIn(existing);
          existing.remove();
        }
        leafDom = callbacks.createLeafElement(node.id, false);
        slotEl.appendChild(leafDom.el);
      }
      callbacks.updateLeafDom(leafDom, node, activeContentEls, activeToolsEls, false);
      return;
    }

    if (node.type === "split") {
      let splitDom;
      if (existing && existing._dockType === "split" && existing._dockId === node.id) {
        splitDom = existing._dockSplitDom;
      } else {
        if (existing) {
          rescueRegisteredNodesIn(existing);
          existing.remove();
        }
        splitDom = createSplitElement(node);
        slotEl.appendChild(splitDom.el);
      }

      splitDom.splitId = node.id;
      splitDom.dir = node.dir;
      splitDom.el.className = `dock-split dock-split-${node.dir}`;
      splitDom.el.setAttribute("data-split-id", node.id);
      splitDom.el.setAttribute("data-dir", node.dir);

      splitDom.splitterEl.className = `dock-splitter dock-splitter-${node.dir}`;
      splitDom.splitterEl.setAttribute("data-split-id", node.id);
      splitDom.splitterEl.setAttribute(
        "aria-orientation",
        node.dir === "row" ? "vertical" : "horizontal"
      );
      splitDom.splitterEl.setAttribute("aria-valuenow", String(Math.round(node.ratio * 100)));

      const r = clampRatio(node.ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
      splitDom.firstSlot.style.flex = `${r} 1 0%`;
      splitDom.secondSlot.style.flex = `${1 - r} 1 0%`;

      reconcileNode(splitDom.firstSlot, node.first, activeContentEls, activeToolsEls);
      reconcileNode(splitDom.secondSlot, node.second, activeContentEls, activeToolsEls);
    }
  }

  return {
    rescueRegisteredNodesIn,
    parkInactiveElements,
    reconcileNode,
  };
}
