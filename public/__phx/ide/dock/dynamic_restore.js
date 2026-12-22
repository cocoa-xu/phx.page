// Dynamic panel pending placeholders, tree reconciliation, and async restoration.

import {
  isPlainObject,
  matchesDynamicPrefix,
  collectPanelIds,
  findLeafByPanel,
  findFirstLeafMatching,
} from "./tree_model.js";
import { normalizeFallbackState } from "./persistence.js";

export function resolveDynamicPlacement(tree, kind, desc, leafHasKind) {
  if (desc?.defaultPlacement && isPlainObject(desc.defaultPlacement)) {
    return { targetLeafId: null, position: null, ratio: null, defaultPlacement: desc.defaultPlacement };
  }
  if (kind === "file") {
    const editorLeaf = findLeafByPanel(tree, "editor");
    if (editorLeaf) return { targetLeafId: editorLeaf.id, position: "center", ratio: 0.5, defaultPlacement: null };
    const agentLeaf = findLeafByPanel(tree, "agent");
    if (agentLeaf) return { targetLeafId: agentLeaf.id, position: "top", ratio: 0.62, defaultPlacement: null };
    const termLeaf = findFirstLeafMatching(tree, (leaf) => leafHasKind(leaf, "terminal"));
    if (termLeaf) return { targetLeafId: termLeaf.id, position: "top", ratio: 0.65, defaultPlacement: null };
    return { targetLeafId: null, position: "left", ratio: 0.48, defaultPlacement: null };
  }
  if (kind === "terminal") {
    const fileLeaf = findFirstLeafMatching(tree, (leaf) => leafHasKind(leaf, "file"));
    if (fileLeaf) return { targetLeafId: fileLeaf.id, position: "bottom", ratio: 0.65, defaultPlacement: null };
    const editorLeaf = findLeafByPanel(tree, "editor");
    if (editorLeaf) return { targetLeafId: editorLeaf.id, position: "bottom", ratio: 0.65, defaultPlacement: null };
    return { targetLeafId: null, position: "bottom", ratio: 0.68, defaultPlacement: null };
  }
  return { targetLeafId: null, position: "right", ratio: 0.5, defaultPlacement: null };
}

export function findFallbackStaticPanelId(panelRegistry, excludeId) {
  const preferred = ["preview", "agent", "logs", "debugger", "editor"];
  for (const id of preferred) {
    if (id !== excludeId && panelRegistry.has(id) && !panelRegistry.get(id)?.dynamic) return id;
  }
  for (const [id, desc] of panelRegistry.entries()) {
    if (id !== excludeId && !desc?.dynamic) return id;
  }
  return null;
}

export function attachPanelFocusTracking({
  state,
  panelFocusCleanups,
  callbacks,
  idHolder,
  el,
}) {
  if (!el || typeof el.addEventListener !== "function") return;
  const onFocusOrPointer = () => {
    if (state.destroyed) return;
    const curId = idHolder.id;
    const ms = state.mobileSplit;
    if (ms) {
      if (ms.primaryPanelId === curId && ms.collapsedSlot !== "primary") {
        callbacks.focusMobileSplitSlot("primary");
      } else if (ms.secondaryPanelId === curId && ms.collapsedSlot !== "secondary") {
        callbacks.focusMobileSplitSlot("secondary");
      }
    }
    const leaf = findLeafByPanel(state.tree, curId);
    if (!leaf) return;
    callbacks.recordActiveLeaf(leaf.id, curId);
    callbacks.onActivePanelChange?.({ panelId: curId, leafId: leaf.id });
  };
  el.addEventListener("pointerdown", onFocusOrPointer, { passive: true });
  el.addEventListener("focusin", onFocusOrPointer);
  panelFocusCleanups.set(idHolder.id, () => {
    el.removeEventListener("pointerdown", onFocusOrPointer);
    el.removeEventListener("focusin", onFocusOrPointer);
  });
}

export function derivePendingSpec(panelId) {
  if (panelId.startsWith("file:")) {
    const rel = panelId.slice(5);
    const title = rel.split("/").pop() || rel;
    return {
      id: panelId,
      title,
      tooltip: rel,
      icon: "file",
      kind: "file",
      closable: true,
      dirty: false,
    };
  }
  if (panelId.startsWith("term:")) {
    const suffix = panelId.slice(5);
    const title = /^\d+$/.test(suffix) ? `Terminal ${suffix}` : suffix || "Terminal";
    return {
      id: panelId,
      title,
      tooltip: title,
      icon: "terminal",
      kind: "terminal",
      closable: true,
      dirty: false,
    };
  }
  return {
    id: panelId,
    title: panelId,
    tooltip: panelId,
    icon: null,
    kind: "dynamic",
    closable: true,
    dirty: false,
  };
}

export function createDynamicRestoreController({
  doc,
  state,
  panelRegistry,
  pendingDynamicIds,
  closingPanels,
  visiblePanels,
  resolvedDynamicPrefixes,
  defaultLayoutFactory,
  callbacks,
}) {
  function isDynamicPanelDescriptor(panelId, desc) {
    return Boolean(
      desc?.dynamic ||
        desc?.isDynamic ||
        desc?.pending ||
        matchesDynamicPrefix(panelId, resolvedDynamicPrefixes)
    );
  }

  function createPendingPlaceholderEl(panelId, title) {
    const el = doc.createElement("div");
    el.className = "dock-portal-panel dock-pending-placeholder";
    el.setAttribute("data-panel-id", panelId);
    el.setAttribute("data-pending-panel", "1");
    el.textContent = `Restoring ${title}...`;
    return el;
  }

  function registerPendingPlaceholder(panelId) {
    if (panelRegistry.has(panelId)) return;
    const spec = derivePendingSpec(panelId);
    const placeholderEl = createPendingPlaceholderEl(panelId, spec.title);
    const host = callbacks.getPortalHost();
    host.appendChild(placeholderEl);
    callbacks.hidePortalElement(panelId, placeholderEl);
    const idHolder = { id: panelId };
    panelRegistry.set(panelId, {
      ...spec,
      iconEl: spec.icon,
      portalEl: placeholderEl,
      dynamic: true,
      pending: true,
      idHolder,
    });
    pendingDynamicIds.add(panelId);
  }

  function reconcileDynamicPanelsForTree(nextTree) {
    const nextIds = new Set(collectPanelIds(nextTree));

    for (const [id, desc] of Array.from(panelRegistry.entries())) {
      if (!isDynamicPanelDescriptor(id, desc)) continue;
      if (nextIds.has(id)) continue;
      if (closingPanels.has(id)) continue;

      closingPanels.add(id);
      try {
        if (visiblePanels.has(id)) {
          visiblePanels.delete(id);
          try {
            desc?.onVisibilityChange?.(false, { panelId: id, leafId: null });
          } catch (err) {
            console.error(`[dock] onVisibilityChange(false) error for ${id}`, err);
          }
        }
        pendingDynamicIds.delete(id);
        if (!desc?.pending && typeof desc?.onClose === "function") {
          try {
            desc.onClose(id);
          } catch (err) {
            console.error(`[dock] onClose error for ${id}`, err);
          }
        }
        callbacks.unregisterDynamicPanel(id);
      } finally {
        closingPanels.delete(id);
      }
    }

    for (const id of Array.from(pendingDynamicIds)) {
      if (!nextIds.has(id)) pendingDynamicIds.delete(id);
    }
    for (const id of nextIds) {
      if (!panelRegistry.has(id)) registerPendingPlaceholder(id);
    }
  }

  function getDynamicPanelIds(prefix = "") {
    const p = typeof prefix === "string" ? prefix : "";
    const openIds = state.tree ? new Set(collectPanelIds(state.tree)) : new Set();
    const out = [];
    for (const [id, desc] of panelRegistry.entries()) {
      if (!(desc?.dynamic || desc?.isDynamic) || desc?.pending) continue;
      if (!openIds.has(id)) continue;
      if (!p || id.startsWith(p)) out.push(id);
    }
    return out;
  }

  function getPendingDynamicPanelIds() {
    return Array.from(pendingDynamicIds);
  }

  function ensureNonEmptyTreeAfterRestore() {
    if (state.tree) return;
    const staticIds = new Set();
    for (const [id, desc] of panelRegistry.entries()) {
      if (!desc?.pending) staticIds.add(id);
    }
    if (staticIds.size > 0) {
      const fb = normalizeFallbackState(defaultLayoutFactory(), staticIds, {
        allowDynamicPrefixes: null,
      });
      state.tree = fb.tree;
    }
  }

  function applyResolvedDynamicResult(panelId, result, restored, pruned) {
    if (state.destroyed) return;
    if (!pendingDynamicIds.has(panelId)) {
      if (panelRegistry.has(panelId) && !panelRegistry.get(panelId).pending) {
        restored.push(panelId);
      }
      return;
    }
    if (isPlainObject(result) && (result.contentEl || result.portalEl || result.el || result.title)) {
      callbacks.registerDynamicPanel({ ...result, id: result.id || panelId });
      restored.push(result.id || panelId);
      return;
    }
    if (result === true && panelRegistry.has(panelId) && !panelRegistry.get(panelId).pending) {
      restored.push(panelId);
      return;
    }
    callbacks.prunePendingPanel(panelId);
    pruned.push(panelId);
  }

  function restorePendingDynamicPanels(resolver) {
    if (state.destroyed || typeof resolver !== "function" || pendingDynamicIds.size === 0) {
      return Promise.resolve({ restored: [], pruned: [] });
    }

    const ids = Array.from(pendingDynamicIds);
    const restored = [];
    const pruned = [];
    const asyncTasks = [];

    for (const id of ids) {
      if (state.destroyed) break;
      if (!pendingDynamicIds.has(id)) continue;
      let outcome;
      try {
        outcome = resolver(id);
      } catch (err) {
        console.error(`[dock] Failed restoring dynamic panel ${id}`, err);
        callbacks.prunePendingPanel(id);
        pruned.push(id);
        continue;
      }

      if (outcome && typeof outcome.then === "function") {
        asyncTasks.push(
          Promise.resolve(outcome)
            .then((val) => {
              applyResolvedDynamicResult(id, val, restored, pruned);
            })
            .catch((err) => {
              console.error(`[dock] Failed restoring dynamic panel ${id}`, err);
              if (!state.destroyed && pendingDynamicIds.has(id)) {
                callbacks.prunePendingPanel(id);
                pruned.push(id);
              }
            })
        );
      } else {
        applyResolvedDynamicResult(id, outcome, restored, pruned);
      }
    }

    if (asyncTasks.length === 0) {
      ensureNonEmptyTreeAfterRestore();
      callbacks.render();
      callbacks.save();
      callbacks.emitLayoutChange("restore");
      return Promise.resolve({ restored, pruned });
    }

    // Render placeholders immediately while async restorers settle
    callbacks.render();

    return Promise.all(asyncTasks).then(() => {
      if (state.destroyed) return { restored, pruned };
      ensureNonEmptyTreeAfterRestore();
      callbacks.render();
      callbacks.save();
      callbacks.emitLayoutChange("restore");
      return { restored, pruned };
    });
  }

  return {
    isDynamicPanelDescriptor,
    registerPendingPlaceholder,
    reconcileDynamicPanelsForTree,
    getDynamicPanelIds,
    getPendingDynamicPanelIds,
    restorePendingDynamicPanels,
  };
}
