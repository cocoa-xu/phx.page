// Pure drop-zone geometry and immutable layout tree mutation operations.

import {
  MIN_SPLIT_RATIO,
  MAX_SPLIT_RATIO,
  MAX_TREE_DEPTH,
  VALID_DROP_ZONES,
  SPLIT_ZONES,
  clampRatio,
  isPlainObject,
  isValidIdString,
  collectPanelIds,
  collectNodeIds,
  makeUniqueNodeId,
  findLeafById,
  findLeafByPanel,
  getTreeDepth,
  getLeafDepth,
} from "./tree_model.js";

/**
 * Computes which of the 5 drop zones a cursor falls into inside a leaf body rect.
 * Center 40% x 40% ([0.30, 0.70] x [0.30, 0.70]) maps to "center",
 * and outer 30% edges map to "left", "right", "top", or "bottom".
 */
export function computeDropZone(rect, clientX, clientY) {
  if (!rect || rect.width <= 0 || rect.height <= 0) return null;
  const rx = (clientX - rect.left) / rect.width;
  const ry = (clientY - rect.top) / rect.height;
  if (rx < 0 || rx > 1 || ry < 0 || ry > 1) return null;

  if (rx >= 0.30 && rx <= 0.70 && ry >= 0.30 && ry <= 0.70) {
    return "center";
  }

  const dLeft = rx;
  const dRight = 1 - rx;
  const dTop = ry;
  const dBottom = 1 - ry;
  const minDist = Math.min(dLeft, dRight, dTop, dBottom);

  if (minDist === dLeft) return "left";
  if (minDist === dRight) return "right";
  if (minDist === dTop) return "top";
  return "bottom";
}

/**
 * Computes the viewport overlay rectangle for a leaf body rect and drop zone.
 */
export function computeDropOverlayRect(rect, zone) {
  if (!rect || rect.width <= 0 || rect.height <= 0 || !VALID_DROP_ZONES.has(zone)) {
    return null;
  }
  const halfW = rect.width / 2;
  const halfH = rect.height / 2;
  switch (zone) {
    case "center":
      return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
    case "left":
      return { left: rect.left, top: rect.top, width: halfW, height: rect.height };
    case "right":
      return { left: rect.left + halfW, top: rect.top, width: halfW, height: rect.height };
    case "top":
      return { left: rect.left, top: rect.top, width: rect.width, height: halfH };
    case "bottom":
      return { left: rect.left, top: rect.top + halfH, width: rect.width, height: halfH };
    default:
      return null;
  }
}

/**
 * Guards no-op and illegal drops (self-drop of single-tab leaf, center drop onto own
 * body without tab reorder, reordering to current index, or exceeding MAX_TREE_DEPTH).
 */
export function isNoOpDrop(tree, panelId, targetLeafId, zone, insertIndex = null) {
  if (!tree || !VALID_DROP_ZONES.has(zone)) return true;
  const sourceLeaf = findLeafByPanel(tree, panelId);
  const targetLeaf = findLeafById(tree, targetLeafId);
  if (!sourceLeaf || !targetLeaf) return true;

  if (sourceLeaf.id === targetLeaf.id) {
    if (sourceLeaf.tabs.length <= 1) {
      return true;
    }
    if (zone === "center") {
      if (typeof insertIndex !== "number" || !Number.isInteger(insertIndex)) {
        return true;
      }
      const curIdx = sourceLeaf.tabs.indexOf(panelId);
      const clamped = Math.max(0, Math.min(sourceLeaf.tabs.length, insertIndex));
      return clamped === curIdx || clamped === curIdx + 1;
    }
  }

  if (SPLIT_ZONES.has(zone)) {
    const depth = getLeafDepth(tree, targetLeafId);
    if (depth === -1 || depth + 1 > MAX_TREE_DEPTH) return true;
  }

  return false;
}

export function replaceLeafInTree(node, targetLeafId, replacer) {
  if (!isPlainObject(node)) return node;
  if (node.type === "leaf") {
    return node.id === targetLeafId ? replacer(node) : node;
  }
  if (node.type === "split") {
    const nextFirst = replaceLeafInTree(node.first, targetLeafId, replacer);
    const nextSecond = replaceLeafInTree(node.second, targetLeafId, replacer);
    if (nextFirst === node.first && nextSecond === node.second) return node;
    return { ...node, first: nextFirst, second: nextSecond };
  }
  return node;
}

export function removePanelAllowEmpty(node, panelId) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") {
    const idx = node.tabs.indexOf(panelId);
    if (idx === -1) return node;
    const nextTabs = node.tabs.filter((t) => t !== panelId);
    if (nextTabs.length === 0) return null;
    const nextActive =
      node.activeTab === panelId
        ? nextTabs[Math.min(idx, nextTabs.length - 1)]
        : node.activeTab;
    return { ...node, tabs: nextTabs, activeTab: nextActive };
  }
  if (node.type === "split") {
    const nextFirst = removePanelAllowEmpty(node.first, panelId);
    const nextSecond = removePanelAllowEmpty(node.second, panelId);
    if (!nextFirst && !nextSecond) return null;
    if (!nextFirst) return nextSecond;
    if (!nextSecond) return nextFirst;
    if (nextFirst === node.first && nextSecond === node.second) return node;
    return { ...node, first: nextFirst, second: nextSecond };
  }
  return node;
}

/**
 * Moves or docks an already-open panel to targetLeafId in one of the 5 zones,
 * automatically collapsing any emptied source leaf and its parent split.
 */
export function movePanelInTree(
  tree,
  panelId,
  targetLeafId,
  zone,
  { insertIndex = null, ratio = 0.5 } = {}
) {
  if (isNoOpDrop(tree, panelId, targetLeafId, zone, insertIndex)) {
    return { tree, changed: false };
  }

  const sourceLeaf = findLeafByPanel(tree, panelId);
  const targetLeaf = findLeafById(tree, targetLeafId);
  const usedIds = collectNodeIds(tree);
  const splitRatio = clampRatio(ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);

  // Case 1 same multi-tab leaf
  if (sourceLeaf.id === targetLeaf.id) {
    if (zone === "center") {
      // Reorder tabs in same leaf
      const nextTree = replaceLeafInTree(tree, targetLeaf.id, (leaf) => {
        const curIdx = leaf.tabs.indexOf(panelId);
        const filtered = leaf.tabs.filter((t) => t !== panelId);
        const rawTarget = Math.max(0, Math.min(leaf.tabs.length, insertIndex));
        const adjusted = rawTarget > curIdx ? rawTarget - 1 : rawTarget;
        const clamped = Math.max(0, Math.min(filtered.length, adjusted));
        filtered.splice(clamped, 0, panelId);
        return { ...leaf, tabs: filtered, activeTab: panelId };
      });
      return { tree: nextTree, changed: true };
    }

    // Split panel out of its own multi-tab leaf
    const nextTree = replaceLeafInTree(tree, targetLeaf.id, (leaf) => {
      const oldIdx = leaf.tabs.indexOf(panelId);
      const remainingTabs = leaf.tabs.filter((t) => t !== panelId);
      const remainingActive =
        leaf.activeTab === panelId
          ? remainingTabs[Math.min(oldIdx, remainingTabs.length - 1)]
          : leaf.activeTab;
      const remainingLeaf = {
        ...leaf,
        tabs: remainingTabs,
        activeTab: remainingActive,
      };
      const newLeaf = {
        type: "leaf",
        id: makeUniqueNodeId("leaf", usedIds),
        tabs: [panelId],
        activeTab: panelId,
      };
      const dir = zone === "left" || zone === "right" ? "row" : "col";
      const putFirst = zone === "left" || zone === "top";
      return {
        type: "split",
        id: makeUniqueNodeId("split", usedIds),
        dir,
        ratio: splitRatio,
        first: putFirst ? newLeaf : remainingLeaf,
        second: putFirst ? remainingLeaf : newLeaf,
      };
    });
    return { tree: nextTree, changed: true };
  }

  // Case 2 different source and target leaves
  // Step 1 remove panelId from source leaf and collapse if empty
  const collapsedTree = removePanelAllowEmpty(tree, panelId);
  if (!collapsedTree) return { tree, changed: false };

  // Step 2 insert panelId into targetLeaf
  const nextTree = replaceLeafInTree(collapsedTree, targetLeafId, (leaf) => {
    if (zone === "center") {
      const nextTabs = leaf.tabs.slice();
      if (typeof insertIndex === "number" && Number.isInteger(insertIndex)) {
        const clamped = Math.max(0, Math.min(nextTabs.length, insertIndex));
        nextTabs.splice(clamped, 0, panelId);
      } else {
        nextTabs.push(panelId);
      }
      return { ...leaf, tabs: nextTabs, activeTab: panelId };
    }

    const newLeaf = {
      type: "leaf",
      id: makeUniqueNodeId("leaf", usedIds),
      tabs: [panelId],
      activeTab: panelId,
    };
    const dir = zone === "left" || zone === "right" ? "row" : "col";
    const putFirst = zone === "left" || zone === "top";
    return {
      type: "split",
      id: makeUniqueNodeId("split", usedIds),
      dir,
      ratio: splitRatio,
      first: putFirst ? newLeaf : leaf,
      second: putFirst ? leaf : newLeaf,
    };
  });

  return { tree: nextTree, changed: true };
}

/**
 * Removes a panel from the tree and collapses emptied leaves or splits.
 * Refuses to remove the very last panel in the tree.
 */
export function removePanelFromTree(tree, panelId) {
  if (!tree) return { tree, changed: false };
  const open = collectPanelIds(tree);
  if (open.length <= 1 || !open.includes(panelId)) {
    return { tree, changed: false };
  }
  const nextTree = removePanelAllowEmpty(tree, panelId);
  if (!nextTree) return { tree, changed: false };
  return { tree: nextTree, changed: true };
}

/**
 * Activates a panel if it is currently open in the tree.
 */
export function activatePanelInTree(tree, panelId) {
  const leaf = findLeafByPanel(tree, panelId);
  if (!leaf) return { tree, changed: false, leafId: null };
  if (leaf.activeTab === panelId) return { tree, changed: false, leafId: leaf.id };
  const nextTree = replaceLeafInTree(tree, leaf.id, (cur) => ({
    ...cur,
    activeTab: panelId,
  }));
  return { tree: nextTree, changed: true, leafId: leaf.id };
}

/**
 * Updates a split node ratio, clamped strictly to [0.15, 0.85].
 */
export function setSplitRatioInTree(tree, splitId, ratio) {
  const clamped = clampRatio(ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
  let changed = false;

  function walk(node) {
    if (!isPlainObject(node)) return node;
    if (node.type === "split") {
      if (node.id === splitId) {
        if (Math.abs(node.ratio - clamped) < 1e-9) return node;
        changed = true;
        return { ...node, ratio: clamped };
      }
      const nextFirst = walk(node.first);
      const nextSecond = walk(node.second);
      if (nextFirst === node.first && nextSecond === node.second) return node;
      return { ...node, first: nextFirst, second: nextSecond };
    }
    return node;
  }

  const nextTree = walk(tree);
  return { tree: nextTree, changed };
}

function findRightmostLeaf(node) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") return node;
  if (node.type === "split") return findRightmostLeaf(node.second) || findRightmostLeaf(node.first);
  return null;
}

function resolveDefaultPlacement(tree, panelId, panelPlacementHint = null) {
  if (panelPlacementHint && isPlainObject(panelPlacementHint)) {
    const anchorLeaf = panelPlacementHint.anchorPanelId
      ? findLeafByPanel(tree, panelPlacementHint.anchorPanelId)
      : null;
    if (anchorLeaf) {
      return {
        targetLeafId: anchorLeaf.id,
        position: VALID_DROP_ZONES.has(panelPlacementHint.position)
          ? panelPlacementHint.position
          : "center",
        ratio: panelPlacementHint.ratio,
      };
    }
  }

  if (panelId === "agent") {
    const editorLeaf = findLeafByPanel(tree, "editor");
    if (editorLeaf) return { targetLeafId: editorLeaf.id, position: "bottom", ratio: 0.62 };
    return { targetLeafId: null, position: "bottom", ratio: 0.62 };
  }

  if (panelId === "editor") {
    const agentLeaf = findLeafByPanel(tree, "agent");
    if (agentLeaf) return { targetLeafId: agentLeaf.id, position: "top", ratio: 0.62 };
    return { targetLeafId: null, position: "left", ratio: 0.48 };
  }

  if (panelId === "debugger") {
    const previewLeaf = findLeafByPanel(tree, "preview");
    if (previewLeaf) return { targetLeafId: previewLeaf.id, position: "center", ratio: 0.5 };
    const logsLeaf = findLeafByPanel(tree, "logs");
    if (logsLeaf) return { targetLeafId: logsLeaf.id, position: "center", ratio: 0.5 };
    return { targetLeafId: null, position: "right", ratio: 0.5 };
  }

  if (panelId === "logs") {
    const previewLeaf = findLeafByPanel(tree, "preview");
    if (previewLeaf) return { targetLeafId: previewLeaf.id, position: "center", ratio: 0.5 };
    const dbgLeaf = findLeafByPanel(tree, "debugger");
    if (dbgLeaf) return { targetLeafId: dbgLeaf.id, position: "center", ratio: 0.5 };
    return { targetLeafId: null, position: "right", ratio: 0.5 };
  }

  if (panelId === "preview") {
    const dbgLeaf = findLeafByPanel(tree, "debugger");
    if (dbgLeaf) return { targetLeafId: dbgLeaf.id, position: "center", ratio: 0.5 };
    const logsLeaf = findLeafByPanel(tree, "logs");
    if (logsLeaf) return { targetLeafId: logsLeaf.id, position: "center", ratio: 0.5 };
    return { targetLeafId: null, position: "right", ratio: 0.48 };
  }

  return { targetLeafId: null, position: "right", ratio: 0.5 };
}

/**
 * Opens a closed panel into a sensible slot (or activates it if already open).
 * Supports explicit targetLeafId, position, and ratio overrides.
 */
export function openPanelInTree(
  tree,
  panelId,
  {
    targetLeafId = null,
    position = null,
    ratio = null,
    defaultPlacement = null,
    activate = true,
  } = {}
) {
  if (!isValidIdString(panelId)) return { tree, changed: false, leafId: null };

  // If tree is empty or null, bootstrap a single leaf
  if (!tree) {
    const leaf = { type: "leaf", id: "leaf-1", tabs: [panelId], activeTab: panelId };
    return { tree: leaf, changed: true, leafId: leaf.id };
  }

  // Already open -> activate its tab unless activate is false
  const existingLeaf = findLeafByPanel(tree, panelId);
  if (existingLeaf) {
    if (!activate) {
      return { tree, changed: false, leafId: existingLeaf.id };
    }
    return activatePanelInTree(tree, panelId);
  }

  const usedIds = collectNodeIds(tree);
  const fallbackPlan = resolveDefaultPlacement(tree, panelId, defaultPlacement);

  let resolvedTargetLeafId =
    targetLeafId && findLeafById(tree, targetLeafId) ? targetLeafId : fallbackPlan.targetLeafId;
  let resolvedPosition = VALID_DROP_ZONES.has(position) ? position : fallbackPlan.position;
  const resolvedRatio = clampRatio(
    typeof ratio === "number" ? ratio : fallbackPlan.ratio,
    MIN_SPLIT_RATIO,
    MAX_SPLIT_RATIO,
    0.5
  );

  // Guard depth limit by merging into target leaf if splitting would exceed MAX_TREE_DEPTH
  if (resolvedTargetLeafId && SPLIT_ZONES.has(resolvedPosition)) {
    const leafDepth = getLeafDepth(tree, resolvedTargetLeafId);
    if (leafDepth + 1 > MAX_TREE_DEPTH) {
      resolvedPosition = "center";
    }
  } else if (!resolvedTargetLeafId && SPLIT_ZONES.has(resolvedPosition)) {
    if (getTreeDepth(tree) + 1 > MAX_TREE_DEPTH) {
      const rightLeaf = findRightmostLeaf(tree);
      if (rightLeaf) {
        resolvedTargetLeafId = rightLeaf.id;
        resolvedPosition = "center";
      }
    }
  }

  // Attach to a specific leaf (merge or split leaf)
  if (resolvedTargetLeafId) {
    let createdLeafId = resolvedTargetLeafId;
    const nextTree = replaceLeafInTree(tree, resolvedTargetLeafId, (leaf) => {
      if (resolvedPosition === "center") {
        const nextTabs = [...leaf.tabs, panelId];
        return {
          ...leaf,
          tabs: nextTabs,
          activeTab: activate || !leaf.activeTab ? panelId : leaf.activeTab,
        };
      }
      const newLeaf = {
        type: "leaf",
        id: makeUniqueNodeId("leaf", usedIds),
        tabs: [panelId],
        activeTab: panelId,
      };
      createdLeafId = newLeaf.id;
      const dir = resolvedPosition === "left" || resolvedPosition === "right" ? "row" : "col";
      const putFirst = resolvedPosition === "left" || resolvedPosition === "top";
      return {
        type: "split",
        id: makeUniqueNodeId("split", usedIds),
        dir,
        ratio: resolvedRatio,
        first: putFirst ? newLeaf : leaf,
        second: putFirst ? leaf : newLeaf,
      };
    });
    return { tree: nextTree, changed: true, leafId: createdLeafId };
  }

  // Center without targetLeafId merges into the rightmost leaf
  if (resolvedPosition === "center") {
    const rightLeaf = findRightmostLeaf(tree);
    if (rightLeaf) {
      const nextTree = replaceLeafInTree(tree, rightLeaf.id, (leaf) => ({
        ...leaf,
        tabs: [...leaf.tabs, panelId],
        activeTab: activate || !leaf.activeTab ? panelId : leaf.activeTab,
      }));
      return { tree: nextTree, changed: true, leafId: rightLeaf.id };
    }
  }

  // Fallback splits the root node
  const newLeaf = {
    type: "leaf",
    id: makeUniqueNodeId("leaf", usedIds),
    tabs: [panelId],
    activeTab: panelId,
  };
  const dir = resolvedPosition === "left" || resolvedPosition === "right" ? "row" : "col";
  const putFirst = resolvedPosition === "left" || resolvedPosition === "top";
  const nextTree = {
    type: "split",
    id: makeUniqueNodeId("split", usedIds),
    dir,
    ratio: resolvedRatio,
    first: putFirst ? newLeaf : tree,
    second: putFirst ? tree : newLeaf,
  };
  return { tree: nextTree, changed: true, leafId: newLeaf.id };
}
