// Pure binary split layout tree model, queries, validation, and sanitization.

export const SCHEMA_VERSION = 1;
export const DEFAULT_DYNAMIC_PREFIXES = ["file:", "term:"];
export const MIN_SPLIT_RATIO = 0.15;
export const MAX_SPLIT_RATIO = 0.85;
export const MAX_TREE_DEPTH = 12;

export const VALID_DIRS = new Set(["row", "col"]);
export const VALID_DROP_ZONES = new Set(["center", "left", "right", "top", "bottom"]);
export const SPLIT_ZONES = new Set(["left", "right", "top", "bottom"]);

export function clampRatio(
  ratio,
  min = MIN_SPLIT_RATIO,
  max = MAX_SPLIT_RATIO,
  fallback = 0.5
) {
  if (typeof ratio !== "number" || !Number.isFinite(ratio)) return fallback;
  if (ratio < min) return min;
  if (ratio > max) return max;
  return ratio;
}

export function isPlainObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function isValidIdString(v) {
  return typeof v === "string" && v.length > 0 && v.length <= 512 && !/[\x00-\x1f\x7f]/.test(v);
}

export function normalizeDynamicPrefixes(prefixes) {
  if (!Array.isArray(prefixes) || prefixes.length === 0) return null;
  const clean = prefixes.filter((p) => typeof p === "string" && p.length > 0);
  return clean.length > 0 ? clean : null;
}

export function matchesDynamicPrefix(id, prefixes) {
  if (!prefixes || !isValidIdString(id)) return false;
  for (const prefix of prefixes) {
    if (id.length > prefix.length && id.startsWith(prefix)) return true;
  }
  return false;
}

export function normalizeSplitDirToZone(dir) {
  if (typeof dir !== "string") return null;
  const d = dir.trim().toLowerCase();
  if (d === "right") return "right";
  if (d === "left") return "left";
  if (d === "down" || d === "bottom") return "bottom";
  if (d === "up" || d === "top") return "top";
  if (d === "center") return "center";
  return null;
}

export function toValidPanelSet(validPanelIds) {
  if (!validPanelIds) return null;
  if (validPanelIds instanceof Set) return validPanelIds;
  if (Array.isArray(validPanelIds)) return new Set(validPanelIds);
  if (isPlainObject(validPanelIds)) return new Set(Object.keys(validPanelIds));
  return null;
}

/**
 * Default workbench layout with left editor/agent vertical split (0.48)
 * and right stage leaf holding preview, debugger, and logs (0.52).
 */
export function createDefaultLayout() {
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
        id: "leaf-editor",
        tabs: ["editor"],
        activeTab: "editor",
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
      tabs: ["preview", "debugger", "logs"],
      activeTab: "preview",
    },
  };
}

export function cloneTree(node) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") {
    return {
      type: "leaf",
      id: String(node.id),
      tabs: Array.isArray(node.tabs) ? node.tabs.slice() : [],
      activeTab: typeof node.activeTab === "string" ? node.activeTab : "",
    };
  }
  if (node.type === "split") {
    return {
      type: "split",
      id: String(node.id),
      dir: node.dir === "col" ? "col" : "row",
      ratio: clampRatio(node.ratio),
      first: cloneTree(node.first),
      second: cloneTree(node.second),
    };
  }
  return null;
}

export function collectPanelIds(node, out = []) {
  if (!isPlainObject(node)) return out;
  if (node.type === "leaf") {
    if (Array.isArray(node.tabs)) {
      for (const id of node.tabs) out.push(id);
    }
    return out;
  }
  if (node.type === "split") {
    collectPanelIds(node.first, out);
    collectPanelIds(node.second, out);
  }
  return out;
}

export function collectNodeIds(node, out = new Set()) {
  if (!isPlainObject(node)) return out;
  if (isValidIdString(node.id)) out.add(node.id);
  if (node.type === "split") {
    collectNodeIds(node.first, out);
    collectNodeIds(node.second, out);
  }
  return out;
}

export function makeUniqueNodeId(prefix, usedIds) {
  let n = 1;
  while (usedIds.has(`${prefix}-${n}`)) n += 1;
  const id = `${prefix}-${n}`;
  usedIds.add(id);
  return id;
}

export function findLeafById(node, leafId) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") return node.id === leafId ? node : null;
  if (node.type === "split") {
    return findLeafById(node.first, leafId) || findLeafById(node.second, leafId);
  }
  return null;
}

export function findLeafByPanel(node, panelId) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") {
    return Array.isArray(node.tabs) && node.tabs.includes(panelId) ? node : null;
  }
  if (node.type === "split") {
    return findLeafByPanel(node.first, panelId) || findLeafByPanel(node.second, panelId);
  }
  return null;
}

export function findSplitById(node, splitId) {
  if (!isPlainObject(node) || node.type !== "split") return null;
  if (node.id === splitId) return node;
  return findSplitById(node.first, splitId) || findSplitById(node.second, splitId);
}

export function findFirstLeaf(node) {
  if (!isPlainObject(node)) return null;
  if (node.type === "leaf") return node;
  if (node.type === "split") return findFirstLeaf(node.first) || findFirstLeaf(node.second);
  return null;
}

export function findFirstLeafMatching(node, predicate) {
  if (!isPlainObject(node) || typeof predicate !== "function") return null;
  if (node.type === "leaf") return predicate(node) ? node : null;
  if (node.type === "split") {
    return (
      findFirstLeafMatching(node.first, predicate) ||
      findFirstLeafMatching(node.second, predicate)
    );
  }
  return null;
}

export function getLeafDepth(node, leafId, depth = 0) {
  if (!isPlainObject(node)) return -1;
  if (node.type === "leaf") return node.id === leafId ? depth : -1;
  if (node.type === "split") {
    const l = getLeafDepth(node.first, leafId, depth + 1);
    if (l !== -1) return l;
    return getLeafDepth(node.second, leafId, depth + 1);
  }
  return -1;
}

/**
 * Atomically swaps oldId to newId across all leaves (tabs + activeTab) in a tree.
 */
export function renamePanelInTree(node, oldId, newId) {
  if (
    !isPlainObject(node) ||
    !isValidIdString(oldId) ||
    !isValidIdString(newId) ||
    oldId === newId
  ) {
    return { tree: node, changed: false };
  }
  if (findLeafByPanel(node, newId)) {
    return { tree: node, changed: false };
  }
  let changed = false;

  function walk(cur) {
    if (!isPlainObject(cur)) return cur;
    if (cur.type === "leaf") {
      if (!Array.isArray(cur.tabs) || !cur.tabs.includes(oldId)) return cur;
      changed = true;
      const nextTabs = cur.tabs.map((t) => (t === oldId ? newId : t));
      const nextActive = cur.activeTab === oldId ? newId : cur.activeTab;
      return { ...cur, tabs: nextTabs, activeTab: nextActive };
    }
    if (cur.type === "split") {
      const nextFirst = walk(cur.first);
      const nextSecond = walk(cur.second);
      if (nextFirst === cur.first && nextSecond === cur.second) return cur;
      return { ...cur, first: nextFirst, second: nextSecond };
    }
    return cur;
  }

  const nextTree = walk(node);
  return { tree: nextTree, changed };
}

export function getTreeDepth(node, depth = 0) {
  if (!isPlainObject(node)) return depth;
  if (depth > MAX_TREE_DEPTH + 1) return depth;
  if (node.type === "leaf") return depth;
  if (node.type === "split") {
    return Math.max(
      getTreeDepth(node.first, depth + 1),
      getTreeDepth(node.second, depth + 1)
    );
  }
  return depth;
}

/**
 * Strict validator checking structural and semantic invariants without mutating.
 */
export function validateTree(node, validPanelIds = null, { allowDynamicPrefixes = null } = {}) {
  const errors = [];
  const validSet = toValidPanelSet(validPanelIds);
  const dynPrefixes = normalizeDynamicPrefixes(allowDynamicPrefixes);
  const seenPanels = new Set();
  const seenNodeIds = new Set();

  function walk(cur, depth) {
    if (depth > MAX_TREE_DEPTH) {
      errors.push(`Exceeded max tree depth (${MAX_TREE_DEPTH})`);
      return;
    }
    if (!isPlainObject(cur)) {
      errors.push("Node must be a plain object");
      return;
    }
    if (!isValidIdString(cur.id)) {
      errors.push("Node missing valid id");
    } else if (seenNodeIds.has(cur.id)) {
      errors.push(`Duplicate node id (${cur.id})`);
    } else {
      seenNodeIds.add(cur.id);
    }

    if (cur.type === "leaf") {
      if (!Array.isArray(cur.tabs) || cur.tabs.length === 0) {
        errors.push(`Leaf ${cur.id || "?"} has empty or invalid tabs`);
        return;
      }
      for (const tabId of cur.tabs) {
        if (!isValidIdString(tabId)) {
          errors.push(`Invalid tab id in leaf ${cur.id || "?"}`);
          continue;
        }
        if (validSet && !validSet.has(tabId) && !matchesDynamicPrefix(tabId, dynPrefixes)) {
          errors.push(`Unknown panel id (${tabId})`);
        }
        if (seenPanels.has(tabId)) {
          errors.push(`Duplicate panel id (${tabId})`);
        } else {
          seenPanels.add(tabId);
        }
      }
      if (typeof cur.activeTab !== "string" || !cur.tabs.includes(cur.activeTab)) {
        errors.push(`Leaf ${cur.id || "?"} activeTab not in tabs`);
      }
      return;
    }

    if (cur.type === "split") {
      if (!VALID_DIRS.has(cur.dir)) {
        errors.push(`Split ${cur.id || "?"} has invalid dir`);
      }
      if (
        typeof cur.ratio !== "number" ||
        !Number.isFinite(cur.ratio) ||
        cur.ratio < MIN_SPLIT_RATIO ||
        cur.ratio > MAX_SPLIT_RATIO
      ) {
        errors.push(`Split ${cur.id || "?"} has out-of-range or invalid ratio`);
      }
      walk(cur.first, depth + 1);
      walk(cur.second, depth + 1);
      return;
    }

    errors.push(`Unknown node type (${String(cur.type)})`);
  }

  walk(node, 0);
  if (seenPanels.size === 0) {
    errors.push("Tree contains no open panels");
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Recursive sanitizer and normalizer rejecting corrupt structures,
 * stripping unknown or duplicate panel IDs, collapsing empty leaves,
 * clamping split ratios to [0.15, 0.85], and ensuring unique node IDs.
 */
export function sanitizeTree(
  rawNode,
  validPanelIds = null,
  { rejectInvalidRatio = false, allowDynamicPrefixes = null } = {}
) {
  const validSet = toValidPanelSet(validPanelIds);
  const dynPrefixes = normalizeDynamicPrefixes(allowDynamicPrefixes);
  const seenPanels = new Set();
  const seenNodeIds = new Set();
  let aborted = false;

  function cleanNodeId(rawId, prefix) {
    if (isValidIdString(rawId) && !seenNodeIds.has(rawId)) {
      seenNodeIds.add(rawId);
      return rawId;
    }
    return makeUniqueNodeId(prefix, seenNodeIds);
  }

  function walk(cur, depth) {
    if (aborted) return null;
    if (depth > MAX_TREE_DEPTH) {
      aborted = true;
      return null;
    }
    if (!isPlainObject(cur)) return null;

    if (cur.type === "leaf") {
      if (!Array.isArray(cur.tabs)) return null;
      const tabs = [];
      for (const rawId of cur.tabs) {
        if (!isValidIdString(rawId)) continue;
        if (validSet && !validSet.has(rawId) && !matchesDynamicPrefix(rawId, dynPrefixes)) continue;
        if (seenPanels.has(rawId)) continue;
        seenPanels.add(rawId);
        tabs.push(rawId);
      }
      if (tabs.length === 0) return null;
      const activeTab =
        typeof cur.activeTab === "string" && tabs.includes(cur.activeTab)
          ? cur.activeTab
          : tabs[0];
      return {
        type: "leaf",
        id: cleanNodeId(cur.id, "leaf"),
        tabs,
        activeTab,
      };
    }

    if (cur.type === "split") {
      if (!VALID_DIRS.has(cur.dir)) {
        aborted = true;
        return null;
      }
      const ratioFinite = typeof cur.ratio === "number" && Number.isFinite(cur.ratio);
      if (!ratioFinite && rejectInvalidRatio) {
        aborted = true;
        return null;
      }
      const ratio = clampRatio(cur.ratio, MIN_SPLIT_RATIO, MAX_SPLIT_RATIO, 0.5);
      const id = cleanNodeId(cur.id, "split");
      const first = walk(cur.first, depth + 1);
      const second = walk(cur.second, depth + 1);
      if (aborted) return null;
      if (!first && !second) return null;
      if (!first) return second;
      if (!second) return first;
      return {
        type: "split",
        id,
        dir: cur.dir,
        ratio,
        first,
        second,
      };
    }

    aborted = true;
    return null;
  }

  const result = walk(rawNode, 0);
  if (aborted || !result) return null;
  return result;
}
