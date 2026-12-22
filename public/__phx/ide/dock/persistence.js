// Schema-versioned localStorage layout persistence and ratio constants.

import {
  SCHEMA_VERSION,
  clampRatio,
  isPlainObject,
  isValidIdString,
  toValidPanelSet,
  createDefaultLayout,
  sanitizeTree,
} from "./tree_model.js";

export const DEFAULT_DOCK_STORAGE_KEY = "phx_poc_dock_layout_v3";
export const MIN_SIDEBAR_RATIO = 0.10;
export const MAX_SIDEBAR_RATIO = 0.35;
export const DEFAULT_SIDEBAR_RATIO = 0.17;
export const MIN_MOBILE_SPLIT_RATIO = 0.22;
export const MAX_MOBILE_SPLIT_RATIO = 0.78;
export const DEFAULT_MOBILE_SPLIT_RATIO = 0.48;

export function getDefaultStorage() {
  try {
    if (typeof globalThis !== "undefined" && globalThis.localStorage) {
      return globalThis.localStorage;
    }
  } catch {
    // Storage access blocked in strict sandbox environments
  }
  return null;
}

export function normalizeFallbackState(
  fallbackResult,
  validPanelIds,
  { allowDynamicPrefixes = null } = {}
) {
  const validSet = toValidPanelSet(validPanelIds);
  let rawTree = null;
  let sidebarOpen = true;
  let sidebarRatio = DEFAULT_SIDEBAR_RATIO;

  if (isPlainObject(fallbackResult)) {
    if (fallbackResult.type === "leaf" || fallbackResult.type === "split") {
      rawTree = fallbackResult;
    } else if (isPlainObject(fallbackResult.tree)) {
      rawTree = fallbackResult.tree;
      if (typeof fallbackResult.sidebarOpen === "boolean") {
        sidebarOpen = fallbackResult.sidebarOpen;
      }
      sidebarRatio = clampRatio(
        fallbackResult.sidebarRatio,
        MIN_SIDEBAR_RATIO,
        MAX_SIDEBAR_RATIO,
        DEFAULT_SIDEBAR_RATIO
      );
    }
  }

  let tree = sanitizeTree(rawTree, validSet, { allowDynamicPrefixes });
  if (!tree) {
    // Last-resort valid leaf from validPanelIds
    const firstValid = validSet ? Array.from(validSet)[0] : "editor";
    tree = firstValid
      ? {
          type: "leaf",
          id: "leaf-fallback",
          tabs: [firstValid],
          activeTab: firstValid,
        }
      : null;
  }

  return {
    v: SCHEMA_VERSION,
    tree,
    sidebarOpen,
    sidebarRatio,
    restored: false,
  };
}

/**
 * Persists layout tree and optional proportional sidebar state to storage.
 * Accepts either a state object ({ tree, sidebarOpen, sidebarRatio }) or a bare tree node.
 */
export function saveLayout(storageKey, state, storage = undefined) {
  const resolvedStorage = storage === undefined ? getDefaultStorage() : storage;
  if (!isValidIdString(storageKey) || !resolvedStorage) return false;

  let rawTree = null;
  let sidebarOpen = true;
  let sidebarRatio = DEFAULT_SIDEBAR_RATIO;

  if (isPlainObject(state)) {
    if (state.type === "leaf" || state.type === "split") {
      rawTree = state;
    } else if (isPlainObject(state.tree)) {
      rawTree = state.tree;
      if (typeof state.sidebarOpen === "boolean") {
        sidebarOpen = state.sidebarOpen;
      }
      sidebarRatio = clampRatio(
        state.sidebarRatio,
        MIN_SIDEBAR_RATIO,
        MAX_SIDEBAR_RATIO,
        DEFAULT_SIDEBAR_RATIO
      );
    }
  }

  const cleanTree = sanitizeTree(rawTree, null);
  if (!cleanTree) return false;

  const payload = {
    v: SCHEMA_VERSION,
    tree: cleanTree,
    sidebarOpen,
    sidebarRatio,
  };

  try {
    resolvedStorage.setItem(storageKey, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

/**
 * Loads, strictly validates, and sanitizes a saved layout from storage.
 * Rejects corrupt JSON, wrong schema versions, non-finite ratios, excessive depth,
 * empty trees, unknown panel IDs, and duplicate panel IDs.
 */
export function loadLayout(
  storageKey,
  validPanelIds,
  fallbackFactory = createDefaultLayout,
  storage = undefined,
  { allowDynamicPrefixes = null } = {}
) {
  const resolvedStorage = storage === undefined ? getDefaultStorage() : storage;
  const buildFallback = () => {
    const fb = typeof fallbackFactory === "function" ? fallbackFactory() : createDefaultLayout();
    return normalizeFallbackState(fb, validPanelIds, { allowDynamicPrefixes });
  };

  if (!isValidIdString(storageKey) || !resolvedStorage) {
    return buildFallback();
  }

  let rawText = null;
  try {
    rawText = resolvedStorage.getItem(storageKey);
  } catch {
    return buildFallback();
  }

  if (typeof rawText !== "string" || rawText.length === 0) {
    return buildFallback();
  }

  let parsed = null;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return buildFallback();
  }

  if (!isPlainObject(parsed) || parsed.v !== SCHEMA_VERSION) {
    return buildFallback();
  }

  const cleanTree = sanitizeTree(parsed.tree, validPanelIds, {
    rejectInvalidRatio: true,
    allowDynamicPrefixes,
  });
  if (!cleanTree) {
    return buildFallback();
  }

  const fallbackDefaults = buildFallback();
  const sidebarOpen =
    typeof parsed.sidebarOpen === "boolean" ? parsed.sidebarOpen : fallbackDefaults.sidebarOpen;
  const sidebarRatio = clampRatio(
    parsed.sidebarRatio,
    MIN_SIDEBAR_RATIO,
    MAX_SIDEBAR_RATIO,
    fallbackDefaults.sidebarRatio
  );

  return {
    v: SCHEMA_VERSION,
    tree: cleanTree,
    sidebarOpen,
    sidebarRatio,
    restored: true,
  };
}

export function clearLayout(storageKey, storage = undefined) {
  const resolvedStorage = storage === undefined ? getDefaultStorage() : storage;
  if (!isValidIdString(storageKey) || !resolvedStorage) return false;
  try {
    resolvedStorage.removeItem(storageKey);
    return true;
  } catch {
    return false;
  }
}

export function resolveInitialDockState({
  initialLayout,
  storageKey,
  resolvedStorage,
  defaultLayoutFactory,
  validPanelIds,
  resolvedDynamicPrefixes,
  initialSidebarOpen,
  initialSidebarRatio,
}) {
  let tree;
  let sidebarOpen = typeof initialSidebarOpen === "boolean" ? initialSidebarOpen : true;
  let sidebarRatio = clampRatio(
    initialSidebarRatio,
    MIN_SIDEBAR_RATIO,
    MAX_SIDEBAR_RATIO,
    DEFAULT_SIDEBAR_RATIO
  );

  if (initialLayout) {
    const normalized = normalizeFallbackState(initialLayout, validPanelIds, {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = normalized.tree;
    if (
      initialSidebarOpen === undefined &&
      isPlainObject(initialLayout) &&
      typeof initialLayout.sidebarOpen === "boolean"
    ) {
      sidebarOpen = initialLayout.sidebarOpen;
    }
    if (
      initialSidebarRatio === undefined &&
      isPlainObject(initialLayout) &&
      typeof initialLayout.sidebarRatio === "number"
    ) {
      sidebarRatio = normalized.sidebarRatio;
    }
  } else if (storageKey) {
    const loaded = loadLayout(storageKey, validPanelIds, defaultLayoutFactory, resolvedStorage, {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = loaded.tree;
    if (initialSidebarOpen === undefined) sidebarOpen = loaded.sidebarOpen;
    if (initialSidebarRatio === undefined) sidebarRatio = loaded.sidebarRatio;
  } else {
    const normalized = normalizeFallbackState(defaultLayoutFactory(), validPanelIds, {
      allowDynamicPrefixes: resolvedDynamicPrefixes,
    });
    tree = normalized.tree;
  }

  return { tree, sidebarOpen, sidebarRatio };
}
