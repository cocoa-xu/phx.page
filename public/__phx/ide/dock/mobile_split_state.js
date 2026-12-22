// Pure mobile split state constants, persisted preferences, and panel ID resolution helpers.

import {
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "./persistence.js";

export const DEFAULT_ENTRY_FILE = "lib/demo_web/live/home_live.ex";
export const DEFAULT_ENTRY_PANEL_ID = `file:${DEFAULT_ENTRY_FILE}`;

export const MOBILE_LAYOUT_STORAGE_KEY = "phx_mobile_layout_mode";
export const MOBILE_SPLIT_RATIO_STORAGE_KEY = "phx_mobile_split_ratio";
export const MOBILE_SPLIT_PRIMARY_STORAGE_KEY = "phx_mobile_split_primary";
export const MOBILE_SPLIT_SECONDARY_STORAGE_KEY = "phx_mobile_split_secondary";

export const VALID_MOBILE_LAYOUT_MODES = new Set(["single", "split-v", "split-h", "desktop"]);
export const VALID_MOBILE_PANEL_KEYS = new Set([
  "preview",
  "code",
  "database",
  "env",
  "logs",
  "debugger",
  "terminal",
  "agent",
]);
export const MOBILE_SECONDARY_PANELS = new Set(["database", "env", "logs", "debugger", "agent"]);

export function ensureMobileState(ctx) {
  if (!ctx.state.mobile) {
    ctx.state.mobile = {
      lastNonDesktopMobileMode: "single",
      mobileSinglePanelId: "preview",
      mobileSecondaryPanelId: DEFAULT_ENTRY_PANEL_ID,
      mobileSplitPrimaryKey: null,
      mobileSplitSecondaryKey: null,
      mobileSplitPairCustomized: false,
      mobileSplitPrimaryPanelId: "preview",
      mobileSplitSecondaryPanelId: DEFAULT_ENTRY_PANEL_ID,
      mobileSplitFocusedSlot: "primary",
      mobileSplitCollapsedSlot: null,
      lastFilePanelId: DEFAULT_ENTRY_PANEL_ID,
      lastTermPanelId: null,
      mobileSplitRatio: DEFAULT_MOBILE_SPLIT_RATIO,
      mobileApplyingLayout: false,
      mobilePanePickerSlot: "primary",
      storageHydrated: false,
    };
  }
  return ctx.state.mobile;
}

export function clampMobileSplitRatio(val) {
  const n = typeof val === "number" ? val : Number(val);
  if (!Number.isFinite(n)) return DEFAULT_MOBILE_SPLIT_RATIO;
  return Math.max(MIN_MOBILE_SPLIT_RATIO, Math.min(MAX_MOBILE_SPLIT_RATIO, n));
}

export function panelIdToLogicalKey(panelId) {
  if (typeof panelId !== "string" || !panelId) return null;
  if (panelId === "preview") return "preview";
  if (panelId === "code" || panelId.startsWith("file:")) return "code";
  if (panelId === "terminal" || panelId.startsWith("term:")) return "terminal";
  if (MOBILE_SECONDARY_PANELS.has(panelId)) return panelId;
  return null;
}

export function isSecondaryMobilePanel(panelId) {
  if (typeof panelId !== "string" || !panelId) return false;
  return MOBILE_SECONDARY_PANELS.has(panelId) || panelId.startsWith("term:");
}

export function getDefaultMobileSplitKeys(mode) {
  if (mode === "split-h") {
    return { primaryKey: "code", secondaryKey: "preview" };
  }
  return { primaryKey: "preview", secondaryKey: "code" };
}

function readEnvPref(env, key, fallback = null) {
  const val = env?.readPref?.(key);
  return val === null || val === undefined ? fallback : val;
}

export function readSavedMobileLayoutMode(env) {
  const raw = readEnvPref(env, MOBILE_LAYOUT_STORAGE_KEY, "");
  return VALID_MOBILE_LAYOUT_MODES.has(raw) ? raw : "";
}

export function saveMobileLayoutMode(env, mode) {
  if (!VALID_MOBILE_LAYOUT_MODES.has(mode)) return;
  env?.writePref?.(MOBILE_LAYOUT_STORAGE_KEY, mode);
}

export function readSavedMobileSplitRatio(env) {
  const raw = readEnvPref(env, MOBILE_SPLIT_RATIO_STORAGE_KEY, "");
  if (!raw) return DEFAULT_MOBILE_SPLIT_RATIO;
  return clampMobileSplitRatio(Number(raw));
}

export function saveMobileSplitRatio(env, mobileState, ratio) {
  const clamped = clampMobileSplitRatio(ratio);
  if (mobileState) mobileState.mobileSplitRatio = clamped;
  env?.writePref?.(MOBILE_SPLIT_RATIO_STORAGE_KEY, clamped.toFixed(4));
}

export function readSavedMobileSplitPair(env) {
  const primary = readEnvPref(env, MOBILE_SPLIT_PRIMARY_STORAGE_KEY);
  const secondary = readEnvPref(env, MOBILE_SPLIT_SECONDARY_STORAGE_KEY);
  if (
    VALID_MOBILE_PANEL_KEYS.has(primary) &&
    VALID_MOBILE_PANEL_KEYS.has(secondary) &&
    primary !== secondary
  ) {
    return { primaryKey: primary, secondaryKey: secondary, customized: true };
  }
  return { primaryKey: null, secondaryKey: null, customized: false };
}

export function saveMobileSplitPair(env, mobileState, primaryKey, secondaryKey) {
  if (
    !VALID_MOBILE_PANEL_KEYS.has(primaryKey) ||
    !VALID_MOBILE_PANEL_KEYS.has(secondaryKey) ||
    primaryKey === secondaryKey
  ) {
    return;
  }
  if (mobileState) {
    mobileState.mobileSplitPrimaryKey = primaryKey;
    mobileState.mobileSplitSecondaryKey = secondaryKey;
    mobileState.mobileSplitPairCustomized = true;
  }
  env?.writePref?.(MOBILE_SPLIT_PRIMARY_STORAGE_KEY, primaryKey);
  env?.writePref?.(MOBILE_SPLIT_SECONDARY_STORAGE_KEY, secondaryKey);
}

export function clearSavedMobileSplitPair(env, mobileState) {
  if (mobileState) {
    mobileState.mobileSplitPrimaryKey = null;
    mobileState.mobileSplitSecondaryKey = null;
    mobileState.mobileSplitPairCustomized = false;
  }
  env?.removePref?.(MOBILE_SPLIT_PRIMARY_STORAGE_KEY);
  env?.removePref?.(MOBILE_SPLIT_SECONDARY_STORAGE_KEY);
}

export function getEffectiveMobileSplitKeys(mobileState, mode) {
  if (
    mobileState?.mobileSplitPairCustomized &&
    VALID_MOBILE_PANEL_KEYS.has(mobileState.mobileSplitPrimaryKey) &&
    VALID_MOBILE_PANEL_KEYS.has(mobileState.mobileSplitSecondaryKey) &&
    mobileState.mobileSplitPrimaryKey !== mobileState.mobileSplitSecondaryKey
  ) {
    return {
      primaryKey: mobileState.mobileSplitPrimaryKey,
      secondaryKey: mobileState.mobileSplitSecondaryKey,
    };
  }
  return getDefaultMobileSplitKeys(mode);
}

export function hydrateSavedMobileSplitPrefs(env, mobileState) {
  if (!mobileState || mobileState.storageHydrated) return;
  mobileState.storageHydrated = true;
  mobileState.mobileSplitRatio = readSavedMobileSplitRatio(env);
  const savedPair = readSavedMobileSplitPair(env);
  mobileState.mobileSplitPrimaryKey = savedPair.primaryKey;
  mobileState.mobileSplitSecondaryKey = savedPair.secondaryKey;
  mobileState.mobileSplitPairCustomized = savedPair.customized;
}

export function resolveMobileCodePanelId(dock, mobileState) {
  if (!dock) return mobileState.lastFilePanelId;
  if (
    mobileState.lastFilePanelId &&
    mobileState.lastFilePanelId.startsWith("file:") &&
    dock.isPanelOpen(mobileState.lastFilePanelId)
  ) {
    return mobileState.lastFilePanelId;
  }
  const openFiles = dock.getDynamicPanelIds("file:");
  if (openFiles.length > 0) {
    mobileState.lastFilePanelId = openFiles[0];
    return mobileState.lastFilePanelId;
  }
  const pendingFiles = dock
    .getPendingDynamicPanelIds()
    .filter((id) => id.startsWith("file:"));
  if (pendingFiles.length > 0) {
    mobileState.lastFilePanelId = pendingFiles[0];
    return mobileState.lastFilePanelId;
  }
  return null;
}

export function resolveMobileTerminalPanelId(dock, mobileState) {
  if (!dock) return mobileState.lastTermPanelId;
  if (
    mobileState.lastTermPanelId &&
    mobileState.lastTermPanelId.startsWith("term:") &&
    dock.isPanelOpen(mobileState.lastTermPanelId)
  ) {
    return mobileState.lastTermPanelId;
  }
  const openTerms = dock.getDynamicPanelIds("term:");
  if (openTerms.length > 0) {
    mobileState.lastTermPanelId = openTerms[0];
    return mobileState.lastTermPanelId;
  }
  const pendingTerms = dock
    .getPendingDynamicPanelIds()
    .filter((id) => id.startsWith("term:"));
  if (pendingTerms.length > 0) {
    mobileState.lastTermPanelId = pendingTerms[0];
    return mobileState.lastTermPanelId;
  }
  return null;
}

export function resolveMobilePanelIdForKey(dock, mobileState, logicalKey, excludePanelId = null) {
  if (!VALID_MOBILE_PANEL_KEYS.has(logicalKey)) return null;
  if (logicalKey === "code") {
    const codeId = resolveMobileCodePanelId(dock, mobileState);
    return codeId && codeId !== excludePanelId ? codeId : null;
  }
  if (logicalKey === "terminal") {
    const termId = resolveMobileTerminalPanelId(dock, mobileState);
    return termId && termId !== excludePanelId ? termId : null;
  }
  return logicalKey !== excludePanelId ? logicalKey : null;
}

export function pickFallbackMobilePanelId(excludePanelId = null) {
  const candidates = ["preview", "agent", "logs", "database", "env", "debugger"];
  for (const id of candidates) {
    if (id !== excludePanelId) return id;
  }
  return "agent";
}

export function getActiveMobileContentPanelId(mobileActiveMode, dock, mobileState) {
  if (mobileActiveMode === "single") {
    return mobileState.mobileSinglePanelId || "preview";
  }
  const split = dock?.getMobileSplit?.();
  if (split) {
    const activeSlot =
      split.collapsedSlot === "primary"
        ? "secondary"
        : split.collapsedSlot === "secondary"
          ? "primary"
          : split.focusedSlot === "secondary"
            ? "secondary"
            : "primary";
    return activeSlot === "secondary" ? split.secondaryPanelId : split.primaryPanelId;
  }
  return mobileState.mobileSplitFocusedSlot === "secondary"
    ? mobileState.mobileSplitSecondaryPanelId || mobileState.lastFilePanelId
    : mobileState.mobileSplitPrimaryPanelId || "preview";
}

export function buildMobileSplitSpec(mobileState, mode, primaryPanelId, secondaryPanelId) {
  const direction = mode === "split-h" ? "horizontal" : "vertical";
  const collapsedSlot =
    mobileState.mobileSplitCollapsedSlot === "primary" ||
    mobileState.mobileSplitCollapsedSlot === "secondary"
      ? mobileState.mobileSplitCollapsedSlot
      : null;
  let focusedSlot = mobileState.mobileSplitFocusedSlot === "secondary" ? "secondary" : "primary";
  if (collapsedSlot && focusedSlot === collapsedSlot) {
    focusedSlot = collapsedSlot === "primary" ? "secondary" : "primary";
  }
  return {
    direction,
    primaryPanelId,
    secondaryPanelId,
    ratio: mobileState.mobileSplitRatio,
    focusedSlot,
    collapsedSlot,
  };
}

export function blurUnfocusedMobileSplitIframes(doc, previewFrame, debuggerFrame, focusedPanelId) {
  try {
    if (focusedPanelId !== "preview" && doc?.activeElement === previewFrame) {
      previewFrame?.blur?.();
    }
    if (focusedPanelId !== "debugger" && doc?.activeElement === debuggerFrame) {
      debuggerFrame?.blur?.();
    }
  } catch {
    // Ignore blur errors on detached or restricted frames
  }
}
