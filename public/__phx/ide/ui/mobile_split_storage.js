// Shared mobile layout constants, persisted split preferences, logical key mapping,
// and concrete panel ID resolution helpers.

import {
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
} from "../../../dock_layout.js";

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

export function createMobileSplitStorage(ctx) {
  const doc = ctx.doc;
  const m = ensureMobileState(ctx);
  const env = ctx.stores?.runtimeEnv;
  const previewFrame = ctx.$("preview-frame");
  const debuggerFrame = ctx.$("debugger-frame");
  const getDock = () => ctx.state.dock;

  function readPref(key, fallback = null) {
    const val = env?.readPref?.(key);
    return val === null || val === undefined ? fallback : val;
  }

  function readSavedMobileLayoutMode() {
    const raw = readPref(MOBILE_LAYOUT_STORAGE_KEY, "");
    return VALID_MOBILE_LAYOUT_MODES.has(raw) ? raw : "";
  }

  function saveMobileLayoutMode(mode) {
    if (!VALID_MOBILE_LAYOUT_MODES.has(mode)) return;
    env?.writePref?.(MOBILE_LAYOUT_STORAGE_KEY, mode);
  }

  function readSavedMobileSplitRatio() {
    const raw = readPref(MOBILE_SPLIT_RATIO_STORAGE_KEY, "");
    if (!raw) return DEFAULT_MOBILE_SPLIT_RATIO;
    return clampMobileSplitRatio(Number(raw));
  }

  function saveMobileSplitRatio(ratio) {
    const clamped = clampMobileSplitRatio(ratio);
    m.mobileSplitRatio = clamped;
    env?.writePref?.(MOBILE_SPLIT_RATIO_STORAGE_KEY, clamped.toFixed(4));
  }

  function readSavedMobileSplitPair() {
    const primary = readPref(MOBILE_SPLIT_PRIMARY_STORAGE_KEY);
    const secondary = readPref(MOBILE_SPLIT_SECONDARY_STORAGE_KEY);
    if (
      VALID_MOBILE_PANEL_KEYS.has(primary) &&
      VALID_MOBILE_PANEL_KEYS.has(secondary) &&
      primary !== secondary
    ) {
      return { primaryKey: primary, secondaryKey: secondary, customized: true };
    }
    return { primaryKey: null, secondaryKey: null, customized: false };
  }

  function saveMobileSplitPair(primaryKey, secondaryKey) {
    if (
      !VALID_MOBILE_PANEL_KEYS.has(primaryKey) ||
      !VALID_MOBILE_PANEL_KEYS.has(secondaryKey) ||
      primaryKey === secondaryKey
    ) {
      return;
    }
    m.mobileSplitPrimaryKey = primaryKey;
    m.mobileSplitSecondaryKey = secondaryKey;
    m.mobileSplitPairCustomized = true;
    env?.writePref?.(MOBILE_SPLIT_PRIMARY_STORAGE_KEY, primaryKey);
    env?.writePref?.(MOBILE_SPLIT_SECONDARY_STORAGE_KEY, secondaryKey);
  }

  function clearSavedMobileSplitPair() {
    m.mobileSplitPrimaryKey = null;
    m.mobileSplitSecondaryKey = null;
    m.mobileSplitPairCustomized = false;
    env?.removePref?.(MOBILE_SPLIT_PRIMARY_STORAGE_KEY);
    env?.removePref?.(MOBILE_SPLIT_SECONDARY_STORAGE_KEY);
  }

  function getEffectiveMobileSplitKeys(mode) {
    if (
      m.mobileSplitPairCustomized &&
      VALID_MOBILE_PANEL_KEYS.has(m.mobileSplitPrimaryKey) &&
      VALID_MOBILE_PANEL_KEYS.has(m.mobileSplitSecondaryKey) &&
      m.mobileSplitPrimaryKey !== m.mobileSplitSecondaryKey
    ) {
      return { primaryKey: m.mobileSplitPrimaryKey, secondaryKey: m.mobileSplitSecondaryKey };
    }
    return getDefaultMobileSplitKeys(mode);
  }

  function hydrateSavedMobileSplitPrefs() {
    if (m.storageHydrated) return;
    m.storageHydrated = true;
    m.mobileSplitRatio = readSavedMobileSplitRatio();
    const savedPair = readSavedMobileSplitPair();
    m.mobileSplitPrimaryKey = savedPair.primaryKey;
    m.mobileSplitSecondaryKey = savedPair.secondaryKey;
    m.mobileSplitPairCustomized = savedPair.customized;
  }

  function resolveMobileCodePanelId() {
    const dock = getDock();
    if (!dock) return m.lastFilePanelId;
    if (m.lastFilePanelId && m.lastFilePanelId.startsWith("file:") && dock.isPanelOpen(m.lastFilePanelId)) {
      return m.lastFilePanelId;
    }
    const openFiles = dock.getDynamicPanelIds("file:");
    if (openFiles.length > 0) {
      m.lastFilePanelId = openFiles[0];
      return m.lastFilePanelId;
    }
    const pendingFiles = dock
      .getPendingDynamicPanelIds()
      .filter((id) => id.startsWith("file:"));
    if (pendingFiles.length > 0) {
      m.lastFilePanelId = pendingFiles[0];
      return m.lastFilePanelId;
    }
    return null;
  }

  function resolveMobileTerminalPanelId() {
    const dock = getDock();
    if (!dock) return m.lastTermPanelId;
    if (m.lastTermPanelId && m.lastTermPanelId.startsWith("term:") && dock.isPanelOpen(m.lastTermPanelId)) {
      return m.lastTermPanelId;
    }
    const openTerms = dock.getDynamicPanelIds("term:");
    if (openTerms.length > 0) {
      m.lastTermPanelId = openTerms[0];
      return m.lastTermPanelId;
    }
    const pendingTerms = dock
      .getPendingDynamicPanelIds()
      .filter((id) => id.startsWith("term:"));
    if (pendingTerms.length > 0) {
      m.lastTermPanelId = pendingTerms[0];
      return m.lastTermPanelId;
    }
    return null;
  }

  function resolveMobilePanelIdForKey(logicalKey, excludePanelId = null) {
    if (!VALID_MOBILE_PANEL_KEYS.has(logicalKey)) return null;
    if (logicalKey === "code") {
      const codeId = resolveMobileCodePanelId();
      return codeId && codeId !== excludePanelId ? codeId : null;
    }
    if (logicalKey === "terminal") {
      const termId = resolveMobileTerminalPanelId();
      return termId && termId !== excludePanelId ? termId : null;
    }
    return logicalKey !== excludePanelId ? logicalKey : null;
  }

  function pickFallbackMobilePanelId(excludePanelId = null) {
    const candidates = ["preview", "agent", "logs", "database", "env", "debugger"];
    for (const id of candidates) {
      if (id !== excludePanelId) return id;
    }
    return "agent";
  }

  async function ensureMobileCodeFileOpen({ focus = true } = {}) {
    const dock = getDock();
    const existing = resolveMobileCodePanelId();
    if (existing && dock && !dock.getPendingDynamicPanelIds().includes(existing)) {
      return existing;
    }
    try {
      const wb = await ctx.modules.getWorkbench();
      const available = wb.getAllFiles();
      const target = available.includes(DEFAULT_ENTRY_FILE)
        ? DEFAULT_ENTRY_FILE
        : available[0] || DEFAULT_ENTRY_FILE;
      const opened = await wb.openFile(target, { focus });
      const panelId =
        typeof opened === "string" && opened.startsWith("file:") ? opened : `file:${target}`;
      m.lastFilePanelId = panelId;
      return panelId;
    } catch {
      return existing || null;
    }
  }

  function getActiveMobileContentPanelId() {
    if (ctx.state.mobileActiveMode === "single") {
      return m.mobileSinglePanelId || "preview";
    }
    const split = getDock()?.getMobileSplit?.();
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
    return m.mobileSplitFocusedSlot === "secondary"
      ? m.mobileSplitSecondaryPanelId || m.lastFilePanelId
      : m.mobileSplitPrimaryPanelId || "preview";
  }

  function buildMobileSplitSpec(mode, primaryPanelId, secondaryPanelId) {
    const direction = mode === "split-h" ? "horizontal" : "vertical";
    const collapsedSlot =
      m.mobileSplitCollapsedSlot === "primary" || m.mobileSplitCollapsedSlot === "secondary"
        ? m.mobileSplitCollapsedSlot
        : null;
    let focusedSlot = m.mobileSplitFocusedSlot === "secondary" ? "secondary" : "primary";
    if (collapsedSlot && focusedSlot === collapsedSlot) {
      focusedSlot = collapsedSlot === "primary" ? "secondary" : "primary";
    }
    return {
      direction,
      primaryPanelId,
      secondaryPanelId,
      ratio: m.mobileSplitRatio,
      focusedSlot,
      collapsedSlot,
    };
  }

  function blurUnfocusedMobileSplitIframes(focusedPanelId) {
    try {
      if (focusedPanelId !== "preview" && doc?.activeElement === previewFrame) {
        previewFrame?.blur?.();
      }
      if (focusedPanelId !== "debugger" && doc?.activeElement === debuggerFrame) {
        debuggerFrame?.blur?.();
      }
    } catch {}
  }

  return {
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
    ensureMobileCodeFileOpen,
    getActiveMobileContentPanelId,
    buildMobileSplitSpec,
    blurUnfocusedMobileSplitIframes,
  };
}
