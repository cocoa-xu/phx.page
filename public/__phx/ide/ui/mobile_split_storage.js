// Context-bound mobile split storage adapter delegating all state and persistence
// ownership to public/__phx/ide/dock/mobile_split.js.

import {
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
  readSavedMobileLayoutMode as readSavedModeFromEnv,
  saveMobileLayoutMode as saveModeToEnv,
  readSavedMobileSplitRatio as readSavedRatioFromEnv,
  saveMobileSplitRatio as saveRatioToEnv,
  readSavedMobileSplitPair as readSavedPairFromEnv,
  saveMobileSplitPair as savePairToEnv,
  clearSavedMobileSplitPair as clearSavedPairInEnv,
  getEffectiveMobileSplitKeys as getEffectiveSplitKeys,
  hydrateSavedMobileSplitPrefs as hydrateSplitPrefs,
  resolveMobileCodePanelId as resolveCodePanelId,
  resolveMobileTerminalPanelId as resolveTermPanelId,
  resolveMobilePanelIdForKey as resolvePanelIdForKey,
  pickFallbackMobilePanelId,
  getActiveMobileContentPanelId as getActiveContentPanelId,
  buildMobileSplitSpec as buildSplitSpec,
  blurUnfocusedMobileSplitIframes as blurUnfocusedIframes,
} from "../dock/mobile_split.js";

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
};

export function createMobileSplitStorage(ctx) {
  const doc = ctx.doc;
  const m = ensureMobileState(ctx);
  const env = ctx.stores?.runtimeEnv;
  const previewFrame = ctx.$("preview-frame");
  const debuggerFrame = ctx.$("debugger-frame");
  const getDock = () => ctx.state.dock;

  function readSavedMobileLayoutMode() {
    return readSavedModeFromEnv(env);
  }

  function saveMobileLayoutMode(mode) {
    saveModeToEnv(env, mode);
  }

  function readSavedMobileSplitRatio() {
    return readSavedRatioFromEnv(env);
  }

  function saveMobileSplitRatio(ratio) {
    saveRatioToEnv(env, m, ratio);
  }

  function readSavedMobileSplitPair() {
    return readSavedPairFromEnv(env);
  }

  function saveMobileSplitPair(primaryKey, secondaryKey) {
    savePairToEnv(env, m, primaryKey, secondaryKey);
  }

  function clearSavedMobileSplitPair() {
    clearSavedPairInEnv(env, m);
  }

  function getEffectiveMobileSplitKeys(mode) {
    return getEffectiveSplitKeys(m, mode);
  }

  function hydrateSavedMobileSplitPrefs() {
    hydrateSplitPrefs(env, m);
  }

  function resolveMobileCodePanelId() {
    return resolveCodePanelId(getDock(), m);
  }

  function resolveMobileTerminalPanelId() {
    return resolveTermPanelId(getDock(), m);
  }

  function resolveMobilePanelIdForKey(logicalKey, excludePanelId = null) {
    return resolvePanelIdForKey(getDock(), m, logicalKey, excludePanelId);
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
    return getActiveContentPanelId(ctx.state.mobileActiveMode, getDock(), m);
  }

  function buildMobileSplitSpec(mode, primaryPanelId, secondaryPanelId) {
    return buildSplitSpec(m, mode, primaryPanelId, secondaryPanelId);
  }

  function blurUnfocusedMobileSplitIframes(focusedPanelId) {
    blurUnfocusedIframes(doc, previewFrame, debuggerFrame, focusedPanelId);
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
