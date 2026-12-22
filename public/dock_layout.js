// Thin public facade for the dockable panel and split layout engine.

export { ensureDockStyles } from "./__phx/ide/dock/icons.js";

export {
  SCHEMA_VERSION,
  DEFAULT_DYNAMIC_PREFIXES,
  MIN_SPLIT_RATIO,
  MAX_SPLIT_RATIO,
  MAX_TREE_DEPTH,
  clampRatio,
  createDefaultLayout,
  cloneTree,
  collectPanelIds,
  collectNodeIds,
  findLeafById,
  findLeafByPanel,
  findSplitById,
  findFirstLeaf,
  findFirstLeafMatching,
  renamePanelInTree,
  getTreeDepth,
  validateTree,
  sanitizeTree,
} from "./__phx/ide/dock/tree_model.js";

export {
  computeDropZone,
  computeDropOverlayRect,
  isNoOpDrop,
  movePanelInTree,
  removePanelFromTree,
  activatePanelInTree,
  setSplitRatioInTree,
  openPanelInTree,
} from "./__phx/ide/dock/tree_ops.js";

export {
  DEFAULT_DOCK_STORAGE_KEY,
  MIN_SIDEBAR_RATIO,
  MAX_SIDEBAR_RATIO,
  DEFAULT_SIDEBAR_RATIO,
  MIN_MOBILE_SPLIT_RATIO,
  MAX_MOBILE_SPLIT_RATIO,
  DEFAULT_MOBILE_SPLIT_RATIO,
  saveLayout,
  loadLayout,
  clearLayout,
} from "./__phx/ide/dock/persistence.js";

export { createDockLayout } from "./__phx/ide/dock/reconciler.js";
