// Orchestrator for the Unified Free-Docking File Explorer + CodeMirror 6
// Editor Workbench. Wires helpers, context menu, file tree, and CM6 dock host
// with zero top-level DOM or storage I/O.

import { ensureWorkbenchStyles, normalizeRelPath } from "./editor_helpers.js";
import { createContextMenuController } from "./context_menu.js";
import { createFileTreeController } from "./file_tree_ops.js";
import { createCm6DockHost } from "./cm6_dock_host.js";

export function createEditorWorkbench({
  treeEl,
  dock = null,
  cm = null,
  tm = null,
  readFile,
  writeFile,
  onSaveMetric = () => {},
  onActiveFileChange = () => {},
  onDocOpened = () => {},
  onDocSaved = () => {},
  onDocClosed = () => {},
  onCrdtSaveFallback = null,
  onNewFile = null,
  onCreateFile = null,
  onNewFolder = null,
  onCreateFolder = null,
  onRenamePath = null,
  onDeletePath = null,
  onDuplicateFile = null,
  onDownloadPath = null,
  onUploadToDir = null,
  onDropEntries = null,
  onCopyPath = null,
  renderStatusSlot = null,
  injectStyles = true,
}) {
  const docObj = treeEl?.ownerDocument || (typeof document !== "undefined" ? document : null);
  const winObj = docObj?.defaultView || (typeof window !== "undefined" ? window : null);

  if (injectStyles && docObj) {
    ensureWorkbenchStyles(docObj);
  }

  // Pre-warm Shiki pure-JS TextMate highlighter immediately in background
  if (typeof tm?.ensureTmHighlighter === "function") {
    tm.ensureTmHighlighter().catch((e) => console.error("[tm] init failed", e));
  }

  const menuCtrl = createContextMenuController({ docObj, winObj });

  let treeCtrl = null;
  let host = null;

  function renderAll() {
    treeCtrl?.renderTree();
    host?.syncCodeSyncConflictUi();
  }

  function handleRenamedPath(rawOldPath, rawNewPath, isDir = false) {
    const oldPath = normalizeRelPath(rawOldPath);
    const newPath = normalizeRelPath(rawNewPath);
    if (!oldPath || !newPath || oldPath === newPath) return;

    treeCtrl.applyRenamedPath(oldPath, newPath, isDir);
    const activeChanged = host.applyRenamedPath(oldPath, newPath, isDir);
    renderAll();
    if (activeChanged) {
      onActiveFileChange(host.getActiveFile());
    }
  }

  function handleDeletedPath(rawRelPath, isDir = false) {
    const relPath = normalizeRelPath(rawRelPath);
    if (!relPath) return;

    treeCtrl.applyDeletedPath(relPath, isDir);
    host.applyDeletedPath(relPath, isDir);
    renderAll();
  }

  host = createCm6DockHost({
    docObj,
    winObj,
    dock,
    cm,
    tm,
    readFile,
    writeFile,
    callbacks: {
      onSaveMetric,
      onActiveFileChange,
      onDocOpened,
      onDocSaved,
      onDocClosed,
      onCrdtSaveFallback,
      renderStatusSlot,
      onDeletedPath: handleDeletedPath,
    },
    treeSync: {
      updateActiveTreeHighlight: () => treeCtrl?.updateActiveTreeHighlight(),
      syncDirtyTreeVisuals: (p) => treeCtrl?.syncDirtyTreeVisuals(p),
      syncConflictTreeVisuals: () => treeCtrl?.syncConflictTreeVisuals(),
      renderTree: () => treeCtrl?.renderTree(),
    },
  });

  treeCtrl = createFileTreeController({
    treeEl,
    docObj,
    winObj,
    menuCtrl,
    callbacks: {
      onSaveMetric,
      onNewFile,
      onCreateFile,
      onNewFolder,
      onCreateFolder,
      onRenamePath,
      onDeletePath,
      onDuplicateFile,
      onDownloadPath,
      onUploadToDir,
      onDropEntries,
      onCopyPath,
    },
    getActiveFile: () => host.getActiveFile(),
    isDirty: (p) => host.isPathDirty(p),
    hasConflict: (p) => host.hasConflict(p),
    openFile: (path, opts) => host.openFile(path, opts),
  });

  async function setFiles(files, defaultOpen = "lib/demo_web/live/home_live.ex") {
    treeCtrl.setAllFiles(files);
    const allFiles = treeCtrl.getAllFiles();
    const existingOpen =
      typeof dock?.getDynamicPanelIds === "function" ? dock.getDynamicPanelIds("file:") : [];
    const existingPending =
      typeof dock?.getPendingDynamicPanelIds === "function"
        ? dock.getPendingDynamicPanelIds().filter((id) => id.startsWith("file:"))
        : [];
    if (
      defaultOpen &&
      existingOpen.length === 0 &&
      existingPending.length === 0 &&
      !host.getActiveFile() &&
      allFiles.length > 0
    ) {
      const target = allFiles.includes(defaultOpen) ? defaultOpen : allFiles[0];
      await host.openFile(target);
    }
  }

  async function revealLocation(filePath, lineNumber = 1, colNumber = 1) {
    const clean = normalizeRelPath(filePath);
    if (!clean) return;
    treeCtrl.expandAncestors(clean);
    await host.openFile(clean, {
      focus: true,
      line: lineNumber || 1,
      col: colNumber || 1,
    });
  }

  function clearCache() {
    menuCtrl.closeContextMenu({ restoreFocus: false });
    treeCtrl.hideDropOverlay();
    treeCtrl.clearInlineEdit();
    host.clearCache();
    renderAll();
  }

  function destroy() {
    menuCtrl.closeContextMenu({ restoreFocus: false });
    treeCtrl.destroy();
    host.destroy();
  }

  return {
    setFiles,
    openFile: (rawPath, opts) => host.openFile(rawPath, opts),
    closeFile: (rawPath, opts) => host.closeFile(rawPath, opts),
    restoreFilePanel: (panelId) => host.restoreFilePanel(panelId),
    revealLocation,
    saveActive: () => host.savePath(host.getActiveFile()),
    savePath: (rawPath) => host.savePath(rawPath),
    saveAllDirtyOpenFiles: () => host.saveAllDirtyOpenFiles(),
    syncExternalFile: (rawPath, content, opts) => host.syncExternalFile(rawPath, content, opts),
    closeStaleNonTextPath: (rawRelPath) => host.closeStaleNonTextPath(rawRelPath),
    showCodeSyncConflictBanner: (conflicts) => host.showCodeSyncConflictBanner(conflicts),
    resolveCodeSyncConflict: (path, action) => host.resolveCodeSyncConflict(path, action),
    setCrdtBufferBridge: (bridge) => host.setCrdtBufferBridge(bridge),
    bindUnboundCrdtPanes: () => host.bindUnboundCrdtPanes(),
    unbindCrdtBuffer: (rawPath) => host.unbindCrdtBuffer(rawPath),
    rebindCrdtBuffer: (rawPath, handle) => host.rebindCrdtBuffer(rawPath, handle),
    updateRemoteCursors: (rawPath, cursors) => host.updateRemoteCursors(rawPath, cursors),
    updateAgentPresence: (rawPath, entries, source) => host.updateAgentPresence(rawPath, entries, source),
    getOpenTabDocs: () => host.getOpenTabDocs(),
    getActiveEditorContext: () => host.getActiveEditorContext(),
    scrollPathToLine: (rawPath, lineNumber) => host.scrollPathToLine(rawPath, lineNumber),
    getActiveCrdtDocKey: (rawPath) => host.getActiveCrdtDocKey(rawPath),
    getActiveFile: () => host.getActiveFile(),
    isPathDirty: (path) => host.isPathDirty(path),
    hasConflict: (path) => host.hasConflict(path),
    getAllFiles: () => treeCtrl.getAllFiles(),
    getDirtyFiles: () => host.getDirtyFiles(),
    getDirtyOpenPaths: () => host.getDirtyOpenPaths(),
    getLocalEditedPaths: () => host.getLocalEditedPaths(),
    getOpenDocs: () => host.getOpenDocs(),
    getViewsForPath: (relPath) => host.getViewsForPath(relPath),
    setLspExtensionFactory: (factory) => host.setLspExtensionFactory(factory),
    setFileStatusSlot: (rawPath, nodeOrFactory) => host.setFileStatusSlot(rawPath, nodeOrFactory),
    getStatusSlotEl: (rawPath) => host.getStatusSlotEl(rawPath),
    refreshStatusSlot: (rawPath) => host.refreshStatusSlot(rawPath),
    getCodeFontSize: () => host.getCodeFontSize(),
    setCodeFontSize: (size) => host.setCodeFontSize(size),
    stepCodeFontSize: (delta) => host.stepCodeFontSize(delta),
    resetCodeFontSize: () => host.resetCodeFontSize(),
    collapseAll: () => treeCtrl.collapseAll(),
    expandAll: () => treeCtrl.expandAll(),
    setEmptyDirs: (dirs) => treeCtrl.setEmptyDirs(dirs),
    getEmptyDirs: () => treeCtrl.getEmptyDirs(),
    handleRenamedPath,
    handleDeletedPath,
    startInlineRename: (rawPath, isDir) => treeCtrl.startInlineRename(rawPath, isDir),
    startInlineCreate: (rawDirPath, kind) => treeCtrl.startInlineCreate(rawDirPath, kind),
    closeContextMenu: (opts) => menuCtrl.closeContextMenu(opts),
    clearCache,
    destroy,
  };
}
