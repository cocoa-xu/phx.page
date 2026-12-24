// Unified Dock-Mode CodeMirror 6 Host managing document buffers, dock panel
// lifecycle, dirty fast-path updates, save/reload, LSP compartment updates,
// custom status slots, A-/A+ font controls, and conflict resolution.

import { normalizeRelPath, filePanelId, panelIdToRelPath, basenameOf } from "./editor_helpers.js";
import { createEditorCodeSyncConflictHelper, applyTextToYText } from "./cm6_yjs_binding.js";
import { getCmPrimitives, scrollViewToLocation, scrollViewToLineNonIntrusive, createCodeFontController } from "./cm6_theme_and_state.js";
import { createDockHostAgentBridge } from "./cm6_agent_presence.js";
import {
  populateExtraStatusSlot, buildDockFilePane, makeDockPanelSpec, syncDockDirtyVisuals,
  syncDockConflictUi, syncViewToContent, applyRenamedPathToHost, applyDeletedPathToHost,
  createPaneCrdtLifecycle,
} from "./cm6_dock_pane.js";

const normalizeLineEndings = (text) => String(text ?? "").replace(/\r\n?/g, "\n");

export function createCm6DockHost({
  docObj, winObj, dock = null, cm = null, tm = null, readFile, writeFile, callbacks, treeSync,
}) {
  const primitives = getCmPrimitives(cm);

  // Shared document buffer map keyed by normalized relative path
  const docs = new Map();
  const localEditedPaths = new Set();
  let cacheGen = 0;
  const loadPromises = new Map();

  // Unified Dock Mode panels keyed by file panel ID
  const dockPanes = new Map();
  let activeFilePath = null;
  const customStatusSlots = new Map();
  let lspExtensionFactory = null;
  let pendingExternalDocKey = null;
  let hadAnyConflictVisuals = false;
  let destroyed = false;
  const agentBridge = createDockHostAgentBridge({
    docs, dockPanes, primitives, cm, getActiveFile, getDocText, forEachPane,
    normalizeRelPath, filePanelId, scrollViewToLineNonIntrusive,
  });

  const fontCtrlApi = createCodeFontController({
    docObj,
    winObj,
    getFontCtrls: () => Array.from(dockPanes.values(), (p) => p.fontCtrl),
    onMeasure: () => {
      for (const ref of dockPanes.values()) {
        ref.view?.requestMeasure();
      }
    },
  });

  function getActiveFile() {
    if (activeFilePath && dockPanes.has(filePanelId(activeFilePath))) {
      return activeFilePath;
    }
    const first = dockPanes.values().next().value;
    return first ? first.path : null;
  }

  function isPathOpenInTabs(relPath) {
    const path = normalizeRelPath(relPath);
    if (!path) return false;
    return dockPanes.has(filePanelId(path));
  }

  function countViewsForPath(relPath) {
    let count = 0;
    for (const pane of dockPanes.values()) {
      if (pane.path === relPath && pane.view) count += 1;
    }
    return count;
  }

  function forEachPane(fn) {
    for (const pane of dockPanes.values()) {
      fn(pane);
    }
  }

  function getDocText(path, doc = docs.get(path)) {
    if (!doc) return "";
    if (doc.contentStale) {
      const liveView = dockPanes.get(filePanelId(path))?.view || null;
      if (liveView) {
        doc.content = liveView.state.doc.toString();
        doc.contentStale = false;
      }
    }
    return doc.content ?? "";
  }

  function updateDirtyVisuals(specificPath = null) {
    syncDockDirtyVisuals({ specificPath, docs, dockPanes, dock, treeSync });
  }

  function applyExternalContentToDoc(path, content, { nextDocKey = pendingExternalDocKey } = {}) {
    localEditedPaths.delete(path);
    const existing = docs.get(path);
    if (existing && !existing.loading) {
      existing.content = content;
      existing.savedContent = content;
      existing.dirty = false;
      existing.contentStale = false;
    } else {
      docs.set(path, {
        content,
        savedContent: content,
        dirty: false,
        loading: false,
        contentStale: false,
      });
    }
    const normContent = normalizeLineEndings(content);
    const openBuf = crdtCtrl.getOpenBuffer?.(path);
    const canReuse = Boolean(
      openBuf && openBuf.phase === "live" &&
      normalizeLineEndings(openBuf.getText?.() ?? openBuf.yText?.toString?.() ?? "") === normContent &&
      (!nextDocKey || openBuf.docKey === nextDocKey)
    );
    const crdtPanes = [];
    forEachPane((ref) => {
      if (ref.path !== path || !ref.view) return;
      if (ref.yjsBinding?.isBound?.() && canReuse && ref.yjsBinding.docKey === openBuf.docKey) {
        ref.yjsBinding.buffer = openBuf;
        return;
      }
      if (ref.yjsBinding || ref.crdtBindPromise) { crdtCtrl.rebuildPaneState(ref, content); crdtPanes.push(ref); }
      else syncViewToContent(ref.view, content, primitives);
    });
    if (crdtPanes.length > 0) {
      if (canReuse) {
        for (const ref of crdtPanes) ref.crdtBindPromise = crdtCtrl.bindPane(ref, { bufferHandle: openBuf });
      } else {
        crdtCtrl.closePath(path);
        if (crdtCtrl.hasBridge()) {
          for (const ref of crdtPanes) ref.crdtBindPromise = crdtCtrl.bindPane(ref, { existingDocKey: nextDocKey || null, skipProbe: !nextDocKey });
        }
      }
    }
    updateDirtyVisuals(path);
  }

  function disposeDockPane(panelId) {
    const paneRef = dockPanes.get(panelId);
    if (!paneRef) return false;
    const curPath = paneRef.path;
    if (paneRef.view) {
      const curDoc = docs.get(curPath);
      if (curDoc && curDoc.contentStale) {
        curDoc.content = paneRef.view.state.doc.toString();
        curDoc.contentStale = false;
      }
    }
    crdtCtrl.unbindPane(paneRef);
    dockPanes.delete(panelId);
    if (paneRef.view) {
      paneRef.view.destroy();
      paneRef.view = null;
    }
    if (countViewsForPath(curPath) === 0) {
      localEditedPaths.delete(curPath);
      codeSyncConflicts.clearPathConflict(curPath);
      crdtCtrl.closePath(curPath);
      callbacks.onDocClosed(curPath);
    }
    if (activeFilePath === curPath) {
      const nextPane = dockPanes.values().next().value;
      activeFilePath = nextPane ? nextPane.path : null;
      treeSync.updateActiveTreeHighlight();
      callbacks.onActiveFileChange(activeFilePath);
    }
    return true;
  }

  function forceCloseDockPanel(panelId) {
    if (typeof dock?.closeDynamicPanel === "function") {
      dock.closeDynamicPanel(panelId, { destroy: true, force: true });
    }
    if (dockPanes.has(panelId)) {
      disposeDockPane(panelId);
    }
  }

  function closeStaleNonTextPath(rawRelPath) {
    const relPath = normalizeRelPath(rawRelPath);
    if (!relPath) return false;
    loadPromises.delete(relPath);
    docs.delete(relPath);
    codeSyncConflicts.clearPathConflict(relPath);
    let closedAny = false;
    for (const [pid, paneRef] of Array.from(dockPanes.entries())) {
      if (paneRef.path !== relPath) continue;
      forceCloseDockPanel(pid);
      closedAny = true;
    }
    if (activeFilePath === relPath) {
      const nextPane = dockPanes.values().next().value;
      activeFilePath = nextPane ? nextPane.path : null;
      callbacks.onActiveFileChange(activeFilePath);
    }
    if (closedAny) {
      treeSync.renderTree();
      syncCodeSyncConflictUi();
    }
    return closedAny;
  }

  function syncCodeSyncConflictUi() {
    if (!docObj || destroyed) return;
    const hasAnyConflicts = codeSyncConflicts.getConflictPaths().length > 0;
    if (!hasAnyConflicts && !hadAnyConflictVisuals) return;
    syncDockConflictUi({ docObj, dockPanes, codeSyncConflicts, treeSync });
    hadAnyConflictVisuals = hasAnyConflicts;
  }

  const codeSyncConflicts = createEditorCodeSyncConflictHelper({
    isPathOpen: (path) => isPathOpenInTabs(path),
    getDoc: (path) => docs.get(path) || null,
    evictClosedDoc: (path) => {
      const existing = docs.get(path);
      if (existing && !existing.dirty) {
        docs.delete(path);
      }
    },
    applyExternalContent: (path, content) => applyExternalContentToDoc(path, content),
    adoptDiskBaseline: (path, remoteContent, kind) => {
      const existing = docs.get(path);
      if (!existing) return;
      existing.savedContent =
        kind === "deleted" ? null : typeof remoteContent === "string" ? remoteContent : null;
      const curText = getDocText(path, existing);
      existing.dirty = existing.savedContent === null ? true : normalizeLineEndings(curText) !== normalizeLineEndings(existing.savedContent);
      if (existing.dirty) localEditedPaths.add(path);
      else localEditedPaths.delete(path);
      updateDirtyVisuals(path);
    },
    closeNonTextPath: (path) => closeStaleNonTextPath(path),
    deleteOpenPath: (path) => callbacks.onDeletedPath(path, false),
    onConflictVisualsChange: () => syncCodeSyncConflictUi(),
  });

  const crdtCtrl = createPaneCrdtLifecycle({
    cm, tm, primitives, docs, localEditedPaths, dockPanes,
    getLspFactory: () => lspExtensionFactory,
    getDocText, savePath, updateDirtyVisuals, forEachPane,
    onSaveMetric: callbacks.onSaveMetric,
    onUnboundBindConflict: (p, remoteContent) => {
      codeSyncConflicts.showCodeSyncConflictBanner([{ path: p, kind: "modified", tag: "", remoteContent }]);
    },
    getCacheGen: () => cacheGen,
    isDestroyed: () => destroyed,
  });

  async function ensureDocLoaded(relPath) {
    const path = normalizeRelPath(relPath);
    if (!path) return null;
    const existing = docs.get(path);
    if (existing && !existing.loading) return existing;
    const inFlight = loadPromises.get(path);
    if (inFlight) return inFlight;

    const myGen = cacheGen;
    const doc = { content: "", savedContent: "", dirty: false, loading: true, contentStale: false };
    docs.set(path, doc);

    let promise = null;
    promise = (async () => {
      try {
        const content = await readFile(path);
        if (myGen !== cacheGen) return null;
        const cur = docs.get(path);
        if (cur !== doc) return cur && !cur.loading ? cur : null;
        Object.assign(doc, { content, savedContent: content, dirty: false, loading: false, contentStale: false });
        return doc;
      } catch (err) {
        if (myGen === cacheGen && docs.get(path) === doc) {
          doc.loading = false;
          docs.delete(path);
        }
        throw err;
      } finally {
        if (promise && loadPromises.get(path) === promise) loadPromises.delete(path);
      }
    })();

    loadPromises.set(path, promise);
    return promise;
  }

  function populateSlot(paneRef) {
    populateExtraStatusSlot(paneRef, { customStatusSlots, renderStatusSlot: callbacks.renderStatusSlot, savePath, getDocText });
  }

  function createPaneAndSpec(path, doc) {
    const paneRef = buildDockFilePane(path, doc, {
      docObj, cm, tm, primitives, fontCtrlApi, docs, localEditedPaths, dockPanes,
      getLspFactory: () => lspExtensionFactory, getDocText, savePath, updateDirtyVisuals,
      forEachPane, onSaveMetric: callbacks.onSaveMetric,
      onPaneFocused: (ref) => {
        if (activeFilePath !== ref.path) {
          activeFilePath = ref.path;
          treeSync.updateActiveTreeHighlight();
          callbacks.onActiveFileChange(ref.path);
        }
      },
      populateSlot,
    });
    agentBridge.applyInitialPresence(path, paneRef);
    const spec = makeDockPanelSpec(paneRef, doc, {
      onActivate: (ref) => {
        const curPath = ref.path;
        activeFilePath = curPath;
        treeSync.updateActiveTreeHighlight();
        if (!codeSyncConflicts.reopenBannerForPath(curPath)) syncCodeSyncConflictUi();
        callbacks.onActiveFileChange(curPath);
        ref.view?.requestMeasure();
      },
      onClose: (ref) => disposeDockPane(ref.panelId),
    });
    return { paneRef, spec };
  }

  async function openFile(rawPath, { splitRight = false, splitDir = null, targetLeafId = null, focus = true, activate = focus, line = null, col = null } = {}) {
    const path = normalizeRelPath(rawPath);
    if (!path) return null;
    const myGen = cacheGen;
    const loadedDoc = await ensureDocLoaded(path);
    if (myGen !== cacheGen || !loadedDoc) return null;

    const resolvedSplitDir = splitDir || (splitRight ? "right" : null);
    const panelId = filePanelId(path);
    let paneRef = dockPanes.get(panelId);

    if (!paneRef) {
      const built = createPaneAndSpec(path, loadedDoc);
      paneRef = built.paneRef;
      dock?.openDynamicPanel?.(built.spec, {
        targetLeafId,
        preferredGroupKind: "file",
        splitDir: resolvedSplitDir,
        focus: activate,
      });
      if (crdtCtrl.hasBridge()) paneRef.crdtBindPromise = crdtCtrl.bindPane(paneRef);
    } else {
      if (paneRef.view && !loadedDoc.contentStale && !paneRef.yjsBinding) {
        syncViewToContent(paneRef.view, loadedDoc.content, primitives);
      }
      dock?.openDynamicPanel?.(panelId, {
        targetLeafId,
        preferredGroupKind: "file",
        splitDir: resolvedSplitDir,
        focus: activate,
      });
      if (crdtCtrl.hasBridge() && !paneRef.yjsBinding && !paneRef.crdtBindPromise) {
        paneRef.crdtBindPromise = crdtCtrl.bindPane(paneRef);
      }
    }

    if (focus || activate) {
      activeFilePath = path;
    }
    treeSync.updateActiveTreeHighlight();
    syncCodeSyncConflictUi();
    const currentDoc = docs.get(path);
    if (currentDoc && !currentDoc.loading) {
      callbacks.onDocOpened(path, getDocText(path, currentDoc));
    }

    if (typeof line === "number" && line > 0) {
      scrollViewToLocation(paneRef.view, line, col, cm, primitives);
    } else if (focus && paneRef.view) {
      paneRef.view.focus();
    }
    return panelId;
  }

  async function restoreFilePanel(panelId) {
    if (!dock || typeof dock.registerDynamicPanel !== "function") return null;
    const relPath = panelIdToRelPath(panelId);
    if (!relPath) return null;
    const path = normalizeRelPath(relPath);
    if (!path) return null;

    const targetPanelId = filePanelId(path);
    if (dockPanes.has(targetPanelId)) {
      return true;
    }

    const myCacheGen = cacheGen;
    let loadedDoc = null;
    try {
      loadedDoc = await ensureDocLoaded(path);
    } catch {
      return null;
    }
    if (!loadedDoc || destroyed || myCacheGen !== cacheGen || !dock.isPanelOpen(panelId)) {
      return null;
    }
    if (dockPanes.has(targetPanelId)) {
      return true;
    }

    const { paneRef, spec } = createPaneAndSpec(path, loadedDoc);
    dock.registerDynamicPanel(spec);
    if (crdtCtrl.hasBridge()) paneRef.crdtBindPromise = crdtCtrl.bindPane(paneRef);
    if (!activeFilePath) {
      activeFilePath = path;
      treeSync.updateActiveTreeHighlight();
    }
    callbacks.onDocOpened(path, getDocText(path, loadedDoc));
    return true;
  }

  function closeFile(rawPath, { force = false } = {}) {
    const path = normalizeRelPath(rawPath);
    if (!path) return false;
    const panelId = filePanelId(path);
    if (!dockPanes.has(panelId)) return false;
    if (typeof dock?.closeDynamicPanel === "function") {
      return dock.closeDynamicPanel(panelId, { destroy: true, force });
    }
    return disposeDockPane(panelId);
  }

  async function savePath(rawPath) {
    const path = normalizeRelPath(rawPath || getActiveFile());
    if (!path) return;
    const doc = docs.get(path);
    if (!doc) return;
    const myGen = cacheGen;
    const mySeq = (doc.saveSeq || 0) + 1;
    doc.saveSeq = mySeq;
    const savedText = getDocText(path, doc);
    const paneRef = dockPanes.get(filePanelId(path));
    const isCrdtSave = Boolean(crdtCtrl.hasBridge() && paneRef?.yjsBinding);
    let checkpointedEarly = false, crdtCheckpointed = false;
    const runCheckpoint = async () => {
      const cpRes = await crdtCtrl.checkpointSave(path, savedText, paneRef);
      if (cpRes && cpRes.ok !== false && cpRes.status !== "not_open") crdtCheckpointed = true;
      return cpRes;
    };
    callbacks.onSaveMetric(`Saving ${basenameOf(path)}...`, "pending");
    const res = isCrdtSave
      ? await writeFile(path, savedText, { notifyCodeSync: false, onAfterDiskWrite: async () => { checkpointedEarly = true; await runCheckpoint(); } })
      : await writeFile(path, savedText);
    if (myGen !== cacheGen || docs.get(path) !== doc) return;
    if (doc.saveSeq === mySeq) doc.savedContent = savedText;
    const latestText = getDocText(path, doc);
    doc.dirty = normalizeLineEndings(latestText) !== normalizeLineEndings(doc.savedContent);
    if (!doc.dirty) { localEditedPaths.delete(path); codeSyncConflicts.clearPathConflict(path); }
    updateDirtyVisuals(path);
    if (isCrdtSave && !checkpointedEarly) await runCheckpoint();
    if (isCrdtSave && !crdtCheckpointed) callbacks.onCrdtSaveFallback?.(path);
    callbacks.onDocSaved(path, latestText);
    const timing =
      res && typeof res.totalMs === "number"
        ? ` (${res.totalMs} ms${typeof res.reloaderMs === "number" ? `, reloader ${res.reloaderMs} ms` : ""})`
        : "";
    callbacks.onSaveMetric(`Saved ${basenameOf(path)}${timing}`, "ok");
    return { ok: true, path, crdtCheckpointed };
  }

  function syncExternalFile(rawPath, content, { force = false, docKey = null, isSameDocCheckpoint = false, isMcpWrite = false } = {}) {
    const path = normalizeRelPath(rawPath);
    if (!path) return "not_open";
    const paneRef = dockPanes.get(filePanelId(path));
    const d = docs.get(path);
    const hasOpenDoc = Boolean(paneRef && d && !d.loading);
    if (hasOpenDoc) {
      const curText = getDocText(path, d);
      const sameText = normalizeLineEndings(curText) === normalizeLineEndings(content);
      if (sameText) {
        d.savedContent = content; d.dirty = false; localEditedPaths.delete(path);
        codeSyncConflicts.clearPathConflict(path); updateDirtyVisuals(path);
        return "checkpointed";
      }
      // For MCP writes on a live CRDT-bound buffer, update yText in-place via minimal diff
      // so docKey stays stable across peers with zero rebind/buf_probe time-travel race.
      const crdtBuf = paneRef.yjsBinding?.isBound?.() ? paneRef.yjsBinding.buffer : null;
      if (isMcpWrite && crdtBuf && crdtBuf.phase === "live" && crdtBuf.yText) {
        const bufNorm = normalizeLineEndings(crdtBuf.yText.toString());
        const savedNorm = normalizeLineEndings(d.savedContent ?? "");
        if (!force && (localEditedPaths.has(path) || crdtBuf.isDirty?.() || bufNorm !== savedNorm)) return "skipped_dirty";
        if (applyTextToYText(crdtBuf.yText, normalizeLineEndings(content), "mcp-sync")) {
          d.content = content; d.savedContent = content; d.dirty = false; d.contentStale = false;
          localEditedPaths.delete(path); codeSyncConflicts.clearPathConflict(path);
          updateDirtyVisuals(path);
          return "crdt_updated";
        }
      }
      if (isSameDocCheckpoint && paneRef.yjsBinding && (!docKey || paneRef.yjsBinding.docKey === docKey)) {
        d.savedContent = content;
        const differs = normalizeLineEndings(curText) !== normalizeLineEndings(content);
        if (!differs) localEditedPaths.delete(path);
        d.dirty = differs;
        codeSyncConflicts.clearPathConflict(path); updateDirtyVisuals(path);
        return "checkpointed";
      }
      if (!force && localEditedPaths.has(path)) return "skipped_dirty";
    }
    const effectiveForce = Boolean(force || !localEditedPaths.has(path));
    pendingExternalDocKey = docKey || null;
    try {
      const res = codeSyncConflicts.syncExternalFile(path, content, { force: effectiveForce });
      if (res === "reloaded") codeSyncConflicts.clearPathConflict(path);
      return res;
    } finally {
      pendingExternalDocKey = null;
    }
  }

  function getDirtyOpenPaths() {
    const out = new Set();
    for (const p of localEditedPaths) {
      const d = docs.get(p);
      if (d && !d.loading && d.dirty) out.add(p);
    }
    for (const ref of dockPanes.values()) {
      const d = docs.get(ref.path);
      if (d && !d.loading && (d.dirty || ref.yjsBinding?.buffer?.isDirty?.())) out.add(ref.path);
    }
    return Array.from(out);
  }

  async function saveAllDirtyOpenFiles() {
    const savedPaths = [], nonCrdtSavedPaths = [], failedPaths = [];
    for (const p of getDirtyOpenPaths()) {
      try { const res = await savePath(p); savedPaths.push(p); if (!res?.crdtCheckpointed) nonCrdtSavedPaths.push(p); }
      catch (err) { failedPaths.push({ path: p, error: err?.message || String(err) }); }
    }
    return { savedPaths, nonCrdtSavedPaths, failedPaths };
  }

  function applyRenamedPath(oldPath, newPath, isDir) {
    const res = applyRenamedPathToHost({
      oldPath, newPath, isDir, docs, localEditedPaths, customStatusSlots, dockPanes, dock, cm, tm,
      getLspFactory: () => lspExtensionFactory, getDocText, populateSlot, callbacks,
      onPaneRenamed: (prevP, nextP) => { crdtCtrl.renamePath(prevP, nextP); agentBridge.renamePath(prevP, nextP); },
      activeFilePath,
    });
    activeFilePath = res.nextActiveFilePath;
    return res.activeChanged;
  }

  function applyDeletedPath(relPath, isDir) {
    agentBridge.clearPath(relPath);
    const res = applyDeletedPathToHost({
      relPath, isDir, loadPromises, docs, localEditedPaths, customStatusSlots, codeSyncConflicts,
      dockPanes, forceCloseDockPanel, activeFilePath,
    });
    if (res.activeChanged) {
      activeFilePath = res.nextActiveFilePath;
      callbacks.onActiveFileChange(activeFilePath);
    }
  }

  function setLspExtensionFactory(factory) {
    lspExtensionFactory = factory || null;
    forEachPane((ref) => {
      if (ref.view && ref.lspCompartment) {
        const exts = lspExtensionFactory ? lspExtensionFactory(ref.path) : [];
        ref.view.dispatch({ effects: ref.lspCompartment.reconfigure(exts) });
      }
    });
  }

  function setFileStatusSlot(rawPath, nodeOrFactory) {
    const path = normalizeRelPath(rawPath);
    if (!path) return;
    if (nodeOrFactory == null) customStatusSlots.delete(path);
    else customStatusSlots.set(path, nodeOrFactory);
    const paneRef = dockPanes.get(filePanelId(path));
    if (paneRef) populateSlot(paneRef);
  }
  const getStatusSlotEl = (rawPath) => dockPanes.get(filePanelId(normalizeRelPath(rawPath)))?.extraSlotEl || null;
  const refreshStatusSlot = (rawPath) => { const p = dockPanes.get(filePanelId(normalizeRelPath(rawPath))); if (p) populateSlot(p); };

  function clearCache() {
    cacheGen += 1;
    loadPromises.clear();
    for (const pid of Array.from(dockPanes.keys())) {
      forceCloseDockPanel(pid);
    }
    dockPanes.clear();
    activeFilePath = null;
    docs.clear();
    localEditedPaths.clear();
    agentBridge.clear();
    codeSyncConflicts.clearAllConflicts();
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    for (const paneRef of dockPanes.values()) {
      crdtCtrl.unbindPane(paneRef);
      if (paneRef.view) paneRef.view.destroy();
    }
    dockPanes.clear();
    docs.clear();
    localEditedPaths.clear();
    agentBridge.clear();
    codeSyncConflicts.clearAllConflicts();
  }

  return {
    openFile, closeFile, restoreFilePanel, savePath, saveAllDirtyOpenFiles, syncExternalFile,
    closeStaleNonTextPath,
    showCodeSyncConflictBanner: (conflicts = []) => codeSyncConflicts.showCodeSyncConflictBanner(conflicts),
    resolveCodeSyncConflict: (path, action) => codeSyncConflicts.resolveCodeSyncConflict(path, action),
    syncCodeSyncConflictUi,
    setCrdtBufferBridge: (bridge) => crdtCtrl.setBridge(bridge),
    bindUnboundCrdtPanes: () => crdtCtrl.bindUnboundPanes(),
    unbindCrdtBuffer: (rawPath) => crdtCtrl.unbindPath(normalizeRelPath(rawPath)),
    rebindCrdtBuffer: (rawPath, handle) => crdtCtrl.rebindPath(normalizeRelPath(rawPath), handle),
    updateRemoteCursors: (rawPath, cursors) => crdtCtrl.updateRemoteCursors?.(normalizeRelPath(rawPath), cursors) ?? false,
    updateAgentPresence: agentBridge.updateAgentPresence,
    getOpenTabDocs: agentBridge.getOpenTabDocs,
    getActiveEditorContext: agentBridge.getActiveEditorContext,
    scrollPathToLine: agentBridge.scrollPathToLine,
    getActiveCrdtDocKey: (rawPath) => dockPanes.get(filePanelId(normalizeRelPath(rawPath)))?.yjsBinding?.docKey || null,
    getActiveFile,
    isPathDirty: (path) => Boolean(docs.get(path)?.dirty),
    hasConflict: (path) => codeSyncConflicts.hasConflict(path),
    getDirtyFiles: () =>
      Array.from(localEditedPaths).filter((path) => {
        const d = docs.get(path);
        return Boolean(d && !d.loading && d.dirty);
      }),
    getDirtyOpenPaths,
    getLocalEditedPaths: () => Array.from(localEditedPaths),
    getOpenDocs: () =>
      Array.from(docs.entries())
        .filter(([, d]) => !d.loading)
        .map(([path, d]) => ({ path, content: getDocText(path, d), dirty: Boolean(d.dirty) })),
    getViewsForPath: (relPath) => {
      const clean = normalizeRelPath(relPath);
      const out = [];
      forEachPane((ref) => { if (ref.path === clean && ref.view) out.push(ref.view); });
      return out;
    },
    setLspExtensionFactory, setFileStatusSlot, getStatusSlotEl, refreshStatusSlot,
    getCodeFontSize: fontCtrlApi.getCodeFontSize, setCodeFontSize: fontCtrlApi.setCodeFontSize,
    stepCodeFontSize: fontCtrlApi.stepCodeFontSize, resetCodeFontSize: fontCtrlApi.resetCodeFontSize,
    applyRenamedPath, applyDeletedPath, clearCache, destroy,
  };
}
