// Dock-mode CodeMirror 6 pane DOM builder, status bar extra slots, dirty
// visuals sync, and per-pane code-sync conflict banner rendering.

import {
  makeFileBadgeIcon,
  filePanelId,
  basenameOf,
} from "./editor_helpers.js";
import { makeLanguageExtensions, updateCursorStatus, createCmState } from "./cm6_theme_and_state.js";
import {
  createHistoryCompartment,
  bindEditorToYjsBuffer,
  loadYjsAndCm6,
} from "./cm6_yjs_binding.js";

export function populateExtraStatusSlot(paneRef, { customStatusSlots, renderStatusSlot, savePath, getDocText }) {
  if (!paneRef?.extraSlotEl) return;
  const relPath = paneRef.path;
  paneRef.extraSlotEl.replaceChildren();
  paneRef.extraSlotEl.setAttribute("data-file-status-slot", relPath);
  if (relPath === "mix.exs") {
    paneRef.extraSlotEl.setAttribute("data-mix-exs-slot", "1");
  } else {
    paneRef.extraSlotEl.removeAttribute("data-mix-exs-slot");
  }

  const slotApi = {
    save: () => savePath(paneRef.path),
    getContent: () => getDocText(paneRef.path),
  };
  const custom = customStatusSlots.get(relPath);
  if (typeof custom === "function") {
    custom(relPath, paneRef.extraSlotEl, slotApi);
  } else if (custom && typeof custom.cloneNode === "function") {
    paneRef.extraSlotEl.appendChild(custom);
  }

  if (typeof renderStatusSlot === "function") {
    renderStatusSlot(relPath, paneRef.extraSlotEl, slotApi);
  }
}

export function buildDockFilePane(
  path,
  doc,
  {
    docObj,
    cm,
    tm,
    primitives,
    fontCtrlApi,
    docs,
    localEditedPaths = null,
    dockPanes,
    getLspFactory,
    getDocText,
    savePath,
    updateDirtyVisuals,
    forEachPane,
    onSaveMetric,
    onPaneFocused,
    populateSlot,
  }
) {
  const panelId = filePanelId(path);
  const paneEl = docObj.createElement("div");
  paneEl.className = "cm-dock-pane";
  paneEl.dataset.path = path;

  const cmHost = docObj.createElement("div");
  cmHost.className = "cm-host";

  const statusBar = docObj.createElement("div");
  statusBar.className = "cm-dock-statusbar";

  const pathEl = docObj.createElement("span");
  pathEl.className = "cm-dock-path";
  pathEl.textContent = path;
  pathEl.title = path;

  const statusRight = docObj.createElement("div");
  statusRight.className = "cm-dock-status-right";

  const extraSlotEl = docObj.createElement("div");
  extraSlotEl.className = "cm-dock-extra-slot";
  extraSlotEl.setAttribute("data-file-status-slot", path);
  if (path === "mix.exs") {
    extraSlotEl.setAttribute("data-mix-exs-slot", "1");
  }

  const posEl = docObj.createElement("span");
  posEl.className = "cm-dock-pos";
  posEl.textContent = "Ln 1, Col 1";

  const fontCtrl = fontCtrlApi.createFontSizeControl();

  const saveBtn = docObj.createElement("button");
  saveBtn.type = "button";
  saveBtn.className = `cm-dock-save-btn${doc.dirty ? " dirty" : ""}`;
  saveBtn.title = "Save file (Cmd+S)";
  saveBtn.textContent = "Save";

  statusRight.append(extraSlotEl, posEl, fontCtrl.groupEl, saveBtn);
  statusBar.append(pathEl, statusRight);
  paneEl.append(cmHost, statusBar);

  const langComp = cm?.Compartment ? new cm.Compartment() : null;
  const lspComp = cm?.Compartment ? new cm.Compartment() : null;
  const historyComp =
    cm?.Compartment && cm?.history && cm?.keymap && cm?.historyKeymap
      ? createHistoryCompartment(cm)
      : null;
  const paneRef = {
    panelId,
    path,
    paneEl,
    cmHost,
    pathEl,
    statusPos: posEl,
    fontCtrl,
    saveBtn,
    extraSlotEl,
    conflictBannerEl: null,
    conflictBannerFp: "",
    view: null,
    langCompartment: langComp,
    lspCompartment: lspComp,
    historyCompartment: historyComp,
    yjsBinding: null,
    crdtBindSeq: 0,
    crdtBindPromise: null,
  };

  if (cm?.EditorView && primitives && langComp && lspComp) {
    const state = createCmState({
      cm,
      tm,
      primitives,
      paneRef,
      content: getDocText(path, doc),
      langComp,
      lspComp,
      historyComp,
      getLspFactory,
      docs,
      localEditedPaths,
      onSave: (p) => savePath(p).catch((e) => onSaveMetric(`Save failed (${e.message})`, "err")),
      onDirtyChange: (p) => updateDirtyVisuals(p),
      forEachPane,
    });
    const view = new cm.EditorView({ state, parent: cmHost });
    paneRef.view = view;
    updateCursorStatus(paneRef, state);
  }

  saveBtn.addEventListener("click", (ev) => {
    ev.stopPropagation();
    savePath(paneRef.path).catch((e) => onSaveMetric(`Save failed (${e.message})`, "err"));
  });

  const markFocused = () => onPaneFocused(paneRef);
  paneEl.addEventListener("pointerdown", markFocused, { passive: true });
  paneEl.addEventListener("focusin", markFocused);

  populateSlot(paneRef);
  dockPanes.set(panelId, paneRef);
  return paneRef;
}

export function makeDockPanelSpec(paneRef, doc, { onActivate, onClose }) {
  return {
    id: paneRef.panelId,
    title: basenameOf(paneRef.path),
    tooltip: paneRef.path,
    icon: makeFileBadgeIcon(paneRef.path),
    closable: true,
    dirty: Boolean(doc?.dirty),
    kind: "file",
    contentEl: paneRef.paneEl,
    onActivate: () => onActivate(paneRef),
    onMountResize: () => {
      paneRef.view?.requestMeasure();
    },
    onClose: () => onClose(paneRef),
  };
}

export function syncDockDirtyVisuals({ specificPath, docs, dockPanes, dock, treeSync }) {
  treeSync.syncDirtyTreeVisuals(specificPath);
  if (specificPath) {
    const pid = filePanelId(specificPath);
    const d = docs.get(specificPath);
    const dirty = Boolean(d?.dirty);
    const paneRef = dockPanes.get(pid);
    if (paneRef?.saveBtn) paneRef.saveBtn.classList.toggle("dirty", dirty);
    dock?.updateDynamicPanel?.(pid, { dirty });
  } else {
    for (const [pid, paneRef] of dockPanes.entries()) {
      const d = docs.get(paneRef.path);
      const dirty = Boolean(d?.dirty);
      if (paneRef.saveBtn) paneRef.saveBtn.classList.toggle("dirty", dirty);
      dock?.updateDynamicPanel?.(pid, { dirty });
    }
  }
}

function buildConflictBannerFp(codeSyncConflicts, path) {
  if (!path || !codeSyncConflicts.isBannerVisible(path)) return "";
  const entry = codeSyncConflicts.getConflict(path);
  if (!entry) return "";
  return `${entry.path}|${entry.kind}|${entry.tag}|${entry.codeEpoch}|${entry.remoteContent === null ? "n" : "t"}`;
}

export function syncDockConflictUi({ docObj, dockPanes, codeSyncConflicts, treeSync }) {
  treeSync.syncConflictTreeVisuals();

  const dockTabByPanelId = new Map();
  if (typeof docObj.querySelectorAll === "function") {
    docObj.querySelectorAll(".dock-tab").forEach((tabEl) => {
      const panelId = tabEl.getAttribute("data-panel-id");
      if (panelId) {
        if (!dockTabByPanelId.has(panelId)) dockTabByPanelId.set(panelId, []);
        dockTabByPanelId.get(panelId).push(tabEl);
      }
    });
  }

  for (const [pid, paneRef] of dockPanes.entries()) {
    const hasConf = codeSyncConflicts.hasConflict(paneRef.path);
    paneRef.paneEl.classList.toggle("has-conflict", hasConf);
    const tabEls = dockTabByPanelId.get(pid);
    if (tabEls) {
      for (const tabEl of tabEls) {
        tabEl.classList.toggle("has-conflict", hasConf);
      }
    }
    const nextFp = hasConf ? buildConflictBannerFp(codeSyncConflicts, paneRef.path) : "";
    const prevFp = paneRef.conflictBannerFp || "";
    if (nextFp !== prevFp) {
      const existingBanner =
        paneRef.conflictBannerEl ||
        Array.from(paneRef.paneEl.children || []).find((el) =>
          el.classList?.contains?.("ed-sync-conflict-banner")
        );
      if (existingBanner) existingBanner.remove();
      paneRef.conflictBannerEl = null;
      if (nextFp) {
        const banner = codeSyncConflicts.buildBannerElement(docObj, {
          targetPath: paneRef.path,
        });
        if (banner) {
          paneRef.paneEl.insertBefore(banner, paneRef.cmHost);
          paneRef.conflictBannerEl = banner;
        }
      }
      paneRef.conflictBannerFp = nextFp;
      paneRef.view?.requestMeasure?.();
    }
  }
}

export function applyRenamedPathToHost({
  oldPath,
  newPath,
  isDir,
  docs,
  localEditedPaths = null,
  customStatusSlots,
  dockPanes,
  dock,
  cm,
  tm,
  getLspFactory,
  getDocText,
  populateSlot,
  callbacks,
  onPaneRenamed = null,
  activeFilePath,
}) {
  const matchPath = (p) =>
    isDir ? p === oldPath || p.startsWith(`${oldPath}/`) : p === oldPath;
  const mapPath = (p) => (isDir ? `${newPath}${p.slice(oldPath.length)}` : newPath);

  for (const [p, doc] of Array.from(docs.entries())) {
    if (!matchPath(p)) continue;
    docs.delete(p);
    docs.set(mapPath(p), doc);
  }
  if (localEditedPaths) {
    for (const p of Array.from(localEditedPaths)) {
      if (!matchPath(p)) continue;
      localEditedPaths.delete(p);
      localEditedPaths.add(mapPath(p));
    }
  }

  for (const [p, val] of Array.from(customStatusSlots.entries())) {
    if (!matchPath(p)) continue;
    customStatusSlots.delete(p);
    customStatusSlots.set(mapPath(p), val);
  }

  const lspFactory = getLspFactory();
  for (const [oldPid, paneRef] of Array.from(dockPanes.entries())) {
    if (!matchPath(paneRef.path)) continue;
    const prevP = paneRef.path;
    const nextP = mapPath(prevP);
    const nextPid = filePanelId(nextP);

    dockPanes.delete(oldPid);
    paneRef.path = nextP;
    paneRef.panelId = nextPid;
    paneRef.paneEl.dataset.path = nextP;
    paneRef.pathEl.textContent = nextP;
    paneRef.pathEl.title = nextP;
    dockPanes.set(nextPid, paneRef);

    if (paneRef.view && paneRef.langCompartment) {
      const effects = [
        paneRef.langCompartment.reconfigure(makeLanguageExtensions(nextP, cm, tm)),
      ];
      if (paneRef.lspCompartment) {
        effects.push(
          paneRef.lspCompartment.reconfigure(lspFactory ? lspFactory(nextP) : [])
        );
      }
      paneRef.view.dispatch({ effects });
    }

    populateSlot(paneRef);

    dock?.renameDynamicPanel?.(oldPid, nextPid, {
      title: basenameOf(nextP),
      tooltip: nextP,
      icon: makeFileBadgeIcon(nextP),
    });

    callbacks.onDocClosed(prevP);
    const movedDoc = docs.get(nextP);
    if (movedDoc && !movedDoc.loading) {
      callbacks.onDocOpened(nextP, getDocText(nextP, movedDoc));
    }
    if (typeof onPaneRenamed === "function") {
      onPaneRenamed(prevP, nextP, paneRef);
    }
  }

  if (activeFilePath && matchPath(activeFilePath)) {
    return { activeChanged: true, nextActiveFilePath: mapPath(activeFilePath) };
  }
  return { activeChanged: false, nextActiveFilePath: activeFilePath };
}

export function syncViewToContent(view, content, primitives) {
  if (!view) return;
  const cur = view.state.doc.toString();
  if (cur !== content) {
    view.dispatch({
      changes: { from: 0, to: cur.length, insert: content },
      annotations: primitives ? primitives.syncAnnotation.of(true) : undefined,
    });
  }
}

export function applyDeletedPathToHost({
  relPath,
  isDir,
  loadPromises,
  docs,
  localEditedPaths = null,
  customStatusSlots,
  codeSyncConflicts,
  dockPanes,
  forceCloseDockPanel,
  activeFilePath,
}) {
  const matchPath = (p) =>
    isDir ? p === relPath || p.startsWith(`${relPath}/`) : p === relPath;

  for (const p of Array.from(loadPromises.keys())) {
    if (matchPath(p)) loadPromises.delete(p);
  }
  for (const p of Array.from(docs.keys())) {
    if (matchPath(p)) docs.delete(p);
  }
  if (localEditedPaths) {
    for (const p of Array.from(localEditedPaths)) {
      if (matchPath(p)) localEditedPaths.delete(p);
    }
  }
  for (const p of Array.from(customStatusSlots.keys())) {
    if (matchPath(p)) customStatusSlots.delete(p);
  }
  for (const p of codeSyncConflicts.getConflictPaths()) {
    if (matchPath(p)) codeSyncConflicts.clearPathConflict(p);
  }

  for (const [pid, paneRef] of Array.from(dockPanes.entries())) {
    if (!matchPath(paneRef.path)) continue;
    forceCloseDockPanel(pid);
  }
  if (activeFilePath && matchPath(activeFilePath)) {
    const nextPane = dockPanes.values().next().value;
    return { activeChanged: true, nextActiveFilePath: nextPane ? nextPane.path : null };
  }
  return { activeChanged: false, nextActiveFilePath: activeFilePath };
}

export function createPaneCrdtLifecycle({
  cm,
  tm,
  primitives,
  docs,
  localEditedPaths,
  dockPanes,
  getLspFactory,
  getDocText,
  savePath,
  updateDirtyVisuals,
  forEachPane,
  onSaveMetric,
  onUnboundBindConflict = null,
  getCacheGen,
  isDestroyed,
}) {
  let crdtBridge = null;
  const normEol = (s) => String(s ?? "").replace(/\r\n?/g, "\n");

  function unbindPane(paneRef) {
    if (!paneRef) return;
    paneRef.crdtBindSeq = (paneRef.crdtBindSeq || 0) + 1;
    paneRef.crdtBindPromise = null;
    if (paneRef.yjsBinding) {
      try { paneRef.yjsBinding.unbind(); } catch {}
      paneRef.yjsBinding = null;
    }
  }

  function rebuildPaneState(paneRef, content) {
    if (!paneRef?.view || !cm?.EditorState || !primitives || !paneRef.langCompartment || !paneRef.lspCompartment) {
      return false;
    }
    unbindPane(paneRef);
    const nextState = createCmState({
      cm,
      tm,
      primitives,
      paneRef,
      content,
      langComp: paneRef.langCompartment,
      lspComp: paneRef.lspCompartment,
      historyComp: paneRef.historyCompartment,
      getLspFactory,
      docs,
      localEditedPaths,
      onSave: (p) => savePath(p).catch((e) => onSaveMetric(`Save failed (${e.message})`, "err")),
      onDirtyChange: (p) => updateDirtyVisuals(p),
      forEachPane,
    });
    paneRef.view.setState(nextState);
    updateCursorStatus(paneRef, nextState);
    return true;
  }

  async function bindPane(paneRef, { existingDocKey = null, bufferHandle = null, skipProbe = false } = {}) {
    if (!paneRef?.view || !paneRef.historyCompartment || isDestroyed()) return null;
    if (!bufferHandle && typeof crdtBridge?.openBuffer !== "function") return null;

    const myGen = getCacheGen();
    const mySeq = (paneRef.crdtBindSeq || 0) + 1;
    paneRef.crdtBindSeq = mySeq;

    const isStale = () =>
      isDestroyed() ||
      myGen !== getCacheGen() ||
      paneRef.crdtBindSeq !== mySeq ||
      !paneRef.view ||
      dockPanes.get(paneRef.panelId) !== paneRef;

    let handle = bufferHandle;
    const d0 = docs.get(paneRef.path);
    const curText0 = getDocText(paneRef.path);
    const savedText0 = typeof d0?.savedContent === "string" ? d0.savedContent : curText0;
    const normCur0 = normEol(curText0), normSaved0 = normEol(savedText0);
    const hadLocalUnsaved = Boolean(d0 && !d0.loading && (d0.dirty || normCur0 !== normSaved0));
    if (!handle) {
      const openText = hadLocalUnsaved ? savedText0 : curText0;
      try {
        handle = await crdtBridge.openBuffer({
          path: paneRef.path, rawBytes: openText, text: openText, existingDocKey, skipProbe,
        });
      } catch { return null; }
      if (isStale()) return null;
    }
    const yText = handle?.ytext || handle?.yText || null;
    const docKey = typeof handle?.docKey === "string" && handle.docKey ? handle.docKey : null;
    if (!yText || !yText.doc || !docKey) return null;
    if (handle.phase === "hydrating" || handle.isHydrating?.()) {
      if (hadLocalUnsaved) {
        try { crdtBridge?.closeBuffer?.(paneRef.path); } catch {}
        onUnboundBindConflict?.(paneRef.path, null);
      }
      return null;
    }
    if (hadLocalUnsaved) {
      const liveNorm = normEol(yText.toString());
      if (liveNorm !== normSaved0 && liveNorm !== normCur0) {
        try { crdtBridge?.closeBuffer?.(paneRef.path); } catch {}
        onUnboundBindConflict?.(paneRef.path, yText.toString());
        return null;
      }
      if (liveNorm === normSaved0 && normCur0 !== normSaved0) {
        yText.doc.transact(() => {
          if (yText.length > 0) yText.delete(0, yText.length);
          if (normCur0.length > 0) yText.insert(0, normCur0);
        });
      }
    }

    if (paneRef.yjsBinding?.docKey === docKey && paneRef.yjsBinding.isBound?.()) {
      paneRef.yjsBinding.buffer = handle;
      return paneRef.yjsBinding;
    }

    let resolvedY = crdtBridge?.Y || handle?.Y || null;
    let resolvedCm = cm?.yCollab ? cm : crdtBridge?.cm || null;
    if (!resolvedY?.UndoManager || !resolvedCm?.yCollab) {
      try {
        const mods = await loadYjsAndCm6();
        if (!resolvedY?.UndoManager) resolvedY = mods.Y;
        if (!resolvedCm?.yCollab) resolvedCm = mods.cm;
      } catch {
        return null;
      }
      if (isStale()) return null;
    }
    if (!resolvedY?.UndoManager || !resolvedCm?.yCollab) return null;

    if (paneRef.yjsBinding) {
      try { paneRef.yjsBinding.unbind(); } catch {}
      paneRef.yjsBinding = null;
    }

    const binding = bindEditorToYjsBuffer({
      Y: resolvedY,
      cm: resolvedCm,
      view: paneRef.view,
      historyCompartment: paneRef.historyCompartment,
      yText,
      syncAnnotation: primitives?.syncAnnotation || null,
      onLocalCursorChange: (pos) => {
        try { crdtBridge?.publishCursor?.(paneRef.path, pos); } catch {}
      },
      onLocalDirtyChange: () => {
        const curPath = paneRef.path;
        const d = docs.get(curPath);
        if (!d) return;
        d.contentStale = true;
        const prevDirty = Boolean(d.dirty);
        const curText = paneRef.view ? paneRef.view.state.doc.toString() : yText.toString();
        const nextDirty = normEol(curText) !== normEol(d.savedContent);
        d.dirty = nextDirty;
        if (nextDirty) localEditedPaths.add(curPath);
        else localEditedPaths.delete(curPath);
        if (nextDirty !== prevDirty) updateDirtyVisuals(curPath);
      },
    });
    paneRef.yjsBinding = {
      docKey,
      buffer: handle,
      undoManager: binding.undoManager,
      setRemoteCursors: binding.setRemoteCursors,
      unbind: binding.unbind,
      isBound: binding.isBound,
    };
    const initialCursors = crdtBridge?.getRemoteCursors?.(paneRef.path);
    if (Array.isArray(initialCursors) && initialCursors.length > 0) {
      binding.setRemoteCursors?.(initialCursors);
    }
    return paneRef.yjsBinding;
  }

  function bindUnboundPanes() {
    if (!crdtBridge || typeof crdtBridge.openBuffer !== "function") return;
    for (const ref of dockPanes.values()) {
      if (ref.yjsBinding?.isBound?.()) continue;
      ref.crdtBindPromise = bindPane(ref);
    }
  }

  function setBridge(bridge) {
    if (bridge && bridge === crdtBridge) { bindUnboundPanes(); return; }
    for (const ref of dockPanes.values()) unbindPane(ref);
    crdtBridge = bridge || null;
    bindUnboundPanes();
  }

  function unbindPath(path) {
    const paneRef = dockPanes.get(filePanelId(path));
    if (!paneRef) return false;
    unbindPane(paneRef);
    return true;
  }

  function rebindPath(path, bufferHandle) {
    const paneRef = dockPanes.get(filePanelId(path));
    if (!paneRef || !paneRef.view || !bufferHandle) return false;
    if (bufferHandle.phase === "hydrating" || bufferHandle.isHydrating?.()) {
      unbindPane(paneRef);
      return false;
    }
    const yText = bufferHandle.ytext || bufferHandle.yText || null;
    const nextText = typeof bufferHandle.getText === "function" ? bufferHandle.getText() : yText ? yText.toString() : getDocText(path);
    const d = docs.get(path);
    if (d && !d.loading) Object.assign(d, { content: nextText, savedContent: nextText, dirty: false, contentStale: false });
    localEditedPaths.delete(path);
    rebuildPaneState(paneRef, nextText);
    updateDirtyVisuals(path);
    paneRef.crdtBindPromise = bindPane(paneRef, { bufferHandle });
    return true;
  }

  return {
    hasBridge: () => Boolean(crdtBridge && typeof crdtBridge.openBuffer === "function"),
    setBridge, bindUnboundPanes, unbindPath, bindPane, unbindPane, rebuildPaneState, rebindPath,
    updateRemoteCursors: (path, cursors) => {
      const paneRef = path ? dockPanes.get(filePanelId(path)) : null;
      return Boolean(paneRef?.yjsBinding?.setRemoteCursors?.(Array.isArray(cursors) ? cursors : []));
    },
    closePath: (path) => {
      try { crdtBridge?.closeBuffer?.(path); } catch {}
    },
    renamePath: (oldPath, newPath) => {
      try { crdtBridge?.renameBuffer?.(oldPath, newPath); } catch {}
    },
    checkpointSave: async (path, text, paneRef) => {
      if (typeof crdtBridge?.checkpointSave !== "function") return null;
      try {
        return await crdtBridge.checkpointSave({
          path,
          text,
          docKey: paneRef?.yjsBinding?.docKey || null,
        });
      } catch {
        return null;
      }
    },
  };
}
