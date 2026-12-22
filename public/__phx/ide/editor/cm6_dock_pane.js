// Dock-mode CodeMirror 6 pane DOM builder, status bar extra slots, dirty
// visuals sync, and per-pane code-sync conflict banner rendering.

import {
  makeFileBadgeIcon,
  filePanelId,
  basenameOf,
} from "./editor_helpers.js";
import { makeLanguageExtensions, updateCursorStatus, createCmState } from "./cm6_theme_and_state.js";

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
      getLspFactory,
      docs,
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
  customStatusSlots,
  dockPanes,
  dock,
  cm,
  tm,
  getLspFactory,
  getDocText,
  populateSlot,
  callbacks,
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
