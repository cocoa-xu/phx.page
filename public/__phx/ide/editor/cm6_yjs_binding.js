// CodeMirror 6 Yjs binding helpers with zero top-level DOM, storage, or vendor
// imports. Accepts { Y, cm } or loads them lazily via loadYjsAndCm6().

import { createRemoteCursorSupport } from "./cm6_cursor_overlay.js";

let cachedModules = null;
let loadingPromise = null;
let lastCm = null;
let lastY = null;

export async function loadYjsAndCm6() {
  if (cachedModules) return cachedModules;
  if (!loadingPromise) {
    loadingPromise = Promise.all([
      import("../../../vendor/yjs.min.mjs"),
      import("../../../vendor/cm6.min.mjs"),
    ])
      .then(([Y, cm]) => {
        cachedModules = { Y, cm };
        lastY = Y;
        lastCm = cm;
        return cachedModules;
      })
      .catch((err) => {
        loadingPromise = null;
        throw err;
      });
  }
  return loadingPromise;
}

function resolveCm(cmArg) {
  const cm = cmArg?.Compartment ? cmArg : cmArg?.cm || cachedModules?.cm || lastCm;
  if (cm) lastCm = cm;
  return cm || null;
}

function resolveY(yArg) {
  const Y = yArg?.UndoManager ? yArg : yArg?.Y || cachedModules?.Y || lastY;
  if (Y) lastY = Y;
  return Y || null;
}

export function createSoloHistoryExtensions(cmArg = null) {
  const cm = resolveCm(cmArg);
  if (!cm?.history || !cm?.keymap || !cm?.historyKeymap) {
    throw new TypeError("Valid CM6 module is required");
  }
  return [cm.history(), cm.keymap.of(cm.historyKeymap)];
}

export function createHistoryCompartment(cmArg = null) {
  const cm = resolveCm(cmArg);
  if (!cm?.Compartment) {
    throw new TypeError("Valid CM6 module with Compartment is required");
  }
  const compartment = new cm.Compartment();
  const initialExtension = compartment.of(createSoloHistoryExtensions(cm));
  compartment.initialExtension = initialExtension;
  compartment.extension = initialExtension;
  return compartment;
}

export function isRemoteYjsTransaction(tr, cmArg = null) {
  const cm = resolveCm(cmArg);
  if (!tr || typeof tr.annotation !== "function" || !cm?.ySyncAnnotation) {
    return false;
  }
  return Boolean(tr.annotation(cm.ySyncAnnotation));
}

export function isRemoteYjsUpdate(update, cmArg = null) {
  if (!update || !Array.isArray(update.transactions)) return false;
  return update.transactions.some((tr) => isRemoteYjsTransaction(tr, cmArg));
}

function resolveCompartment(historyCompartment) {
  if (historyCompartment && typeof historyCompartment.reconfigure === "function") {
    return historyCompartment;
  }
  if (
    historyCompartment?.compartment &&
    typeof historyCompartment.compartment.reconfigure === "function"
  ) {
    return historyCompartment.compartment;
  }
  throw new TypeError("Valid CM6 historyCompartment is required");
}

export function bindEditorToYjsBuffer({
  Y: yArg = null,
  cm: cmArg = null,
  view,
  historyCompartment,
  yText,
  onLocalDirtyChange = null,
  onLocalCursorChange = null,
  cursorThrottleMs = 60,
  now = () => Date.now(),
  setTimeoutFn = (fn, ms) => { const t = setTimeout(fn, ms); t?.unref?.(); return t; },
  clearTimeoutFn = (t) => clearTimeout(t),
  captureTimeout = undefined,
  syncAnnotation = null,
} = {}) {
  const Y = resolveY(yArg);
  const cm = resolveCm(cmArg);
  if (!Y?.UndoManager) {
    throw new TypeError("Valid Yjs module is required");
  }
  if (!cm?.yCollab || !cm?.yUndoManagerKeymap || !cm?.ySyncAnnotation || !cm?.keymap) {
    throw new TypeError("Valid CM6 module with yCollab exports is required");
  }
  if (!view || typeof view.dispatch !== "function" || !view.state) {
    throw new TypeError("Valid CM6 view is required");
  }
  const comp = resolveCompartment(historyCompartment);
  if (!yText || !yText.doc || typeof yText.toString !== "function") {
    throw new TypeError("Valid Y.Text bound to a Y.Doc is required");
  }

  const doc = yText.doc;
  const umOpts = { trackedOrigins: new Set() };
  if (typeof captureTimeout === "number" && Number.isFinite(captureTimeout) && captureTimeout >= 0) {
    umOpts.captureTimeout = captureTimeout;
  }
  const undoManager = new Y.UndoManager(yText, umOpts);

  const curText = view.state.doc.toString();
  const yContent = yText.toString();
  if (curText !== yContent) {
    const annotations = [cm.ySyncAnnotation.of(true)];
    if (syncAnnotation && typeof syncAnnotation.of === "function") {
      annotations.push(syncAnnotation.of(true));
    }
    view.dispatch({
      changes: { from: 0, to: curText.length, insert: yContent },
      annotations,
    });
  }

  const collabExtensions = cm.yCollab(yText, null, { undoManager });
  const remoteCursorSupport =
    cm.StateEffect && cm.StateField && cm.Decoration && cm.WidgetType && cm.EditorView
      ? createRemoteCursorSupport(cm)
      : null;

  let unbound = false;
  let cursorTimer = null;
  let pendingCursor = null;
  let lastCursorEmitMs = -Infinity;
  let lastEmittedFocused = false;

  const emitLocalCursor = (pos) => {
    if (typeof onLocalCursorChange !== "function") return;
    try { onLocalCursorChange(pos); } catch {}
  };

  const scheduleLocalCursor = (state, focused) => {
    if (unbound) return;
    if (!focused) {
      if (cursorTimer) { clearTimeoutFn(cursorTimer); cursorTimer = null; }
      pendingCursor = null;
      lastEmittedFocused = false;
      emitLocalCursor({ anchor: 0, head: 0, focused: false });
      return;
    }
    const main = state.selection.main;
    const pos = { anchor: main.anchor, head: main.head, focused: true };
    lastEmittedFocused = true;
    const elapsed = now() - lastCursorEmitMs;
    if (cursorThrottleMs <= 0 || elapsed >= cursorThrottleMs) {
      if (cursorTimer) { clearTimeoutFn(cursorTimer); cursorTimer = null; }
      pendingCursor = null;
      lastCursorEmitMs = now();
      emitLocalCursor(pos);
      return;
    }
    pendingCursor = pos;
    if (!cursorTimer) {
      cursorTimer = setTimeoutFn(() => {
        cursorTimer = null;
        const next = pendingCursor;
        pendingCursor = null;
        if (!unbound && next && lastEmittedFocused) {
          lastCursorEmitMs = now();
          emitLocalCursor(next);
        }
      }, Math.max(1, cursorThrottleMs - elapsed));
    }
  };

  const localCursorListener =
    typeof onLocalCursorChange === "function" && cm.EditorView?.updateListener
      ? cm.EditorView.updateListener.of((update) => {
          if (unbound) return;
          if (!update.selectionSet && !update.focusChanged && !update.docChanged) return;
          const focused = Boolean(update.view?.hasFocus ?? view.hasFocus);
          if (focused) {
            scheduleLocalCursor(update.state, true);
          } else if (update.focusChanged || lastEmittedFocused) {
            scheduleLocalCursor(update.state, false);
          }
        })
      : null;

  const boundExtensions = [collabExtensions, cm.keymap.of(cm.yUndoManagerKeymap)];
  if (remoteCursorSupport) boundExtensions.push(remoteCursorSupport.extension);
  if (localCursorListener) boundExtensions.push(localCursorListener);

  view.dispatch({
    effects: comp.reconfigure(boundExtensions),
  });
  if (localCursorListener && Boolean(view.hasFocus)) {
    scheduleLocalCursor(view.state, true);
  }

  const onDocUpdate = (update, origin, _doc, tr) => {
    if (unbound || !tr || tr.local !== true) return;
    if (typeof onLocalDirtyChange === "function") {
      onLocalDirtyChange({
        yText,
        doc,
        origin,
        isUndoRedo: origin === undoManager,
        update,
      });
    }
  };
  doc.on("update", onDocUpdate);

  function setRemoteCursors(cursors) {
    if (unbound || !remoteCursorSupport || view.destroyed || typeof view.dispatch !== "function") {
      return false;
    }
    try {
      view.dispatch({
        effects: remoteCursorSupport.setRemoteCursorsEffect.of(Array.isArray(cursors) ? cursors : []),
      });
      return true;
    } catch {
      return false;
    }
  }

  function unbind() {
    if (unbound) return;
    unbound = true;
    if (cursorTimer) { clearTimeoutFn(cursorTimer); cursorTimer = null; }
    pendingCursor = null;
    lastEmittedFocused = false;
    emitLocalCursor({ anchor: 0, head: 0, focused: false });
    doc.off("update", onDocUpdate);
    if (!view.destroyed && typeof view.dispatch === "function") {
      try {
        view.dispatch({
          effects: comp.reconfigure(createSoloHistoryExtensions(cm)),
        });
      } catch {}
    }
    undoManager.destroy();
  }

  return {
    undoManager,
    yText,
    doc,
    collabExtensions,
    remoteCursorSupport,
    setRemoteCursors,
    isBound: () => !unbound,
    unbind,
  };
}

export function applyTextToYText(yText, nextText, origin = "mcp-sync") {
  if (!yText || !yText.doc || typeof yText.toString !== "function") return false;
  const cur = yText.toString();
  const next = String(nextText ?? "");
  if (cur === next) return true;
  let prefix = 0;
  const minLen = Math.min(cur.length, next.length);
  while (prefix < minLen && cur.charCodeAt(prefix) === next.charCodeAt(prefix)) prefix += 1;
  // Never split a UTF-16 surrogate pair at the prefix boundary
  if (prefix > 0) {
    const prevCode = cur.charCodeAt(prefix - 1);
    if (prevCode >= 0xd800 && prevCode <= 0xdbff) prefix -= 1;
  }
  let suffix = 0;
  while (suffix < minLen - prefix && cur.charCodeAt(cur.length - 1 - suffix) === next.charCodeAt(next.length - 1 - suffix)) {
    suffix += 1;
  }
  // Never split a UTF-16 surrogate pair at the suffix boundary
  if (suffix > 0) {
    const firstSufCode = cur.charCodeAt(cur.length - suffix);
    if (firstSufCode >= 0xdc00 && firstSufCode <= 0xdfff) suffix -= 1;
  }
  const delLen = cur.length - prefix - suffix;
  const insertStr = next.slice(prefix, next.length - suffix);
  try {
    yText.doc.transact(() => {
      if (delLen > 0) yText.delete(prefix, delLen);
      if (insertStr.length > 0) yText.insert(prefix, insertStr);
    }, origin);
    return yText.toString() === next;
  } catch {
    return false;
  }
}

export function applyOpfsGuardAfterCodeSync({
  isPersistentOpfsActive,
  myGen,
  getBootGen,
  touchedPaths = [],
  onCheckStoragePressure = null,
  scheduleSyncToOpfs = null,
} = {}) {
  const persistent =
    typeof isPersistentOpfsActive === "function"
      ? Boolean(isPersistentOpfsActive())
      : Boolean(isPersistentOpfsActive);
  const currentGen = typeof getBootGen === "function" ? getBootGen() : myGen;
  const cleanPaths = Array.isArray(touchedPaths)
    ? touchedPaths.filter((p) => typeof p === "string" && p.length > 0)
    : [];
  if (!persistent || myGen !== currentGen || cleanPaths.length === 0) {
    return { synced: false, paths: [] };
  }
  if (typeof onCheckStoragePressure === "function") onCheckStoragePressure();
  if (typeof scheduleSyncToOpfs === "function") scheduleSyncToOpfs(cleanPaths);
  return { synced: true, paths: cleanPaths };
}

function normalizeConflictPath(rawPath) {
  return String(rawPath || "")
    .trim()
    .replace(/^\/workspace\/app\//, "")
    .replace(/^\.\//, "")
    .replace(/^\/+/, "")
    .replace(/\/+$/, "");
}

export function createEditorCodeSyncConflictHelper({
  isPathOpen = () => false,
  getDoc = () => null,
  evictClosedDoc = null,
  applyExternalContent = () => {},
  adoptDiskBaseline = null,
  closeNonTextPath = null,
  deleteOpenPath = () => {},
  onConflictVisualsChange = () => {},
} = {}) {
  const conflicts = new Map();
  const dismissedPaths = new Set();
  let dismissedAll = false;

  function syncExternalFile(rawPath, content, { force = false } = {}) {
    const path = normalizeConflictPath(rawPath);
    if (!path) return "not_open";
    if (!isPathOpen(path)) {
      if (typeof evictClosedDoc === "function") evictClosedDoc(path);
      return "not_open";
    }
    const existing = getDoc(path);
    if (existing && existing.dirty && !force) return "skipped_dirty";
    applyExternalContent(path, content);
    if (conflicts.has(path)) {
      conflicts.delete(path);
      dismissedPaths.delete(path);
      if (conflicts.size === 0) dismissedAll = false;
      onConflictVisualsChange();
    }
    return "reloaded";
  }

  function showCodeSyncConflictBanner(incoming = []) {
    if (!Array.isArray(incoming) || incoming.length === 0) return false;
    let changed = false;
    for (const item of incoming) {
      if (!item || typeof item !== "object") continue;
      const path = normalizeConflictPath(item.path);
      if (!path) continue;
      conflicts.set(path, {
        path,
        kind: item.kind === "deleted" ? "deleted" : "modified",
        tag: typeof item.tag === "string" ? item.tag : "",
        remoteContent: typeof item.remoteContent === "string" ? item.remoteContent : null,
        codeEpoch: Number.isSafeInteger(item.codeEpoch) ? item.codeEpoch : 0,
        fromNodeId: typeof item.fromNodeId === "string" ? item.fromNodeId : "",
      });
      dismissedPaths.delete(path);
      changed = true;
    }
    if (changed) {
      dismissedAll = false;
      onConflictVisualsChange();
    }
    return changed;
  }

  function resolveCodeSyncConflict(targetPath, action) {
    const act = String(action || "").toLowerCase();
    if (act === "dismiss") {
      if (conflicts.size === 0) return false;
      if (!targetPath || targetPath === "*") {
        dismissedAll = true;
        for (const p of conflicts.keys()) dismissedPaths.add(p);
      } else {
        const p = normalizeConflictPath(targetPath);
        if (!p || !conflicts.has(p)) return false;
        dismissedPaths.add(p);
      }
      onConflictVisualsChange();
      return true;
    }
    const norm = targetPath && targetPath !== "*" ? normalizeConflictPath(targetPath) : "";
    const entries = !norm
      ? Array.from(conflicts.values())
      : conflicts.has(norm)
        ? [conflicts.get(norm)]
        : [];
    if (entries.length === 0) return false;

    if (act === "reload") {
      for (const entry of entries) {
        conflicts.delete(entry.path);
        dismissedPaths.delete(entry.path);
        if (entry.kind === "deleted") deleteOpenPath(entry.path);
        else if (entry.remoteContent === null && typeof closeNonTextPath === "function") {
          closeNonTextPath(entry.path);
        } else {
          syncExternalFile(entry.path, entry.remoteContent ?? "", { force: true });
        }
      }
      if (conflicts.size === 0) dismissedAll = false;
      onConflictVisualsChange();
      return true;
    }

    if (act === "keep") {
      for (const entry of entries) {
        conflicts.delete(entry.path);
        dismissedPaths.delete(entry.path);
        if (typeof adoptDiskBaseline === "function") {
          adoptDiskBaseline(entry.path, entry.kind === "deleted" ? null : entry.remoteContent, entry.kind);
        }
      }
      if (conflicts.size === 0) dismissedAll = false;
      onConflictVisualsChange();
      return true;
    }
    return false;
  }

  function clearPathConflict(rawPath) {
    const path = normalizeConflictPath(rawPath);
    if (!path || !conflicts.has(path)) return false;
    conflicts.delete(path);
    dismissedPaths.delete(path);
    if (conflicts.size === 0) dismissedAll = false;
    onConflictVisualsChange();
    return true;
  }

  function reopenBannerForPath(rawPath) {
    const path = normalizeConflictPath(rawPath);
    if (!path || !conflicts.has(path)) return false;
    if (!dismissedAll && !dismissedPaths.has(path)) return false;
    dismissedAll = false;
    dismissedPaths.delete(path);
    onConflictVisualsChange();
    return true;
  }

  function clearAllConflicts() {
    if (conflicts.size === 0 && !dismissedAll && dismissedPaths.size === 0) return;
    conflicts.clear();
    dismissedPaths.clear();
    dismissedAll = false;
    onConflictVisualsChange();
  }

  function formatBannerSummary(entries) {
    const count = entries.length;
    const fileWord = count === 1 ? "open file" : "open files";
    const verb = entries.every((e) => e.kind === "deleted") ? "removed" : "updated";
    let tag = "";
    let maxEpoch = 0;
    for (const e of entries) {
      if (e.tag) tag = e.tag;
      if (Number.isSafeInteger(e.codeEpoch) && e.codeEpoch > maxEpoch) maxEpoch = e.codeEpoch;
    }
    return `${count} ${fileWord} ${verb}${tag ? ` on ${tag}` : ""}${maxEpoch > 0 ? ` (rev ${maxEpoch})` : ""}`;
  }

  function isBannerVisible(rawPath = null) {
    if (dismissedAll || conflicts.size === 0) return false;
    if (rawPath && rawPath !== "*") {
      const p = normalizeConflictPath(rawPath);
      return Boolean(p && conflicts.has(p) && !dismissedPaths.has(p));
    }
    for (const p of conflicts.keys()) {
      if (!dismissedPaths.has(p)) return true;
    }
    return false;
  }

  function buildBannerElement(doc, { targetPath = "*" } = {}) {
    if (!doc || dismissedAll || conflicts.size === 0) return null;
    const norm = targetPath && targetPath !== "*" ? normalizeConflictPath(targetPath) : "";
    const entries = norm
      ? conflicts.has(norm) && !dismissedPaths.has(norm)
        ? [conflicts.get(norm)]
        : []
      : Array.from(conflicts.values()).filter((e) => !dismissedPaths.has(e.path));
    if (entries.length === 0) return null;

    const banner = doc.createElement("div");
    banner.className = "ed-sync-conflict-banner";
    banner.setAttribute("role", "alert");

    const textEl = doc.createElement("span");
    textEl.className = "ed-sync-conflict-text";
    textEl.textContent = formatBannerSummary(entries);
    const fileNames = entries.map((e) => e.path).join(", ");
    if (fileNames) textEl.title = fileNames;

    const actionsEl = doc.createElement("div");
    actionsEl.className = "ed-sync-conflict-actions";
    const btnDefs = [
      { action: "reload", label: "Reload from Tag", cls: "btn xs primary ed-sync-conflict-btn" },
      { action: "keep", label: "Keep My Version", cls: "btn xs ed-sync-conflict-btn" },
      { action: "dismiss", label: "Dismiss", cls: "btn xs ed-sync-conflict-btn" },
    ];
    for (const def of btnDefs) {
      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = def.cls;
      btn.textContent = def.label;
      btn.setAttribute("data-conflict-action", def.action);
      btn.addEventListener("click", (ev) => {
        ev?.stopPropagation?.();
        resolveCodeSyncConflict(targetPath, def.action);
      });
      actionsEl.appendChild(btn);
    }
    banner.appendChild(textEl);
    banner.appendChild(actionsEl);
    return banner;
  }

  return {
    syncExternalFile,
    showCodeSyncConflictBanner,
    resolveCodeSyncConflict,
    clearPathConflict,
    reopenBannerForPath,
    clearAllConflicts,
    buildBannerElement,
    hasConflict: (rawPath) => conflicts.has(normalizeConflictPath(rawPath)),
    getConflict: (rawPath) => {
      const entry = conflicts.get(normalizeConflictPath(rawPath));
      return entry ? { ...entry } : null;
    },
    getConflictPaths: () => Array.from(conflicts.keys()),
    getConflicts: () => Array.from(conflicts.values()).map((c) => ({ ...c })),
    isBannerVisible,
    isDismissed: () => dismissedAll || (conflicts.size > 0 && !isBannerVisible()),
  };
}
