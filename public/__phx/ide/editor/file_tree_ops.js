// File Explorer tree state management, CRUD inline editing workflows,
// external file drag-and-drop overlay, clipboard helper, and tree sync.

import {
  buildUploadOverlayIcon,
  isExternalFileDrag,
  normalizeRelPath,
  parentDirOf,
} from "./editor_helpers.js";
import { buildRootMenuItems } from "./context_menu.js";
import { createFileTreeRenderer } from "./file_tree.js";

const DEFAULT_EXPANDED_DIRS = [
  "lib",
  "lib/demo",
  "lib/demo/tasks",
  "lib/demo_web",
  "lib/demo_web/live",
  "lib/demo_web/components",
  "lib/demo_web/components/layouts",
  "config",
  "mnt",
  "mnt/local",
];

export function createFileTreeController({
  treeEl,
  docObj,
  winObj,
  menuCtrl,
  callbacks,
  getActiveFile,
  isDirty,
  hasConflict,
  openFile,
}) {
  let allFiles = [];
  const emptyDirs = new Set();
  const expandedDirs = new Set(DEFAULT_EXPANDED_DIRS);
  let inlineEdit = null;

  let dropOverlayEl = null;
  let dropTargetPillEl = null;
  let dragDepth = 0;
  let currentDropTargetDir = "";
  let highlightedDropRowEl = null;
  let destroyed = false;

  async function copyRelativePath(relPath) {
    let copied = false;
    try {
      const nav = winObj?.navigator || (typeof navigator !== "undefined" ? navigator : null);
      if (nav?.clipboard?.writeText) {
        await nav.clipboard.writeText(relPath);
        copied = true;
      }
    } catch {
      // Fallback below
    }
    if (!copied && docObj?.body) {
      try {
        const ta = docObj.createElement("textarea");
        ta.value = relPath;
        ta.setAttribute("readonly", "true");
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        ta.style.top = "-9999px";
        docObj.body.appendChild(ta);
        ta.select();
        copied = Boolean(docObj.execCommand?.("copy"));
        ta.remove();
      } catch {
        copied = false;
      }
    }
    callbacks.onCopyPath?.(relPath, copied);
    callbacks.onSaveMetric(copied ? `Copied ${relPath}` : relPath, "ok");
  }

  function expandAncestors(relPath) {
    const parts = String(relPath || "").split("/").filter(Boolean);
    let acc = "";
    for (let i = 0; i < parts.length - 1; i++) {
      acc = acc ? `${acc}/${parts[i]}` : parts[i];
      expandedDirs.add(acc);
    }
  }

  function ensureDropOverlay() {
    if (!treeEl || !docObj) return null;
    if (!dropOverlayEl) {
      dropOverlayEl = docObj.createElement("div");
      dropOverlayEl.className = "tree-drop-overlay";
      dropOverlayEl.setAttribute("aria-hidden", "true");

      const iconWrap = docObj.createElement("div");
      iconWrap.className = "tree-drop-icon";
      iconWrap.appendChild(buildUploadOverlayIcon(docObj));

      const titleEl = docObj.createElement("div");
      titleEl.className = "tree-drop-title";
      titleEl.textContent = "Drop files or folders";

      const subEl = docObj.createElement("div");
      subEl.className = "tree-drop-sub";
      subEl.textContent = "Saved locally in your browser OPFS. Never uploaded to any server.";

      dropTargetPillEl = docObj.createElement("div");
      dropTargetPillEl.className = "tree-drop-target-pill";
      dropTargetPillEl.textContent = "Drop into /workspace/app";

      dropOverlayEl.append(iconWrap, titleEl, subEl, dropTargetPillEl);
    }
    if (dropOverlayEl.parentNode !== treeEl) {
      treeEl.appendChild(dropOverlayEl);
    }
    return dropOverlayEl;
  }

  function syncDropOverlayRect() {
    if (!dropOverlayEl || !treeEl) return;
    const rect = treeEl.getBoundingClientRect();
    const pad = 6;
    const w = Math.max(0, rect.width - pad * 2);
    const h = Math.max(0, rect.height - pad * 2);
    dropOverlayEl.style.left = `${Math.round(rect.left + pad)}px`;
    dropOverlayEl.style.top = `${Math.round(rect.top + pad)}px`;
    dropOverlayEl.style.width = `${Math.round(w)}px`;
    dropOverlayEl.style.height = `${Math.round(h)}px`;
  }

  function clearDropFolderHighlight() {
    if (highlightedDropRowEl) {
      highlightedDropRowEl.classList.remove("tree-drop-target");
      highlightedDropRowEl = null;
    }
  }

  function hideDropOverlay() {
    dragDepth = 0;
    currentDropTargetDir = "";
    clearDropFolderHighlight();
    if (dropOverlayEl) {
      dropOverlayEl.classList.remove("visible");
    }
  }

  function updateDropTargetFromEvent(ev) {
    const target = ev.target;
    const dirRow = target?.closest?.(".tree-dir[data-dir]") || null;
    const fileRow = !dirRow ? target?.closest?.(".tree-file[data-path]") : null;
    const localSec = !dirRow && !fileRow ? target?.closest?.(".sec-local") : null;

    let nextDir = "";
    let highlightRow = null;
    if (dirRow) {
      nextDir = dirRow.dataset.dir || "";
      highlightRow = dirRow;
    } else if (fileRow) {
      nextDir = parentDirOf(fileRow.dataset.path || "");
      if (nextDir && treeEl) {
        for (const el of treeEl.querySelectorAll(".tree-dir[data-dir]")) {
          if (el.dataset.dir === nextDir) {
            highlightRow = el;
            break;
          }
        }
      }
    } else if (localSec) {
      nextDir = "mnt/local";
    }

    currentDropTargetDir = nextDir;
    if (highlightedDropRowEl !== highlightRow) {
      clearDropFolderHighlight();
      if (highlightRow) {
        highlightRow.classList.add("tree-drop-target");
        highlightedDropRowEl = highlightRow;
      }
    }
    if (dropTargetPillEl) {
      dropTargetPillEl.textContent = nextDir
        ? `Drop into ${nextDir}/`
        : "Drop into /workspace/app";
    }
  }

  function showDropOverlay(ev) {
    const ov = ensureDropOverlay();
    if (!ov) return;
    syncDropOverlayRect();
    updateDropTargetFromEvent(ev);
    ov.classList.add("visible");
  }

  function onTreeDragEnter(ev) {
    if (destroyed || !isExternalFileDrag(ev)) return;
    ev.preventDefault();
    dragDepth += 1;
    showDropOverlay(ev);
  }

  function onTreeDragOver(ev) {
    if (destroyed || !isExternalFileDrag(ev)) return;
    ev.preventDefault();
    if (ev.dataTransfer) {
      try {
        ev.dataTransfer.dropEffect = "copy";
      } catch {
        // Ignore in synthetic events
      }
    }
    showDropOverlay(ev);
  }

  function onTreeDragLeave(ev) {
    if (destroyed) return;
    if (dragDepth <= 0 && !dropOverlayEl?.classList.contains("visible")) return;
    if (!isExternalFileDrag(ev)) {
      hideDropOverlay();
      return;
    }
    dragDepth = Math.max(0, dragDepth - 1);
    const related = ev.relatedTarget;
    if (dragDepth === 0 || !related || (treeEl && !treeEl.contains(related))) {
      hideDropOverlay();
    }
  }

  function onTreeDrop(ev) {
    if (destroyed || !isExternalFileDrag(ev)) return;
    ev.preventDefault();
    ev.stopPropagation();
    updateDropTargetFromEvent(ev);
    const targetDir = currentDropTargetDir;
    const dt = ev.dataTransfer;
    const rootEntries = [];
    const fallbackFiles = [];
    if (dt?.items && dt.items.length > 0) {
      for (let i = 0; i < dt.items.length; i += 1) {
        const it = dt.items[i];
        if (!it || (it.kind && it.kind !== "file")) continue;
        if (typeof it.webkitGetAsEntry === "function") {
          const entry = it.webkitGetAsEntry();
          if (entry) {
            rootEntries.push(entry);
            continue;
          }
        }
        if (typeof it.getAsFile === "function") {
          const f = it.getAsFile();
          if (f) fallbackFiles.push(f);
        }
      }
    }
    if (
      rootEntries.length === 0 &&
      fallbackFiles.length === 0 &&
      dt?.files &&
      dt.files.length > 0
    ) {
      for (let i = 0; i < dt.files.length; i += 1) {
        const f = dt.files[i];
        if (f) fallbackFiles.push(f);
      }
    }
    const snapshot = { rootEntries, fallbackFiles };
    hideDropOverlay();
    if (typeof callbacks.onDropEntries === "function") {
      Promise.resolve(callbacks.onDropEntries(snapshot, targetDir)).catch((err) => {
        callbacks.onSaveMetric(`Drop failed (${err?.message || err})`, "err");
      });
    }
  }

  function startInlineRename(rawPath, isDir = false) {
    const path = normalizeRelPath(rawPath);
    if (!path) return;
    menuCtrl.closeContextMenu({ restoreFocus: false });
    expandAncestors(path);
    inlineEdit = { mode: "rename", path, isDir: Boolean(isDir) };
    renderTree();
  }

  function startInlineCreate(rawDirPath = "", kind = "file") {
    const dirPath = normalizeRelPath(rawDirPath);
    menuCtrl.closeContextMenu({ restoreFocus: false });
    if (dirPath) {
      expandAncestors(dirPath);
      expandedDirs.add(dirPath);
    }
    inlineEdit = {
      mode: kind === "folder" ? "create-folder" : "create-file",
      dirPath,
    };
    renderTree();
  }

  function collapseAll() {
    expandedDirs.clear();
    renderTree();
  }

  function expandAll() {
    const addAncestorsAndSelf = (p, includeSelf) => {
      const parts = String(p || "").split("/").filter(Boolean);
      const limit = includeSelf ? parts.length : parts.length - 1;
      let acc = "";
      for (let i = 0; i < limit; i++) {
        acc = acc ? `${acc}/${parts[i]}` : parts[i];
        expandedDirs.add(acc);
      }
    };
    for (const f of allFiles) addAncestorsAndSelf(f, false);
    for (const d of emptyDirs) addAncestorsAndSelf(d, true);
    renderTree();
  }

  const actions = {
    openFile,
    startInlineRename,
    startInlineCreate,
    copyRelativePath,
    collapseAll,
    expandAll,
    toggleDir(fullPath) {
      if (expandedDirs.has(fullPath)) expandedDirs.delete(fullPath);
      else expandedDirs.add(fullPath);
      renderTree();
    },
    clearInlineEdit() {
      inlineEdit = null;
    },
    onNewFile: callbacks.onNewFile,
    onCreateFile: callbacks.onCreateFile,
    onNewFolder: callbacks.onNewFolder,
    onCreateFolder: callbacks.onCreateFolder,
    onDuplicateFile: callbacks.onDuplicateFile,
    onDownloadPath: callbacks.onDownloadPath,
    onUploadToDir: callbacks.onUploadToDir,
    onDeletePath: callbacks.onDeletePath,
  };

  const { renderTree } = createFileTreeRenderer({
    treeEl,
    docObj,
    winObj,
    menuCtrl,
    getState: () => ({
      allFiles,
      emptyDirs,
      expandedDirs,
      inlineEdit,
      activePath: getActiveFile() || "",
      isDirty,
      hasConflict,
    }),
    onSaveMetric: callbacks.onSaveMetric,
    onRenamePath: callbacks.onRenamePath,
    onCreateFile: callbacks.onCreateFile,
    onCreateFolder: callbacks.onCreateFolder,
    actions,
    onBeforeRender: clearDropFolderHighlight,
    onAfterRender: ensureDropOverlay,
  });

  function onTreeBackgroundContextMenu(ev) {
    if (destroyed) return;
    if (ev.target?.closest?.(".tree-file, .tree-dir, .tree-inline-row")) return;
    ev.preventDefault();
    menuCtrl.openContextMenu({
      items: buildRootMenuItems(actions),
      x: ev.clientX,
      y: ev.clientY,
    });
  }

  function onWindowDragEnd() {
    if (dragDepth > 0 || dropOverlayEl?.classList.contains("visible")) {
      hideDropOverlay();
    }
  }

  if (treeEl) {
    treeEl.addEventListener("dragenter", onTreeDragEnter);
    treeEl.addEventListener("dragover", onTreeDragOver);
    treeEl.addEventListener("dragleave", onTreeDragLeave);
    treeEl.addEventListener("drop", onTreeDrop);
    treeEl.addEventListener("contextmenu", onTreeBackgroundContextMenu);
  }
  winObj?.addEventListener("dragend", onWindowDragEnd);
  winObj?.addEventListener("drop", onWindowDragEnd);

  function setAllFiles(files) {
    allFiles = Array.isArray(files) ? files.map((f) => normalizeRelPath(f)).filter(Boolean) : [];
    renderTree();
  }

  function setEmptyDirs(dirs = []) {
    emptyDirs.clear();
    if (Array.isArray(dirs) || dirs instanceof Set) {
      for (const raw of dirs) {
        const clean = normalizeRelPath(raw);
        if (clean) emptyDirs.add(clean);
      }
    }
    renderTree();
  }

  function updateActiveTreeHighlight() {
    if (!treeEl) return;
    const active = getActiveFile() || "";
    treeEl.querySelectorAll(".tree-file").forEach((el) => {
      el.classList.toggle("active", el.dataset.path === active);
    });
  }

  function syncDirtyTreeVisuals(specificPath = null) {
    if (!treeEl) return;
    treeEl.querySelectorAll(".tree-file").forEach((el) => {
      const p = el.dataset.path;
      if (specificPath && p !== specificPath) return;
      el.classList.toggle("dirty", Boolean(isDirty(p)));
    });
  }

  function syncConflictTreeVisuals() {
    if (!treeEl) return;
    treeEl.querySelectorAll(".tree-file").forEach((el) => {
      const p = el.dataset.path;
      el.classList.toggle("has-conflict", Boolean(hasConflict(p)));
    });
  }

  function applyRenamedPath(oldPath, newPath, isDir) {
    const matchPath = (p) =>
      isDir ? p === oldPath || p.startsWith(`${oldPath}/`) : p === oldPath;
    const mapPath = (p) => (isDir ? `${newPath}${p.slice(oldPath.length)}` : newPath);

    allFiles = allFiles.map((f) => (matchPath(f) ? mapPath(f) : f));

    const nextEmpty = new Set();
    for (const d of emptyDirs) {
      nextEmpty.add(matchPath(d) ? mapPath(d) : d);
    }
    emptyDirs.clear();
    for (const d of nextEmpty) emptyDirs.add(d);

    const nextExpanded = new Set();
    for (const d of expandedDirs) {
      nextExpanded.add(matchPath(d) ? mapPath(d) : d);
    }
    expandedDirs.clear();
    for (const d of nextExpanded) expandedDirs.add(d);
    expandAncestors(newPath);
  }

  function applyDeletedPath(relPath, isDir) {
    const matchPath = (p) =>
      isDir ? p === relPath || p.startsWith(`${relPath}/`) : p === relPath;

    allFiles = allFiles.filter((f) => !matchPath(f));
    for (const d of Array.from(emptyDirs)) {
      if (matchPath(d)) emptyDirs.delete(d);
    }
    for (const d of Array.from(expandedDirs)) {
      if (matchPath(d)) expandedDirs.delete(d);
    }
  }

  function clearInlineEdit() {
    inlineEdit = null;
  }

  function destroy() {
    if (destroyed) return;
    destroyed = true;
    hideDropOverlay();
    if (treeEl) {
      treeEl.removeEventListener("dragenter", onTreeDragEnter);
      treeEl.removeEventListener("dragover", onTreeDragOver);
      treeEl.removeEventListener("dragleave", onTreeDragLeave);
      treeEl.removeEventListener("drop", onTreeDrop);
      treeEl.removeEventListener("contextmenu", onTreeBackgroundContextMenu);
    }
    winObj?.removeEventListener("dragend", onWindowDragEnd);
    winObj?.removeEventListener("drop", onWindowDragEnd);
    if (dropOverlayEl && dropOverlayEl.parentNode) {
      dropOverlayEl.remove();
    }
    dropOverlayEl = null;
    dropTargetPillEl = null;
  }

  return {
    renderTree,
    setAllFiles,
    getAllFiles: () => allFiles.slice(),
    setEmptyDirs,
    getEmptyDirs: () => Array.from(emptyDirs),
    expandAncestors,
    collapseAll,
    expandAll,
    startInlineRename,
    startInlineCreate,
    clearInlineEdit,
    hideDropOverlay,
    updateActiveTreeHighlight,
    syncDirtyTreeVisuals,
    syncConflictTreeVisuals,
    applyRenamedPath,
    applyDeletedPath,
    destroy,
  };
}
