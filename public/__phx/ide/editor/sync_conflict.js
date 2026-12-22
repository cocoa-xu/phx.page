// ============================================================================
// OPFS Persistence Guard & Dirty-Safe Editor Conflict Banner Helper
// ============================================================================
// Browser-side IDE editor helper for reconciling remote code-sync updates
// with open/dirty editor buffers and scheduling OPFS writeback safely.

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
  if (typeof onCheckStoragePressure === "function") {
    onCheckStoragePressure();
  }
  if (typeof scheduleSyncToOpfs === "function") {
    scheduleSyncToOpfs(cleanPaths);
  }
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
      if (typeof evictClosedDoc === "function") {
        evictClosedDoc(path);
      }
      return "not_open";
    }
    const existing = getDoc(path);
    if (existing && existing.dirty && !force) {
      return "skipped_dirty";
    }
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
    const entries =
      !targetPath || targetPath === "*"
        ? Array.from(conflicts.values())
        : conflicts.has(normalizeConflictPath(targetPath))
          ? [conflicts.get(normalizeConflictPath(targetPath))]
          : [];
    if (entries.length === 0) return false;

    if (act === "reload") {
      for (const entry of entries) {
        conflicts.delete(entry.path);
        dismissedPaths.delete(entry.path);
        if (entry.kind === "deleted") {
          deleteOpenPath(entry.path);
        } else if (entry.remoteContent === null && typeof closeNonTextPath === "function") {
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
    const allDeleted = entries.every((e) => e.kind === "deleted");
    const verb = allDeleted ? "removed" : "updated";
    let tag = "";
    let maxEpoch = 0;
    for (const e of entries) {
      if (e.tag) tag = e.tag;
      if (Number.isSafeInteger(e.codeEpoch) && e.codeEpoch > maxEpoch) {
        maxEpoch = e.codeEpoch;
      }
    }
    const tagPart = tag ? ` on ${tag}` : "";
    const revPart = maxEpoch > 0 ? ` (rev ${maxEpoch})` : "";
    return `${count} ${fileWord} ${verb}${tagPart}${revPart}`;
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
    const entries =
      targetPath && targetPath !== "*"
        ? (() => {
            const p = normalizeConflictPath(targetPath);
            return p && conflicts.has(p) && !dismissedPaths.has(p) ? [conflicts.get(p)] : [];
          })()
        : Array.from(conflicts.values()).filter((e) => !dismissedPaths.has(e.path));
    if (entries.length === 0) return null;

    const banner = doc.createElement("div");
    banner.className = "ed-sync-conflict-banner";
    banner.setAttribute("role", "alert");

    const textEl = doc.createElement("span");
    textEl.className = "ed-sync-conflict-text";
    textEl.textContent = formatBannerSummary(entries);
    const fileNames = entries.map((e) => e.path).join(", ");
    if (fileNames) {
      textEl.title = fileNames;
    }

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
