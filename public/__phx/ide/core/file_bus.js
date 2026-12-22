// Unified workspace file mutation mutex, code-sync hash cache eviction, and
// dirty/save event bus replacing duplicated dirty/sync tracking across IDE layers.

export function createFileBus({
  normalizeRelPath = (p) => String(p || "").replace(/^\/+/, ""),
  isSyncablePath = () => true,
  onLocalCodeChange = null,
} = {}) {
  let workspaceMutationChain = Promise.resolve();
  const codeSyncHashCache = new Map();
  let applyingRemoteCodeSync = 0;
  const suppressedLocalWritePaths = new Set();
  const fileListeners = new Set();

  function runWorkspaceExclusive(kind, fn) {
    const run = workspaceMutationChain.then(
      () => fn(kind),
      () => fn(kind)
    );
    workspaceMutationChain = run.catch(() => {});
    return run;
  }

  function beginRemoteCodeSync() {
    applyingRemoteCodeSync += 1;
    return applyingRemoteCodeSync;
  }

  function endRemoteCodeSync() {
    applyingRemoteCodeSync = Math.max(0, applyingRemoteCodeSync - 1);
    return applyingRemoteCodeSync;
  }

  function isApplyingRemoteCodeSync() {
    return applyingRemoteCodeSync > 0;
  }

  function evictCodeSyncCacheAndNotify(paths, { isDir = false } = {}) {
    const list = Array.isArray(paths) ? paths : [paths];
    const syncableChanged = [];
    for (const raw of list) {
      const clean = normalizeRelPath(raw);
      if (!clean || clean === "mnt" || clean.startsWith("mnt/")) continue;
      if (isDir) {
        const prefix = `${clean}/`;
        for (const k of Array.from(codeSyncHashCache.keys())) {
          if (k === clean || k.startsWith(prefix)) {
            codeSyncHashCache.delete(k);
          }
        }
        syncableChanged.push(clean);
      } else {
        codeSyncHashCache.delete(clean);
        if (isSyncablePath(clean)) {
          syncableChanged.push(clean);
        }
      }
    }
    if (syncableChanged.length > 0) {
      if (applyingRemoteCodeSync > 0) {
        for (const p of syncableChanged) {
          suppressedLocalWritePaths.add(p);
        }
        return syncableChanged;
      }
      if (typeof onLocalCodeChange === "function") {
        onLocalCodeChange(syncableChanged);
      }
      emitFileEvent({ type: "mutated", paths: syncableChanged, isDir });
    }
    return syncableChanged;
  }

  function emitFileEvent(event) {
    for (const fn of fileListeners) {
      try {
        fn(event);
      } catch {}
    }
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    fileListeners.add(fn);
    return () => fileListeners.delete(fn);
  }

  function clearCaches() {
    codeSyncHashCache.clear();
    suppressedLocalWritePaths.clear();
  }

  return {
    codeSyncHashCache,
    suppressedLocalWritePaths,
    runWorkspaceExclusive,
    beginRemoteCodeSync,
    endRemoteCodeSync,
    isApplyingRemoteCodeSync,
    evictCodeSyncCacheAndNotify,
    emitFileEvent,
    subscribe,
    clearCaches,
  };
}
