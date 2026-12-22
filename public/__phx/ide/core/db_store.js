// Single source of truth for active database metadata and per-boot preboot
// engine tracking. Intentionally keeps prebootDbEngine (which snapshot was
// restored for the current VM) distinct from live activeDbEngine.

export const LAST_DB_ENGINE_PREF_KEY = "phx_poc_last_db_engine";

export function createInitialDbInfo() {
  return {
    engine: "sqlite",
    manualPostgresMode: false,
    postgresRunning: false,
    postgresAvailable: false,
    exists: false,
    sizeBytes: 0,
    opfsMounted: false,
    remoteClusterPg: null,
  };
}

export function createDbStore({ writePref = null } = {}) {
  let prebootDbEngine = "sqlite";
  let lastDbInfo = createInitialDbInfo();
  const listeners = new Set();

  function emit() {
    const snap = getSnapshot();
    for (const fn of listeners) {
      try {
        fn(snap);
      } catch {}
    }
  }

  function getSnapshot() {
    return {
      prebootDbEngine,
      activeDbEngine: lastDbInfo.engine || "sqlite",
      lastDbInfo: { ...lastDbInfo },
    };
  }

  function getPrebootDbEngine() {
    return prebootDbEngine;
  }

  function setPrebootDbEngine(engine) {
    const next = engine === "postgres" ? "postgres" : "sqlite";
    if (prebootDbEngine === next) return prebootDbEngine;
    prebootDbEngine = next;
    emit();
    return prebootDbEngine;
  }

  function getLastDbInfo() {
    return { ...lastDbInfo };
  }

  function updateLastDbInfo(partial) {
    if (!partial || typeof partial !== "object") return getLastDbInfo();
    lastDbInfo = { ...lastDbInfo, ...partial };
    emit();
    return getLastDbInfo();
  }

  function resetForVmTeardown() {
    lastDbInfo = {
      ...lastDbInfo,
      engine: "sqlite",
      manualPostgresMode: false,
      postgresRunning: false,
      exists: false,
      sizeBytes: 0,
      remoteClusterPg: null,
    };
    emit();
    return getLastDbInfo();
  }

  function persistLastDbEngine(engine, { sandboxStorageLocked = false, opfsMountedInVm = false } = {}) {
    if (sandboxStorageLocked || !opfsMountedInVm) return false;
    if (typeof writePref !== "function") return false;
    const normalized = engine === "postgres" ? "postgres" : "sqlite";
    return Boolean(writePref(LAST_DB_ENGINE_PREF_KEY, normalized));
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  return {
    getSnapshot,
    getPrebootDbEngine,
    setPrebootDbEngine,
    getLastDbInfo,
    updateLastDbInfo,
    resetForVmTeardown,
    persistLastDbEngine,
    subscribe,
  };
}
