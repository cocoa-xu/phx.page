// Single source of truth for active database metadata and per-boot preboot
// engine / PostgreSQL major tracking. Intentionally keeps prebootDbEngine and
// prebootPgMajor distinct from live activeDbEngine / activePgMajor.

import { DEFAULT_PG_MAJOR, normalizePgMajor, parsePgMajor } from "../workspace/validators.js";

export const LAST_DB_ENGINE_PREF_KEY = "phx_poc_last_db_engine";
export const LAST_PG_MAJOR_PREF_KEY = "phx_poc_last_pg_major";

export function createInitialDbInfo() {
  return {
    engine: "sqlite",
    pgMajor: DEFAULT_PG_MAJOR,
    pgVersion: null,
    availablePgMajors: [],
    pgClusters: {},
    manualPostgresMode: false,
    postgresRunning: false,
    postgresAvailable: false,
    exists: false,
    sizeBytes: 0,
    opfsMounted: false,
    remoteClusterPg: null,
  };
}

export function createDbStore({ writePref = null, readPref = null } = {}) {
  let prebootDbEngine = "sqlite";
  let prebootPgMajor = DEFAULT_PG_MAJOR;
  let lastPgMajor = parsePgMajor(
    typeof readPref === "function" ? readPref(LAST_PG_MAJOR_PREF_KEY) : null
  );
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
      prebootPgMajor,
      activeDbEngine: lastDbInfo.engine || "sqlite",
      activePgMajor: normalizePgMajor(lastDbInfo.pgMajor, prebootPgMajor),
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

  function getPrebootPgMajor() {
    return prebootPgMajor;
  }

  function setPrebootPgMajor(major) {
    const next = normalizePgMajor(major, DEFAULT_PG_MAJOR);
    if (prebootPgMajor === next) return prebootPgMajor;
    prebootPgMajor = next;
    emit();
    return prebootPgMajor;
  }

  function getLastPgMajor(fallback = DEFAULT_PG_MAJOR) {
    if (typeof readPref === "function") {
      const fromPref = parsePgMajor(readPref(LAST_PG_MAJOR_PREF_KEY));
      if (fromPref !== null) return fromPref;
    }
    if (lastPgMajor !== null) return lastPgMajor;
    return normalizePgMajor(fallback, DEFAULT_PG_MAJOR);
  }

  function getLastDbInfo() {
    return { ...lastDbInfo };
  }

  function updateLastDbInfo(partial) {
    if (!partial || typeof partial !== "object") return getLastDbInfo();
    const next = { ...lastDbInfo, ...partial };
    if (Object.prototype.hasOwnProperty.call(partial, "pgMajor")) {
      next.pgMajor = normalizePgMajor(partial.pgMajor, lastDbInfo.pgMajor || DEFAULT_PG_MAJOR);
    }
    lastDbInfo = next;
    emit();
    return getLastDbInfo();
  }

  function resetForVmTeardown() {
    lastDbInfo = {
      ...lastDbInfo,
      engine: "sqlite",
      pgMajor: prebootPgMajor,
      pgVersion: null,
      availablePgMajors: [],
      pgClusters: {},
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

  function persistLastPgMajor(major, { sandboxStorageLocked = false, opfsMountedInVm = false } = {}) {
    if (sandboxStorageLocked || !opfsMountedInVm) return false;
    if (typeof writePref !== "function") return false;
    const normalized = normalizePgMajor(major, DEFAULT_PG_MAJOR);
    const ok = Boolean(writePref(LAST_PG_MAJOR_PREF_KEY, String(normalized)));
    if (ok) {
      lastPgMajor = normalized;
    }
    return ok;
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
    getPrebootPgMajor,
    setPrebootPgMajor,
    getLastPgMajor,
    getLastDbInfo,
    updateLastDbInfo,
    resetForVmTeardown,
    persistLastDbEngine,
    persistLastPgMajor,
    subscribe,
  };
}
