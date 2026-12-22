// Storage resilience helpers: persistence negotiation, quota formatting,
// pressure tier classification, Web Lock helper, Safari guidance, and 3-tier cache GC.

export const CACHE_DIR = "phx_snap_cache";
export const SAFARI_STORAGE_TIP_STORAGE_KEY = "phx_safari_storage_tip_dismissed";
export const STORAGE_TIER1A_RATIO = 0.75;
export const STORAGE_TIER1A_MIN_FREE_BYTES = 250 * 1024 * 1024;
export const STORAGE_TIER1B_RATIO = 0.85;
export const STORAGE_TIER1B_MIN_FREE_BYTES = 150 * 1024 * 1024;
export const STORAGE_TIER3_RATIO = 0.90;
export const STORAGE_TIER3_MIN_FREE_BYTES = 80 * 1024 * 1024;

let silentPersistAttempted = false;

function detectStoragePlatform(
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null
) {
  const ua = String(nav?.userAgent || "");
  const isFirefox = /firefox|fxios/i.test(ua);
  const isSafari =
    /safari/i.test(ua) &&
    !/chrome|crios|chromium|android|edg|edga|edgios|opr|opera|firefox|fxios/i.test(ua);
  let isStandalone = Boolean(nav?.standalone === true);
  if (!isStandalone && typeof win?.matchMedia === "function") {
    try {
      isStandalone = Boolean(
        win.matchMedia("(display-mode: standalone)")?.matches ||
          win.matchMedia("(display-mode: fullscreen)")?.matches
      );
    } catch {}
  }
  return { isSafari, isFirefox, isStandalone };
}

export function withSnapLock(fileName, mode, fn, { onLocked = null, onError = null, nav = null } = {}) {
  const lockApi = nav ? nav.locks : typeof navigator !== "undefined" ? navigator.locks : null;
  if (lockApi && typeof lockApi.request === "function") {
    return Promise.resolve()
      .then(() =>
        lockApi.request(`phx_snap_cache:${fileName}`, { mode, ifAvailable: true }, async (lock) => {
          if (!lock) return onLocked ? await onLocked() : false;
          return fn();
        })
      )
      .catch((err) => (onError ? onError(err) : false));
  }
  return Promise.resolve().then(fn);
}

export function isTier1APressure(state) {
  if (!state || typeof state !== "object") return false;
  const ratioHit =
    typeof state.ratio === "number" && Number.isFinite(state.ratio) && state.ratio >= STORAGE_TIER1A_RATIO;
  const freeHit =
    typeof state.freeBytes === "number" &&
    Number.isFinite(state.freeBytes) &&
    state.freeBytes < STORAGE_TIER1A_MIN_FREE_BYTES;
  return ratioHit || freeHit;
}

export function isTier1BPressure(state) {
  if (!state || typeof state !== "object") return false;
  const ratioHit =
    typeof state.ratio === "number" && Number.isFinite(state.ratio) && state.ratio >= STORAGE_TIER1B_RATIO;
  const freeHit =
    typeof state.freeBytes === "number" &&
    Number.isFinite(state.freeBytes) &&
    state.freeBytes < STORAGE_TIER1B_MIN_FREE_BYTES;
  return ratioHit || freeHit;
}

export function isTier3Pressure(state) {
  if (!state || typeof state !== "object") return false;
  const ratioHit =
    typeof state.ratio === "number" && Number.isFinite(state.ratio) && state.ratio >= STORAGE_TIER3_RATIO;
  const freeHit =
    typeof state.freeBytes === "number" &&
    Number.isFinite(state.freeBytes) &&
    state.freeBytes < STORAGE_TIER3_MIN_FREE_BYTES;
  return ratioHit || freeHit;
}

export function formatStorageBytes(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "";
  if (bytes < 1024 * 1024) {
    const kb = Math.max(0, Math.round(bytes / 1024));
    return `${kb} KB`;
  }
  if (bytes < 1024 * 1024 * 1024) {
    const mb = bytes / (1024 * 1024);
    return mb >= 100 ? `${Math.round(mb)} MB` : `${mb.toFixed(1)} MB`;
  }
  const gb = bytes / (1024 * 1024 * 1024);
  return gb >= 100 ? `${Math.round(gb)} GB` : `${gb.toFixed(1)} GB`;
}

export function formatStorageQuota(usage, quota) {
  if (
    typeof usage !== "number" ||
    !Number.isFinite(usage) ||
    usage < 0 ||
    typeof quota !== "number" ||
    !Number.isFinite(quota) ||
    quota <= 0
  ) {
    return "";
  }
  return `${formatStorageBytes(usage)} / ${formatStorageBytes(quota)}`;
}

export async function getStorageResilienceState({
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  const { isSafari, isFirefox, isStandalone } = detectStoragePlatform(nav, win);
  const storage = nav?.storage || null;
  const supported = Boolean(
    storage && (typeof storage.estimate === "function" || typeof storage.persisted === "function")
  );
  const canPersist = Boolean(storage && typeof storage.persist === "function");

  let persisted = null;
  if (storage && typeof storage.persisted === "function") {
    try {
      persisted = Boolean(await storage.persisted());
    } catch {
      persisted = null;
    }
  }

  let usage = null;
  let quota = null;
  if (storage && typeof storage.estimate === "function") {
    try {
      const est = await storage.estimate();
      if (typeof est?.usage === "number" && Number.isFinite(est.usage) && est.usage >= 0) {
        usage = est.usage;
      }
      if (typeof est?.quota === "number" && Number.isFinite(est.quota) && est.quota > 0) {
        quota = est.quota;
      }
    } catch {}
  }

  const ratio =
    usage !== null && quota !== null && quota > 0 ? Math.min(1, Math.max(0, usage / quota)) : null;
  const freeBytes = usage !== null && quota !== null ? Math.max(0, quota - usage) : null;
  const base = {
    supported,
    canPersist,
    persisted,
    usage,
    quota,
    ratio,
    freeBytes,
    isSafari,
    isFirefox,
    isStandalone,
  };
  const pressureLevel = isTier3Pressure(base)
    ? "critical"
    : isTier1BPressure(base)
      ? "high"
      : isTier1APressure(base)
        ? "elevated"
        : "normal";

  return { ...base, pressureLevel };
}

export function resetStoragePersistenceSession() {
  silentPersistAttempted = false;
}

export async function requestStoragePersistence({
  interactive = false,
  force = false,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
} = {}) {
  const { isFirefox } = detectStoragePlatform(nav, win);
  const storage = nav?.storage || null;
  if (!storage || typeof storage.persist !== "function") {
    return { supported: false, persisted: false, attempted: false, skipped: true, reason: "unsupported" };
  }

  let currentPersisted = false;
  if (typeof storage.persisted === "function") {
    try {
      currentPersisted = Boolean(await storage.persisted());
    } catch {
      currentPersisted = false;
    }
  }
  if (currentPersisted) {
    return { supported: true, persisted: true, attempted: false, skipped: false, reason: "already-persisted" };
  }

  if (isFirefox && !interactive) {
    return {
      supported: true,
      persisted: false,
      attempted: false,
      skipped: true,
      reason: "firefox-requires-gesture",
    };
  }

  if (!interactive && !force && silentPersistAttempted) {
    return {
      supported: true,
      persisted: false,
      attempted: false,
      skipped: true,
      reason: "already-attempted",
    };
  }

  if (!interactive) {
    silentPersistAttempted = true;
  }

  try {
    const granted = Boolean(await storage.persist());
    return {
      supported: true,
      persisted: granted,
      attempted: true,
      skipped: false,
      reason: granted ? "granted" : "denied",
    };
  } catch {
    return { supported: true, persisted: false, attempted: true, skipped: false, reason: "error" };
  }
}

export function shouldShowSafariStorageTip(
  state,
  {
    storage = typeof localStorage !== "undefined" ? localStorage : null,
    dismissedKey = SAFARI_STORAGE_TIP_STORAGE_KEY,
  } = {}
) {
  if (!state || !state.isSafari || state.isStandalone || state.persisted !== false) {
    return false;
  }
  try {
    if (storage && storage.getItem(dismissedKey) === "1") {
      return false;
    }
  } catch {}
  return true;
}

export function dismissSafariStorageTip({
  storage = typeof localStorage !== "undefined" ? localStorage : null,
  dismissedKey = SAFARI_STORAGE_TIP_STORAGE_KEY,
} = {}) {
  try {
    storage?.setItem(dismissedKey, "1");
    return true;
  } catch {
    return false;
  }
}

async function removeCacheEntryGuarded(dir, name, nav) {
  const canonicalName = name.replace(/\.tmp$/, "");
  return withSnapLock(
    canonicalName,
    "exclusive",
    async () => {
      try {
        await dir.removeEntry(name);
        return true;
      } catch {
        return false;
      }
    },
    { nav }
  );
}

export async function pruneOpfsSnapshotCache({
  activeFileName = null,
  keepCurrent = true,
  onlyIfPressured = false,
  nav = typeof navigator !== "undefined" ? navigator : null,
  win = typeof window !== "undefined" ? window : null,
  onLog = null,
} = {}) {
  const normalizedActive =
    typeof activeFileName === "string" && activeFileName.trim()
      ? activeFileName.trim().replace(/^phx_snap_cache\//, "")
      : null;

  const stateBefore = await getStorageResilienceState({ nav, win });
  const evictValidSnaps = !onlyIfPressured || !keepCurrent || isTier1APressure(stateBefore);

  const emptyResult = {
    tierApplied: "none",
    removedFiles: [],
    freedBytes: 0,
    stateBefore,
    stateAfter: stateBefore,
  };

  if (!(nav?.storage && typeof nav.storage.getDirectory === "function")) {
    return emptyResult;
  }

  let dir = null;
  try {
    const root = await nav.storage.getDirectory();
    dir = await root.getDirectoryHandle(CACHE_DIR, { create: false });
  } catch {
    dir = null;
  }
  if (!dir || typeof dir.entries !== "function") {
    return emptyResult;
  }

  const entries = [];
  try {
    for await (const [name, handle] of dir.entries()) {
      let size = 0;
      if (handle && typeof handle.getFile === "function") {
        try {
          const f = await handle.getFile();
          if (typeof f?.size === "number" && Number.isFinite(f.size) && f.size >= 0) {
            size = f.size;
          }
        } catch {}
      }
      entries.push({ name, size });
    }
  } catch {
    return emptyResult;
  }

  const removedFiles = [];
  let freedBytes = 0;
  let tierApplied = "none";

  for (const item of entries) {
    const isTmp = item.name.endsWith(".tmp");
    const isOther = !normalizedActive || item.name !== normalizedActive;
    if (isTmp || (evictValidSnaps && isOther)) {
      const removed = await removeCacheEntryGuarded(dir, item.name, nav);
      if (removed) {
        removedFiles.push(item.name);
        freedBytes += item.size;
        if (evictValidSnaps) {
          if (tierApplied === "none" || tierApplied === "tmp") tierApplied = "tier1a";
        } else if (tierApplied === "none") {
          tierApplied = "tmp";
        }
      }
    }
  }

  if (evictValidSnaps) {
    const stateMid = await getStorageResilienceState({ nav, win });
    const activeEntry = normalizedActive
      ? entries.find((item) => item.name === normalizedActive && !item.name.endsWith(".tmp"))
      : null;
    if (activeEntry && (!keepCurrent || isTier1BPressure(stateMid))) {
      const removed = await removeCacheEntryGuarded(dir, activeEntry.name, nav);
      if (removed) {
        removedFiles.push(activeEntry.name);
        freedBytes += activeEntry.size;
        tierApplied = "tier1b";
      }
    }
  }

  const stateAfter =
    removedFiles.length > 0 || evictValidSnaps
      ? await getStorageResilienceState({ nav, win })
      : stateBefore;
  if (removedFiles.length > 0) {
    const freedLabel = formatStorageBytes(freedBytes);
    onLog?.(
      `[opfs-cache] Pruned ${removedFiles.length} cached snapshot file(s) (${freedLabel || "0 KB"}, ${tierApplied})`
    );
  }

  return {
    tierApplied,
    removedFiles,
    freedBytes,
    stateBefore,
    stateAfter,
  };
}
