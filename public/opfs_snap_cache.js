// Thin top-level facade for the OPFS Warm Snapshot Cache and Storage Resilience helpers.
// Preserves 100% export parity while delegating to modular IDE VM storage modules.

export {
  createSha256,
  makeSnapCacheFileName,
  hasKwsnMagic,
  isOpfsSnapCacheSupported,
  removeCachedSnap,
  getCachedSnapPath,
  writeCachedSnapStream,
  writeCachedSnap,
  pruneOpfsSnapshotCache,
} from "./__phx/ide/vm/snap_cache_io.js";

export {
  SAFARI_STORAGE_TIP_STORAGE_KEY,
  STORAGE_TIER1A_RATIO,
  STORAGE_TIER1A_MIN_FREE_BYTES,
  STORAGE_TIER1B_RATIO,
  STORAGE_TIER1B_MIN_FREE_BYTES,
  STORAGE_TIER3_RATIO,
  STORAGE_TIER3_MIN_FREE_BYTES,
  isTier1APressure,
  isTier1BPressure,
  isTier3Pressure,
  formatStorageBytes,
  formatStorageQuota,
  getStorageResilienceState,
  resetStoragePersistenceSession,
  requestStoragePersistence,
  shouldShowSafariStorageTip,
  dismissSafariStorageTip,
} from "./__phx/ide/vm/snap_cache_resilience.js";
