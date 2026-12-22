// Single source of truth for OPFS persistence, Web Lock ownership, and
// temporary-storage banner state. Explicit state actions ensure banner
// transitions (such as "busy" or "retry") NEVER silently clobber
// opfsUnavailableInSession.

export function createStorageStore({ opfsLockSupported = false } = {}) {
  const state = {
    opfsLockOwned: false,
    opfsLockSupported: Boolean(opfsLockSupported),
    opfsHeldByOtherTab: false,
    opfsUnavailableInSession: false,
    vmDataDiskPersistent: false,
    opfsMountedInVm: false,
    storageLostToOtherTab: false,
    tempBannerDismissed: false,
    tempBannerMode: null,
    opfsHandoffInProgress: false,
    opfsClaimInFlight: false,
    opfsReleasedOnPagehide: false,
  };

  const listeners = new Set();

  function emit() {
    const snap = getState();
    for (const fn of listeners) {
      try {
        fn(snap);
      } catch {}
    }
  }

  function getState() {
    return { ...state };
  }

  function patch(partial) {
    let changed = false;
    for (const [k, v] of Object.entries(partial)) {
      if (Object.prototype.hasOwnProperty.call(state, k) && state[k] !== v) {
        state[k] = v;
        changed = true;
      }
    }
    if (changed) emit();
    return getState();
  }

  function markOpfsLockAcquired() {
    return patch({
      opfsLockOwned: true,
      opfsHeldByOtherTab: false,
      storageLostToOtherTab: false,
    });
  }

  function markOpfsLockReleased() {
    return patch({ opfsLockOwned: false });
  }

  function markOpfsLockExternallyStolen() {
    return patch({
      opfsLockOwned: false,
      storageLostToOtherTab: true,
      opfsHeldByOtherTab: true,
      opfsUnavailableInSession: false,
      vmDataDiskPersistent: false,
      opfsMountedInVm: false,
      tempBannerDismissed: false,
    });
  }

  function markOpfsUnavailable(unavailable = true) {
    return patch({ opfsUnavailableInSession: Boolean(unavailable) });
  }

  function setTempBannerMode(mode) {
    // Pure banner mode update; NEVER mutates opfsUnavailableInSession as a side effect.
    return patch({ tempBannerMode: mode || null });
  }

  function hideTempBanner({ isSandboxLocked = false } = {}) {
    if (isSandboxLocked && state.tempBannerMode === "sandbox") {
      return getState();
    }
    return patch({ tempBannerMode: null });
  }

  function isPersistentOpfsActive({ isDedicatedSandboxOrigin = false, sandboxStorageLocked = false } = {}) {
    if (
      isDedicatedSandboxOrigin ||
      sandboxStorageLocked ||
      state.opfsHeldByOtherTab ||
      state.storageLostToOtherTab
    ) {
      return false;
    }
    return Boolean(
      state.vmDataDiskPersistent &&
        state.opfsMountedInVm &&
        (state.opfsLockOwned || !state.opfsLockSupported)
    );
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return () => {};
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  return {
    getState,
    patch,
    markOpfsLockAcquired,
    markOpfsLockReleased,
    markOpfsLockExternallyStolen,
    markOpfsUnavailable,
    setTempBannerMode,
    hideTempBanner,
    isPersistentOpfsActive,
    subscribe,
  };
}
