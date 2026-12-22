// Storage badge and pill UI, persistence protection prompts, Safari 7-day tip,
// and debounced 3-tier storage pressure GC sweeps.

import {
  formatStorageQuota,
  formatStorageBytes,
  getStorageResilienceState,
  requestStoragePersistence,
  shouldShowSafariStorageTip,
  dismissSafariStorageTip,
  pruneOpfsSnapshotCache,
  isTier1APressure,
  isTier3Pressure,
} from "./snap_cache_resilience.js";

const STORAGE_VM_GC_DEBOUNCE_MS = 60_000;
const STORAGE_SYNC_CHECK_DEBOUNCE_MS = 30_000;
const STORAGE_NEARLY_FULL_MSG =
  "Browser storage is nearly full. Export .zip or free disk space to protect your database.";

export function formatByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

export function createStorageResilienceController(ctx) {
  const { storageStore, trustStore, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN } = runtimeEnv;

  let lastVmStorageGcAtMs = 0;
  let lastSyncStorageCheckAtMs = 0;
  let storagePressureSweepInFlight = null;
  let storageFreeCacheInFlight = false;
  let safariStorageTipShownThisSession = false;

  function getSafeLocalStorage() {
    if (IS_DEDICATED_SANDBOX_ORIGIN) return null;
    try {
      return ctx.win?.localStorage || null;
    } catch {
      return null;
    }
  }

  function syncStorageBadge() {
    const st = storageStore.getState();
    const trust = trustStore.getState();
    const isSandboxed = Boolean(IS_DEDICATED_SANDBOX_ORIGIN || trust.sandboxStorageLocked);
    const copy = trustStore.getSandboxUiCopy();

    const storageBadgeEl = ctx.$("storage-badge");
    const storagePill = ctx.$("storage-pill");
    const storageLabel = ctx.$("storage-label");
    const storageSub = ctx.$("storage-sub");
    const machineMountDotEl = ctx.$("machine-mount-dot");
    const btnStorageClaim = ctx.$("btn-storage-claim");
    const btnMountLocal = ctx.$("btn-mount-local");
    const btnUnmountLocal = ctx.$("btn-unmount-local");

    if (storageBadgeEl) {
      storageBadgeEl.classList.toggle("hidden", !isSandboxed);
      storageBadgeEl.title = copy.badgeTooltip;
    }
    if (ctx.state.projectMenuDropdown) {
      ctx.actions.refreshProjectMenuOptions?.();
    }
    if (!storagePill || !storageLabel) return;

    if (isSandboxed) {
      storagePill.className = "mp-tile mp-storage-tile storage-temp storage-sandbox";
      storagePill.title = copy.badgeTooltip;
      storageLabel.textContent = "Sandbox";
      if (storageSub) storageSub.textContent = copy.storageSub;
      if (machineMountDotEl) {
        machineMountDotEl.className = "mc-mount-dot temp";
        machineMountDotEl.title = copy.badgeTooltip;
      }
      if (btnStorageClaim) {
        btnStorageClaim.classList.add("hidden");
        btnStorageClaim.disabled = true;
      }
      if (btnMountLocal) {
        btnMountLocal.classList.remove("hidden");
        btnMountLocal.textContent = "Mount";
        btnMountLocal.disabled = true;
        btnMountLocal.title = copy.mountLockedTitle;
      }
      btnUnmountLocal?.classList.add("hidden");
      return;
    }

    const activeMountInfo = ctx.state.activeMountInfo;
    if (!activeMountInfo) {
      const isTemporary =
        st.opfsHeldByOtherTab ||
        st.storageLostToOtherTab ||
        trust.pendingColdExternalUrlBoot ||
        (ctx.state.vm && !ctx.isPersistentOpfsActive());
      if (isTemporary) {
        storagePill.className = "mp-tile mp-storage-tile storage-temp";
        storagePill.title = "Running in temporary memory, saved workspace is untouched";
        storageLabel.textContent = "Temporary";
        if (storageSub) storageSub.textContent = "Memory only";
        if (machineMountDotEl) {
          machineMountDotEl.className = "mc-mount-dot temp";
          machineMountDotEl.title = "Running in temporary memory, saved workspace is untouched";
        }
      } else {
        storagePill.className = "mp-tile mp-storage-tile storage-browser";
        storagePill.title = "All files stay isolated inside browser OPFS";
        storageLabel.textContent = "Browser OPFS";
        if (storageSub) storageSub.textContent = "Persistent";
        if (machineMountDotEl) {
          machineMountDotEl.className = "mc-mount-dot hidden";
          machineMountDotEl.title = "";
        }
      }
      if (btnStorageClaim) {
        const showClaim = Boolean(
          isTemporary &&
            !st.opfsUnavailableInSession &&
            !trust.pendingColdExternalUrlBoot &&
            !trust.sandboxStorageLocked
        );
        btnStorageClaim.classList.toggle("hidden", !showClaim);
        btnStorageClaim.disabled = Boolean(st.opfsClaimInFlight);
      }
      if (btnMountLocal) {
        btnMountLocal.classList.remove("hidden");
        btnMountLocal.textContent = "Mount";
        if (typeof ctx.win?.showDirectoryPicker !== "function") {
          btnMountLocal.disabled = true;
          btnMountLocal.title = "Mounting a local folder requires Chromium";
        } else {
          btnMountLocal.disabled = false;
          btnMountLocal.title = "Mount a local host folder at /mnt/local";
        }
      }
      btnUnmountLocal?.classList.add("hidden");
    } else if (activeMountInfo.readOnly) {
      storagePill.className = "mp-tile mp-storage-tile storage-ro";
      storagePill.title = `Mounted read-only at /mnt/local (${activeMountInfo.name})`;
      storageLabel.textContent = `${activeMountInfo.name} (RO)`;
      if (storageSub) storageSub.textContent = "Read-only local mount";
      if (btnStorageClaim) btnStorageClaim.classList.add("hidden");
      btnMountLocal?.classList.add("hidden");
      btnUnmountLocal?.classList.remove("hidden");
      if (machineMountDotEl) {
        machineMountDotEl.className = "mc-mount-dot ro";
        machineMountDotEl.title = `Local folder mounted RO (${activeMountInfo.name})`;
      }
    } else {
      storagePill.className = "mp-tile mp-storage-tile storage-rw";
      storagePill.title = `Mounted read-write at /mnt/local (${activeMountInfo.name})`;
      storageLabel.textContent = `${activeMountInfo.name} (RW)`;
      if (storageSub) storageSub.textContent = "Read-write local mount";
      if (btnStorageClaim) btnStorageClaim.classList.add("hidden");
      btnMountLocal?.classList.add("hidden");
      btnUnmountLocal?.classList.remove("hidden");
      if (machineMountDotEl) {
        machineMountDotEl.className = "mc-mount-dot rw";
        machineMountDotEl.title = `Local folder mounted RW (${activeMountInfo.name})`;
      }
    }
  }

  function updateStoragePill() {
    syncStorageBadge();
  }

  function hideSafariStorageBanner() {
    ctx.$("safari-storage-banner")?.classList.add("hidden");
  }

  function showSafariStorageBannerOnce() {
    const bannerEl = ctx.$("safari-storage-banner");
    if (!bannerEl || safariStorageTipShownThisSession) return;
    safariStorageTipShownThisSession = true;
    bannerEl.classList.remove("hidden");
  }

  function renderStorageResilienceUi(state) {
    if (!state) return;
    ctx.state.lastStorageResilienceState = state;
    const showRow = Boolean(state.supported);
    ctx.$("storage-resilience-row")?.classList.toggle("hidden", !showRow);

    const storagePersistBadgeEl = ctx.$("storage-persist-badge");
    if (storagePersistBadgeEl) {
      if (state.persisted === true) {
        storagePersistBadgeEl.textContent = "Protected";
        storagePersistBadgeEl.className = "mp-storage-persist-badge is-protected";
        storagePersistBadgeEl.title = "Browser granted persistent storage protection";
      } else {
        storagePersistBadgeEl.textContent = "Best-effort";
        storagePersistBadgeEl.className = "mp-storage-persist-badge is-best-effort";
        storagePersistBadgeEl.title = "Browser may clear unused site data under disk pressure";
      }
    }

    const storageQuotaTextEl = ctx.$("storage-quota-text");
    if (storageQuotaTextEl) {
      const formatted = formatStorageQuota(state.usage, state.quota);
      storageQuotaTextEl.textContent = formatted;
      storageQuotaTextEl.title = formatted || "";
    }

    const btnStorageProtect = ctx.$("btn-storage-protect");
    if (btnStorageProtect) {
      const showProtect = Boolean(state.canPersist && state.persisted === false);
      btnStorageProtect.classList.toggle("hidden", !showProtect);
    }

    const btnStorageFreeCache = ctx.$("btn-storage-free-cache");
    if (btnStorageFreeCache) {
      btnStorageFreeCache.disabled = storageFreeCacheInFlight;
    }

    const tier3Full = isTier3Pressure(state);
    ctx.$("storage-pressure-warn")?.classList.toggle("hidden", !tier3Full);

    const showSafariPopoverNote = Boolean(
      state.isSafari && !state.isStandalone && state.persisted === false
    );
    ctx.$("storage-safari-note")?.classList.toggle("hidden", !showSafariPopoverNote);
    if (state.persisted === true) {
      hideSafariStorageBanner();
    }
  }

  async function refreshStorageResilienceUi() {
    try {
      const state = await getStorageResilienceState({ nav: ctx.nav, win: ctx.win });
      renderStorageResilienceUi(state);
      return state;
    } catch {
      return ctx.state.lastStorageResilienceState;
    }
  }

  async function runStoragePressureGc(targetVm = ctx.state.vm, { force = false } = {}) {
    if (!targetVm) return { ran: false, skipped: "no-vm" };
    const nowMs = Date.now();
    if (!force && nowMs - lastVmStorageGcAtMs < STORAGE_VM_GC_DEBOUNCE_MS) {
      return { ran: false, skipped: "debounced" };
    }
    lastVmStorageGcAtMs = nowMs;
    const vmGcScript = `
      set -u
      for dir in /var/log /tmp /data/logs; do
        [ -d "$dir" ] && [ ! -L "$dir" ] || continue
        find -P "$dir" -maxdepth 2 -type f -size +256k \\( -name '*.log' -o -path '/var/log/*' \\) -exec sh -c 'for f do [ -f "$f" ] && [ ! -L "$f" ] && : > "$f" 2>/dev/null || true; done' _ {} + 2>/dev/null || true
      done
      if [ -d /tmp ] && [ ! -L /tmp ]; then
        find -P /tmp -maxdepth 1 -type f -name 'phx-*' -mmin +5 -exec rm -f -- {} + 2>/dev/null || true
      fi
      if [ -d /data/pgdata/log ] && [ ! -L /data/pgdata/log ]; then
        find -P /data/pgdata/log -maxdepth 1 -type f -mmin +5 -exec rm -f -- {} + 2>/dev/null || true
      fi
    `;
    try {
      await targetVm.exec("sh", ["-c", vmGcScript], { user: "root" });
      return { ran: true };
    } catch {
      return { ran: false, skipped: "exec-error" };
    }
  }

  async function runStoragePressureSweep({
    atBoot = false,
    keepCurrent = true,
    forceVmGc = false,
    targetVm = ctx.state.vm,
  } = {}) {
    void atBoot;
    const isStrongSweep = !keepCurrent || forceVmGc;
    if (storagePressureSweepInFlight) {
      if (!isStrongSweep) return storagePressureSweepInFlight;
      while (storagePressureSweepInFlight) {
        await storagePressureSweepInFlight.catch(() => {});
      }
    }
    const run = async () => {
      try {
        const pruneRes = await pruneOpfsSnapshotCache({
          activeFileName: ctx.state.currentActiveSnapFileName,
          keepCurrent,
          onlyIfPressured: keepCurrent,
          nav: ctx.nav,
          win: ctx.win,
          onLog: (line) => ctx.actions.logVm?.(line),
        });
        let state =
          pruneRes.stateAfter || (await getStorageResilienceState({ nav: ctx.nav, win: ctx.win }));
        if (forceVmGc || isTier1APressure(state)) {
          await runStoragePressureGc(targetVm, { force: forceVmGc });
          state = await getStorageResilienceState({ nav: ctx.nav, win: ctx.win });
        }
        renderStorageResilienceUi(state);
        if (isTier3Pressure(state)) {
          ctx.actions.setSaveMetric?.(STORAGE_NEARLY_FULL_MSG, "pending");
        }
        return { pruneRes, state };
      } catch {
        return { pruneRes: null, state: ctx.state.lastStorageResilienceState };
      }
    };
    let sweepPromise;
    sweepPromise = run().finally(() => {
      if (storagePressureSweepInFlight === sweepPromise) {
        storagePressureSweepInFlight = null;
      }
    });
    storagePressureSweepInFlight = sweepPromise;
    return sweepPromise;
  }

  function maybeCheckStoragePressureBeforeSync() {
    const nowMs = Date.now();
    if (nowMs - lastSyncStorageCheckAtMs < STORAGE_SYNC_CHECK_DEBOUNCE_MS) return;
    lastSyncStorageCheckAtMs = nowMs;
    void (async () => {
      const state = await getStorageResilienceState({ nav: ctx.nav, win: ctx.win }).catch(
        () => null
      );
      if (!state) return;
      renderStorageResilienceUi(state);
      if (isTier1APressure(state)) {
        await runStoragePressureSweep({ atBoot: false, keepCurrent: true });
      }
    })();
  }

  async function onRealUserPersistAction() {
    try {
      await requestStoragePersistence({ interactive: false, nav: ctx.nav, win: ctx.win });
      const state = await refreshStorageResilienceUi();
      if (shouldShowSafariStorageTip(state, { storage: getSafeLocalStorage() })) {
        showSafariStorageBannerOnce();
      }
    } catch {}
  }

  ctx.$("storage-badge")?.addEventListener("click", () => {
    if (!trustStore.isSandboxLocked()) return;
    ctx.actions.showTempStorageBanner?.("sandbox");
    ctx.$("btn-claim-opfs")?.focus();
  });

  ctx.$("btn-storage-protect")?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const btn = ctx.$("btn-storage-protect");
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    try {
      const res = await requestStoragePersistence({
        interactive: true,
        nav: ctx.nav,
        win: ctx.win,
      });
      const state = await refreshStorageResilienceUi();
      if (res.persisted || state?.persisted) {
        ctx.actions.setSaveMetric?.("Browser storage protected", "ok");
      } else {
        ctx.actions.setSaveMetric?.("Browser kept best-effort storage", "pending");
      }
    } finally {
      btn.disabled = false;
    }
  });

  ctx.$("btn-storage-free-cache")?.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    const btn = ctx.$("btn-storage-free-cache");
    if (!btn || storageFreeCacheInFlight) return;
    storageFreeCacheInFlight = true;
    btn.disabled = true;
    try {
      const { pruneRes } = await runStoragePressureSweep({
        atBoot: false,
        keepCurrent: false,
        forceVmGc: true,
      });
      const freed = pruneRes?.freedBytes || 0;
      const msg =
        freed > 0
          ? `Freed ${formatStorageBytes(freed)} cached snapshot storage`
          : "Cleaned temporary logs and snapshot cache";
      ctx.actions.setSaveMetric?.(msg, "ok");
      ctx.actions.logVm?.(`[storage] ${msg}`);
    } finally {
      storageFreeCacheInFlight = false;
      btn.disabled = false;
    }
  });

  ctx.$("btn-safari-tip-dismiss")?.addEventListener("click", () => {
    dismissSafariStorageTip({ storage: getSafeLocalStorage() });
    hideSafariStorageBanner();
  });

  ctx.$("btn-safari-tip-zip")?.addEventListener("click", () => {
    dismissSafariStorageTip({ storage: getSafeLocalStorage() });
    hideSafariStorageBanner();
    (ctx.actions.exportFullZip?.() || Promise.resolve()).catch((err) =>
      ctx.actions.setSaveMetric?.(err?.message || "Export failed", "err")
    );
  });

  ctx.$("btn-storage-safari-zip")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    ctx.actions.setMachinePopoverOpen?.(false);
    (ctx.actions.exportFullZip?.() || Promise.resolve()).catch((err) =>
      ctx.actions.setSaveMetric?.(err?.message || "Export failed", "err")
    );
  });

  ctx.$("btn-storage-warn-zip")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    ctx.actions.setMachinePopoverOpen?.(false);
    (ctx.actions.exportFullZip?.() || Promise.resolve()).catch((err) =>
      ctx.actions.setSaveMetric?.(err?.message || "Export failed", "err")
    );
  });

  const api = {
    formatByteSize,
    syncStorageBadge,
    updateStoragePill,
    hideSafariStorageBanner,
    showSafariStorageBannerOnce,
    renderStorageResilienceUi,
    refreshStorageResilienceUi,
    runStoragePressureGc,
    runStoragePressureSweep,
    maybeCheckStoragePressureBeforeSync,
    onRealUserPersistAction,
  };

  ctx.register(api);
  return api;
}
