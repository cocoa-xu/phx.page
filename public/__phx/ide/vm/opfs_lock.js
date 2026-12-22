// Multi-tab OPFS ownership controller using Web Locks and authenticated
// Service Worker handoff. Driven purely by storageStore and trustStore
// with zero shadow flags.

import { createOpfsHandoffHelpers } from "./opfs_handoff.js";

export const OPFS_LOCK_NAME = "phx_page_opfs_workspace_v1";

export function createOpfsLockController(ctx) {
  const { storageStore, trustStore, dbStore, fileBus, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN, CONFIGURED_PRIMARY_ORIGIN } = runtimeEnv;

  let opfsLockReleaseFn = null;
  let opfsLockInFlightPromise = null;

  function scheduleFrame(fn) {
    if (ctx.win && typeof ctx.win.requestAnimationFrame === "function") {
      ctx.win.requestAnimationFrame(fn);
    } else if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(fn);
    }
  }

  function getActiveOpfsSwController() {
    const nav = ctx.nav;
    if (!nav || !("serviceWorker" in nav)) return null;
    return nav.serviceWorker.controller || null;
  }

  function postSwOpfsMessage(payload) {
    const ctrl = getActiveOpfsSwController();
    if (!ctrl) return false;
    try {
      ctrl.postMessage(payload);
      return true;
    } catch {
      return false;
    }
  }

  async function waitForVmStopBounded(timeoutMs = 15000) {
    const deadline = Date.now() + Math.max(100, Number(timeoutMs) || 15000);
    while (ctx.state.vmStopPromise) {
      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) return false;
      const pendingStop = ctx.state.vmStopPromise;
      let stopWaitTimer = null;
      let timedOut = false;
      try {
        await Promise.race([
          pendingStop,
          new Promise((r) => {
            stopWaitTimer = setTimeout(() => {
              timedOut = true;
              r();
            }, remainingMs);
          }),
        ]);
      } finally {
        if (stopWaitTimer !== null) clearTimeout(stopWaitTimer);
      }
      if (timedOut && ctx.state.vmStopPromise) return false;
    }
    return true;
  }

  function showTempStorageBanner(mode = "other-tab") {
    // Pure banner mode update that never clears opfsUnavailableInSession
    storageStore.setTempBannerMode(mode);
    const bannerEl = ctx.$("temp-storage-banner");
    if (!bannerEl) return;
    const textEl = ctx.$("temp-storage-banner-text");
    const btnClaim = ctx.$("btn-claim-opfs");
    const btnDismiss = ctx.$("btn-dismiss-temp-banner");

    bannerEl.classList.toggle("is-sandbox", mode === "sandbox");
    if (mode === "sandbox") {
      const copy = trustStore.getSandboxUiCopy();
      if (textEl) textEl.textContent = copy.bannerText;
      if (btnClaim) {
        btnClaim.textContent = copy.buttonText;
        btnClaim.disabled = false;
        btnClaim.classList.remove("hidden");
      }
      if (btnDismiss) btnDismiss.classList.add("hidden");
    } else if (mode === "handoff-lost") {
      if (textEl) {
        textEl.textContent =
          "Storage moved to another tab. Reload to reconnect or keep this tab in temporary mode.";
      }
      if (btnClaim) {
        btnClaim.textContent = "Reload";
        btnClaim.disabled = false;
        btnClaim.classList.remove("hidden");
      }
      if (btnDismiss) {
        btnDismiss.textContent = "Keep temporary";
        btnDismiss.disabled = false;
        btnDismiss.classList.remove("hidden");
      }
    } else if (mode === "busy") {
      if (textEl) {
        textEl.textContent =
          "Another tab is busy updating its database. Try again in a moment.";
      }
      if (btnClaim) {
        btnClaim.textContent = "Retry";
        btnClaim.disabled = false;
        btnClaim.classList.remove("hidden");
      }
      if (btnDismiss) {
        btnDismiss.textContent = "Keep temporary";
        btnDismiss.disabled = false;
        btnDismiss.classList.remove("hidden");
      }
    } else if (mode === "retry") {
      if (textEl) {
        textEl.textContent = "Close the other phx.page tab and click Retry.";
      }
      if (btnClaim) {
        btnClaim.textContent = "Retry";
        btnClaim.disabled = false;
        btnClaim.classList.remove("hidden");
      }
      if (btnDismiss) {
        btnDismiss.textContent = "Keep temporary";
        btnDismiss.disabled = false;
        btnDismiss.classList.remove("hidden");
      }
    } else if (mode === "unavailable") {
      if (textEl) {
        textEl.textContent =
          "Browser persistent storage is unavailable in this session. This tab runs in temporary memory.";
      }
      if (btnClaim) btnClaim.classList.add("hidden");
      if (btnDismiss) {
        btnDismiss.textContent = "Dismiss";
        btnDismiss.disabled = false;
        btnDismiss.classList.remove("hidden");
      }
    } else {
      if (textEl) {
        textEl.textContent =
          "Another tab owns persistent storage. This tab runs in temporary memory so your saved files and databases stay safe.";
      }
      if (btnClaim) {
        btnClaim.textContent = "Use storage here";
        btnClaim.disabled = false;
        btnClaim.classList.remove("hidden");
      }
      if (btnDismiss) {
        btnDismiss.textContent = "Keep temporary";
        btnDismiss.disabled = false;
        btnDismiss.classList.remove("hidden");
      }
    }
    bannerEl.classList.remove("hidden");
    ctx.actions.syncStorageBadge?.();
    scheduleFrame(() => {
      ctx.state.dock?.syncPortals();
      ctx.state.annotatorInstance?.syncCanvasSize();
    });
  }

  function hideTempStorageBanner() {
    const isLocked = trustStore.isSandboxLocked();
    if (isLocked && storageStore.getState().tempBannerMode === "sandbox") return;
    storageStore.hideTempBanner({ isSandboxLocked: isLocked });
    const bannerEl = ctx.$("temp-storage-banner");
    if (!bannerEl) return;
    bannerEl.classList.remove("is-sandbox");
    bannerEl.classList.add("hidden");
    scheduleFrame(() => {
      ctx.state.dock?.syncPortals();
      ctx.state.annotatorInstance?.syncCanvasSize();
    });
  }

  function releaseOpfsLock({ notifySw = true } = {}) {
    const wasOwned = storageStore.getState().opfsLockOwned;
    const fn = opfsLockReleaseFn;
    opfsLockReleaseFn = null;
    storageStore.markOpfsLockReleased();
    if (wasOwned && notifySw) {
      postSwOpfsMessage({ type: "phx-opfs-owner-release" });
    }
    if (typeof fn === "function") {
      try { fn(); } catch {}
    }
  }

  function handleOpfsLockExternallyStolen() {
    opfsLockReleaseFn = null;
    storageStore.markOpfsLockExternallyStolen();
    try { ctx.state.workspaceDbInstance?.dispose?.(); } catch {}
    postSwOpfsMessage({ type: "phx-opfs-owner-release" });
    if (ctx.state.agentAbortController) {
      try { ctx.state.agentAbortController.abort(); } catch {}
      ctx.state.agentAbortController = null;
    }
    if (ctx.state.agentTurnInFlight) {
      ctx.state.agentTurnSeq += 1;
      ctx.actions.resetAgentTurnUi?.();
    }
    ctx.actions.closeDbResetModal?.({ restoreFocus: false });
    ctx.actions.closeDbConfirmModal?.({ restoreFocus: false });
    ctx.actions.closeTransientWorkstationModals?.();
    ctx.actions.clearCachedDbConfigSnippet?.();
    fileBus.clearCaches();
    ctx.state.bootGen += 1;
    if (ctx.state.bootAbortController) {
      try { ctx.state.bootAbortController.abort(); } catch {}
      ctx.state.bootAbortController = null;
    }
    dbStore.updateLastDbInfo({ postgresRunning: false, manualPostgresMode: false });
    ctx.actions.renderMachineDbStatus?.();
    ctx.actions.syncStorageBadge?.();
    ctx.actions.setStatus?.("Storage moved to another tab", "neutral", "Paused");
    if (ctx.actions.getPreviewBootPhase?.() === "loading") {
      ctx.actions.showPreviewBootError?.(
        "Another tab took ownership of persistent storage. Use the banner above or reload this tab.",
        { title: "Workspace paused" }
      );
    }
    ctx.actions.logVm?.(
      "[storage] Persistent OPFS lock was externally stolen; tearing down VM to protect data integrity."
    );
    void ctx.actions.teardownActiveVm?.({ skipOpfsFlush: true });
    showTempStorageBanner("handoff-lost");
  }

  function tryAcquireOpfsLock() {
    if (storageStore.getState().opfsLockOwned && opfsLockReleaseFn) {
      return Promise.resolve({ acquired: true, supported: true });
    }
    if (opfsLockInFlightPromise) return opfsLockInFlightPromise;
    const nav = ctx.nav;
    if (!(nav && nav.locks && typeof nav.locks.request === "function")) {
      storageStore.patch({ opfsLockSupported: false });
      return Promise.resolve({ acquired: false, supported: false });
    }
    storageStore.patch({ opfsLockSupported: true });
    const lockOpts = { mode: "exclusive", ifAvailable: true };
    const reqPromise = new Promise((resolve) => {
      let settled = false;
      let lockWasGranted = false;
      let releasedDeliberately = false;
      let releaseLockResolve = null;
      const done = (result) => {
        if (!settled) {
          settled = true;
          resolve(result);
        }
      };
      const handleLockBroken = () => {
        if (lockWasGranted && storageStore.getState().opfsLockOwned && !releasedDeliberately) {
          releasedDeliberately = true;
          try { releaseLockResolve?.(); } catch {}
          handleOpfsLockExternallyStolen();
        }
      };
      try {
        nav.locks
          .request(OPFS_LOCK_NAME, lockOpts, (lock) => {
            if (!lock) {
              done({ acquired: false, supported: true });
              return;
            }
            return new Promise((releaseLock) => {
              lockWasGranted = true;
              releaseLockResolve = releaseLock;
              storageStore.markOpfsLockAcquired();
              postSwOpfsMessage({ type: "phx-opfs-owner-claim" });
              opfsLockReleaseFn = () => {
                releasedDeliberately = true;
                storageStore.markOpfsLockReleased();
                opfsLockReleaseFn = null;
                releaseLock();
              };
              done({ acquired: true, supported: true });
            });
          })
          .catch((err) => {
            handleLockBroken();
            if (err?.name === "NotSupportedError") {
              storageStore.patch({ opfsLockSupported: false });
              done({ acquired: false, supported: false });
            } else {
              done({ acquired: false, supported: true });
            }
          })
          .finally(() => {
            handleLockBroken();
          });
      } catch (err) {
        handleLockBroken();
        if (err?.name === "NotSupportedError") {
          storageStore.patch({ opfsLockSupported: false });
          done({ acquired: false, supported: false });
        } else {
          done({ acquired: false, supported: true });
        }
      }
    }).finally(() => {
      if (opfsLockInFlightPromise === reqPromise) opfsLockInFlightPromise = null;
    });
    opfsLockInFlightPromise = reqPromise;
    return reqPromise;
  }

  const { initOpfsHandoffListener, claimOpfsStorageHere } = createOpfsHandoffHelpers(ctx, {
    getActiveOpfsSwController,
    postSwOpfsMessage,
    waitForVmStopBounded,
    showTempStorageBanner,
    hideTempStorageBanner,
    releaseOpfsLock,
    tryAcquireOpfsLock,
  });

  ctx.$("btn-claim-opfs")?.addEventListener("click", () => {
    if (IS_DEDICATED_SANDBOX_ORIGIN) {
      ctx.win?.location?.assign(`${CONFIGURED_PRIMARY_ORIGIN}/`);
      return;
    }
    if (storageStore.getState().tempBannerMode === "sandbox" || trustStore.isSandboxLocked()) {
      const loc = ctx.win?.location;
      if (loc) loc.assign(loc.origin + loc.pathname);
      return;
    }
    void claimOpfsStorageHere();
  });

  ctx.$("btn-storage-claim")?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    const btn = ctx.$("btn-storage-claim");
    if (btn?.disabled) return;
    ctx.actions.setMachinePopoverOpen?.(false);
    void claimOpfsStorageHere();
  });

  ctx.$("btn-dismiss-temp-banner")?.addEventListener("click", () => {
    const mode = storageStore.getState().tempBannerMode;
    if (trustStore.isSandboxLocked() || mode === "sandbox") return;
    const wasLost = mode === "handoff-lost";
    storageStore.patch({ tempBannerDismissed: true });
    hideTempStorageBanner();
    if (wasLost && !ctx.state.vm && ctx.state.manifest) {
      void ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
        forceTemporary: true,
        skipDirtyConfirm: true,
      });
    }
  });

  const api = {
    postSwOpfsMessage,
    showTempStorageBanner,
    hideTempStorageBanner,
    releaseOpfsLock,
    handleOpfsLockExternallyStolen,
    tryAcquireOpfsLock,
    initOpfsHandoffListener,
    claimOpfsStorageHere,
    waitForVmStopBounded,
  };

  ctx.register(api);
  return api;
}
