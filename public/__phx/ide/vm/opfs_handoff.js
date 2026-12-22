// Authenticated Service Worker OPFS handoff listener, incoming release handler,
// and user-initiated claimOpfsStorageHere coordination.

export function createOpfsHandoffHelpers(ctx, deps) {
  const { storageStore, trustStore, dbStore, fileBus, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN } = runtimeEnv;
  const {
    getActiveOpfsSwController,
    postSwOpfsMessage,
    waitForVmStopBounded,
    showTempStorageBanner,
    hideTempStorageBanner,
    releaseOpfsLock,
    tryAcquireOpfsLock,
  } = deps;

  let opfsSwListenerAttached = false;
  const opfsHandoffWaiters = new Set();

  function isBusyForOpfsHandoff() {
    const gen = ctx.state.bootGen;
    return Boolean(
      gen > 0 &&
        (ctx.state.pgActionInFlightGen === gen ||
          ctx.state.dbActionInFlightGen === gen ||
          ctx.state.templateSwitchInFlightGen === gen)
    );
  }

  async function handleIncomingOpfsHandoff(requesterId, fromClientId = null) {
    if (!storageStore.getState().opfsLockOwned) {
      postSwOpfsMessage({ type: "phx-opfs-owner-release" });
      return;
    }
    if (storageStore.getState().opfsHandoffInProgress) return;
    postSwOpfsMessage({ type: "phx-opfs-owner-claim" });
    if (isBusyForOpfsHandoff()) {
      postSwOpfsMessage({
        type: "phx-opfs-handoff-busy",
        requesterId,
        ...(fromClientId ? { targetClientId: fromClientId } : {}),
      });
      return;
    }
    storageStore.patch({ opfsHandoffInProgress: true });
    try {
      postSwOpfsMessage({
        type: "phx-opfs-handoff-ack",
        requesterId,
        ...(fromClientId ? { targetClientId: fromClientId } : {}),
      });
      ctx.actions.logVm?.("[storage] Handing off persistent OPFS storage to another tab...");

      // Flush dirty editor files before advancing bootGen so writes persist during teardown
      const flushFn = ctx.actions.flushDirtyEditorFiles;
      await (flushFn ? flushFn() : Promise.resolve({ ok: false, failedPaths: [] })).catch(() => ({
        ok: false,
        failedPaths: [],
      }));

      if (!storageStore.getState().opfsLockOwned) return;
      if (isBusyForOpfsHandoff()) {
        ctx.actions.logVm?.(
          "[storage] Postponed OPFS handoff because a database or template operation started during flush."
        );
        postSwOpfsMessage({
          type: "phx-opfs-handoff-busy",
          requesterId,
          ...(fromClientId ? { targetClientId: fromClientId } : {}),
        });
        return;
      }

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

      const myHandoffGen = ++ctx.state.bootGen;
      if (ctx.state.bootAbortController) {
        try { ctx.state.bootAbortController.abort(); } catch {}
        ctx.state.bootAbortController = null;
      }
      await ctx.actions.teardownActiveVm?.({ skipOpfsFlush: false });

      const stopSettled = await waitForVmStopBounded(15000);
      if (!stopSettled) {
        ctx.actions.logVm?.(
          "[storage] VM shutdown timed out after 15s during OPFS handoff; keeping lock held to prevent split-brain."
        );
        postSwOpfsMessage({
          type: "phx-opfs-handoff-busy",
          requesterId,
          ...(fromClientId ? { targetClientId: fromClientId } : {}),
        });
        ctx.actions.setStatus?.("VM shutdown timed out, reload tab to recover", "err", "Reload needed");
        showTempStorageBanner("handoff-lost");
        return;
      }

      if (!storageStore.getState().opfsLockOwned || myHandoffGen !== ctx.state.bootGen) {
        postSwOpfsMessage({
          type: "phx-opfs-handoff-busy",
          requesterId,
          ...(fromClientId ? { targetClientId: fromClientId } : {}),
        });
        return;
      }

      releaseOpfsLock({ notifySw: false });
      const readySent = postSwOpfsMessage({
        type: "phx-opfs-handoff-ready",
        requesterId,
        ...(fromClientId ? { targetClientId: fromClientId } : {}),
      });
      if (!readySent) {
        postSwOpfsMessage({ type: "phx-opfs-owner-release" });
      }
      storageStore.markOpfsLockExternallyStolen();
      dbStore.updateLastDbInfo({ postgresRunning: false, manualPostgresMode: false });
      ctx.actions.renderMachineDbStatus?.();
      ctx.actions.syncStorageBadge?.();
      ctx.actions.setStatus?.("Storage moved to another tab", "neutral", "Paused");
      showTempStorageBanner("handoff-lost");
    } finally {
      storageStore.patch({ opfsHandoffInProgress: false });
    }
  }

  function handleSwOpfsHandoffMessage(ev) {
    if (ev?.isTrusted !== true) return;
    if (typeof ServiceWorker !== "undefined" && !(ev.source instanceof ServiceWorker)) return;
    if (ev.origin && ev.origin !== ctx.win?.location?.origin) return;
    const msg = ev?.data;
    if (!msg || typeof msg !== "object" || typeof msg.type !== "string") return;
    if (msg.type === "phx-opfs-handoff-request") {
      if (typeof msg.requesterId !== "string" || msg.requesterId.length < 1 || msg.requesterId.length > 80) {
        return;
      }
      if (msg.requesterId === ctx.tabInstanceId) return;
      const fromClientId =
        typeof msg.fromClientId === "string" && msg.fromClientId ? msg.fromClientId : null;
      void handleIncomingOpfsHandoff(msg.requesterId, fromClientId);
      return;
    }
    if (
      msg.type === "phx-opfs-handoff-ack" ||
      msg.type === "phx-opfs-handoff-busy" ||
      msg.type === "phx-opfs-handoff-ready" ||
      msg.type === "phx-opfs-handoff-no-peer"
    ) {
      if (msg.requesterId !== ctx.tabInstanceId) return;
      let handledByWaiter = false;
      for (const notify of Array.from(opfsHandoffWaiters)) {
        try {
          notify(msg);
          handledByWaiter = true;
        } catch {}
      }
      const st = storageStore.getState();
      if (
        msg.type === "phx-opfs-handoff-ready" &&
        !handledByWaiter &&
        !st.opfsClaimInFlight &&
        !st.opfsLockOwned &&
        !trustStore.isSandboxLocked() &&
        st.tempBannerMode === "retry"
      ) {
        void claimOpfsStorageHere();
      }
    }
  }

  function initOpfsHandoffListener() {
    if (opfsSwListenerAttached) return;
    const nav = ctx.nav;
    if (!nav || !("serviceWorker" in nav)) return;
    opfsSwListenerAttached = true;
    nav.serviceWorker.addEventListener("message", handleSwOpfsHandoffMessage);
    nav.serviceWorker.addEventListener("controllerchange", () => {
      if (storageStore.getState().opfsLockOwned) {
        postSwOpfsMessage({ type: "phx-opfs-owner-claim" });
      }
    });
    nav.serviceWorker.startMessages?.();
  }

  async function pollPeerHandoffForLock(btnClaim) {
    const swCtrl = getActiveOpfsSwController();
    if (!swCtrl) return { status: "retry", lockRes: { acquired: false, supported: true } };
    initOpfsHandoffListener();
    let deadline = Date.now() + 5000;
    let handoffSignaled = false;
    let ackReceived = false;
    let noPeer = false;
    let peerBusy = false;
    let resolveSignal = null;
    let wakeTimer = null;
    const wake = () => {
      if (wakeTimer !== null) {
        clearTimeout(wakeTimer);
        wakeTimer = null;
      }
      const fn = resolveSignal;
      resolveSignal = null;
      fn?.();
    };
    const onHandoffEvent = (msg) => {
      if (msg.type === "phx-opfs-handoff-ack") {
        if (!ackReceived) {
          ackReceived = true;
          deadline = Math.max(deadline, Date.now() + 40000);
          if (btnClaim && !trustStore.isSandboxLocked() && !IS_DEDICATED_SANDBOX_ORIGIN) {
            btnClaim.textContent = "Transferring...";
          }
        }
        wake();
      } else if (msg.type === "phx-opfs-handoff-busy") {
        peerBusy = true;
        wake();
      } else if (msg.type === "phx-opfs-handoff-ready") {
        handoffSignaled = true;
        wake();
      } else if (msg.type === "phx-opfs-handoff-no-peer") {
        noPeer = true;
        wake();
      }
    };

    opfsHandoffWaiters.add(onHandoffEvent);
    let lockRes = { acquired: false, supported: true };
    try {
      const sent = postSwOpfsMessage({
        type: "phx-opfs-handoff-request",
        requesterId: ctx.tabInstanceId,
      });
      if (!sent) return { status: "retry", lockRes };

      while (!lockRes.acquired && !peerBusy && Date.now() < deadline) {
        if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) break;
        if (noPeer) {
          lockRes = await tryAcquireOpfsLock();
          if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) {
            if (lockRes.acquired) releaseOpfsLock();
            break;
          }
          if (!lockRes.supported) storageStore.patch({ opfsLockSupported: false });
          break;
        }
        const waitMs = Math.min(handoffSignaled ? 120 : 250, Math.max(20, deadline - Date.now()));
        await new Promise((r) => {
          resolveSignal = r;
          wakeTimer = setTimeout(() => {
            wakeTimer = null;
            resolveSignal = null;
            r();
          }, waitMs);
        });
        if (peerBusy || trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) break;
        lockRes = await tryAcquireOpfsLock();
        if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) {
          if (lockRes.acquired) releaseOpfsLock();
          break;
        }
        if (!lockRes.supported) {
          storageStore.patch({ opfsLockSupported: false });
          break;
        }
      }
    } finally {
      if (wakeTimer !== null) clearTimeout(wakeTimer);
      resolveSignal = null;
      opfsHandoffWaiters.delete(onHandoffEvent);
    }
    return { status: peerBusy ? "busy" : "done", lockRes };
  }

  async function claimOpfsStorageHere() {
    if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) {
      ctx.actions.addAgentLog?.(
        "status",
        IS_DEDICATED_SANDBOX_ORIGIN
          ? "Persistent workspace storage is disabled in the isolated sandbox origin."
          : "Reload this tab to leave isolated sandbox mode and return to your saved workspace."
      );
      ctx.actions.logVm?.(
        "[storage] Blocked persistent storage claim while isolated sandbox mode is active."
      );
      return;
    }
    const initState = storageStore.getState();
    if (initState.opfsClaimInFlight) return;
    if (initState.tempBannerMode === "handoff-lost") {
      ctx.win?.location?.reload();
      return;
    }
    const wasRetryMode = initState.tempBannerMode === "retry";
    if (!initState.opfsLockSupported && !wasRetryMode) {
      storageStore.patch({ tempBannerDismissed: false });
      showTempStorageBanner("retry");
      return;
    }

    const runClaim = async () => {
      if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) {
        ctx.actions.logVm?.(
          "[storage] Aborted persistent storage claim because isolated sandbox mode became active."
        );
        return;
      }
      if (storageStore.getState().opfsClaimInFlight) return;
      storageStore.patch({ opfsClaimInFlight: true, tempBannerDismissed: false });
      const bannerEl = ctx.$("temp-storage-banner");
      const btnClaim = ctx.$("btn-claim-opfs");
      if (bannerEl && bannerEl.classList.contains("hidden")) {
        showTempStorageBanner(wasRetryMode ? "retry" : "other-tab");
      }
      if (btnClaim) {
        btnClaim.disabled = true;
        btnClaim.textContent = "Switching...";
      }
      ctx.actions.syncStorageBadge?.();
      try {
        if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) return;
        if (!storageStore.getState().opfsLockSupported && wasRetryMode) {
          storageStore.patch({
            opfsHeldByOtherTab: false,
            storageLostToOtherTab: false,
            opfsUnavailableInSession: false,
          });
          hideTempStorageBanner();
          ctx.actions.syncStorageBadge?.();
          ctx.actions.logVm?.(
            "[storage] Retrying persistent OPFS storage in this tab, restarting workspace..."
          );
          await ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
            skipDirtyConfirm: true,
          });
          return;
        }

        let lockRes = await tryAcquireOpfsLock();
        if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) {
          if (lockRes.acquired) releaseOpfsLock();
          return;
        }
        if (!lockRes.supported) {
          storageStore.patch({ opfsLockSupported: false });
          showTempStorageBanner("retry");
          return;
        }

        let peerBusy = false;
        if (!lockRes.acquired) {
          const handoffRes = await pollPeerHandoffForLock(btnClaim);
          if (handoffRes.status === "retry") {
            showTempStorageBanner("retry");
            return;
          }
          peerBusy = handoffRes.status === "busy";
          lockRes = handoffRes.lockRes;
        }

        if (trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN) {
          if (lockRes.acquired) releaseOpfsLock();
          return;
        }

        if (lockRes.acquired) {
          storageStore.patch({
            opfsHeldByOtherTab: false,
            storageLostToOtherTab: false,
            opfsUnavailableInSession: false,
            tempBannerDismissed: false,
          });
          hideTempStorageBanner();
          ctx.actions.syncStorageBadge?.();
          ctx.actions.logVm?.(
            "[storage] Acquired persistent OPFS storage in this tab, restarting workspace..."
          );
          await ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
            skipDirtyConfirm: true,
          });
        } else if (peerBusy) {
          showTempStorageBanner("busy");
        } else {
          showTempStorageBanner("retry");
        }
      } finally {
        storageStore.patch({ opfsClaimInFlight: false });
        const curMode = storageStore.getState().tempBannerMode;
        if (
          btnClaim &&
          bannerEl &&
          !bannerEl.classList.contains("hidden") &&
          !trustStore.isSandboxLocked() &&
          !IS_DEDICATED_SANDBOX_ORIGIN &&
          curMode !== "sandbox"
        ) {
          btnClaim.disabled = false;
          if (curMode === "retry" || curMode === "busy") btnClaim.textContent = "Retry";
          else if (curMode === "handoff-lost") btnClaim.textContent = "Reload";
          else btnClaim.textContent = "Use storage here";
        }
        ctx.actions.syncStorageBadge?.();
      }
    };

    const dirty = ctx.actions.getDirtyEditorFiles?.() || [];
    if (ctx.state.vm && dirty.length > 0) {
      ctx.actions.openDbConfirmModal?.({
        title: "Use persistent storage here",
        body: "Unsaved edits in this temporary tab will be discarded when switching to persistent storage.",
        confirmLabel: "Use storage here",
        danger: false,
        onConfirm: () => { void runClaim(); },
      });
      return;
    }
    await runClaim();
  }

  return {
    initOpfsHandoffListener,
    claimOpfsStorageHere,
  };
}
