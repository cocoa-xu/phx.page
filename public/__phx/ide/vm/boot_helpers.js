// Pre-boot state reset, OPFS lock negotiation, session entropy rotation,
// and post-boot background follow-up tasks (memory probe, URL import, LSP).

import { DEFAULT_DOCK_STORAGE_KEY } from "../../../dock_layout.js";

export async function acquireBootOpfsOwnership(ctx, { myGen, bootSignal, shouldBootTemporary }) {
  const { storageStore, trustStore, runtimeEnv } = ctx.stores;
  ctx.actions.initOpfsHandoffListener?.();
  storageStore.markOpfsUnavailable(false);
  if (shouldBootTemporary) {
    await ctx.actions.waitForVmStopBounded?.(15000);
    if (myGen !== ctx.state.bootGen || bootSignal.aborted) {
      ctx.actions.releaseOpfsLock?.();
      return { aborted: true, usePersistentOpfsDisk: false };
    }
    ctx.actions.releaseOpfsLock?.();
    storageStore.patch({
      opfsHeldByOtherTab:
        !trustStore.isSandboxLocked() && !trustStore.getState().pendingColdExternalUrlBoot,
    });
  } else if (!storageStore.getState().opfsLockOwned) {
    let lockRes = await ctx.actions.tryAcquireOpfsLock();
    if (myGen !== ctx.state.bootGen || bootSignal.aborted) {
      if (lockRes.acquired) ctx.actions.releaseOpfsLock?.();
      return { aborted: true, usePersistentOpfsDisk: false };
    }
    if (lockRes.acquired && !storageStore.getState().opfsLockOwned) {
      lockRes = await ctx.actions.tryAcquireOpfsLock();
      if (myGen !== ctx.state.bootGen || bootSignal.aborted) {
        if (lockRes.acquired) ctx.actions.releaseOpfsLock?.();
        return { aborted: true, usePersistentOpfsDisk: false };
      }
    }
    storageStore.patch({
      opfsLockSupported: lockRes.supported,
      opfsHeldByOtherTab: lockRes.supported && !lockRes.acquired,
    });
  }
  const stAfterLock = storageStore.getState();
  const usePersistentOpfsDisk =
    !shouldBootTemporary &&
    !trustStore.isSandboxLocked() &&
    !runtimeEnv.IS_DEDICATED_SANDBOX_ORIGIN &&
    (stAfterLock.opfsLockOwned || !stAfterLock.opfsLockSupported);
  storageStore.patch({
    vmDataDiskPersistent: usePersistentOpfsDisk,
    opfsMountedInVm: usePersistentOpfsDisk,
  });
  ctx.actions.syncStorageBadge?.();
  return { aborted: false, usePersistentOpfsDisk };
}

export async function reseedPrePaintEntropy(ctx, { myGen, nextVm, sessionEntropy }) {
  let prePaintEntropyOk = false;
  let prePaintSecretRotated = false;
  let prePaintEntropyPromise = null;
  if (sessionEntropy.entropyB64 || sessionEntropy.secretKeyBase) {
    prePaintEntropyPromise = (async () => {
      const wdbEarly = await ctx.modules.getWorkspaceDb(myGen, nextVm);
      return wdbEarly.reseedSessionEntropy({
        entropyB64: sessionEntropy.entropyB64,
        secretKeyBase: sessionEntropy.secretKeyBase,
        seedWords: sessionEntropy.seedWords,
      });
    })().catch(() => ({ ok: false, kernelMixed: false, beamReseeded: false, secretRotated: false }));
    const earlyRes = await Promise.race([
      prePaintEntropyPromise,
      new Promise((r) => setTimeout(() => r(null), 800)),
    ]);
    prePaintSecretRotated = Boolean(earlyRes && earlyRes.secretRotated);
    prePaintEntropyOk = Boolean(
      earlyRes && earlyRes.kernelMixed && earlyRes.beamReseeded && earlyRes.secretRotated
    );
  }
  if (myGen !== ctx.state.bootGen || ctx.state.vm !== nextVm) return false;
  nextVm.__phxPrePaintEntropyDone = prePaintEntropyOk;
  nextVm.__phxPrePaintSecretRotated = prePaintSecretRotated;
  nextVm.__phxPrePaintEntropyPromise = prePaintEntropyPromise;
  return true;
}

export async function ensurePostBootEntropy(ctx, { myGen, nextVm, wdb, sessionEntropy }) {
  if (nextVm.__phxPrePaintEntropyDone || !(sessionEntropy.entropyB64 || sessionEntropy.secretKeyBase)) {
    return false;
  }
  const failRes = { ok: false, kernelMixed: false, beamReseeded: false, secretRotated: false };
  let entropyRes = nextVm.__phxPrePaintEntropyPromise
    ? await nextVm.__phxPrePaintEntropyPromise
    : await wdb
        .reseedSessionEntropy({
          entropyB64: sessionEntropy.entropyB64,
          secretKeyBase: sessionEntropy.secretKeyBase,
          seedWords: sessionEntropy.seedWords,
        })
        .catch(() => failRes);
  if (
    (!entropyRes?.beamReseeded || !entropyRes?.secretRotated || !entropyRes?.kernelMixed) &&
    myGen === ctx.state.bootGen &&
    ctx.state.vm === nextVm
  ) {
    await new Promise((r) => setTimeout(r, 400));
    if (myGen === ctx.state.bootGen && ctx.state.vm === nextVm) {
      const retryRes = await wdb
        .reseedSessionEntropy({
          entropyB64: entropyRes?.kernelMixed ? "" : sessionEntropy.entropyB64,
          secretKeyBase: sessionEntropy.secretKeyBase,
          seedWords: sessionEntropy.seedWords,
        })
        .catch(() => failRes);
      entropyRes = {
        ok: Boolean(entropyRes?.ok || retryRes?.ok),
        kernelMixed: Boolean(entropyRes?.kernelMixed || retryRes?.kernelMixed),
        beamReseeded: Boolean(entropyRes?.beamReseeded || retryRes?.beamReseeded),
        secretRotated: Boolean(entropyRes?.secretRotated || retryRes?.secretRotated),
      };
    }
  }
  const lateSecretRotated = Boolean(!nextVm.__phxPrePaintSecretRotated && entropyRes?.secretRotated);
  if (
    (!entropyRes?.beamReseeded || !entropyRes?.secretRotated || !entropyRes?.kernelMixed) &&
    myGen === ctx.state.bootGen
  ) {
    ctx.actions.logVm?.("[security] BEAM session entropy rotation deferred until Phoenix restart");
  }
  return lateSecretRotated;
}

export function resetUiStateBeforeBoot(ctx) {
  ctx.state.phoenixRestartInFlightGen = 0;
  ctx.state.queuedPhoenixRestart = null;
  ctx.state.phoenixServerState = "starting";
  ctx.state.templateSwitchInFlightGen = 0;
  ctx.state.dbActionInFlightGen = 0;
  ctx.state.pgActionInFlightGen = 0;
  ctx.actions.setDbStatusOverride?.(null);
  ctx.actions.resetPhoenixRestartButtons?.();
  ctx.actions.closeDbResetModal?.({ restoreFocus: false });
  ctx.actions.closeDbConfirmModal?.({ restoreFocus: false });
  ctx.actions.clearCachedDbConfigSnippet?.();
  ctx.actions.resetClusterPgAutoKeys?.();
  ctx.actions.renderMachineDbStatus?.();

  if (ctx.state.debuggerLazyTimer) {
    clearTimeout(ctx.state.debuggerLazyTimer);
    ctx.state.debuggerLazyTimer = null;
  }
  ctx.state.debuggerLoadedGen = 0;
  const debuggerFrame = ctx.$("debugger-frame");
  if (debuggerFrame && (debuggerFrame.dataset?.navUrl || debuggerFrame.getAttribute("src"))) {
    ctx.actions.replaceFrameUrl?.(debuggerFrame, "about:blank");
  }
  ctx.actions.closeTransientWorkstationModals?.();
}

export function resetWorkspaceStateAfterTeardown(ctx, myGen) {
  const { dbStore, runtimeEnv } = ctx.stores;
  const { readPref, writePref } = runtimeEnv;
  const capturedOpenFilePaths =
    ctx.state.workbenchInstance && ctx.state.dock
      ? ctx.state.dock.getDynamicPanelIds("file:").map((id) => id.slice(5)).filter(Boolean)
      : [];
  if (capturedOpenFilePaths.length > 0) ctx.state.pendingReopenFilePaths = capturedOpenFilePaths;

  ctx.state.currentOpfsWorkspaceTask = Promise.resolve();
  ctx.state.currentOpfsWorkspaceGen = myGen;
  ctx.state.currentOpfsInitOnlyPromise = Promise.resolve();
  ctx.state.currentOpfsInitOnlyGen = myGen;
  ctx.state.opfsWorkspaceInitDone = false;
  ctx.state.opfsWorkspaceInitSettled = false;
  ctx.state.previewInitialLoadGen = 0;

  ctx.state.annotatorInstance?.clear();
  ctx.state.activeMount = null;
  ctx.state.activeMountInfo = null;
  ctx.state.attachedCdpShot = null;
  ctx.state.ldContexts = [];
  ctx.actions.renderAnnotChips?.();
  ctx.actions.updateStoragePill?.();
  ctx.actions.hideMixDepsBanner?.();
  const hasPendingReopen =
    Array.isArray(ctx.state.pendingReopenFilePaths) && ctx.state.pendingReopenFilePaths.length > 0;
  const prevSavedDockLayout = hasPendingReopen ? readPref(DEFAULT_DOCK_STORAGE_KEY) : null;
  ctx.state.workbenchInstance?.clearCache();
  if (prevSavedDockLayout && hasPendingReopen) {
    writePref(DEFAULT_DOCK_STORAGE_KEY, prevSavedDockLayout);
  }

  ctx.state.dbViewerInstance?.setVisible(false);
  ctx.state.dbViewerInstance?.resetSession();
  ctx.state.dbViewerFirstRefreshDone = false;
  ctx.state.dbViewerDeferredRefreshGen = 0;
  dbStore.resetForVmTeardown();
  ctx.actions.clearCachedDbConfigSnippet?.();
  ctx.actions.renderMachineDbStatus?.();
  ctx.state.bridge?.resetCookies?.();
  if (ctx.state.tidewaveInstance) {
    ctx.state.tidewaveInstance.initialized = false;
    ctx.state.tidewaveInstance.sessionId = null;
  }
}

export function createPreviewPaintPromise(ctx) {
  const previewFrame = ctx.$("preview-frame");
  return new Promise((resolve) => {
    if (!previewFrame) {
      resolve("no-frame");
      return;
    }
    let settled = false;
    const done = (reason) => {
      if (settled) return;
      settled = true;
      previewFrame.removeEventListener("load", onLoad);
      clearTimeout(fallbackTimer);
      resolve(reason);
    };
    const onLoad = () => done("load");
    const fallbackTimer = setTimeout(() => done("timeout"), 2500);
    previewFrame.addEventListener("load", onLoad, { once: true });
  });
}

export function scheduleLazyDebuggerAndCache(
  ctx,
  {
    myGen,
    bootSignal,
    bootPlan,
    usePersistentOpfsDisk,
    shouldWarmOpfsFromUrl,
    previewPaintPromise,
    ensureDebuggerLoaded,
  }
) {
  if (ctx.state.dock?.isPanelVisible("debugger")) {
    ensureDebuggerLoaded(myGen);
  } else if (ctx.state.dock?.isPanelOpen("debugger")) {
    previewPaintPromise
      .then(() => {
        const canLoad = () =>
          myGen === ctx.state.bootGen &&
          ctx.state.debuggerLoadedGen !== myGen &&
          ctx.state.dock?.isPanelOpen("debugger");
        if (!canLoad()) return;
        ctx.state.debuggerLazyTimer = setTimeout(() => {
          if (canLoad()) ensureDebuggerLoaded(myGen);
        }, 500);
      })
      .catch(() => {});
  }

  if (
    usePersistentOpfsDisk &&
    shouldWarmOpfsFromUrl &&
    bootPlan.versionedNativeUrl &&
    bootPlan.expectedRawSha256
  ) {
    ctx.actions.scheduleBackgroundOpfsCacheFromUrl?.(
      bootPlan.snapPresetCacheId,
      bootPlan.expectedRawSha256,
      bootPlan.versionedNativeUrl,
      bootPlan.expectedRawBytes,
      previewPaintPromise,
      myGen,
      bootSignal
    );
  }
}

export function launchPostBootBackgroundTasks(
  ctx,
  { myGen, nextVm, presetKey, restoreRes, readyMs, opfsWorkspaceTask }
) {
  const { trustStore, runtimeEnv } = ctx.stores;
  const { vmMs, snapSource, snapFetchMs, snapDecMs, wasmLabel } = restoreRes;
  const isActive = () => myGen === ctx.state.bootGen && ctx.state.vm === nextVm;

  const memTask = ctx.actions
    .execInVm("free -m | awk 'NR==2{print $3\"/\"$2\" MiB\"}'")
    .then((memRes) => {
      if (myGen !== ctx.state.bootGen) return;
      const memInfo = memRes.stdout.trim();
      if (memInfo) ctx.actions.setStatus?.(`Ready (${memInfo}, ${vmMs} ms)`, "ok", `${memInfo}, ${vmMs} ms`);
      ctx.actions.logVm?.(
        `READY preset=${presetKey} (src=${snapSource}, fetch=${snapFetchMs}ms, zstd=${snapDecMs}ms, wasm=${wasmLabel}, restore=${vmMs}ms, ready=${readyMs}ms, RAM=${memInfo})`
      );
    })
    .catch(() => {
      if (myGen !== ctx.state.bootGen) return;
      ctx.actions.logVm?.(
        `READY preset=${presetKey} (src=${snapSource}, fetch=${snapFetchMs}ms, zstd=${snapDecMs}ms, wasm=${wasmLabel}, restore=${vmMs}ms, ready=${readyMs}ms)`
      );
    });

  const loc = ctx.win?.location || { search: "", hash: "" };
  const bootSearchParams = new URLSearchParams(loc.search || "");
  const hasExternalImport =
    !trustStore.getState().externalImportHandled &&
    ((loc.hash || "").startsWith("#repro=") ||
      Boolean(bootSearchParams.get("repo")) ||
      Boolean(bootSearchParams.get("url")));
  const importTask = hasExternalImport
    ? (ctx.actions.maybeImportFromUrlOrHash?.(myGen) || Promise.resolve()).catch(() => {})
    : Promise.resolve();

  Promise.allSettled([opfsWorkspaceTask, memTask, importTask]).then(() => {
    if (!isActive()) return;
    const runBootStorageCheck = () => {
      if (!isActive()) return;
      void ctx.actions.runStoragePressureSweep?.({ atBoot: true, keepCurrent: true, targetVm: nextVm });
    };
    if (typeof requestIdleCallback === "function") requestIdleCallback(runBootStorageCheck, { timeout: 4000 });
    else setTimeout(runBootStorageCheck, 2000);
  });

  const savedPref = runtimeEnv.readPref(`phx_poc_lsp_pref_${presetKey}`);
  if (savedPref !== null ? savedPref === "1" : presetKey === "8c-2g") {
    setTimeout(() => {
      if (myGen !== ctx.state.bootGen) return;
      ctx.modules
        .getExpertLsp()
        .then((lsp) => {
          if (myGen === ctx.state.bootGen && lsp.getState() === "off") lsp.start().catch(() => {});
        })
        .catch(() => {});
    }, 1500);
  }
}
