// VM boot orchestration, post-boot OPFS workspace hydration, lazy LiveDebugger
// loading, and file tree refresh.

import { DEFAULT_IDE_TITLE } from "../core/ide_context.js";
import { LAST_DB_ENGINE_PREF_KEY } from "../core/db_store.js";
import {
  getCdpConfigFromManifest,
  getPostgresConfigFromManifest,
  resolveBootPresetConfig,
  buildBootDiskSpecs,
} from "./disk_specs.js";
import { restoreOrColdBootKernel } from "./snapshot_restore.js";
import {
  acquireBootOpfsOwnership,
  reseedPrePaintEntropy,
  ensurePostBootEntropy,
  resetUiStateBeforeBoot,
  resetWorkspaceStateAfterTeardown,
  createPreviewPaintPromise,
  scheduleLazyDebuggerAndCache,
  launchPostBootBackgroundTasks,
} from "./boot_helpers.js";

export const DEFAULT_ENTRY_FILE = "lib/demo_web/live/home_live.ex";

export function createVmBootController(ctx) {
  const { storageStore, trustStore, dbStore, fileBus, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN, readPref } = runtimeEnv;

  const isActiveBoot = (myGen, targetVm) => myGen === ctx.state.bootGen && ctx.state.vm === targetVm;

  function fetchWithEnv(url, init) {
    return ctx.win && typeof ctx.win.fetch === "function" ? ctx.win.fetch(url, init) : fetch(url, init);
  }

  function confirmWithUser(message) {
    if (ctx.win && typeof ctx.win.confirm === "function") return ctx.win.confirm(message);
    return typeof confirm === "function" ? confirm(message) : false;
  }

  function navigateToGuestRoot() {
    ctx.actions.navigatePreviewFrame?.(ctx.actions.buildGuestFrameUrl?.(4000, { _t: Date.now() }));
  }

  function getCdpConfig() {
    return getCdpConfigFromManifest(ctx.state.manifest);
  }

  function getPostgresConfig() {
    return getPostgresConfigFromManifest(ctx.state.manifest);
  }

  function ensureDebuggerLoaded(forGen = ctx.state.bootGen) {
    if (!ctx.state.vm || forGen !== ctx.state.bootGen || ctx.state.debuggerLoadedGen === forGen) return;
    if (ctx.state.debuggerLazyTimer) {
      clearTimeout(ctx.state.debuggerLazyTimer);
      ctx.state.debuggerLazyTimer = null;
    }
    ctx.state.debuggerLoadedGen = forGen;
    const debuggerFrame = ctx.$("debugger-frame");
    const guestUrl = ctx.actions.buildGuestFrameUrl?.(4007, { _t: Date.now() });
    if (debuggerFrame && guestUrl) ctx.actions.replaceFrameUrl?.(debuggerFrame, guestUrl);
  }

  async function refreshFileTree({ defaultOpen = DEFAULT_ENTRY_FILE } = {}) {
    if (!ctx.state.vm) return;
    const gen = ctx.state.bootGen;
    const [files, emptyDirs, wb] = await Promise.all([
      ctx.state.vmFileOps.listFiles(),
      ctx.state.vmFileOps.listEmptyDirs().catch(() => []),
      ctx.modules.getWorkbench(),
    ]);
    if (gen !== ctx.state.bootGen) return;
    wb.setEmptyDirs(emptyDirs);
    await wb.setFiles(files, defaultOpen);
  }

  function maybeTriggerDbViewerMount(myGen, nextVm) {
    if (
      isActiveBoot(myGen, nextVm) &&
      ctx.state.dock?.isPanelVisible("database") &&
      (!ctx.state.dbViewerFirstRefreshDone || !ctx.state.dbViewerInstance?.getState?.().visible) &&
      ctx.state.dbViewerDeferredRefreshGen !== myGen
    ) {
      void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
    }
  }

  function reconcileOpfsMountResult(wdb, initRes, nextVm) {
    ctx.state.opfsWorkspaceInitDone = true;
    void ctx.actions.execInVm("rm -rf -- /workspace/.phx_sync_stage").catch(() => {});
    if (ctx.state.activeVmState && ctx.state.activeVmState.vm === nextVm) {
      ctx.state.activeVmState.initDone = true;
    }
    const st = storageStore.getState();
    const mounted =
      typeof initRes?.opfsMounted === "boolean"
        ? initRes.opfsMounted
        : typeof initRes?.db?.opfsMounted === "boolean"
          ? initRes.db.opfsMounted
          : typeof wdb.isOpfsMounted === "function"
            ? Boolean(wdb.isOpfsMounted())
            : true;
    storageStore.patch({ opfsMountedInVm: Boolean(mounted && st.vmDataDiskPersistent) });
    if (!mounted && st.vmDataDiskPersistent) {
      storageStore.patch({
        vmDataDiskPersistent: false,
        opfsUnavailableInSession: !st.opfsHeldByOtherTab,
      });
      if (!storageStore.getState().tempBannerDismissed) {
        ctx.actions.showTempStorageBanner?.(st.opfsHeldByOtherTab ? "other-tab" : "unavailable");
      }
    }
    ctx.actions.syncStorageBadge?.();
    if (initRes?.db) ctx.actions.renderMachineDbStatus?.(initRes.db);
    ctx.actions.syncClusterPgWithCurrentState?.();
    if (initRes?.project?.dbEngine === "postgres" || initRes?.project?.dbEngine === "sqlite") {
      dbStore.persistLastDbEngine(initRes.project.dbEngine, {
        sandboxStorageLocked: trustStore.isSandboxLocked(),
        opfsMountedInVm: storageStore.getState().opfsMountedInVm,
      });
    }
  }

  async function hydratePostBootWorkspace({
    myGen,
    nextVm,
    usePgPreboot,
    sessionEntropy,
    resolveOpfsInitOnly,
  }) {
    let initRes = null;
    let lateSecretRotated = false;
    try {
      await ctx.actions.execInVm(`
        set -e
        mkdir -p /data /mnt/local
        if [ -b /dev/wdd ] && ! mountpoint -q /data; then
          mount -t ext4 -o noatime,commit=1 /dev/wdd /data 2>/dev/null || mount /dev/wdd /data 2>/dev/null || true
        fi
      `);
      if (!isActiveBoot(myGen, nextVm)) return;
      const wdb = await ctx.modules.getWorkspaceDb(myGen, nextVm);
      lateSecretRotated = await ensurePostBootEntropy(ctx, { myGen, nextVm, wdb, sessionEntropy });
      if (!isActiveBoot(myGen, nextVm)) return;

      initRes = await wdb.initOpfsWorkspace();
      if (isActiveBoot(myGen, nextVm)) reconcileOpfsMountResult(wdb, initRes, nextVm);
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED" || myGen !== ctx.state.bootGen) return;
      ctx.actions.logVm?.(`OPFS workspace warning (${err.message})`);
    } finally {
      if (isActiveBoot(myGen, nextVm)) ctx.state.opfsWorkspaceInitSettled = true;
      resolveOpfsInitOnly?.();
      // Rebind terminals after /data mount and /tmp/phx_env.sh
      if (isActiveBoot(myGen, nextVm)) {
        ctx.actions.rebindAllTerminals?.({ forceRespawn: true });
        if (
          ctx.state.dock?.isPanelVisible("database") &&
          ctx.state.dbViewerInstance &&
          !ctx.state.dbViewerFirstRefreshDone &&
          !ctx.state.dbViewerInstance.getState?.().visible
        ) {
          ctx.actions.scheduleDeferredDatabaseRefresh?.(myGen);
        }
      }
    }

    if (!isActiveBoot(myGen, nextVm)) return;
    if (initRes?.mode === "seeded" && typeof nextVm.sync === "function") {
      await nextVm.sync({ timeout: 2000 }).catch(() => false);
    }

    // Refresh stale Plug.Debugger 503 page if secret_key_base rotated after the preboot 800ms cap
    if (
      lateSecretRotated &&
      !usePgPreboot &&
      !initRes?.isNonPhoenixRepo &&
      !initRes?.needsRecompile &&
      !initRes?.needsRestart &&
      !(initRes?.restoredExisting || initRes?.dbRebound)
    ) {
      ctx.actions.refreshStalePlugDebuggerPreviewIfNeeded?.(myGen, nextVm);
    }

    // Reveal preview immediately on PG preboot hot-rebind instead of blocking behind tree restore
    if (
      usePgPreboot &&
      initRes &&
      !initRes.needsRecompile &&
      !initRes.needsRestart &&
      !initRes.codeChanged &&
      (initRes.restoredExisting || initRes.dbRebound) &&
      (ctx.actions.isPreviewParkedForRestart?.() || ctx.actions.isPreviewFrameParkedOrUnloaded?.())
    ) {
      navigateToGuestRoot();
      ctx.actions.handlePhoenixServerState?.("ready", "PostgreSQL 17 ready");
    }

    try {
      await refreshFileTree({ defaultOpen: null }).catch((err) =>
        ctx.actions.logVm?.(`File tree warning (${err.message})`)
      );
      if (!isActiveBoot(myGen, nextVm)) return;

      const wb = await ctx.modules.getWorkbench().catch(() => null);
      if (wb && isActiveBoot(myGen, nextVm)) {
        const restorePanels = ctx.actions.restoreAllPendingDockPanels;
        await (restorePanels ? restorePanels(wb, { skipWaitWorkspaceInit: true }) : Promise.resolve()).catch(
          () => {}
        );
        if (!isActiveBoot(myGen, nextVm)) return;
        const filesToReopen = Array.isArray(ctx.state.pendingReopenFilePaths)
          ? ctx.state.pendingReopenFilePaths
          : [];
        if (filesToReopen.length > 0 && ctx.state.dock?.getDynamicPanelIds("file:").length === 0) {
          for (const rel of filesToReopen) {
            if (!isActiveBoot(myGen, nextVm)) return;
            await wb.openFile(rel, { focus: false }).catch(() => {});
          }
        }
        if (isActiveBoot(myGen, nextVm)) ctx.state.pendingReopenFilePaths = null;
        if (isActiveBoot(myGen, nextVm) && ctx.state.dock?.getDynamicPanelIds("file:").length === 0) {
          const available = wb.getAllFiles();
          const target = available.includes(DEFAULT_ENTRY_FILE)
            ? DEFAULT_ENTRY_FILE
            : available[0] || DEFAULT_ENTRY_FILE;
          await wb.openFile(target, { focus: false }).catch(() => {});
        }
      }

      if (!isActiveBoot(myGen, nextVm)) return;

      if (initRes?.isNonPhoenixRepo) {
        ctx.actions.hideMixDepsBanner?.();
        ctx.actions.hidePreviewBootOverlay?.();
        ctx.actions.resetPreviewBusyOverlay?.();
        const repoLabel = initRes.project?.name || initRes.project?.slug || "repository";
        const nonPhxMsg = `Restored ${repoLabel}. Not a Phoenix project, so Live Preview is unavailable. Opened Terminal so you can inspect or run it directly.`;
        ctx.actions.setSaveMetric?.(`Restored ${repoLabel} (opened Terminal)`, "ok");
        ctx.actions.logVm?.(`[repo] ${nonPhxMsg}`);
        ctx.actions.addAgentLog?.("status", nonPhxMsg);
        await (ctx.actions.openOrFocusTerminal?.() || Promise.resolve()).catch(() => {});
        maybeTriggerDbViewerMount(myGen, nextVm);
      } else if (initRes?.needsRecompile || initRes?.needsRestart) {
        const fetchDeps = Boolean(initRes.mixExsChanged && initRes.needsRecompile);
        const needCompile = initRes.appBuildCached
          ? Boolean(initRes.needsRecompile)
          : Boolean(initRes.needsRecompile || initRes.configChanged || initRes.codeChanged);
        await ctx.actions.restartPhoenixServer?.({
          fetchDeps,
          needCompile,
          skipStop: Boolean(initRes.stoppedPhoenixBeforeRestore),
          openLogs: fetchDeps,
          skipWaitWorkspaceInit: true,
        });
        if (!isActiveBoot(myGen, nextVm)) return;
        if (ctx.state.dock?.isPanelVisible("database")) {
          void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
        }
      } else if (initRes?.restoredExisting || initRes?.dbRebound) {
        if (initRes.codeChanged) {
          await fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
        }
        if (!isActiveBoot(myGen, nextVm)) return;
        if (usePgPreboot) {
          const frameUnloaded =
            ctx.actions.isPreviewParkedForRestart?.() ||
            ctx.actions.isPreviewFrameParkedOrUnloaded?.();
          if (frameUnloaded || initRes.codeChanged) navigateToGuestRoot();
          if (ctx.actions.isPreviewParkedForRestart?.() || frameUnloaded) {
            ctx.actions.handlePhoenixServerState?.("ready", "PostgreSQL 17 ready");
          }
        } else {
          navigateToGuestRoot();
        }
        ctx.state.dbViewerInstance?.resetSession();
        if (ctx.state.dock?.isPanelVisible("database")) {
          void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
        }
      } else {
        if (usePgPreboot) {
          navigateToGuestRoot();
          ctx.actions.handlePhoenixServerState?.("ready", "Ready");
        }
        maybeTriggerDbViewerMount(myGen, nextVm);
      }
      if (isActiveBoot(myGen, nextVm)) {
        void ctx.state.clusterManagerInstance?.notifyCodeSyncVmReady?.();
      }
    } finally {
      // Safety net so the preview is never left parked on a blank frame if a post-init step throws
      if (isActiveBoot(myGen, nextVm) && ctx.actions.isPreviewParkedForRestart?.()) {
        ctx.actions.revealPreviewAfterRestart?.({ isError: true });
      }
    }
  }

  async function bootPreset(presetKey, { forceTemporary = false, skipDirtyConfirm = false } = {}) {
    const effectiveForceTemporary = Boolean(
      forceTemporary || trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN
    );
    const shouldBootTemporary = Boolean(
      effectiveForceTemporary || trustStore.getState().pendingColdExternalUrlBoot
    );

    if (ctx.state.vm && !skipDirtyConfirm) {
      const dirtyFiles = ctx.actions.getDirtyEditorFiles?.() || [];
      if (
        dirtyFiles.length > 0 &&
        !confirmWithUser(
          "You have unsaved edits in the editor. Discard unsaved edits and switch compute preset?"
        )
      ) {
        if (ctx.state.activeBootedPresetKey) {
          ctx.state.presetDropdown?.setValue(ctx.state.activeBootedPresetKey, true);
        }
        return;
      }
    }

    if (ctx.state.agentAbortController) {
      try { ctx.state.agentAbortController.abort(); } catch {}
      ctx.state.agentAbortController = null;
    }
    if (ctx.state.agentTurnInFlight) {
      ctx.state.agentTurnSeq += 1;
      ctx.actions.resetAgentTurnUi?.();
    }

    if (ctx.doc) ctx.doc.title = DEFAULT_IDE_TITLE;
    if (ctx.state.bootAbortController) {
      try { ctx.state.bootAbortController.abort(); } catch {}
    }
    ctx.state.bootAbortController = new AbortController();
    const bootSignal = ctx.state.bootAbortController.signal;
    fileBus.clearCaches();
    const myGen = ++ctx.state.bootGen;

    const isCrossOriginIsolated = Boolean(ctx.win?.crossOriginIsolated);
    if (!isCrossOriginIsolated && presetKey !== "1c-1g") {
      presetKey = "1c-1g";
      if (ctx.state.currentPresetKey !== "1c-1g") {
        ctx.state.currentPresetKey = "1c-1g";
        ctx.actions.renderPresetControl?.();
      }
    }
    ctx.state.activeBootedPresetKey = presetKey;
    resetUiStateBeforeBoot(ctx);

    await ctx.actions.teardownActiveVm?.();
    if (myGen !== ctx.state.bootGen) return;
    resetWorkspaceStateAfterTeardown(ctx, myGen);

    if (!ctx.state.manifest?.presets?.[presetKey]) {
      ctx.actions.setStatus?.(`Missing preset ${presetKey}`, "err", "Missing preset");
      ctx.actions.showPreviewBootError?.(
        `Compute preset ${presetKey} is unavailable. Tap Reload to try again.`
      );
      return;
    }

    const opfsOwn = await acquireBootOpfsOwnership(ctx, { myGen, bootSignal, shouldBootTemporary });
    if (opfsOwn.aborted) return;
    const usePersistentOpfsDisk = opfsOwn.usePersistentOpfsDisk;

    let joinUrlWantsPg = false;
    try {
      joinUrlWantsPg = new URLSearchParams(ctx.win?.location?.search || "").get("db") === "pg";
    } catch {}
    const bootPlan = resolveBootPresetConfig({
      presetKey,
      manifest: ctx.state.manifest,
      crossOriginIsolated: isCrossOriginIsolated,
      usePersistentOpfsDisk,
      effectiveForceTemporary,
      sandboxStorageLocked: trustStore.isSandboxLocked(),
      lastDbPref: readPref(LAST_DB_ENGINE_PREF_KEY),
      clusterJoinPrefersPg: Boolean(ctx.state.joinPrefersPgPreboot || joinUrlWantsPg),
      manifestBaseUrl: runtimeEnv.MANIFEST_BASE_URL,
      currentOrigin: ctx.win?.location?.origin,
    });
    dbStore.setPrebootDbEngine(bootPlan.bootedDbEngine);
    const sessionEntropy = ctx.actions.generateBrowserEntropyPayload();
    ctx.state.currentSessionSecretKeyBase = sessionEntropy.secretKeyBase;
    ctx.state.currentActiveSnapFileName = bootPlan.activeSnapFileName;

    const { distroSpec, diskSpecs } = buildBootDiskSpecs({
      manifest: ctx.state.manifest,
      usePersistentOpfsDisk,
      dataDiskName: bootPlan.dataDiskName,
      dataDiskBytes: bootPlan.dataDiskBytes,
      cdpCfg: bootPlan.cdpCfg,
      pgCfg: bootPlan.pgCfg,
    });

    const tTotal = performance.now();
    ctx.actions.resetPreviewBusyOverlay?.();
    ctx.actions.setPreviewBootLockedBySnapshot?.(false);
    if (ctx.actions.getPreviewBootPhase?.() !== "loading") {
      ctx.actions.setPreviewBootState?.({ title: "Starting Elixir VM...", meta: "", percent: null });
    }
    ctx.actions.setStatus?.(`Loading ${presetKey}...`, "neutral", "Loading...");
    ctx.actions.logVm?.(
      `Booting preset ${presetKey} (${bootPlan.bootCpus} vCPU, ${bootPlan.preset.memoryMiB} MiB, shm=${bootPlan.bootShm}${!isCrossOriginIsolated ? ", no-SAB" : ""})...`
    );

    let resolveOpfsInitOnly = null;
    let opfsInitTaskStarted = false;

    try {
      const restoreRes = await restoreOrColdBootKernel(ctx, {
        ...bootPlan,
        myGen,
        bootSignal,
        presetKey,
        usePersistentOpfsDisk,
        shouldBootTemporary,
        distroSpec,
        diskSpecs,
        onVmCommitted: () => {
          ctx.state.currentOpfsInitOnlyPromise = new Promise((resolve) => {
            resolveOpfsInitOnly = resolve;
          });
          ctx.state.currentOpfsInitOnlyGen = myGen;
        },
      });
      if (restoreRes.aborted) return;

      const { nextVm, vmMs, shouldWarmOpfsFromUrl } = restoreRes;
      const readyMs = Math.round(performance.now() - tTotal);
      const previewPaintPromise = createPreviewPaintPromise(ctx);

      if (bootPlan.usePgPreboot) {
        ctx.actions.showPreviewBusyOverlay?.(
          {
            title: "Restoring PostgreSQL 17 workspace",
            steps: ["Start PostgreSQL 17", "Connect PostgreSQL 17"],
            activeIndex: 0,
          },
          { parkFrame: true }
        );
        ctx.actions.setStatus?.(`Ready (${vmMs} ms)`, "ok", `${vmMs} ms`);
      } else {
        ctx.actions.setPreviewBootState?.({ title: "Starting Phoenix server...", meta: "", percent: 90 });
        if (!(await reseedPrePaintEntropy(ctx, { myGen, nextVm, sessionEntropy }))) return;
        ctx.actions.setPreviewBootState?.({ title: "Loading LiveView preview...", meta: "", percent: 96 });
        ctx.actions.armPreviewBootRevealOnLoad?.(myGen);
        navigateToGuestRoot();
        ctx.actions.setStatus?.(`Ready (${vmMs} ms)`, "ok", `${vmMs} ms`);
        ctx.actions.handlePhoenixServerState?.("ready", "Running");
      }

      scheduleLazyDebuggerAndCache(ctx, {
        myGen,
        bootSignal,
        bootPlan,
        usePersistentOpfsDisk,
        shouldWarmOpfsFromUrl,
        previewPaintPromise,
        ensureDebuggerLoaded,
      });

      opfsInitTaskStarted = true;
      const opfsWorkspaceTask = hydratePostBootWorkspace({
        myGen,
        nextVm,
        usePgPreboot: bootPlan.usePgPreboot,
        sessionEntropy,
        resolveOpfsInitOnly,
      });
      ctx.state.currentOpfsWorkspaceTask = opfsWorkspaceTask;
      ctx.state.currentOpfsWorkspaceGen = myGen;

      launchPostBootBackgroundTasks(ctx, {
        myGen,
        nextVm,
        presetKey,
        restoreRes,
        readyMs,
        opfsWorkspaceTask,
      });
    } catch (err) {
      if (myGen !== ctx.state.bootGen || bootSignal.aborted) return;
      console.error(err);
      ctx.actions.setStatus?.(`Boot failed (${err.message})`, "err", "Boot failed");
      ctx.actions.showPreviewBootError?.(
        ctx.actions.formatFriendlyBootError?.(err) || err?.message || "Boot failed"
      );
      ctx.actions.logVm?.(`BOOT ERROR (${err.stack || err.message})`);
      if (myGen === ctx.state.bootGen && ctx.state.dock?.isPanelVisible("database") && ctx.state.dbViewerInstance) {
        const wasDbVisible = Boolean(ctx.state.dbViewerInstance.getState?.().visible);
        ctx.state.dbViewerInstance.setVisible(true);
        if (wasDbVisible) void ctx.state.dbViewerInstance.refresh();
      }
    } finally {
      if (!opfsInitTaskStarted) resolveOpfsInitOnly?.();
    }
  }

  const api = {
    ensureDebuggerLoaded,
    refreshFileTree,
    hydratePostBootWorkspace,
    bootPreset,
  };

  ctx.register(api);
  return api;
}
