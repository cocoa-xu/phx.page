// VM boot orchestration, post-boot OPFS workspace hydration, lazy LiveDebugger
// loading, and file tree refresh.

import { DEFAULT_IDE_TITLE } from "../core/ide_context.js";
import { LAST_DB_ENGINE_PREF_KEY } from "../core/db_store.js";
import {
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
export const DEFERRED_PG_CONNECT_GRACE_MS = 5000;
export const DEFERRED_PG_HARD_TIMEOUT_MS = 30000;
const WAITING_FOR_CLUSTER_PG_LABEL = "Waiting for cluster PostgreSQL 17...";

export function createVmBootController(
  ctx,
  { deferredPgGraceMs = DEFERRED_PG_CONNECT_GRACE_MS, deferredPgHardTimeoutMs = DEFERRED_PG_HARD_TIMEOUT_MS } = {}
) {
  const { storageStore, trustStore, dbStore, fileBus, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN, readPref } = runtimeEnv;
  const deferredTimers = { hard: null, grace: null };

  const isActiveBoot = (myGen, targetVm) => myGen === ctx.state.bootGen && ctx.state.vm === targetVm;
  const hasRemoteClusterPg = () =>
    Boolean(ctx.state.remoteClusterPg || ctx.state.workspaceDbInstance?.getRemoteClusterPg?.());

  function showWaitingForClusterPgOverlay() {
    ctx.actions.showPreviewBusyOverlay?.(
      { title: WAITING_FOR_CLUSTER_PG_LABEL, steps: ["Connecting to shared cluster database"], activeIndex: 0 },
      { parkFrame: true }
    );
  }

  function clearDeferredTimer(kind) {
    if (deferredTimers[kind] !== null) {
      clearTimeout(deferredTimers[kind]);
      deferredTimers[kind] = null;
    }
  }

  function cancelDeferredPgGraceTimer() {
    clearDeferredTimer("grace");
  }

  function clearDeferredClusterPgTimers() {
    clearDeferredTimer("hard");
    clearDeferredTimer("grace");
  }

  function armDeferredPgTimer(kind, delayMs, reason, expectedGen = ctx.state.bootGen) {
    clearDeferredTimer(kind);
    const blocked = () =>
      expectedGen <= 0 ||
      expectedGen !== ctx.state.bootGen ||
      !ctx.state.deferredClusterPgActive ||
      hasRemoteClusterPg() ||
      (kind === "grace" && Boolean(ctx.state.clusterPgAttachInFlight));
    if (blocked()) return;
    deferredTimers[kind] = setTimeout(() => {
      deferredTimers[kind] = null;
      if (!blocked()) void triggerLocalPgFallback(reason);
    }, delayMs);
  }

  function onClusterEnrollmentConnected() {
    ctx.state.clusterEnrollmentConnected = true;
    armDeferredPgTimer("grace", deferredPgGraceMs, "no-pg-provider", ctx.state.bootGen);
  }

  function completeDeferredClusterPgAttach(remoteInfo = null) {
    const wasDeferred = Boolean(ctx.state.deferredClusterPgActive);
    ctx.state.deferredClusterPgActive = false;
    ctx.state.clusterPgEnrollmentPending = false;
    if (remoteInfo && typeof remoteInfo === "object") ctx.state.remoteClusterPg = { ...remoteInfo };
    clearDeferredClusterPgTimers();
    if (wasDeferred && ctx.state.vm) {
      const frameUnloaded =
        typeof ctx.actions.isPreviewFrameParkedOrUnloaded === "function"
          ? ctx.actions.isPreviewFrameParkedOrUnloaded()
          : true;
      const frameParked =
        typeof ctx.actions.isPreviewParkedForRestart === "function"
          ? ctx.actions.isPreviewParkedForRestart()
          : true;
      if (frameUnloaded) navigateToGuestRoot();
      if (frameParked || frameUnloaded) ctx.actions.handlePhoenixServerState?.("ready", "PostgreSQL 17 ready");
    }
    void ctx.actions.drainClusterSlotEnvQueue?.();
  }

  async function triggerLocalPgFallback(reason = "timeout") {
    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || myGen <= 0) return { ok: false, skipped: true };
    if (!ctx.state.deferredClusterPgActive || hasRemoteClusterPg()) {
      clearDeferredClusterPgTimers();
      return { ok: false, skipped: true };
    }
    let shouldDrainSlotEnv = false;
    const result = await fileBus.runWorkspaceExclusive("deferred_pg_fallback", async () => {
      if (myGen !== ctx.state.bootGen || !ctx.state.vm || !ctx.state.deferredClusterPgActive || hasRemoteClusterPg()) {
        clearDeferredClusterPgTimers();
        return { ok: false, skipped: true };
      }
      ctx.state.deferredClusterPgActive = false;
      ctx.state.clusterPgEnrollmentPending = false;
      clearDeferredClusterPgTimers();
      ctx.actions.logVm?.(`[cluster-pg] Falling back to local PostgreSQL 17 (${reason})`);
      const steps = ["Start PostgreSQL 17", "Connect PostgreSQL 17"];
      ctx.actions.showPreviewBusyOverlay?.({ title: "Starting local PostgreSQL 17", steps, activeIndex: 0 }, { parkFrame: true });
      try {
        const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
        if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
        const project = wdb.getActiveProject?.() || { slug: "demo", dbEngine: "postgres", dbDeleted: false };
        const startOpts = { ensureDb: !project.dbDeleted };
        const startFn = wdb.startPostgres || wdb.startPostgresInternal;
        const startRes = typeof startFn === "function" ? await startFn.call(wdb, startOpts) : { ok: true };
        if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
        ctx.state.localPgDaemonStarted = true;
        if (startRes?.db) ctx.actions.renderMachineDbStatus?.(startRes.db);
        const slugDb = `${String(project.slug || "demo").replace(/[^a-z0-9]+/gi, "_").replace(/^_+|_+$/g, "").toLowerCase() || "demo"}_dev`;
        const dbName = startRes?.db?.dbName || project.customDbName || slugDb;
        let rebound = Boolean(project.dbDeleted);
        if (!rebound) {
          ctx.actions.showPreviewBusyOverlay?.({ title: "Starting local PostgreSQL 17", steps, activeIndex: 1 }, { parkFrame: true });
          if (typeof wdb.resumeDemoRepoPg === "function") {
            const pgResume = await wdb.resumeDemoRepoPg(dbName).catch(() => ({ ok: false }));
            rebound = Boolean(pgResume?.ok);
          }
        }
        if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
        if (!rebound && typeof wdb.restartPhoenix === "function") {
          await wdb.restartPhoenix({ fetchDeps: false, needCompile: false }).catch(() => ({ ok: false }));
        }
        if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
        navigateToGuestRoot();
        ctx.actions.handlePhoenixServerState?.("ready", "PostgreSQL 17 ready");
        ctx.state.dbViewerInstance?.resetSession();
        if (ctx.state.dock?.isPanelVisible("database")) void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
        shouldDrainSlotEnv = true;
        return { ok: true, reason, rebound };
      } catch (err) {
        if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return { ok: false, aborted: true };
        const msg = err?.message || String(err);
        ctx.actions.logVm?.(`[cluster-pg] Local PostgreSQL 17 fallback failed (${msg})`);
        ctx.actions.revealPreviewAfterRestart?.({ isError: true });
        shouldDrainSlotEnv = true;
        return { ok: false, reason, error: msg };
      }
    });
    if (shouldDrainSlotEnv && myGen === ctx.state.bootGen) void ctx.actions.drainClusterSlotEnvQueue?.();
    return result;
  }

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
    if (ctx.state.activeVmState?.vm === nextVm) ctx.state.activeVmState.initDone = true;
    const st = storageStore.getState();
    const mounted =
      typeof initRes?.opfsMounted === "boolean"
        ? initRes.opfsMounted
        : typeof initRes?.db?.opfsMounted === "boolean"
          ? initRes.db.opfsMounted
          : typeof wdb.isOpfsMounted === "function" ? Boolean(wdb.isOpfsMounted()) : true;
    storageStore.patch({ opfsMountedInVm: Boolean(mounted && st.vmDataDiskPersistent) });
    if (!mounted && st.vmDataDiskPersistent) {
      storageStore.patch({ vmDataDiskPersistent: false, opfsUnavailableInSession: !st.opfsHeldByOtherTab });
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

  async function hydratePostBootWorkspace({ myGen, nextVm, usePgPreboot, sessionEntropy, resolveOpfsInitOnly }) {
    let initRes = null;
    let lateSecretRotated = false;
    try {
      await ctx.actions.execInVm(
        "set -e; mkdir -p /data /mnt/local; if [ -b /dev/wdd ] && ! mountpoint -q /data; then mount -t ext4 -o noatime,commit=1 /dev/wdd /data 2>/dev/null || mount /dev/wdd /data 2>/dev/null || true; fi"
      );
      if (!isActiveBoot(myGen, nextVm)) return;
      const wdb = await ctx.modules.getWorkspaceDb(myGen, nextVm);
      lateSecretRotated = await ensurePostBootEntropy(ctx, { myGen, nextVm, wdb, sessionEntropy });
      if (!isActiveBoot(myGen, nextVm)) return;

      const opfsSeedMod = await import("../workspace/opfs_seed.js").catch(() => null);
      const deferHint = {
        isClusterPgEnrollmentPending: () => Boolean(ctx.state.clusterPgEnrollmentPending),
        usePgPreboot: Boolean(usePgPreboot),
      };
      opfsSeedMod?.setNextOpfsPgDeferralHint?.(deferHint);
      try {
        initRes = await wdb.initOpfsWorkspace();
      } finally {
        opfsSeedMod?.setNextOpfsPgDeferralHint?.(null);
      }
      if (isActiveBoot(myGen, nextVm)) {
        if (initRes?.deferredClusterPg) {
          ctx.state.localPgDaemonStarted = false;
          ctx.state.deferredClusterPgActive = true;
          showWaitingForClusterPgOverlay();
        } else if (initRes) {
          ctx.state.deferredClusterPgActive = false;
          if (initRes.project?.dbEngine === "postgres" && !initRes.needsRestart) ctx.state.localPgDaemonStarted = true;
        }
        reconcileOpfsMountResult(wdb, initRes, nextVm);
      }
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED" || myGen !== ctx.state.bootGen) return;
      ctx.actions.logVm?.(`OPFS workspace warning (${err.message})`);
    } finally {
      if (isActiveBoot(myGen, nextVm)) ctx.state.opfsWorkspaceInitSettled = true;
      resolveOpfsInitOnly?.();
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
    if (ctx.state.deferredClusterPgActive) {
      if (hasRemoteClusterPg()) completeDeferredClusterPgAttach();
      else if (!ctx.state.clusterPgEnrollmentPending && !ctx.state.clusterEnrollmentConnected) {
        void triggerLocalPgFallback("enrollment-ended");
      } else {
        armDeferredPgTimer("hard", deferredPgHardTimeoutMs, "hard-timeout", myGen);
        if (ctx.state.clusterEnrollmentConnected) armDeferredPgTimer("grace", deferredPgGraceMs, "no-pg-provider", myGen);
      }
    }
    if (initRes?.mode === "seeded" && typeof nextVm.sync === "function") {
      await nextVm.sync({ timeout: 2000 }).catch(() => false);
    }

    if (
      lateSecretRotated && !usePgPreboot && !initRes?.isNonPhoenixRepo &&
      !initRes?.needsRecompile && !initRes?.needsRestart && !(initRes?.restoredExisting || initRes?.dbRebound)
    ) {
      ctx.actions.refreshStalePlugDebuggerPreviewIfNeeded?.(myGen, nextVm);
    }

    if (
      usePgPreboot && initRes && !initRes.deferredClusterPg && !ctx.state.deferredClusterPgActive &&
      !initRes.needsRecompile && !initRes.needsRestart && !initRes.codeChanged &&
      (initRes.restoredExisting || initRes.dbRebound) &&
      (ctx.actions.isPreviewParkedForRestart?.() || ctx.actions.isPreviewFrameParkedOrUnloaded?.())
    ) {
      navigateToGuestRoot();
      ctx.actions.handlePhoenixServerState?.("ready", "PostgreSQL 17 ready");
    }

    try {
      await refreshFileTree({ defaultOpen: null }).catch((err) => ctx.actions.logVm?.(`File tree warning (${err.message})`));
      if (!isActiveBoot(myGen, nextVm)) return;

      const wb = await ctx.modules.getWorkbench().catch(() => null);
      if (wb && isActiveBoot(myGen, nextVm)) {
        const restorePanels = ctx.actions.restoreAllPendingDockPanels;
        await (restorePanels ? restorePanels(wb, { skipWaitWorkspaceInit: true }) : Promise.resolve()).catch(() => {});
        if (!isActiveBoot(myGen, nextVm)) return;
        const filesToReopen = Array.isArray(ctx.state.pendingReopenFilePaths) ? ctx.state.pendingReopenFilePaths : [];
        if (filesToReopen.length > 0 && ctx.state.dock?.getDynamicPanelIds("file:").length === 0) {
          for (const rel of filesToReopen) {
            if (!isActiveBoot(myGen, nextVm)) return;
            await wb.openFile(rel, { focus: false }).catch(() => {});
          }
        }
        if (isActiveBoot(myGen, nextVm)) ctx.state.pendingReopenFilePaths = null;
        if (isActiveBoot(myGen, nextVm) && ctx.state.dock?.getDynamicPanelIds("file:").length === 0) {
          const available = wb.getAllFiles();
          const target = available.includes(DEFAULT_ENTRY_FILE) ? DEFAULT_ENTRY_FILE : available[0] || DEFAULT_ENTRY_FILE;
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
      } else if (initRes?.deferredClusterPg || ctx.state.deferredClusterPgActive) {
        if (!hasRemoteClusterPg()) showWaitingForClusterPgOverlay();
        maybeTriggerDbViewerMount(myGen, nextVm);
      } else if (initRes?.needsRecompile || initRes?.needsRestart) {
        const fetchDeps = Boolean(initRes.mixExsChanged && initRes.needsRecompile);
        const needCompile = initRes.appBuildCached
          ? Boolean(initRes.needsRecompile)
          : Boolean(initRes.needsRecompile || initRes.configChanged || initRes.codeChanged);
        await ctx.actions.restartPhoenixServer?.({
          fetchDeps, needCompile, skipStop: Boolean(initRes.stoppedPhoenixBeforeRestore),
          openLogs: fetchDeps, skipWaitWorkspaceInit: true,
        });
        if (!isActiveBoot(myGen, nextVm)) return;
        if (ctx.state.dock?.isPanelVisible("database")) void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
      } else if (initRes?.restoredExisting || initRes?.dbRebound) {
        if (initRes.codeChanged) await fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {});
        if (!isActiveBoot(myGen, nextVm)) return;
        if (usePgPreboot) {
          const frameUnloaded = ctx.actions.isPreviewParkedForRestart?.() || ctx.actions.isPreviewFrameParkedOrUnloaded?.();
          if (frameUnloaded || initRes.codeChanged) navigateToGuestRoot();
          if (ctx.actions.isPreviewParkedForRestart?.() || frameUnloaded) {
            ctx.actions.handlePhoenixServerState?.("ready", "PostgreSQL 17 ready");
          }
        } else {
          navigateToGuestRoot();
        }
        ctx.state.dbViewerInstance?.resetSession();
        if (ctx.state.dock?.isPanelVisible("database")) void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
      } else {
        if (usePgPreboot && !ctx.state.deferredClusterPgActive) {
          navigateToGuestRoot();
          ctx.actions.handlePhoenixServerState?.("ready", "Ready");
        }
        maybeTriggerDbViewerMount(myGen, nextVm);
      }
      if (isActiveBoot(myGen, nextVm)) void ctx.state.clusterManagerInstance?.notifyCodeSyncVmReady?.();
    } finally {
      if (isActiveBoot(myGen, nextVm) && !ctx.state.deferredClusterPgActive && ctx.actions.isPreviewParkedForRestart?.()) {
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
    clearDeferredClusterPgTimers();
    ctx.state.deferredClusterPgActive = false;
    ctx.state.localPgDaemonStarted = false;
    ctx.state.remoteClusterPg = null;
    ctx.state.clusterPgAttachInFlight = false;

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
        if (ctx.state.clusterPgEnrollmentPending) showWaitingForClusterPgOverlay();
        else {
          ctx.actions.showPreviewBusyOverlay?.(
            { title: "Restoring PostgreSQL 17 workspace", steps: ["Start PostgreSQL 17", "Connect PostgreSQL 17"], activeIndex: 0 },
            { parkFrame: true }
          );
        }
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
    triggerLocalPgFallback,
    completeDeferredClusterPgAttach,
    onClusterEnrollmentConnected,
    cancelDeferredPgGraceTimer,
    clearDeferredClusterPgTimers,
  };

  ctx.register(api);
  return api;
}
