// VM boot orchestration, post-boot OPFS workspace hydration, lazy LiveDebugger
// loading, and file tree refresh.

import { DEFAULT_IDE_TITLE } from "../core/ide_context.js";
import { LAST_DB_ENGINE_PREF_KEY, LAST_PG_MAJOR_PREF_KEY } from "../core/db_store.js";
import { resolveBootPresetConfig, buildBootDiskSpecs } from "./disk_specs.js";
import { restoreOrColdBootKernel } from "./snapshot_restore.js";
import { ensureClusterPgPhaseController, bindBootPgDeferral, unbindBootPgDeferral } from "../workspace/cluster_pg_phase.js";
import { DEFAULT_PG_MAJOR, normalizePgMajor, parseDbQueryParam, parsePgMajor } from "../workspace/validators.js";
import {
  acquireBootOpfsOwnership, reseedPrePaintEntropy, ensurePostBootEntropy,
  resetUiStateBeforeBoot, resetWorkspaceStateAfterTeardown, createPreviewPaintPromise,
  scheduleLazyDebuggerAndCache, launchPostBootBackgroundTasks,
} from "./boot_helpers.js";

export const DEFAULT_ENTRY_FILE = "lib/demo_web/live/home_live.ex";
export const DEFERRED_PG_CONNECT_GRACE_MS = 5000;
export const DEFERRED_PG_HARD_TIMEOUT_MS = 30000;
export const PG_EFFECT_HANDLER_TYPES = Object.freeze([
  "clear_hard_timer", "clear_grace_timer", "arm_hard_timer", "arm_grace_timer",
  "park_preview", "clear_join_pg_preboot", "reveal_preview", "drain_slot_env", "start_local_pg_fallback",
]);

export function createVmBootController(
  ctx,
  { deferredPgGraceMs = DEFERRED_PG_CONNECT_GRACE_MS, deferredPgHardTimeoutMs = DEFERRED_PG_HARD_TIMEOUT_MS } = {}
) {
  const { storageStore, trustStore, dbStore, fileBus, runtimeEnv } = ctx.stores;
  const { IS_DEDICATED_SANDBOX_ORIGIN, readPref } = runtimeEnv;
  const deferredTimers = { hard: null, grace: null };
  const pgPhase = ensureClusterPgPhaseController(ctx);
  let fallbackInFlight = { bootGen: -1, promise: null };
  let pendingFallbackCapture = null;

  const isActiveBoot = (myGen, targetVm) => myGen === ctx.state.bootGen && ctx.state.vm === targetVm;
  const hasRemoteClusterPg = () => Boolean(ctx.state.remoteClusterPg || ctx.state.workspaceDbInstance?.getRemoteClusterPg?.());
  const getKnownPgMajor = (overrideMajor = null) =>
    parsePgMajor(overrideMajor) ??
    parsePgMajor(ctx.state.workspaceDbInstance?.getActiveProject?.()?.pgMajor) ??
    parsePgMajor(dbStore.getLastDbInfo?.()?.pgMajor) ??
    null;
  const pgLabel = (overrideMajor = null, { allowUnknown = false } = {}) => {
    const known = getKnownPgMajor(overrideMajor);
    if (known !== null) return `PostgreSQL ${known}`;
    if (allowUnknown) return "PostgreSQL";
    return `PostgreSQL ${normalizePgMajor(dbStore.getPrebootPgMajor?.(), DEFAULT_PG_MAJOR)}`;
  };

  function showWaitingForClusterPgOverlay() {
    const label = pgLabel(ctx.state.remoteClusterPg?.pgMajor ?? ctx.state.joinPrefersPgMajor, { allowUnknown: true });
    ctx.actions.showPreviewBusyOverlay?.(
      { title: `Waiting for cluster ${label}...`, steps: ["Connecting to shared cluster database"], activeIndex: 0 },
      { parkFrame: true }
    );
  }

  function clearDeferredTimer(kind) {
    if (deferredTimers[kind] !== null) {
      clearTimeout(deferredTimers[kind]);
      deferredTimers[kind] = null;
    }
  }
  const cancelDeferredPgGraceTimer = () => clearDeferredTimer("grace");
  function clearDeferredClusterPgTimers() {
    clearDeferredTimer("hard");
    clearDeferredTimer("grace");
  }

  function armDeferredPgTimer(kind, delayMs, expectedGen = ctx.state.bootGen) {
    clearDeferredTimer(kind);
    const blocked = () =>
      expectedGen <= 0 ||
      expectedGen !== ctx.state.bootGen ||
      pgPhase.getState().phase !== "deferred_waiting" ||
      Boolean(ctx.state.clusterPgAttachInFlight);
    if (blocked()) return;
    deferredTimers[kind] = setTimeout(() => {
      deferredTimers[kind] = null;
      if (blocked()) return;
      if (hasRemoteClusterPg()) { completeDeferredClusterPgAttach(); return; }
      pgPhase.dispatch({ type: kind === "grace" ? "grace_timeout" : "hard_timeout", bootGen: expectedGen });
    }, delayMs);
  }

  function revealPreviewForPg(isError) {
    if (isError) { ctx.actions.revealPreviewAfterRestart?.({ isError: true }); return; }
    const frameUnloaded = typeof ctx.actions.isPreviewFrameParkedOrUnloaded === "function" ? ctx.actions.isPreviewFrameParkedOrUnloaded() : true;
    const frameParked = typeof ctx.actions.isPreviewParkedForRestart === "function" ? ctx.actions.isPreviewParkedForRestart() : true;
    if (frameUnloaded) navigateToGuestRoot();
    if (frameParked || frameUnloaded) ctx.actions.handlePhoenixServerState?.("ready", `${pgLabel()} ready`);
  }

  function runPgPhaseEffects(effects) {
    for (const fx of effects) {
      if (fx.type === "clear_hard_timer") clearDeferredTimer("hard");
      else if (fx.type === "clear_grace_timer") clearDeferredTimer("grace");
      else if (fx.type === "arm_hard_timer") armDeferredPgTimer("hard", deferredPgHardTimeoutMs, fx.bootGen);
      else if (fx.type === "arm_grace_timer") armDeferredPgTimer("grace", deferredPgGraceMs, fx.bootGen);
      else if (fx.type === "park_preview") showWaitingForClusterPgOverlay();
      else if (fx.type === "clear_join_pg_preboot") {
        ctx.state.joinPrefersPgPreboot = false;
        ctx.state.activeBootJoinPrefersPg = false;
      } else if (fx.type === "reveal_preview") {
        if (fx.bootGen === ctx.state.bootGen && ctx.state.vm) revealPreviewForPg(Boolean(fx.isError));
      } else if (fx.type === "drain_slot_env") {
        if (fx.bootGen === ctx.state.bootGen) void ctx.actions.drainClusterSlotEnvQueue?.();
      } else if (fx.type === "start_local_pg_fallback") {
        const p = fallbackInFlight.bootGen === fx.bootGen && fallbackInFlight.promise
          ? fallbackInFlight.promise
          : executeLocalPgFallback(fx.bootGen, fx.reason || "timeout");
        if (pendingFallbackCapture) pendingFallbackCapture(p);
      }
    }
  }
  pgPhase.addEffectListener(runPgPhaseEffects);

  function onClusterEnrollmentConnected() {
    pgPhase.dispatch({ type: "enrollment_connected", bootGen: ctx.state.bootGen });
  }

  function completeDeferredClusterPgAttach(remoteInfo = null) {
    if (remoteInfo && typeof remoteInfo === "object") ctx.state.remoteClusterPg = { ...remoteInfo };
    const { prevState } = pgPhase.dispatch({ type: "pg_attach_ok", bootGen: ctx.state.bootGen });
    if (prevState.phase === "remote") return;
    if (prevState.phase !== "deferred_waiting" && !prevState.slotEnvHeld) {
      clearDeferredClusterPgTimers();
      void ctx.actions.drainClusterSlotEnvQueue?.();
    }
  }

  function executeLocalPgFallback(myGen, reason = "timeout") {
    const task = (async () => {
      if (!ctx.state.vm || myGen <= 0 || myGen !== ctx.state.bootGen) return { ok: false, aborted: true };
      const res = await fileBus.runWorkspaceExclusive("deferred_pg_fallback", async () => {
        if (myGen !== ctx.state.bootGen || !ctx.state.vm || hasRemoteClusterPg()) {
          clearDeferredClusterPgTimers();
          return { ok: false, skipped: true };
        }
        const label = pgLabel();
        ctx.actions.logVm?.(`[cluster-pg] Falling back to local ${label} (${reason})`);
        const steps = [`Start ${label}`, `Connect ${label}`];
        ctx.actions.showPreviewBusyOverlay?.({ title: `Starting local ${label}`, steps, activeIndex: 0 }, { parkFrame: true });
        try {
          const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
          if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
          const project = wdb.getActiveProject?.() || { slug: "demo", dbEngine: "postgres", dbDeleted: false };
          const startFn = wdb.startPostgres || wdb.startPostgresInternal;
          const startRes = typeof startFn === "function" ? await startFn.call(wdb, { ensureDb: !project.dbDeleted, pgMajor: project.pgMajor }) : { ok: true };
          if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
          if (startRes?.db) ctx.actions.renderMachineDbStatus?.(startRes.db);
          const slugDb = `${String(project.slug || "demo").replace(/[^a-z0-9]+/gi, "_").replace(/^_+|_+$/g, "").toLowerCase() || "demo"}_dev`;
          const dbName = startRes?.db?.dbName || project.customDbName || slugDb;
          let rebound = Boolean(project.dbDeleted);
          if (!rebound) {
            ctx.actions.showPreviewBusyOverlay?.({ title: `Starting local ${label}`, steps, activeIndex: 1 }, { parkFrame: true });
            if (typeof wdb.resumeDemoRepoPg === "function") {
              const pgResume = await wdb.resumeDemoRepoPg(dbName).catch(() => ({ ok: false }));
              rebound = Boolean(pgResume?.ok);
            }
          }
          if (myGen !== ctx.state.bootGen || !ctx.state.vm) return { ok: false, aborted: true };
          if (!rebound && typeof wdb.restartPhoenix === "function") {
            await wdb.restartPhoenix({ fetchDeps: false, needCompile: false }).catch(() => ({ ok: false }));
          }
          return myGen === ctx.state.bootGen && ctx.state.vm ? { ok: true, reason, rebound } : { ok: false, aborted: true };
        } catch (err) {
          if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return { ok: false, aborted: true };
          const msg = err?.message || String(err);
          ctx.actions.logVm?.(`[cluster-pg] Local ${label} fallback failed (${msg})`);
          return { ok: false, reason, error: msg };
        }
      });
      if (!res.aborted && !res.skipped && myGen === ctx.state.bootGen) {
        pgPhase.dispatch({ type: "fallback_local_pg_done", bootGen: myGen, ok: Boolean(res.ok) });
        if (res.ok) {
          ctx.state.dbViewerInstance?.resetSession();
          if (ctx.state.dock?.isPanelVisible("database")) void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
        }
      } else if (res.skipped && myGen === ctx.state.bootGen) {
        if (hasRemoteClusterPg()) completeDeferredClusterPgAttach();
        else if (pgPhase.getState().phase === "local_starting") {
          pgPhase.dispatch({ type: "fallback_local_pg_done", bootGen: myGen, ok: false });
        }
      }
      return res;
    })().finally(() => { if (fallbackInFlight.promise === task) fallbackInFlight = { bootGen: -1, promise: null }; });
    fallbackInFlight = { bootGen: myGen, promise: task };
    return task;
  }

  async function triggerLocalPgFallback(reason = "timeout") {
    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || myGen <= 0) return { ok: false, skipped: true };
    const st = pgPhase.getState();
    if (st.phase !== "deferred_waiting" || hasRemoteClusterPg()) {
      if (hasRemoteClusterPg() && st.phase === "deferred_waiting") completeDeferredClusterPgAttach();
      else clearDeferredClusterPgTimers();
      return { ok: false, skipped: true };
    }
    const type = reason === "no-pg-provider" && st.graceTimerArmed ? "grace_timeout"
      : reason === "hard-timeout" && st.hardTimerArmed ? "hard_timeout" : "enrollment_failed";
    let captured = null;
    pendingFallbackCapture = (p) => { captured = p; };
    try {
      const { effects } = pgPhase.dispatch({ type, bootGen: myGen, reason });
      if (!effects.some((e) => e.type === "start_local_pg_fallback")) return { ok: false, skipped: true };
    } finally {
      pendingFallbackCapture = null;
    }
    return captured || { ok: false, skipped: true };
  }

  const fetchWithEnv = (url, init) => (ctx.win && typeof ctx.win.fetch === "function" ? ctx.win.fetch(url, init) : fetch(url, init));
  const confirmWithUser = (msg) => (ctx.win && typeof ctx.win.confirm === "function" ? ctx.win.confirm(msg) : typeof confirm === "function" ? confirm(msg) : false);
  const navigateToGuestRoot = () => ctx.actions.navigatePreviewFrame?.(ctx.actions.buildGuestFrameUrl?.(4000, { _t: Date.now() }));

  function ensureDebuggerLoaded(forGen = ctx.state.bootGen) {
    if (!ctx.state.vm || forGen !== ctx.state.bootGen || ctx.state.debuggerLoadedGen === forGen) return;
    if (ctx.state.debuggerLazyTimer) { clearTimeout(ctx.state.debuggerLazyTimer); ctx.state.debuggerLazyTimer = null; }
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
    const mounted = typeof initRes?.opfsMounted === "boolean" ? initRes.opfsMounted
      : typeof initRes?.db?.opfsMounted === "boolean" ? initRes.db.opfsMounted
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
      const prefGuard = { sandboxStorageLocked: trustStore.isSandboxLocked(), opfsMountedInVm: storageStore.getState().opfsMountedInVm };
      dbStore.persistLastDbEngine(initRes.project.dbEngine, prefGuard);
      const majorToPersist = initRes.project.pgMajor ?? initRes.project.savedPgMajor ?? initRes.db?.pgMajor;
      if (initRes.project.dbEngine === "postgres" && majorToPersist) dbStore.persistLastPgMajor?.(majorToPersist, prefGuard);
    }
  }

  function syncOpfsResultToPgPhase(myGen, initRes) {
    const curPhase = pgPhase.getState().phase;
    if (initRes?.deferredClusterPg) {
      if (curPhase === "enrollment_pending") {
        pgPhase.dispatch({ type: "opfs_seed_decide", bootGen: myGen, usePgPreboot: true, canHotRebindPg: true, hasExistingDbEngine: false });
      } else if (curPhase === "deferred_waiting") showWaitingForClusterPgOverlay();
    } else if (initRes) {
      if (curPhase === "enrollment_pending") {
        pgPhase.dispatch({ type: "opfs_seed_decide", bootGen: myGen, usePgPreboot: false, canHotRebindPg: false, hasExistingDbEngine: true });
      }
      if ((initRes.localPgDaemonStarted || (initRes.project?.dbEngine === "postgres" && !initRes.needsRestart)) && pgPhase.getState().phase !== "local") {
        pgPhase.dispatch({ type: "opfs_local_pg_started", bootGen: myGen });
      }
    }
  }

  async function hydrateWorkbenchUi(myGen, nextVm) {
    await refreshFileTree({ defaultOpen: null }).catch((err) => ctx.actions.logVm?.(`File tree warning (${err.message})`));
    if (!isActiveBoot(myGen, nextVm)) return false;

    const wb = await ctx.modules.getWorkbench().catch(() => null);
    if (wb && isActiveBoot(myGen, nextVm)) {
      const restorePanels = ctx.actions.restoreAllPendingDockPanels;
      await (restorePanels ? restorePanels(wb, { skipWaitWorkspaceInit: true }) : Promise.resolve()).catch(() => {});
      if (!isActiveBoot(myGen, nextVm)) return false;
      const filesToReopen = Array.isArray(ctx.state.pendingReopenFilePaths) ? ctx.state.pendingReopenFilePaths : [];
      if (filesToReopen.length > 0 && ctx.state.dock?.getDynamicPanelIds("file:").length === 0) {
        await Promise.all(filesToReopen.map((rel) => (isActiveBoot(myGen, nextVm) ? wb.openFile(rel, { focus: false }).catch(() => {}) : null)));
        if (!isActiveBoot(myGen, nextVm)) return false;
      }
      if (isActiveBoot(myGen, nextVm)) ctx.state.pendingReopenFilePaths = null;
      if (isActiveBoot(myGen, nextVm) && ctx.state.dock?.getDynamicPanelIds("file:").length === 0) {
        const available = wb.getAllFiles();
        const target = available.includes(DEFAULT_ENTRY_FILE) ? DEFAULT_ENTRY_FILE : available[0] || DEFAULT_ENTRY_FILE;
        await wb.openFile(target, { focus: false }).catch(() => {});
      }
    }
    return isActiveBoot(myGen, nextVm);
  }

  async function hydratePostBootWorkspace({ myGen, nextVm, usePgPreboot, bootedPgMajor, requestedPgMajor, sessionEntropy, resolveOpfsInitOnly }) {
    let initRes = null;
    let lateSecretRotated = false;
    let deferralHandle = null;
    try {
      const wdb = await ctx.modules.getWorkspaceDb(myGen, nextVm);
      lateSecretRotated = await ensurePostBootEntropy(ctx, { myGen, nextVm, wdb, sessionEntropy });
      if (!isActiveBoot(myGen, nextVm)) return;

      deferralHandle = bindBootPgDeferral(myGen, { fsm: pgPhase, usePgPreboot: Boolean(usePgPreboot) });
      if (bootedPgMajor || requestedPgMajor) {
        wdb.setBootPgContext?.({ prebootPgMajor: bootedPgMajor, requestedPgMajor });
      }
      initRes = await wdb.initOpfsWorkspace();
      unbindBootPgDeferral(deferralHandle);
      deferralHandle = null;
      if (isActiveBoot(myGen, nextVm)) {
        syncOpfsResultToPgPhase(myGen, initRes);
        reconcileOpfsMountResult(wdb, initRes, nextVm);
        if (!initRes?.deferredClusterPg && !pgPhase.getState().previewParked) {
          void ctx.state.clusterManagerInstance?.notifyCodeSyncVmReady?.();
        }
      }
    } catch (err) {
      unbindBootPgDeferral(deferralHandle);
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
    const pgSt = pgPhase.getState();
    if (pgSt.phase === "deferred_waiting") {
      if (hasRemoteClusterPg()) completeDeferredClusterPgAttach();
      else if (!pgSt.enrollmentPending && !pgSt.enrollmentConnected) void triggerLocalPgFallback("enrollment-ended");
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
      usePgPreboot && initRes && !initRes.deferredClusterPg && !pgPhase.getState().previewParked &&
      !initRes.needsRecompile && !initRes.needsRestart && !initRes.codeChanged &&
      (initRes.restoredExisting || initRes.dbRebound) &&
      (ctx.actions.isPreviewParkedForRestart?.() || ctx.actions.isPreviewFrameParkedOrUnloaded?.())
    ) {
      navigateToGuestRoot();
      ctx.actions.handlePhoenixServerState?.("ready", `${pgLabel(initRes?.project?.pgMajor ?? initRes?.db?.pgMajor)} ready`);
    }

    try {
      const shouldEarlyRestart =
        !initRes?.isNonPhoenixRepo &&
        !(initRes?.deferredClusterPg || pgPhase.getState().previewParked) &&
        Boolean(initRes?.needsRecompile || initRes?.needsRestart);
      const shouldWarmCodeReload =
        !shouldEarlyRestart &&
        !initRes?.isNonPhoenixRepo &&
        !(initRes?.deferredClusterPg || pgPhase.getState().previewParked) &&
        Boolean((initRes?.restoredExisting || initRes?.dbRebound) && initRes?.codeChanged);
      let restartPromise = null;
      if (shouldEarlyRestart) {
        const fetchDeps = Boolean(initRes.mixExsChanged && initRes.needsRecompile);
        const needCompile = initRes.appBuildCached
          ? Boolean(initRes.needsRecompile)
          : Boolean(initRes.needsRecompile || initRes.configChanged || initRes.codeChanged);
        restartPromise = Promise.resolve(
          ctx.actions.restartPhoenixServer?.({
            fetchDeps, needCompile, skipStop: Boolean(initRes.stoppedPhoenixBeforeRestore),
            openLogs: fetchDeps, skipWaitWorkspaceInit: true,
          })
        );
        restartPromise.catch(() => {});
      }
      const warmCodeReloadPromise = shouldWarmCodeReload
        ? fetchWithEnv("/__vm/4000/", { cache: "no-store", redirect: "manual" }).catch(() => {})
        : null;

      let uiError = null;
      let uiActive = false;
      try {
        uiActive = await hydrateWorkbenchUi(myGen, nextVm);
      } catch (err) {
        uiError = err;
      }

      if (restartPromise && isActiveBoot(myGen, nextVm)) {
        await restartPromise;
      }
      if (uiError) throw uiError;
      if (!uiActive || !isActiveBoot(myGen, nextVm)) return;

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
      } else if (initRes?.deferredClusterPg || pgPhase.getState().previewParked) {
        if (!hasRemoteClusterPg() && pgPhase.getState().phase === "deferred_waiting") showWaitingForClusterPgOverlay();
        maybeTriggerDbViewerMount(myGen, nextVm);
      } else if (initRes?.needsRecompile || initRes?.needsRestart) {
        if (ctx.state.dock?.isPanelVisible("database")) void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
      } else if (initRes?.restoredExisting || initRes?.dbRebound) {
        if (warmCodeReloadPromise) await warmCodeReloadPromise;
        if (!isActiveBoot(myGen, nextVm)) return;
        if (usePgPreboot) {
          const frameUnloaded = ctx.actions.isPreviewParkedForRestart?.() || ctx.actions.isPreviewFrameParkedOrUnloaded?.();
          if (frameUnloaded || initRes.codeChanged) navigateToGuestRoot();
          if (ctx.actions.isPreviewParkedForRestart?.() || frameUnloaded) {
            ctx.actions.handlePhoenixServerState?.("ready", `${pgLabel(initRes?.project?.pgMajor ?? initRes?.db?.pgMajor)} ready`);
          }
        } else navigateToGuestRoot();
        ctx.state.dbViewerInstance?.resetSession();
        if (ctx.state.dock?.isPanelVisible("database")) void ctx.actions.ensureDatabaseViewerMounted?.(true).catch(() => {});
      } else {
        if (usePgPreboot && !pgPhase.getState().previewParked) {
          navigateToGuestRoot();
          ctx.actions.handlePhoenixServerState?.("ready", "Ready");
        }
        maybeTriggerDbViewerMount(myGen, nextVm);
      }
      if (isActiveBoot(myGen, nextVm)) void ctx.state.clusterManagerInstance?.notifyCodeSyncVmReady?.();
    } finally {
      if (isActiveBoot(myGen, nextVm) && !pgPhase.getState().previewParked && ctx.actions.isPreviewParkedForRestart?.()) {
        ctx.actions.revealPreviewAfterRestart?.({ isError: true });
      }
    }
  }

  async function bootPreset(presetKey, { forceTemporary = false, skipDirtyConfirm = false } = {}) {
    const effectiveForceTemporary = Boolean(forceTemporary || trustStore.isSandboxLocked() || IS_DEDICATED_SANDBOX_ORIGIN);
    const shouldBootTemporary = Boolean(effectiveForceTemporary || trustStore.getState().pendingColdExternalUrlBoot);

    if (ctx.state.vm && !skipDirtyConfirm) {
      const dirtyFiles = ctx.actions.getDirtyEditorFiles?.() || [];
      if (dirtyFiles.length > 0 && !confirmWithUser("You have unsaved edits in the editor. Discard unsaved edits and switch compute preset?")) {
        if (ctx.state.activeBootedPresetKey) ctx.state.presetDropdown?.setValue(ctx.state.activeBootedPresetKey, true);
        return;
      }
    }

    if (ctx.state.agentAbortController) {
      try { ctx.state.agentAbortController.abort(); } catch {}
      ctx.state.agentAbortController = null;
    }
    if (ctx.state.agentTurnInFlight) { ctx.state.agentTurnSeq += 1; ctx.actions.resetAgentTurnUi?.(); }
    if (ctx.doc) ctx.doc.title = DEFAULT_IDE_TITLE;
    if (ctx.state.bootAbortController) { try { ctx.state.bootAbortController.abort(); } catch {} }
    ctx.state.bootAbortController = new AbortController();
    const bootSignal = ctx.state.bootAbortController.signal;
    fileBus.clearCaches();
    const prevGen = ctx.state.bootGen;
    const myGen = ++ctx.state.bootGen;
    const startupJoinPrefersPg = prevGen === 0 && Boolean(ctx.state.joinPrefersPgPreboot);
    const startupJoinPgMajor = prevGen === 0 ? parsePgMajor(ctx.state.joinPrefersPgMajor) : null;
    pgPhase.dispatch({ type: "boot_reset", bootGen: myGen, preserveStartupEnrollment: prevGen === 0 });
    ctx.state.joinPrefersPgPreboot = false;
    ctx.state.joinPrefersPgMajor = null;
    ctx.state.activeBootJoinPrefersPg = startupJoinPrefersPg;
    ctx.state.remoteClusterPg = null;

    const isCrossOriginIsolated = Boolean(ctx.win?.crossOriginIsolated);
    if (!isCrossOriginIsolated && presetKey !== "1c-1g") {
      presetKey = "1c-1g";
      if (ctx.state.currentPresetKey !== "1c-1g") { ctx.state.currentPresetKey = "1c-1g"; ctx.actions.renderPresetControl?.(); }
    }
    ctx.state.activeBootedPresetKey = presetKey;
    resetUiStateBeforeBoot(ctx);

    await ctx.actions.teardownActiveVm?.();
    if (myGen !== ctx.state.bootGen) return;
    resetWorkspaceStateAfterTeardown(ctx, myGen);

    if (!ctx.state.manifest?.presets?.[presetKey]) {
      ctx.actions.setStatus?.(`Missing preset ${presetKey}`, "err", "Missing preset");
      ctx.actions.showPreviewBootError?.(`Compute preset ${presetKey} is unavailable. Tap Reload to try again.`);
      return;
    }

    const opfsOwn = await acquireBootOpfsOwnership(ctx, { myGen, bootSignal, shouldBootTemporary });
    if (opfsOwn.aborted) return;
    const usePersistentOpfsDisk = opfsOwn.usePersistentOpfsDisk;

    let dbParam = { wantsPg: false, pgMajor: null };
    try {
      const sp = new URLSearchParams(ctx.win?.location?.search || "");
      dbParam = parseDbQueryParam(sp.get("db") || "");
      if (dbParam.wantsPg && !dbParam.pgMajor) dbParam.pgMajor = parsePgMajor(sp.get("pgMajor"));
    } catch {}
    const requestedPgMajor = dbParam.pgMajor ?? startupJoinPgMajor;
    const savedPgMajorPref = readPref(LAST_PG_MAJOR_PREF_KEY);
    const knownPrebootPgMajor = parsePgMajor(requestedPgMajor) ?? parsePgMajor(savedPgMajorPref);
    const bootPlan = resolveBootPresetConfig({
      presetKey, manifest: ctx.state.manifest, crossOriginIsolated: isCrossOriginIsolated,
      usePersistentOpfsDisk, effectiveForceTemporary, sandboxStorageLocked: trustStore.isSandboxLocked(),
      lastDbPref: readPref(LAST_DB_ENGINE_PREF_KEY),
      lastPgMajorPref: savedPgMajorPref,
      requestedPgMajor,
      clusterJoinPrefersPg: Boolean(startupJoinPrefersPg || dbParam.wantsPg),
      manifestBaseUrl: runtimeEnv.MANIFEST_BASE_URL, currentOrigin: ctx.win?.location?.origin,
    });
    dbStore.setPrebootDbEngine(bootPlan.bootedDbEngine);
    dbStore.setPrebootPgMajor?.(bootPlan.bootedPgMajor);
    const sessionEntropy = ctx.actions.generateBrowserEntropyPayload();
    ctx.state.currentSessionSecretKeyBase = sessionEntropy.secretKeyBase;
    ctx.state.currentActiveSnapFileName = bootPlan.activeSnapFileName;

    const { distroSpec, diskSpecs } = buildBootDiskSpecs({
      manifest: ctx.state.manifest, usePersistentOpfsDisk,
      dataDiskName: bootPlan.dataDiskName, dataDiskBytes: bootPlan.dataDiskBytes,
      cdpCfg: bootPlan.cdpCfg, pgCfg: bootPlan.pgCfg, pgVersions: bootPlan.pgVersions,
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
        ...bootPlan, myGen, bootSignal, presetKey, usePersistentOpfsDisk, shouldBootTemporary, distroSpec, diskSpecs,
        onVmCommitted: () => {
          ctx.state.currentOpfsInitOnlyPromise = new Promise((resolve) => { resolveOpfsInitOnly = resolve; });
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
          const bootPgLabel = knownPrebootPgMajor !== null ? `PostgreSQL ${knownPrebootPgMajor}` : "PostgreSQL";
          ctx.actions.showPreviewBusyOverlay?.(
            { title: `Restoring ${bootPgLabel} workspace`, steps: [`Start ${bootPgLabel}`, `Connect ${bootPgLabel}`], activeIndex: 0 },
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
        myGen, bootSignal, bootPlan, usePersistentOpfsDisk, shouldWarmOpfsFromUrl, previewPaintPromise, ensureDebuggerLoaded,
      });

      opfsInitTaskStarted = true;
      const opfsWorkspaceTask = hydratePostBootWorkspace({
        myGen, nextVm, usePgPreboot: bootPlan.usePgPreboot,
        bootedPgMajor: bootPlan.bootedPgMajor, requestedPgMajor,
        sessionEntropy, resolveOpfsInitOnly,
      });
      ctx.state.currentOpfsWorkspaceTask = opfsWorkspaceTask;
      ctx.state.currentOpfsWorkspaceGen = myGen;

      launchPostBootBackgroundTasks(ctx, { myGen, nextVm, presetKey, restoreRes, readyMs, opfsWorkspaceTask });
    } catch (err) {
      if (myGen !== ctx.state.bootGen || bootSignal.aborted) return;
      console.error(err);
      ctx.actions.setStatus?.(`Boot failed (${err.message})`, "err", "Boot failed");
      ctx.actions.showPreviewBootError?.(ctx.actions.formatFriendlyBootError?.(err) || err?.message || "Boot failed");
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
    ensureDebuggerLoaded, refreshFileTree, hydratePostBootWorkspace, bootPreset,
    triggerLocalPgFallback, completeDeferredClusterPgAttach, onClusterEnrollmentConnected,
    cancelDeferredPgGraceTimer, clearDeferredClusterPgTimers,
  };
  ctx.register(api);
  return api;
}
