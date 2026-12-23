// Machine Control database status, lazy Database Explorer mounting, engine
// switching, backup download, reset, and deletion backed by ctx.stores.dbStore.

function formatByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

function setToggleButton(el, { active, disabled, title }) {
  if (!el) return;
  el.classList.toggle("active", active);
  el.setAttribute("aria-checked", active ? "true" : "false");
  el.disabled = disabled;
  el.title = title;
}

function setActionButton(el, { disabled, title, hidden } = {}) {
  if (!el) return;
  if (hidden !== undefined) el.classList.toggle("hidden", Boolean(hidden));
  if (disabled !== undefined) el.disabled = Boolean(disabled);
  if (title !== undefined) el.title = title;
}

export function createDbControlsController(ctx) {
  const { state, actions, modules, $ } = ctx;
  const { dbStore, storageStore, runtimeEnv } = ctx.stores;

  const panelDatabaseEl = $("panel-database");
  const dbStatusTextEl = $("db-status-text");
  const mpDbProgressEl = $("mp-db-progress");
  const mpDbProgressTextEl = $("mp-db-progress-text");
  const btnStopManualPg = $("btn-stop-manual-pg");
  const btnCopyDbConfig = $("btn-copy-db-config");
  const btnDbSqlite = $("btn-db-sqlite");
  const btnDbPostgres = $("btn-db-postgres");
  const mpDbNameEl = $("mp-db-name");
  const mpDbPortEl = $("mp-db-port");
  const mpDbSizeEl = $("mp-db-size");
  const mpDbManualNoteEl = $("mp-db-manual-note");
  const btnMpDbInspect = $("btn-mp-db-inspect");
  const btnMpDbDownload = $("btn-mp-db-download");
  const btnMpDbReset = $("btn-mp-db-reset");
  const btnMpDbDelete = $("btn-mp-db-delete");
  const mpPortsRowEl = $("mp-ports-row");

  let dbViewerMountPromise = null;
  let dbStatusOverride = null;

  const getPreviewBootPhase = () =>
    typeof actions.getPreviewBootPhase === "function"
      ? actions.getPreviewBootPhase()
      : state.previewBootPhase || "loading";
  const isAnyDbActionBusy = () =>
    state.bootGen > 0 &&
    (state.pgActionInFlightGen === state.bootGen || state.dbActionInFlightGen === state.bootGen);
  const isDbOpBlocked = (gen = state.bootGen) =>
    !state.vm || state.dbActionInFlightGen === gen || state.pgActionInFlightGen === gen;
  const isWaitingOnOpfsInit = () =>
    (!state.vm || !state.opfsWorkspaceInitSettled) && getPreviewBootPhase() !== "error";

  function clearDbStatusOverride() {
    dbStatusOverride = null;
  }

  function setDbStatusOverride(nextOverride) {
    dbStatusOverride = nextOverride ?? null;
  }

  function getPostgresConfig() {
    const top = state.manifest?.postgres || null;
    const img = state.manifest?.images?.postgres || null;
    if (!top && !img) return null;
    return {
      url: img?.url || top?.url || null,
      sha256: img?.sha256 || top?.sha256 || undefined,
      bytes: img?.bytes || top?.bytes || null,
      device: top?.device || img?.device || "/dev/wdf",
    };
  }

  function revealViewerAndMaybeRefresh(viewer, { refreshIfVisible = false } = {}) {
    const wasVisible = Boolean(viewer.getState?.().visible);
    viewer.setVisible(true);
    if (!wasVisible) state.dbViewerFirstRefreshDone = true;
    else if (refreshIfVisible) {
      state.dbViewerFirstRefreshDone = true;
      viewer.refresh().catch(() => {});
    }
  }

  function scheduleDeferredDatabaseRefresh(expectedGen = state.bootGen) {
    if (!expectedGen || state.dbViewerDeferredRefreshGen === expectedGen) return;
    state.dbViewerDeferredRefreshGen = expectedGen;
    void (async () => {
      try {
        await modules.waitForOpfsWorkspaceReady(expectedGen);
      } catch {
        return;
      } finally {
        if (state.dbViewerDeferredRefreshGen === expectedGen) state.dbViewerDeferredRefreshGen = 0;
      }
      if (expectedGen !== state.bootGen || !state.vm || !state.opfsWorkspaceInitSettled) return;
      const viewer = state.dbViewerInstance;
      if (!viewer || !(state.dock?.isPanelVisible("database") ?? false)) return;
      revealViewerAndMaybeRefresh(viewer, { refreshIfVisible: true });
    })();
  }

  async function ensureDatabaseViewerMounted(triggerRefresh = false) {
    if (!panelDatabaseEl) return null;
    const myGen = state.bootGen;
    if (!state.dbViewerInstance) {
      if (!dbViewerMountPromise) {
        dbViewerMountPromise = modules
          .getDbViewerModule()
          .then(({ createDatabaseViewer }) => {
            state.dbViewerInstance = createDatabaseViewer(panelDatabaseEl, {
              onDownloadDb: () => handleDownloadDatabase(),
              onResetDb: () => handleResetDatabase(),
              onDeleteDb: () => handleDeleteDatabase(),
              onLog: (line) => actions.logVm?.(line),
            });
            state.dbViewerInstance.setVisible(false);
            return state.dbViewerInstance;
          })
          .catch((err) => {
            dbViewerMountPromise = null;
            actions.logVm?.(`[db] Failed to load Database Explorer (${err.message})`);
            throw err;
          });
      }
      await dbViewerMountPromise;
    }
    const viewer = state.dbViewerInstance;
    if (!viewer || myGen !== state.bootGen) return viewer;
    const isVisible = state.dock?.isPanelVisible("database") ?? false;
    if (isWaitingOnOpfsInit()) {
      // Keep viewer in loading state without hitting Tidewave until OPFS init settles
      viewer.setVisible(false);
      if (state.vm && (triggerRefresh || isVisible)) scheduleDeferredDatabaseRefresh(myGen);
      return viewer;
    }
    if (isVisible) revealViewerAndMaybeRefresh(viewer, { refreshIfVisible: triggerRefresh });
    else if (triggerRefresh) {
      state.dbViewerFirstRefreshDone = true;
      viewer.refresh().catch(() => {});
    }
    return viewer;
  }

  function handleDatabasePanelVisibility(visible) {
    if (!visible) {
      state.dbViewerInstance?.setVisible(false);
      return;
    }
    const myGen = state.bootGen;
    void ensureDatabaseViewerMounted(false)
      .then((viewer) => {
        if (!viewer || myGen !== state.bootGen || !(state.dock?.isPanelVisible("database") ?? false)) return;
        if (isWaitingOnOpfsInit()) {
          viewer.setVisible(false);
          if (state.vm) scheduleDeferredDatabaseRefresh(myGen);
          return;
        }
        revealViewerAndMaybeRefresh(viewer, { refreshIfVisible: !state.dbViewerFirstRefreshDone });
      })
      .catch(() => {});
  }

  function buildClusterDbInfo() {
    const info = dbStore.getLastDbInfo();
    const pgRun = Boolean(info.postgresRunning);
    const remotePg = state.workspaceDbInstance?.getRemoteClusterPg?.() || info.remoteClusterPg || null;
    return {
      engine: info.engine || "sqlite",
      dbName: remotePg?.dbName || info.dbName || "demo_dev",
      pathOrHost: info.pathOrHost || "",
      postgresRunning: pgRun,
      canUsePostgres: Boolean(info.postgresAvailable || pgRun || getPostgresConfig()?.url),
      busy: isAnyDbActionBusy(),
      remoteClusterPg: remotePg,
    };
  }

  function renderMachineDbStatus(info = null) {
    if (info && typeof info === "object") {
      dbStore.updateLastDbInfo(info);
      if (typeof info.opfsMounted === "boolean" && state.vm && !info.opfsMounted) {
        storageStore?.patch({ opfsMountedInVm: false });
        actions.syncStorageBadge?.();
      }
      const opfsMountedInVm = Boolean(storageStore?.getState?.().opfsMountedInVm);
      if (!ctx.isSandboxLocked() && state.opfsWorkspaceInitDone && opfsMountedInVm && !info.remoteClusterPg && (info.engine === "postgres" || info.engine === "sqlite")) {
        dbStore.persistLastDbEngine(info.engine, { sandboxStorageLocked: false, opfsMountedInVm });
      }
    }

    const lastDbInfo = dbStore.getLastDbInfo();
    const pgRun = Boolean(lastDbInfo.postgresRunning);
    const isRemotePg = Boolean(lastDbInfo.remoteClusterPg && lastDbInfo.remoteClusterPg.active !== false);
    const isPgEngine = lastDbInfo.engine === "postgres";
    const isManualPg = Boolean(lastDbInfo.manualPostgresMode && !isPgEngine);
    const pgVisible = isRemotePg || isPgEngine || isManualPg || pgRun;
    const showStopManualPg = Boolean(!isRemotePg && !isPgEngine && (isManualPg || pgRun));
    const anyBusy = isAnyDbActionBusy();
    const canUsePg = Boolean(lastDbInfo.postgresAvailable || pgRun || getPostgresConfig()?.url);
    const remotePgTip = "Connected to cluster PostgreSQL 17 (managed by control node)";
    const pgPortLabel = lastDbInfo.remoteClusterPg?.port || 5432;

    // Keep SQLite active in segmented control during manual Postgres mode so DB actions stay honest
    setToggleButton(btnDbSqlite, { active: !isPgEngine && !isRemotePg, disabled: anyBusy || isRemotePg, title: isRemotePg ? remotePgTip : "Switch project database to SQLite" });
    setToggleButton(btnDbPostgres, {
      active: isPgEngine || isRemotePg,
      disabled: anyBusy || isRemotePg || !canUsePg,
      title: isRemotePg ? remotePgTip : !canUsePg ? "PostgreSQL 17 image is not included in this build" : "Switch project database to PostgreSQL 17",
    });

    if (dbStatusTextEl) {
      const hasOverride = Boolean(dbStatusOverride?.text);
      dbStatusTextEl.textContent = hasOverride ? dbStatusOverride.text : "";
      dbStatusTextEl.className = hasOverride
        ? `mp-inline-status ${dbStatusOverride.kind === "error" ? "is-error" : "is-busy"}`
        : "mp-inline-status hidden";
      dbStatusTextEl.title = hasOverride ? dbStatusOverride.title || dbStatusOverride.text : "";
    }
    if (mpDbProgressEl && mpDbProgressTextEl) {
      const showStep = Boolean(anyBusy && dbStatusOverride?.step);
      mpDbProgressEl.classList.toggle("hidden", !showStep);
      if (showStep) {
        mpDbProgressTextEl.textContent = dbStatusOverride.step;
        mpDbProgressTextEl.title = dbStatusOverride.step;
      }
    }
    setActionButton(btnStopManualPg, { hidden: anyBusy || !showStopManualPg, disabled: anyBusy });
    setActionButton(btnCopyDbConfig, { hidden: anyBusy || !pgVisible, disabled: anyBusy });
    if (mpDbNameEl) {
      mpDbNameEl.textContent = lastDbInfo.dbName || "demo_dev";
      mpDbNameEl.title = lastDbInfo.pathOrHost || lastDbInfo.dbName || "";
    }
    if (mpDbPortEl) {
      mpDbPortEl.textContent = String(pgPortLabel);
      mpDbPortEl.title = `127.0.0.1:${pgPortLabel}`;
      mpDbPortEl.classList.toggle("hidden", !pgVisible);
    }
    if (mpDbSizeEl) mpDbSizeEl.textContent = lastDbInfo.exists ? formatByteSize(lastDbInfo.sizeBytes) : "Empty";
    mpDbManualNoteEl?.classList.toggle("hidden", !isManualPg);
    setActionButton(btnMpDbDownload, { disabled: anyBusy || isRemotePg || !lastDbInfo.exists, title: isRemotePg ? remotePgTip : "Download active database file" });
    setActionButton(btnMpDbReset, { disabled: anyBusy || isRemotePg, title: isRemotePg ? remotePgTip : "Reset active database" });
    setActionButton(btnMpDbDelete, { disabled: anyBusy || isRemotePg || !lastDbInfo.exists, title: isRemotePg ? remotePgTip : "Delete active database" });
    if (mpPortsRowEl) mpPortsRowEl.textContent = pgVisible ? `App 4000, Debugger 4007, Postgres ${pgPortLabel}` : "App 4000, Debugger 4007";
    if (pgVisible && state.vm && state.workspaceDbInstance && !anyBusy) void actions.prefetchDbConfigSnippet?.();
    else if (!pgVisible) actions.clearCachedDbConfigSnippet?.();
    state.clusterConsoleInstance?.updateDbInfo?.(buildClusterDbInfo());
    state.envPanelInstance?.updateState?.();
  }

  function syncWorkspaceChangedFilesToEditor(changedFiles) {
    const skippedDirtyPaths = [];
    const workbench = state.workbenchInstance;
    if (!Array.isArray(changedFiles) || !workbench?.syncExternalFile) return skippedDirtyPaths;
    const dirtyNow = new Set(
      (actions.getDirtyEditorFiles?.() || [])
        .map((item) => (typeof item === "string" ? item : item?.path))
        .filter(Boolean)
        .map((p) => p.replace(/^\/+/, ""))
    );
    for (const entry of changedFiles) {
      if (entry && typeof entry.path === "string" && typeof entry.content === "string") {
        const cleanPath = entry.path.replace(/^\/+/, "");
        if (dirtyNow.has(cleanPath)) skippedDirtyPaths.push(cleanPath);
        else workbench.syncExternalFile(cleanPath, entry.content);
      }
    }
    return skippedDirtyPaths;
  }

  async function flushDirtyEditorFiles() {
    const workbench = state.workbenchInstance;
    if (!workbench || typeof workbench.savePath !== "function") return { ok: true, failedPaths: [] };
    const dirty = actions.getDirtyEditorFiles?.() || [];
    if (!Array.isArray(dirty) || dirty.length === 0) return { ok: true, failedPaths: [] };
    const failedPaths = [];
    for (const item of dirty) {
      const p = typeof item === "string" ? item : item?.path;
      if (!p) continue;
      try {
        await workbench.savePath(p);
      } catch {
        failedPaths.push(p);
      }
    }
    return { ok: failedPaths.length === 0, failedPaths };
  }

  function reportSwitchMetric(targetEngine, res, skippedDirtyPaths, isPureManualPgStop) {
    const kept = skippedDirtyPaths.join(", ");
    if (targetEngine === "postgres") {
      if (res?.manualRequired) actions.setSaveMetric?.("PostgreSQL 17 running on 127.0.0.1:5432", "ok");
      else if (res?.ok === false) actions.setSaveMetric?.(res?.restart?.error || res?.reason || "Switch to PostgreSQL 17 failed", "err");
      else if (kept) actions.setSaveMetric?.(`Switched to PostgreSQL 17, kept unsaved edits in ${kept}`, "pending");
      else actions.setSaveMetric?.("Switched to PostgreSQL 17", "ok");
      return;
    }
    if (res?.ok === false) actions.setSaveMetric?.(res?.restart?.error || res?.reason || "Switch to SQLite failed", "err");
    else if (kept) actions.setSaveMetric?.(`Switched to SQLite, kept unsaved edits in ${kept}`, "pending");
    else actions.setSaveMetric?.(isPureManualPgStop && !res?.switched ? "PostgreSQL 17 stopped" : "Switched to SQLite", "ok");
  }

  async function runDbOp({
    slot = "dbActionInFlightGen",
    formatErrLog = (msg) => `[db] ${msg}`,
    setErrorOverride = false,
    flushLogs = false,
    waitOpfs = true,
    beforeRun,
    run,
  }) {
    const myGen = state.bootGen;
    if (isDbOpBlocked(myGen)) return;
    state[slot] = myGen;
    if (beforeRun) beforeRun(myGen);
    else renderMachineDbStatus();
    try {
      if (waitOpfs) {
        await modules.waitForOpfsWorkspaceReady(myGen);
        if (myGen !== state.bootGen) return;
      }
      await run(myGen);
    } catch (err) {
      if (flushLogs) actions.flushStreamingVmLog?.();
      if (myGen !== state.bootGen || err?.code === "WORKSPACE_DISPOSED") return;
      const msg = err?.message || String(err);
      actions.setSaveMetric?.(msg, "err");
      actions.logVm?.(formatErrLog(msg));
      if (setErrorOverride) dbStatusOverride = { text: "Error", kind: "error", title: msg };
    } finally {
      if (state[slot] === myGen) {
        state[slot] = 0;
        if (setErrorOverride && dbStatusOverride?.kind !== "error") dbStatusOverride = null;
        renderMachineDbStatus();
      }
    }
  }

  async function handleSwitchDatabaseEngine(targetEngine) {
    const lastDbInfo = dbStore.getLastDbInfo();
    const activeProjEngine = state.workspaceDbInstance?.getActiveProject?.()?.dbEngine || lastDbInfo.engine;
    const isPureManualPgStop = Boolean(
      targetEngine === "sqlite" &&
        activeProjEngine !== "postgres" &&
        (lastDbInfo.manualPostgresMode || lastDbInfo.postgresRunning)
    );
    let setSwitchStep = null;
    await runDbOp({
      slot: "pgActionInFlightGen",
      formatErrLog: (msg) => `[database] ${msg}`,
      setErrorOverride: true,
      flushLogs: true,
      waitOpfs: false,
      beforeRun: (myGen) => {
        setSwitchStep = (stepText) => {
          if (myGen !== state.bootGen || state.pgActionInFlightGen !== myGen) return;
          dbStatusOverride = { text: isPureManualPgStop ? "Stopping" : "Switching", step: stepText, kind: "busy" };
          renderMachineDbStatus();
          actions.setSaveMetric?.(stepText, "pending");
        };
        setSwitchStep(
          targetEngine === "postgres" ? "Preparing PostgreSQL 17" : isPureManualPgStop ? "Stopping PostgreSQL 17" : "Preparing SQLite"
        );
      },
      run: async (myGen) => {
        if (!isPureManualPgStop) {
          if ((actions.getDirtyEditorFiles?.() || []).length > 0) setSwitchStep?.("Saving open files");
          const flushRes = await flushDirtyEditorFiles();
          if (myGen !== state.bootGen) return;
          if (!flushRes.ok) {
            const msg = "Save failed before switch, fix or save open files first";
            actions.logVm?.(`[database] ${msg} (${flushRes.failedPaths.join(", ")})`);
            actions.setSaveMetric?.(msg, "err");
            dbStatusOverride = { text: "Error", kind: "error", title: msg };
            return;
          }
        }
        await modules.waitForOpfsWorkspaceReady(myGen);
        if (myGen !== state.bootGen) return;
        actions.maybeCheckStoragePressureBeforeSync?.();
        const wdb = await modules.getWorkspaceDb(myGen, state.vm);
        if (myGen !== state.bootGen) return;
        const res = await wdb.switchDatabaseEngine(targetEngine, {
          onOutput: (chunk) => actions.appendStreamingVmLog?.(chunk),
          onStep: (stepText) => setSwitchStep?.(stepText),
        });
        actions.flushStreamingVmLog?.();
        if (myGen !== state.bootGen) return;
        if (res?.ok !== false) {
          void actions.onRealUserPersistAction?.();
          runtimeEnv?.writePref?.("phx_pg_pref", targetEngine === "postgres" ? "1" : "0");
          actions.refreshProjectMenuOptions?.();
        }
        const skippedDirtyPaths = syncWorkspaceChangedFilesToEditor(res?.changedFiles);
        dbStatusOverride = null;
        actions.clearCachedDbConfigSnippet?.();
        if (res?.db) renderMachineDbStatus(res.db);
        const updatedDbInfo = dbStore.getLastDbInfo();
        if (res?.ok !== false && (targetEngine === "postgres" || targetEngine === "sqlite")) {
          if (Array.isArray(res?.changedFiles) && res.changedFiles.length > 0) {
            const changedPaths = res.changedFiles.map((f) => f?.path).filter(Boolean);
            if (changedPaths.length > 0) {
              state.clusterManagerInstance?.notifyLocalCodeChange?.(changedPaths);
            }
          }
          state.clusterCtrlPgAutoShareKey = "";
          actions.resetClusterCtrlPgAutoShareKey?.();
          if (targetEngine === "sqlite") {
            state.clusterManagerInstance?.setLocalPgProvider?.({ active: false });
          } else {
            const cSt = state.clusterManagerInstance?.getState?.();
            if (cSt?.connectionState === "connected") {
              actions.syncClusterPgWithCurrentState?.(cSt);
            }
          }
        }
        if (typeof res?.configSnippet === "string" && res.configSnippet && targetEngine === "postgres") {
          actions.setCachedDbConfigSnippet?.(res.configSnippet);
        }
        if (res?.switched || res?.restart) {
          actions.afterPhoenixServerReload?.(res.ok !== false, res.restart?.error, res.restart?.nifHint);
        } else state.dbViewerInstance?.resetSession?.();
        state.dbViewerInstance?.refresh().catch(() => {});
        if (skippedDirtyPaths.length > 0) {
          actions.logVm?.(`[database] Kept unsaved editor edits for ${skippedDirtyPaths.join(", ")}`);
        }
        reportSwitchMetric(targetEngine, res, skippedDirtyPaths, isPureManualPgStop);
      },
    });
  }

  async function handleDownloadDatabase() {
    await runDbOp({
      formatErrLog: (msg) => `[db] Download failed (${msg})`,
      run: async (myGen) => {
        const [wdb, exp] = await Promise.all([modules.getWorkspaceDb(myGen, state.vm), modules.getExportImport()]);
        if (myGen !== state.bootGen) return;
        const { bytes, filename, mime } = await wdb.downloadDatabase();
        if (myGen !== state.bootGen) return;
        exp.triggerDownload(new Blob([bytes], { type: mime }), filename);
        actions.setSaveMetric?.(`Downloaded ${filename} (${formatByteSize(bytes.byteLength)})`, "ok");
        actions.logVm?.(`[db] Downloaded ${filename} (${formatByteSize(bytes.byteLength)})`);
      },
    });
  }

  function handleResetDatabase() {
    actions.openDbResetModal?.();
  }

  async function executeResetDatabase(mode = "migrate") {
    let setResetStep = null;
    await runDbOp({
      formatErrLog: (msg) => `[db] Reset failed (${msg})`,
      setErrorOverride: true,
      flushLogs: true,
      beforeRun: (myGen) => {
        setResetStep = (stepText) => {
          if (myGen !== state.bootGen || state.dbActionInFlightGen !== myGen) return;
          dbStatusOverride = { text: "Resetting", step: stepText, kind: "busy" };
          renderMachineDbStatus();
          actions.setSaveMetric?.(stepText, "pending");
        };
        setResetStep(mode === "empty" ? "Preparing empty database" : "Preparing database reset");
      },
      run: async (myGen) => {
        const wdb = await modules.getWorkspaceDb(myGen, state.vm);
        if (myGen !== state.bootGen) return;
        const res = await wdb.resetDatabase({
          mode,
          onOutput: (chunk) => actions.appendStreamingVmLog?.(chunk),
          onStep: (stepText) => setResetStep?.(stepText),
        });
        actions.flushStreamingVmLog?.();
        if (myGen !== state.bootGen) return;
        dbStatusOverride = null;
        if (res.db) renderMachineDbStatus(res.db);
        actions.afterPhoenixServerReload?.(res.ok, res.restart?.error, res.restart?.nifHint);
        state.dbViewerInstance?.refresh().catch(() => {});
        const okMsg = mode === "empty" ? "Database reset to empty" : "Database reset and migrated";
        actions.setSaveMetric?.(res.ok ? okMsg : "Database reset finished with error", res.ok ? "ok" : "err");
      },
    });
  }

  async function executeDeleteDatabase() {
    await runDbOp({
      formatErrLog: (msg) => `[db] Delete failed (${msg})`,
      setErrorOverride: true,
      beforeRun: () => {
        dbStatusOverride = { text: "Deleting", step: "Deleting database", kind: "busy" };
        renderMachineDbStatus();
      },
      run: async (myGen) => {
        const wdb = await modules.getWorkspaceDb(myGen, state.vm);
        if (myGen !== state.bootGen) return;
        const res = await wdb.deleteDatabase();
        if (myGen !== state.bootGen) return;
        dbStatusOverride = null;
        if (res.db) renderMachineDbStatus(res.db);
        state.dbViewerInstance?.resetSession?.();
        state.dbViewerInstance?.refresh().catch(() => {});
        actions.setSaveMetric?.("Database deleted", "ok");
      },
    });
  }

  function handleDeleteDatabase() {
    if (isDbOpBlocked()) return;
    const dbName = dbStore.getLastDbInfo().dbName || "active database";
    actions.openDbConfirmModal?.({
      title: "Delete database",
      body: `Delete ${dbName} from this project. Other projects and databases stay untouched. You can recreate it later with Reset.`,
      confirmLabel: "Delete database",
      danger: true,
      onConfirm: () => executeDeleteDatabase(),
    });
  }

  btnDbPostgres?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (btnDbPostgres.disabled || !state.vm) return;
    const info = dbStore.getLastDbInfo();
    if ((info.engine === "postgres" || info.manualPostgresMode) && info.postgresRunning) return;
    void handleSwitchDatabaseEngine("postgres");
  });

  btnDbSqlite?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (btnDbSqlite.disabled || !state.vm) return;
    const info = dbStore.getLastDbInfo();
    const activeProjEngine = state.workspaceDbInstance?.getActiveProject?.()?.dbEngine || info.engine;
    if (activeProjEngine !== "postgres" && !info.manualPostgresMode && !info.postgresRunning) return;
    if (activeProjEngine === "postgres") {
      const dbName = info.dbName || "this project";
      const note = ctx.isPersistentOpfsActive()
        ? "Your PostgreSQL data stays saved in browser storage."
        : "This temporary session will not persist after closing the tab.";
      actions.openDbConfirmModal?.({
        title: "Switch to SQLite",
        body: `Switch ${dbName} back to SQLite. ${note}`,
        confirmLabel: "Switch to SQLite",
        danger: false,
        onConfirm: () => handleSwitchDatabaseEngine("sqlite"),
      });
    } else void handleSwitchDatabaseEngine("sqlite");
  });

  btnStopManualPg?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    if (btnStopManualPg.disabled || !state.vm) return;
    const info = dbStore.getLastDbInfo();
    if (!info.manualPostgresMode && !info.postgresRunning) return;
    void handleSwitchDatabaseEngine("sqlite");
  });

  btnMpDbInspect?.addEventListener("click", () => {
    actions.setMachinePopoverOpen?.(false);
    actions.focusDatabasePanel?.();
    void ensureDatabaseViewerMounted(true).catch(() => {});
  });
  btnMpDbDownload?.addEventListener("click", () => void handleDownloadDatabase());
  btnMpDbReset?.addEventListener("click", () => handleResetDatabase());
  btnMpDbDelete?.addEventListener("click", () => handleDeleteDatabase());

  const api = {
    getPostgresConfig,
    scheduleDeferredDatabaseRefresh,
    ensureDatabaseViewerMounted,
    handleDatabasePanelVisibility,
    renderMachineDbStatus,
    buildClusterDbInfo,
    syncWorkspaceChangedFilesToEditor,
    flushDirtyEditorFiles,
    handleSwitchDatabaseEngine,
    handleDownloadDatabase,
    handleResetDatabase,
    executeResetDatabase,
    handleDeleteDatabase,
    executeDeleteDatabase,
    clearDbStatusOverride,
    setDbStatusOverride,
  };

  ctx.register(api);
  return api;
}
