// Database confirmation modals, config snippet prefetch cache, and gesture-safe
// dev.exs clipboard copy backed by ctx.stores.modalManager and dbStore.

import { copyTextWithFallback } from "../../shared/clipboard_download.js";

export const PG_SUPPORTED_MAJORS = Object.freeze([19, 18, 17]);
export const DEFAULT_PG_MAJOR = 19;

export function formatDbByteSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
}

export function normalizePgMajor(val, fallback = DEFAULT_PG_MAJOR) {
  const n = Number(val);
  return PG_SUPPORTED_MAJORS.includes(n) ? n : fallback;
}

function inferMajorFromImageEntry(entry, defaultMajor = 17) {
  if (!entry || typeof entry !== "object" || !entry.url) return null;
  const explicit = Number(entry.major);
  if (PG_SUPPORTED_MAJORS.includes(explicit)) return explicit;
  const m = /postgres-?(17|18|19)\b/i.exec(String(entry.url || ""));
  return m ? Number(m[1]) : defaultMajor;
}

export function getPostgresConfigFromManifest(manifest, major = null) {
  if (!manifest || typeof manifest !== "object") return null;
  const images = manifest.images && typeof manifest.images === "object" ? manifest.images : {};
  const target = major !== null && major !== undefined ? normalizePgMajor(major, null) : null;
  const tryKeys = target ? [`postgres${target}`, "postgres"] : ["postgres19", "postgres18", "postgres17", "postgres"];
  for (const key of tryKeys) {
    const top = manifest[key] || null;
    const img = images[key] || null;
    if (top || img) {
      return {
        major: inferMajorFromImageEntry(img || top, target || DEFAULT_PG_MAJOR) || DEFAULT_PG_MAJOR,
        url: img?.url || top?.url || null,
        sha256: img?.sha256 || top?.sha256 || undefined,
        bytes: img?.bytes || top?.bytes || null,
        device: top?.device || img?.device || "/dev/wdf",
      };
    }
  }
  return null;
}

export function getAvailablePgMajorsFromSources(lastDbInfo, manifest) {
  if (Array.isArray(lastDbInfo?.availablePgMajors) && lastDbInfo.availablePgMajors.length > 0) {
    const set = new Set(lastDbInfo.availablePgMajors.map(Number).filter((n) => PG_SUPPORTED_MAJORS.includes(n)));
    if (set.size > 0) return PG_SUPPORTED_MAJORS.filter((m) => set.has(m));
  }
  if (manifest && typeof manifest === "object") {
    const found = new Set();
    const images = manifest.images && typeof manifest.images === "object" ? manifest.images : {};
    for (const major of PG_SUPPORTED_MAJORS) {
      if ((images[`postgres${major}`] || manifest[`postgres${major}`])?.url) found.add(major);
    }
    if (manifest.postgresVersions && typeof manifest.postgresVersions === "object") {
      for (const [k, v] of Object.entries(manifest.postgresVersions)) {
        const m = Number(k);
        if (PG_SUPPORTED_MAJORS.includes(m) && v?.url) found.add(m);
      }
    }
    const legacyMajor = inferMajorFromImageEntry(images.postgres || manifest.postgres, 17);
    if (legacyMajor) found.add(legacyMajor);
    if (found.size > 0) return PG_SUPPORTED_MAJORS.filter((m) => found.has(m));
  }
  if (lastDbInfo?.postgresAvailable || lastDbInfo?.postgresRunning) {
    return [normalizePgMajor(lastDbInfo?.pgMajor, DEFAULT_PG_MAJOR)];
  }
  return [];
}

export function resolveActivePgMajorFromInfo(lastDbInfo, dbStore = null) {
  const remotePg = lastDbInfo?.remoteClusterPg;
  const remoteMajor = remotePg && remotePg.active !== false ? remotePg.pgMajor : null;
  return normalizePgMajor(
    remoteMajor || lastDbInfo?.pgMajor || dbStore?.getLastPgMajor?.(),
    DEFAULT_PG_MAJOR
  );
}

function resolveModalPgMajor(info) {
  const remotePg = info?.remoteClusterPg;
  const raw = (remotePg && remotePg.active !== false ? remotePg.pgMajor : null) ?? info?.pgMajor ?? null;
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : null;
}

export function createDbModalsController(ctx) {
  const { dbStore, modalManager } = ctx.stores;

  const machinePopoverEl = ctx.$("machine-popover");
  const btnMachineControl = ctx.$("btn-machine-control");
  const btnCopyDbConfig = ctx.$("btn-copy-db-config");

  const dbResetModal = ctx.$("db-reset-modal");
  const dbResetScopeEl = ctx.$("db-reset-scope");
  const btnDbResetClose = ctx.$("btn-db-reset-close");
  const btnDbResetMigrate = ctx.$("btn-db-reset-migrate");
  const btnDbResetEmpty = ctx.$("btn-db-reset-empty");
  const btnDbResetCancel = ctx.$("btn-db-reset-cancel");

  const dbConfirmModal = ctx.$("db-confirm-modal");
  const dbConfirmTitleEl = ctx.$("db-confirm-title");
  const dbConfirmBodyEl = ctx.$("db-confirm-body");
  const btnDbConfirmClose = ctx.$("btn-db-confirm-close");
  const btnDbConfirmCancel = ctx.$("btn-db-confirm-cancel");
  const btnDbConfirmOk = ctx.$("btn-db-confirm-ok");

  const dbPgMigrateModal = ctx.$("db-pg-migrate-modal");
  const dbPgMigrateTitleEl = ctx.$("db-pg-migrate-title");
  const dbPgMigrateNoteEl = ctx.$("db-pg-migrate-note");
  const btnDbPgMigrateClose = ctx.$("btn-db-pg-migrate-close");
  const btnDbPgMigrateCancel = ctx.$("btn-db-pg-migrate-cancel");
  const btnDbPgMigrateConfirm = ctx.$("btn-db-pg-migrate-confirm");
  const dbPgOptMigrateEl = ctx.$("db-pg-opt-migrate");
  const dbPgOptMigrateTitleEl = ctx.$("db-pg-opt-migrate-title");
  const dbPgOptMigrateBadgeEl = ctx.$("db-pg-opt-migrate-badge");
  const dbPgOptMigrateDescEl = ctx.$("db-pg-opt-migrate-desc");
  const radioPgModeMigrate = ctx.$("radio-pg-mode-migrate");
  const dbPgOptExistingEl = ctx.$("db-pg-opt-existing");
  const dbPgOptExistingTitleEl = ctx.$("db-pg-opt-existing-title");
  const dbPgOptExistingMetaEl = ctx.$("db-pg-opt-existing-meta");
  const dbPgOptExistingDescEl = ctx.$("db-pg-opt-existing-desc");
  const radioPgModeExisting = ctx.$("radio-pg-mode-existing");
  const dbPgOptFreshEl = ctx.$("db-pg-opt-fresh");
  const dbPgOptFreshTitleEl = ctx.$("db-pg-opt-fresh-title");
  const dbPgOptFreshDescEl = ctx.$("db-pg-opt-fresh-desc");
  const radioPgModeFresh = ctx.$("radio-pg-mode-fresh");

  let dbCopyConfigTimer = null;
  let cachedDbConfigSnippet = "";
  let cachedDbConfigSnippetKey = "";
  let dbConfigSnippetPrefetchPromise = null;
  let pendingDbConfirmCallback = null;
  let pendingDbConfirmContext = null;
  let pendingDbResetContext = null;
  let pendingDbPgMigrateCallback = null;
  let pendingDbPgMigrateContext = null;
  let pendingDbPgMigrateTargetMajor = 19;

  function getDbConfigCacheKey() {
    const info = dbStore.getLastDbInfo();
    const pgMajor = resolveModalPgMajor(info) || "";
    return `${ctx.state.bootGen}:${info.dbName || ""}:${info.engine || ""}:${pgMajor}:${info.manualPostgresMode ? 1 : 0}`;
  }

  function clearCachedDbConfigSnippet() {
    cachedDbConfigSnippet = "";
    cachedDbConfigSnippetKey = "";
    dbConfigSnippetPrefetchPromise = null;
  }

  function setCachedDbConfigSnippet(snippet) {
    if (typeof snippet !== "string" || !snippet) return;
    cachedDbConfigSnippet = snippet;
    cachedDbConfigSnippetKey = getDbConfigCacheKey();
  }

  function prefetchDbConfigSnippet(force = false) {
    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || !ctx.state.workspaceDbInstance || myGen <= 0) return null;
    const key = getDbConfigCacheKey();
    if (!force && cachedDbConfigSnippet && cachedDbConfigSnippetKey === key) {
      return Promise.resolve(cachedDbConfigSnippet);
    }
    if (dbConfigSnippetPrefetchPromise && !force) {
      return dbConfigSnippetPrefetchPromise;
    }
    let pending = null;
    pending = (async () => {
      try {
        const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
        if (myGen !== ctx.state.bootGen) return "";
        const res = await wdb.getDatabaseConfigSnippet();
        if (myGen !== ctx.state.bootGen) return "";
        const snippet = typeof res?.snippet === "string" ? res.snippet : "";
        if (snippet) {
          cachedDbConfigSnippet = snippet;
          cachedDbConfigSnippetKey = getDbConfigCacheKey();
        }
        return snippet;
      } catch {
        return "";
      } finally {
        if (pending && dbConfigSnippetPrefetchPromise === pending) {
          dbConfigSnippetPrefetchPromise = null;
        }
      }
    })();
    dbConfigSnippetPrefetchPromise = pending;
    return pending;
  }

  function captureDbModalContext() {
    const info = dbStore.getLastDbInfo();
    return {
      expectedGen: ctx.state.bootGen,
      expectedDbName: info.dbName,
      expectedEngine: info.engine,
      expectedPgMajor: resolveModalPgMajor(info),
    };
  }

  function isDbModalContextStillValid(modalCtx) {
    if (!modalCtx) return false;
    const info = dbStore.getLastDbInfo();
    return (
      modalCtx.expectedGen === ctx.state.bootGen &&
      modalCtx.expectedDbName === info.dbName &&
      modalCtx.expectedEngine === info.engine &&
      modalCtx.expectedPgMajor === resolveModalPgMajor(info)
    );
  }

  function redirectPopoverFocusToTrigger() {
    const active = ctx.doc?.activeElement;
    if (machinePopoverEl && active && machinePopoverEl.contains?.(active) && btnMachineControl) {
      try {
        btnMachineControl.focus?.();
      } catch {}
    }
  }

  function isDbResetModalOpen() {
    return Boolean(dbResetModal && !dbResetModal.classList.contains("hidden"));
  }

  function closeDbResetModal({ restoreFocus = true, keepReturnFocus = false } = {}) {
    const wasOpen = isDbResetModalOpen();
    pendingDbResetContext = null;
    dbResetModal?.classList.add("hidden");
    if (!keepReturnFocus) {
      modalManager?.noteClosed("dbReset", { restoreFocus: wasOpen && restoreFocus });
    }
  }

  function openDbResetModal() {
    if (
      !ctx.state.vm ||
      ctx.state.dbActionInFlightGen === ctx.state.bootGen ||
      ctx.state.pgActionInFlightGen === ctx.state.bootGen
    ) {
      return;
    }
    const wasOpen = isDbResetModalOpen();
    if (wasOpen) {
      closeDbResetModal({ restoreFocus: false, keepReturnFocus: true });
    } else {
      redirectPopoverFocusToTrigger();
      modalManager?.noteOpened("dbReset");
    }
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    pendingDbResetContext = captureDbModalContext();
    const dbName = dbStore.getLastDbInfo().dbName || "active database";
    if (dbResetScopeEl) {
      dbResetScopeEl.textContent = `Only affects ${dbName} in this project. Other projects and databases stay untouched.`;
    }
    dbResetModal?.classList.remove("hidden");
    btnDbResetCancel?.focus?.();
  }

  function isDbConfirmModalOpen() {
    return Boolean(dbConfirmModal && !dbConfirmModal.classList.contains("hidden"));
  }

  function closeDbConfirmModal({ restoreFocus = true, keepReturnFocus = false } = {}) {
    const wasOpen = isDbConfirmModalOpen();
    pendingDbConfirmCallback = null;
    pendingDbConfirmContext = null;
    dbConfirmModal?.classList.add("hidden");
    if (!keepReturnFocus) {
      modalManager?.noteClosed("dbConfirm", { restoreFocus: wasOpen && restoreFocus });
    }
  }

  function openDbConfirmModal({ title, body, confirmLabel = "Confirm", danger = false, onConfirm } = {}) {
    const wasOpen = isDbConfirmModalOpen();
    if (wasOpen) {
      closeDbConfirmModal({ restoreFocus: false, keepReturnFocus: true });
    } else {
      redirectPopoverFocusToTrigger();
      modalManager?.noteOpened("dbConfirm");
    }
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    pendingDbConfirmCallback = typeof onConfirm === "function" ? onConfirm : null;
    pendingDbConfirmContext = captureDbModalContext();
    if (dbConfirmTitleEl) dbConfirmTitleEl.textContent = title || "Confirm action";
    if (dbConfirmBodyEl) dbConfirmBodyEl.textContent = body || "";
    if (btnDbConfirmOk) {
      btnDbConfirmOk.textContent = confirmLabel;
      btnDbConfirmOk.className = danger ? "btn danger" : "btn primary";
    }
    dbConfirmModal?.classList.remove("hidden");
    btnDbConfirmCancel?.focus?.();
  }

  function getSelectedPgMigrateMode() {
    if (radioPgModeExisting?.checked && !radioPgModeExisting.disabled) return "existing";
    if (radioPgModeFresh?.checked) return "fresh";
    return "migrate";
  }

  function syncPgMigrateOptionSelection() {
    const mode = getSelectedPgMigrateMode();
    dbPgOptMigrateEl?.classList.toggle("is-selected", mode === "migrate");
    dbPgOptExistingEl?.classList.toggle("is-selected", mode === "existing");
    dbPgOptFreshEl?.classList.toggle("is-selected", mode === "fresh");
    if (btnDbPgMigrateConfirm) {
      const to = pendingDbPgMigrateTargetMajor;
      btnDbPgMigrateConfirm.textContent =
        mode === "migrate"
          ? `Migrate to PG ${to}`
          : mode === "existing"
            ? `Switch to PG ${to}`
            : `Start fresh on PG ${to}`;
    }
  }

  function setSelectedPgMigrateMode(mode) {
    if (radioPgModeMigrate) radioPgModeMigrate.checked = mode === "migrate";
    if (radioPgModeExisting) radioPgModeExisting.checked = mode === "existing" && !radioPgModeExisting.disabled;
    if (radioPgModeFresh) radioPgModeFresh.checked = mode === "fresh";
    syncPgMigrateOptionSelection();
  }

  function isDbPgMigrateModalOpen() {
    return Boolean(dbPgMigrateModal && !dbPgMigrateModal.classList.contains("hidden"));
  }

  function closeDbPgMigrateModal({ restoreFocus = true, keepReturnFocus = false } = {}) {
    const wasOpen = isDbPgMigrateModalOpen();
    pendingDbPgMigrateCallback = null;
    pendingDbPgMigrateContext = null;
    dbPgMigrateModal?.classList.add("hidden");
    if (!keepReturnFocus) {
      modalManager?.noteClosed("dbPgMigrate", { restoreFocus: wasOpen && restoreFocus });
    }
  }

  function openDbPgMigrateModal({ fromMajor = 17, toMajor = 19, pgClusters = null, onConfirm } = {}) {
    if (
      !ctx.state.vm ||
      ctx.state.dbActionInFlightGen === ctx.state.bootGen ||
      ctx.state.pgActionInFlightGen === ctx.state.bootGen
    ) {
      return;
    }
    const wasOpen = isDbPgMigrateModalOpen();
    if (wasOpen) {
      closeDbPgMigrateModal({ restoreFocus: false, keepReturnFocus: true });
    } else {
      redirectPopoverFocusToTrigger();
      modalManager?.noteOpened("dbPgMigrate");
    }
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();

    const info = dbStore.getLastDbInfo();
    const clusters = pgClusters && typeof pgClusters === "object" ? pgClusters : info.pgClusters || {};
    const fromCluster = clusters[String(fromMajor)] || clusters[fromMajor] || null;
    const toCluster = clusters[String(toMajor)] || clusters[toMajor] || null;
    const sourceHasData = Boolean(
      fromCluster ? fromCluster.exists && (Number(fromCluster.sizeBytes) || 0) > 0 : info.exists
    );
    const targetExists = Boolean(toCluster?.exists);

    pendingDbPgMigrateCallback = typeof onConfirm === "function" ? onConfirm : null;
    pendingDbPgMigrateContext = captureDbModalContext();
    pendingDbPgMigrateTargetMajor = Number(toMajor) || 19;

    if (dbPgMigrateTitleEl) {
      dbPgMigrateTitleEl.textContent = `Switch PostgreSQL ${fromMajor} to ${toMajor}`;
    }
    if (dbPgMigrateNoteEl) {
      dbPgMigrateNoteEl.textContent = `Each major version keeps its own OPFS data directory. /data/databases/postgres/${fromMajor}/main stays untouched as a backup.`;
    }
    if (dbPgOptMigrateTitleEl) {
      dbPgOptMigrateTitleEl.textContent = `Migrate data (PG ${fromMajor} to PG ${toMajor})`;
    }
    if (dbPgOptMigrateBadgeEl) {
      dbPgOptMigrateBadgeEl.classList.toggle("hidden", !sourceHasData);
    }
    if (dbPgOptMigrateDescEl) {
      dbPgOptMigrateDescEl.textContent = `Exports via pg_dump and imports into PG ${toMajor}, keeping PG ${fromMajor} intact.`;
    }
    if (dbPgOptExistingEl) {
      dbPgOptExistingEl.classList.toggle("hidden", !targetExists);
    }
    if (radioPgModeExisting) {
      radioPgModeExisting.disabled = !targetExists;
    }
    if (dbPgOptExistingTitleEl) {
      dbPgOptExistingTitleEl.textContent = `Use existing PG ${toMajor} data`;
    }
    if (dbPgOptExistingMetaEl) {
      const sz = Number(toCluster?.sizeBytes) || 0;
      dbPgOptExistingMetaEl.textContent = sz > 0 ? formatDbByteSize(sz) : "";
      dbPgOptExistingMetaEl.classList.toggle("hidden", !(targetExists && sz > 0));
    }
    if (dbPgOptExistingDescEl) {
      dbPgOptExistingDescEl.textContent = `Switches directly to your existing PG ${toMajor} cluster.`;
    }
    if (dbPgOptFreshTitleEl) {
      dbPgOptFreshTitleEl.textContent = `Start fresh on PG ${toMajor}`;
    }
    if (dbPgOptFreshDescEl) {
      dbPgOptFreshDescEl.textContent = `Starts a clean PG ${toMajor} database while keeping PG ${fromMajor} untouched.`;
    }

    const defaultMode = sourceHasData ? "migrate" : targetExists ? "existing" : "fresh";
    setSelectedPgMigrateMode(defaultMode);

    dbPgMigrateModal?.classList.remove("hidden");
    btnDbPgMigrateCancel?.focus?.();
  }

  modalManager?.registerModal("dbConfirm", {
    el: dbConfirmModal,
    isOpen: () => isDbConfirmModalOpen(),
    close: (opts) => closeDbConfirmModal(opts),
    closeOnVmTeardown: true,
  });

  modalManager?.registerModal("dbReset", {
    el: dbResetModal,
    isOpen: () => isDbResetModalOpen(),
    close: (opts) => closeDbResetModal(opts),
    closeOnVmTeardown: true,
  });

  modalManager?.registerModal("dbPgMigrate", {
    el: dbPgMigrateModal,
    isOpen: () => isDbPgMigrateModalOpen(),
    close: (opts) => closeDbPgMigrateModal(opts),
    closeOnVmTeardown: true,
  });

  for (const radio of [radioPgModeMigrate, radioPgModeExisting, radioPgModeFresh]) {
    radio?.addEventListener("change", () => syncPgMigrateOptionSelection());
  }
  btnDbPgMigrateClose?.addEventListener("click", () => closeDbPgMigrateModal());
  btnDbPgMigrateCancel?.addEventListener("click", () => closeDbPgMigrateModal());
  dbPgMigrateModal?.addEventListener("click", (ev) => {
    if (ev.target === dbPgMigrateModal) closeDbPgMigrateModal();
  });
  btnDbPgMigrateConfirm?.addEventListener("click", () => {
    const mode = getSelectedPgMigrateMode();
    const cb = pendingDbPgMigrateCallback;
    const modalCtx = pendingDbPgMigrateContext;
    closeDbPgMigrateModal();
    if (!isDbModalContextStillValid(modalCtx)) {
      ctx.actions.setSaveMetric?.("Workspace changed, action canceled", "pending");
      return;
    }
    if (cb) void cb(mode);
  });

  btnDbResetClose?.addEventListener("click", () => closeDbResetModal());
  btnDbResetCancel?.addEventListener("click", () => closeDbResetModal());
  dbResetModal?.addEventListener("click", (ev) => {
    if (ev.target === dbResetModal) closeDbResetModal();
  });
  btnDbResetMigrate?.addEventListener("click", () => {
    const modalCtx = pendingDbResetContext;
    closeDbResetModal();
    if (!isDbModalContextStillValid(modalCtx)) {
      ctx.actions.setSaveMetric?.("Workspace changed, action canceled", "pending");
      return;
    }
    void ctx.actions.executeResetDatabase?.("migrate");
  });
  btnDbResetEmpty?.addEventListener("click", () => {
    const modalCtx = pendingDbResetContext;
    closeDbResetModal();
    if (!isDbModalContextStillValid(modalCtx)) {
      ctx.actions.setSaveMetric?.("Workspace changed, action canceled", "pending");
      return;
    }
    void ctx.actions.executeResetDatabase?.("empty");
  });

  btnDbConfirmClose?.addEventListener("click", () => closeDbConfirmModal());
  btnDbConfirmCancel?.addEventListener("click", () => closeDbConfirmModal());
  dbConfirmModal?.addEventListener("click", (ev) => {
    if (ev.target === dbConfirmModal) closeDbConfirmModal();
  });
  btnDbConfirmOk?.addEventListener("click", () => {
    const cb = pendingDbConfirmCallback;
    const modalCtx = pendingDbConfirmContext;
    closeDbConfirmModal();
    if (!isDbModalContextStillValid(modalCtx)) {
      ctx.actions.setSaveMetric?.("Workspace changed, action canceled", "pending");
      return;
    }
    if (cb) void cb();
  });

  btnCopyDbConfig?.addEventListener("click", (ev) => {
    ev.stopPropagation();
    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || btnCopyDbConfig.disabled) return;

    const currentKey = getDbConfigCacheKey();
    const syncSnippet =
      cachedDbConfigSnippet && cachedDbConfigSnippetKey === currentKey ? cachedDbConfigSnippet : "";

    const fetchLatestSnippet = async () => {
      await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      if (myGen !== ctx.state.bootGen) return "";
      const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
      if (myGen !== ctx.state.bootGen) return "";
      const res = await wdb.getDatabaseConfigSnippet();
      if (myGen !== ctx.state.bootGen) return "";
      const snippet = typeof res?.snippet === "string" ? res.snippet : "";
      if (snippet) {
        cachedDbConfigSnippet = snippet;
        cachedDbConfigSnippetKey = getDbConfigCacheKey();
      }
      return snippet;
    };

    const finishCopyUi = (copied, errMsg = "") => {
      if (myGen !== ctx.state.bootGen) return;
      if (!copied) {
        ctx.actions.setSaveMetric?.(errMsg || "Clipboard unavailable", "err");
        if (errMsg) ctx.actions.logVm?.(`[db] Copy dev.exs failed (${errMsg})`);
        return;
      }
      if (dbCopyConfigTimer !== null) {
        clearTimeout(dbCopyConfigTimer);
        dbCopyConfigTimer = null;
      }
      btnCopyDbConfig.textContent = "Copied";
      dbCopyConfigTimer = setTimeout(() => {
        dbCopyConfigTimer = null;
        if (btnCopyDbConfig) btnCopyDbConfig.textContent = "Copy dev.exs";
      }, 1500);
    };

    // Path 1 copies synchronously inside the click gesture from cached snippet (Safari + Chromium safe)
    if (syncSnippet) {
      void copyTextWithFallback(syncSnippet, { nav: ctx.nav, doc: ctx.doc }).then((copied) => {
        finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
      });
      return;
    }

    // Path 2 passes a Promise<Blob> via ClipboardItem synchronously inside the click gesture when cache is cold
    const ClipboardItemCtor =
      ctx.win?.ClipboardItem || (typeof ClipboardItem === "function" ? ClipboardItem : null);
    if (
      typeof ClipboardItemCtor === "function" &&
      ctx.nav?.clipboard &&
      typeof ctx.nav.clipboard.write === "function"
    ) {
      let resolvedSnippet = "";
      const blobPromise = fetchLatestSnippet().then((snippet) => {
        resolvedSnippet = snippet;
        if (!snippet) throw new Error("Clipboard unavailable");
        return new Blob([snippet], { type: "text/plain" });
      });
      blobPromise.catch(() => {});
      let writePromise = null;
      try {
        const item = new ClipboardItemCtor({ "text/plain": blobPromise });
        writePromise = ctx.nav.clipboard.write([item]);
      } catch {
        writePromise = null;
      }
      if (writePromise) {
        void writePromise
          .then(() => {
            finishCopyUi(true);
          })
          .catch(async (err) => {
            if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return;
            const copied = resolvedSnippet
              ? await copyTextWithFallback(resolvedSnippet, { nav: ctx.nav, doc: ctx.doc })
              : false;
            finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
          });
        return;
      }
    }

    // Path 3 fetches snippet then copies via shared clipboard helper
    void (async () => {
      try {
        const snippet = await fetchLatestSnippet();
        if (myGen !== ctx.state.bootGen) return;
        if (!snippet) {
          finishCopyUi(false, "Clipboard unavailable");
          return;
        }
        const copied = await copyTextWithFallback(snippet, { nav: ctx.nav, doc: ctx.doc });
        finishCopyUi(copied, copied ? "" : "Clipboard unavailable");
      } catch (err) {
        if (myGen !== ctx.state.bootGen || err?.code === "WORKSPACE_DISPOSED") return;
        const msg = err?.message || String(err);
        finishCopyUi(false, msg || "Clipboard unavailable");
      }
    })();
  });

  const api = {
    clearCachedDbConfigSnippet,
    setCachedDbConfigSnippet,
    prefetchDbConfigSnippet,
    captureDbModalContext,
    isDbModalContextStillValid,
    isDbResetModalOpen,
    closeDbResetModal,
    openDbResetModal,
    isDbConfirmModalOpen,
    closeDbConfirmModal,
    openDbConfirmModal,
    isDbPgMigrateModalOpen,
    closeDbPgMigrateModal,
    openDbPgMigrateModal,
  };

  ctx.register(api);
  return api;
}
