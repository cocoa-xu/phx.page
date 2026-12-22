// Database confirmation modals, config snippet prefetch cache, and gesture-safe
// dev.exs clipboard copy backed by ctx.stores.modalManager and dbStore.

import { copyTextWithFallback } from "../../shared/clipboard_download.js";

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

  let dbCopyConfigTimer = null;
  let cachedDbConfigSnippet = "";
  let cachedDbConfigSnippetKey = "";
  let dbConfigSnippetPrefetchPromise = null;
  let pendingDbConfirmCallback = null;
  let pendingDbConfirmContext = null;
  let pendingDbResetContext = null;

  function getDbConfigCacheKey() {
    const info = dbStore.getLastDbInfo();
    return `${ctx.state.bootGen}:${info.dbName || ""}:${info.engine || ""}:${info.manualPostgresMode ? 1 : 0}`;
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
    };
  }

  function isDbModalContextStillValid(modalCtx) {
    if (!modalCtx) return false;
    const info = dbStore.getLastDbInfo();
    return (
      modalCtx.expectedGen === ctx.state.bootGen &&
      modalCtx.expectedDbName === info.dbName &&
      modalCtx.expectedEngine === info.engine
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
  };

  ctx.register(api);
  return api;
}
