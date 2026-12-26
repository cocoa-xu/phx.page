// VM teardown, LLM proxy detachment, local mount unmount, transient modal cleanup,
// and beforeunload / visibilitychange / pagehide / pageshow persistence guards.

export function createVmTeardownController(ctx) {
  const { storageStore, trustStore, dbStore, fileBus, modalManager } = ctx.stores;

  let unmountInFlight = false;
  let unmountInFlightPromise = null;
  let pagehideTeardownPromise = null;

  function detachLlmProxy() {
    if (ctx.state.llmProxy) {
      try {
        ctx.state.llmProxy.close();
      } catch {}
      ctx.state.llmProxy = null;
    }
  }

  function trackVmStopPromise(promise) {
    if (!promise) return ctx.state.vmStopPromise;
    const safeNext = Promise.resolve(promise).catch(() => {});
    const prev = ctx.state.vmStopPromise;
    let stopTracked = null;
    stopTracked = (prev ? Promise.all([prev, safeNext]).then(() => {}) : safeNext).finally(() => {
      if (ctx.state.vmStopPromise === stopTracked) ctx.state.vmStopPromise = null;
    });
    ctx.state.vmStopPromise = stopTracked;
    return stopTracked;
  }

  async function teardownActiveVm({ skipOpfsFlush = false } = {}) {
    ctx.actions.resetPreviewBusyOverlay?.();
    ctx.actions.closeDbResetModal?.({ restoreFocus: false });
    ctx.actions.closeDbConfirmModal?.({ restoreFocus: false });
    ctx.actions.clearCachedDbConfigSnippet?.();
    if (skipOpfsFlush) {
      try {
        ctx.state.workspaceDbInstance?.dispose?.();
      } catch {}
    }
    if (ctx.state.activeTeardownPromise) {
      await ctx.state.activeTeardownPromise;
    }
    if (
      !(
        ctx.state.vm ||
        ctx.state.workspaceDbInstance ||
        ctx.state.llmProxy ||
        ctx.state.pkgProxy ||
        ctx.state.expertLspInstance ||
        ctx.state.cdpManagerInstance
      )
    ) {
      return;
    }

    const teardownOp = (async () => {
      const prevState = ctx.state.activeVmState;
      const prevVm = prevState?.vm || ctx.state.vm;
      const prevWdb = ctx.state.workspaceDbInstance;
      const prevWdbVm = ctx.state.workspaceDbVm;
      const prevInitDone = Boolean(prevState ? prevState.initDone : ctx.state.opfsWorkspaceInitDone);

      ctx.state.teardownVm = prevVm || null;
      ctx.state.vm = null;
      ctx.state.activeVmState = null;
      ctx.state.opfsWorkspaceInitDone = false;
      ctx.state.opfsWorkspaceInitSettled = false;
      ctx.state.previewInitialLoadGen = 0;
      ctx.state.currentOpfsWorkspaceTask = Promise.resolve();
      ctx.state.currentOpfsInitOnlyPromise = Promise.resolve();
      ctx.state.dbViewerInstance?.setVisible(false);
      ctx.state.dbViewerDeferredRefreshGen = 0;
      ctx.state.clusterManagerInstance?.setLocalPgProvider?.({ active: false });
      ctx.state.clusterManagerInstance?.setVm(null);
      ctx.actions.resetClusterPgAutoKeys?.();

      if (skipOpfsFlush) {
        try {
          prevWdb?.dispose?.();
        } catch {}
        ctx.modules.disposeWorkspaceDbInstance();
      }

      try {
        if (ctx.state.expertLspInstance) {
          let lspTimer = null;
          try {
            await Promise.race([
              ctx.state.expertLspInstance.stop().catch(() => {}),
              new Promise((r) => {
                lspTimer = setTimeout(r, 2000);
              }),
            ]);
          } finally {
            if (lspTimer) clearTimeout(lspTimer);
          }
        }
        if (ctx.state.cdpManagerInstance) {
          let cdpTimer = null;
          try {
            await Promise.race([
              ctx.state.cdpManagerInstance.stop().catch(() => {}),
              new Promise((r) => {
                cdpTimer = setTimeout(r, 2000);
              }),
            ]);
          } finally {
            if (cdpTimer) clearTimeout(cdpTimer);
          }
        }

        if (!skipOpfsFlush && prevWdb && prevVm && prevWdbVm === prevVm) {
          const prevActiveProj = prevWdb.getActiveProject?.() || null;
          if (prevInitDone) {
            try {
              ctx.actions.setStatus?.(
                "Saving workspace...",
                "neutral",
                "Saving workspace...",
                "Saving workspace..."
              );
              let flushTimer = null;
              try {
                await Promise.race([
                  prevWdb.flushSync?.() || Promise.resolve(),
                  new Promise((r) => {
                    flushTimer = setTimeout(r, 20000);
                  }),
                ]);
              } finally {
                if (flushTimer) clearTimeout(flushTimer);
              }
            } catch {}

            if (prevActiveProj?.dbEngine !== "postgres" && !prevActiveProj?.dbDeleted) {
              let sqlitePaused = false;
              try {
                let sqlitePauseTimer = null;
                try {
                  const pauseRes = await Promise.race([
                    prevWdb.pauseDemoRepo?.().catch(() => ({ ok: false })) ||
                      Promise.resolve({ ok: false }),
                    new Promise((r) => {
                      sqlitePauseTimer = setTimeout(() => r({ ok: false, timedOut: true }), 2000);
                    }),
                  ]);
                  sqlitePaused = Boolean(pauseRes?.ok);
                } finally {
                  if (sqlitePauseTimer) clearTimeout(sqlitePauseTimer);
                }
              } catch {}

              if (!sqlitePaused && typeof prevVm.exec === "function") {
                try {
                  let fallbackTimer = null;
                  try {
                    const fallbackCmd =
                      'pkill -TERM -f "[p]hx-server-loop" 2>/dev/null || true; ' +
                      'pkill -TERM -f "[p]hx\\.server" 2>/dev/null || true; ' +
                      "sleep 0.2; " +
                      'if command -v sqlite3 >/dev/null 2>&1; then ' +
                      'for db in /data/databases/sqlite/*_dev.db; do [ -f "$db" ] && sqlite3 "$db" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true; done; ' +
                      "fi";
                    await Promise.race([
                      prevVm.exec("sh", ["-c", fallbackCmd], { user: "root" }).catch(() => null),
                      new Promise((r) => {
                        fallbackTimer = setTimeout(r, 1500);
                      }),
                    ]);
                  } finally {
                    if (fallbackTimer) clearTimeout(fallbackTimer);
                  }
                } catch {}
              }
            }
          }

          if (
            dbStore.getLastDbInfo().postgresRunning ||
            prevActiveProj?.dbEngine === "postgres"
          ) {
            let pgStopped = false;
            try {
              let pgStopTimer = null;
              try {
                const pgRes = await Promise.race([
                  prevWdb.stopPostgres?.().then(
                    () => ({ ok: true }),
                    () => ({ ok: false })
                  ) || Promise.resolve({ ok: false }),
                  new Promise((r) => {
                    pgStopTimer = setTimeout(() => r({ ok: false, timedOut: true }), 3000);
                  }),
                ]);
                pgStopped = Boolean(pgRes?.ok);
              } finally {
                if (pgStopTimer) clearTimeout(pgStopTimer);
              }
            } catch {}

            if (!pgStopped && typeof prevVm.exec === "function") {
              try {
                let pgFallbackTimer = null;
                try {
                  const pgFallbackCmd =
                    'for _pg_m in 19 18 17; do ' +
                    '_pg_d="/data/databases/postgres/$_pg_m/main"; ' +
                    '_pg_r="/opt/postgres-$_pg_m"; ' +
                    '[ -x "$_pg_r/bin/pg-stop" ] && [ -f "$_pg_d/postmaster.pid" ] && "$_pg_r/bin/pg-stop" "$_pg_d" >/dev/null 2>&1 || true; ' +
                    'done; ' +
                    "PGDATA='/data/databases/postgres/17/main'; " +
                    'if [ -x /opt/postgres/bin/pg-stop ]; then /opt/postgres/bin/pg-stop "$PGDATA" >/dev/null 2>&1 || true; ' +
                    'elif [ -x /opt/postgres/bin/pg_ctl ] && [ -d "$PGDATA" ]; then ' +
                    'su -s /bin/sh postgres -c "[ -f /opt/postgres/bin/pg-env.sh ] && . /opt/postgres/bin/pg-env.sh; /opt/postgres/bin/pg_ctl -D /data/databases/postgres/17/main -m fast -t 3 stop" >/dev/null 2>&1 || true; ' +
                    "fi; " +
                    "if pgrep -x postgres >/dev/null 2>&1; then pkill -TERM postgres 2>/dev/null || true; fi";
                  await Promise.race([
                    prevVm.exec("sh", ["-c", pgFallbackCmd], { user: "root" }).catch(() => null),
                    new Promise((r) => {
                      pgFallbackTimer = setTimeout(r, 2500);
                    }),
                  ]);
                } finally {
                  if (pgFallbackTimer) clearTimeout(pgFallbackTimer);
                }
              } catch {}
            }
          }
        }

        ctx.modules.disposeWorkspaceDbInstance();
        ctx.state.teardownVm = null;

        detachLlmProxy();
        if (ctx.state.pkgProxy) {
          try {
            ctx.state.pkgProxy.detach();
          } catch {}
          ctx.state.pkgProxy = null;
        }

        if (prevVm) {
          if (!skipOpfsFlush) {
            try {
              let vmSyncTimer = null;
              try {
                const syncOp =
                  typeof prevVm.sync === "function"
                    ? prevVm.sync({ timeout: 2000 }).catch(() => false)
                    : typeof prevVm.exec === "function"
                      ? prevVm.exec("sh", ["-c", "sync"], { user: "root" }).catch(() => null)
                      : Promise.resolve();
                await Promise.race([
                  syncOp,
                  new Promise((r) => {
                    vmSyncTimer = setTimeout(r, 2200);
                  }),
                ]);
              } finally {
                if (vmSyncTimer) clearTimeout(vmSyncTimer);
              }
            } catch {}
          }

          const stopTracked = trackVmStopPromise(Promise.resolve().then(() => prevVm.stop()));
          let stopTimer = null;
          try {
            await Promise.race([
              stopTracked,
              new Promise((r) => {
                stopTimer = setTimeout(r, 2500);
              }),
            ]);
          } finally {
            if (stopTimer) clearTimeout(stopTimer);
          }
        }
      } finally {
        ctx.state.teardownVm = null;
        if (ctx.state.activeTeardownPromise === teardownOp) {
          ctx.state.activeTeardownPromise = null;
        }
      }
    })();

    ctx.state.activeTeardownPromise = teardownOp;
    await ctx.state.activeTeardownPromise;
  }

  async function unmountLocalFolder({ refreshTree = true, throwOnError = false } = {}) {
    if (unmountInFlightPromise) {
      await unmountInFlightPromise.catch(() => {});
      if (!ctx.state.activeMount && !ctx.state.activeMountInfo) return;
    }
    if (!ctx.state.activeMount && !ctx.state.activeMountInfo) return;
    unmountInFlight = true;
    const btnUnmount = ctx.$("btn-unmount-local");
    if (btnUnmount) btnUnmount.disabled = true;
    const mountToClose = ctx.state.activeMount;
    const mountName = ctx.state.activeMountInfo?.name || "";
    const op = (async () => {
      let unmountErr = null;
      try {
        if (mountToClose) {
          await mountToClose.unmount();
          ctx.actions.logVm?.(`Unmounted /mnt/local (${mountName})`);
        }
      } catch (err) {
        unmountErr = err;
        ctx.actions.logVm?.(`Unmount warning (${err.message})`);
      } finally {
        if (!unmountErr || !throwOnError) {
          ctx.state.activeMount = null;
          ctx.state.activeMountInfo = null;
        }
        unmountInFlight = false;
        unmountInFlightPromise = null;
        if (btnUnmount) btnUnmount.disabled = false;
        ctx.actions.updateStoragePill?.();
      }
      if (unmountErr && throwOnError) {
        throw new Error(`Could not unmount /mnt/local before import (${unmountErr.message})`);
      }
      if (refreshTree) {
        await ctx.actions.refreshFileTree?.().catch(() => {});
      }
    })();
    unmountInFlightPromise = op;
    return op;
  }

  ctx.$("btn-unmount-local")?.addEventListener("click", () => {
    void unmountLocalFolder({ refreshTree: true, throwOnError: false });
  });

  // Persistence protection on tab unload, hide, and bfcache transitions
  ctx.win?.addEventListener("beforeunload", (ev) => {
    const hasPendingOpfsSync =
      ctx.isPersistentOpfsActive() && Boolean(ctx.state.workspaceDbInstance?.hasPendingSync?.());
    const hasDirtyEditor = (ctx.actions.getDirtyEditorFiles?.() || []).length > 0;
    const gen = ctx.state.bootGen;
    const hasInFlightDbOrTemplate =
      gen > 0 &&
      (ctx.state.pgActionInFlightGen === gen ||
        ctx.state.dbActionInFlightGen === gen ||
        ctx.state.templateSwitchInFlightGen === gen ||
        ctx.state.repoImportInFlightGen === gen);
    if (hasPendingOpfsSync || hasDirtyEditor || hasInFlightDbOrTemplate) {
      ev.preventDefault();
      ev.returnValue = "";
    }
  });

  ctx.doc?.addEventListener("visibilitychange", () => {
    ctx.actions.clearMobileKbdFocusState?.();
    if (ctx.actions.isMobileModeActive?.()) {
      ctx.actions.handleMobileViewportResize?.();
    }
    if (
      ctx.doc.visibilityState === "hidden" &&
      ctx.state.vm &&
      ctx.state.opfsWorkspaceInitDone &&
      ctx.isPersistentOpfsActive()
    ) {
      ctx.state.workspaceDbInstance?.flushSync?.().catch(() => {});
    }
  });

  ctx.win?.addEventListener("pagehide", (ev) => {
    ctx.state.p2pCancelGen += 1;
    void ctx.state.clusterManagerInstance?.stopSharing?.({ sync: true })?.catch?.(() => {});
    if (ev.persisted) {
      ctx.actions.renderP2pShareUi?.(ctx.actions.getCurrentShareStateSnapshot?.());
    }
    if (ev.persisted && (storageStore.getState().opfsLockOwned || ctx.isPersistentOpfsActive())) {
      storageStore.patch({
        opfsReleasedOnPagehide: true,
        vmDataDiskPersistent: false,
        opfsMountedInVm: false,
      });
      fileBus.clearCaches();
      ctx.state.bootGen += 1;
      if (ctx.state.bootAbortController) {
        try {
          ctx.state.bootAbortController.abort();
        } catch {}
        ctx.state.bootAbortController = null;
      }
      const phOp = teardownActiveVm({ skipOpfsFlush: false })
        .catch(() => {})
        .then(() => ctx.actions.waitForVmStopBounded?.(15000) ?? true)
        .then((stopSettled) => {
          if (stopSettled) {
            ctx.actions.releaseOpfsLock?.();
          }
        })
        .finally(() => {
          if (pagehideTeardownPromise === phOp) {
            pagehideTeardownPromise = null;
          }
        });
      pagehideTeardownPromise = phOp;
    }
  });

  ctx.win?.addEventListener("pageshow", (ev) => {
    if (!ev.persisted) return;
    if (ctx.state.clusterManagerInstance) {
      const curClusterSt = ctx.state.clusterManagerInstance.getState();
      ctx.actions.renderP2pShareUi?.(curClusterSt);
      ctx.state.clusterConsoleInstance?.updateState(curClusterSt);
    } else {
      ctx.actions.renderP2pShareUi?.(ctx.actions.getCurrentShareStateSnapshot?.());
    }
    // Only recover tabs that released OPFS on pagehide; never tear down temporary or sandboxed tabs
    if (!storageStore.getState().opfsReleasedOnPagehide || trustStore.isSandboxLocked()) return;
    storageStore.patch({ opfsReleasedOnPagehide: false });
    void (async () => {
      if (pagehideTeardownPromise) {
        await pagehideTeardownPromise.catch(() => {});
      }
      await teardownActiveVm().catch(() => {});
      await ctx.actions.waitForVmStopBounded?.(15000);
      if (!ctx.state.manifest) {
        ctx.win?.location?.reload();
        return;
      }
      const lockRes = await ctx.actions.tryAcquireOpfsLock?.();
      const supported = Boolean(lockRes?.supported);
      storageStore.patch({ opfsLockSupported: supported });
      if (lockRes?.acquired || !supported) {
        storageStore.patch({
          opfsHeldByOtherTab: false,
          storageLostToOtherTab: false,
          opfsUnavailableInSession: false,
          tempBannerDismissed: false,
        });
        ctx.actions.hideTempStorageBanner?.();
        ctx.actions.syncStorageBadge?.();
        await ctx.actions.bootPreset?.(ctx.state.currentPresetKey || "4c-1g", {
          skipDirtyConfirm: true,
        });
      } else {
        storageStore.markOpfsLockExternallyStolen();
        ctx.actions.renderMachineDbStatus?.();
        ctx.actions.syncStorageBadge?.();
        ctx.actions.setStatus?.("Storage moved to another tab", "neutral", "Paused");
        if (ctx.actions.getPreviewBootPhase?.() === "loading") {
          ctx.actions.showPreviewBootError?.(
            "Another tab took ownership of persistent storage. Use the banner above or reload this tab.",
            { title: "Workspace paused" }
          );
        }
        ctx.actions.showTempStorageBanner?.("handoff-lost");
      }
    })();
  });

  const api = {
    detachLlmProxy,
    trackVmStopPromise,
    teardownActiveVm,
    unmountLocalFolder,
  };

  ctx.register(api);
  return api;
}
