// Cluster shared PostgreSQL 17 loopback attach/detach queue, slot environment
// drain queue, dedicated DB node auto-start, and state synchronization.

const VALID_CLUSTER_SLOTS = ["blue", "green", "canary"];

export function resolveClusterNodeSlotFallback(node, policy) {
  const slotsMap = policy?.payload?.nodeSlots || policy?.nodeSlots || null;
  const nid = typeof node?.nodeId === "string" ? node.nodeId : "";
  if (slotsMap && nid && Object.prototype.hasOwnProperty.call(slotsMap, nid)) {
    const ov = slotsMap[nid];
    if (VALID_CLUSTER_SLOTS.includes(ov)) return ov;
  }
  if (VALID_CLUSTER_SLOTS.includes(node?.variant)) return node.variant;
  return "blue";
}

export function createClusterPgEnvSync(ctx) {
  let clusterPgSyncInFlight = false;
  let clusterPgSyncPending = false;
  let clusterPgDesiredInfo = null;
  let clusterSlotEnvInFlight = false;
  let clusterSlotEnvPending = false;
  let clusterSlotEnvDesired = null;
  let clusterDbAutoStartInFlight = false;
  let clusterDbAutoStartAttemptedKey = "";
  let clusterCtrlPgAutoShareKey = "";

  function reconcilePgMutation(res, changedFlag, okMetric) {
    const skippedDirty =
      ctx.actions.syncWorkspaceChangedFilesToEditor?.(res?.changedFiles) || [];
    ctx.actions.clearCachedDbConfigSnippet?.();
    if (res?.db) ctx.actions.renderMachineDbStatus?.(res.db);
    if (res?.hotRebound) {
      ctx.state.dbViewerInstance?.resetSession();
      ctx.actions.reloadPreviewFramePreservingPath?.();
    } else if (changedFlag || res?.restart) {
      ctx.actions.afterPhoenixServerReload?.(
        res.ok !== false,
        res.restart?.error,
        res.restart?.nifHint
      );
    } else {
      ctx.state.dbViewerInstance?.resetSession();
    }
    if (ctx.state.dbViewerInstance) {
      ctx.state.dbViewerInstance.refresh().catch(() => {});
    }
    if (skippedDirty.length > 0) {
      ctx.actions.logVm?.(
        `[cluster-pg] Kept unsaved editor edits for ${skippedDirty.join(", ")}`
      );
    }
    if (changedFlag && okMetric) {
      ctx.actions.setSaveMetric?.(okMetric, "ok");
    }
  }

  function handleClusterPgChange(pgInfo) {
    clusterPgDesiredInfo = pgInfo
      ? { ...pgInfo, env: pgInfo.env ? { ...pgInfo.env } : undefined }
      : null;
    clusterPgSyncPending = true;
    if (clusterPgSyncInFlight) return;
    void drainClusterPgChangeQueue();
  }

  async function drainClusterPgChangeQueue() {
    if (clusterPgSyncInFlight) return;
    clusterPgSyncInFlight = true;
    try {
      while (clusterPgSyncPending) {
        const myGen = ctx.state.bootGen;
        if (!ctx.state.vm || myGen <= 0) break;
        clusterPgSyncPending = false;
        const desired = clusterPgDesiredInfo;

        try {
          await ctx.modules.waitForOpfsWorkspaceReady(myGen);
          if (myGen !== ctx.state.bootGen || !ctx.state.vm) {
            clusterPgSyncPending = true;
            break;
          }
          const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
          if (myGen !== ctx.state.bootGen || !ctx.state.vm) {
            clusterPgSyncPending = true;
            break;
          }

          if (desired?.active) {
            ctx.actions.cancelDeferredPgGraceTimer?.();
            ctx.state.clusterPgAttachInFlight = true;
            ctx.actions.logVm?.(
              `[cluster-pg] Attaching shared PostgreSQL 17 (${desired.dbName}) via ${desired.providerNodeId} on 127.0.0.1:${desired.port}`
            );
            const lastDb = ctx.stores.dbStore?.getLastDbInfo?.() || null;
            const localPgStartedOpt =
              typeof ctx.state.localPgDaemonStarted === "boolean"
                ? ctx.state.localPgDaemonStarted ||
                  Boolean(lastDb?.postgresRunning && !lastDb?.remoteClusterPg)
                : lastDb?.postgresRunning === true && !lastDb?.remoteClusterPg
                  ? true
                  : undefined;
            let res;
            try {
              res = await ctx.stores.fileBus.runWorkspaceExclusive("cluster_pg_attach", () =>
                wdb.attachRemoteClusterPostgres(desired, {
                  deferredClusterPgActive: Boolean(ctx.state.deferredClusterPgActive),
                  localPgDaemonStarted: localPgStartedOpt,
                  onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk),
                  onStep: (stepText) => {
                    if (myGen === ctx.state.bootGen) {
                      ctx.actions.setSaveMetric?.(stepText, "pending");
                    }
                  },
                })
              );
            } finally {
              ctx.state.clusterPgAttachInFlight = false;
            }
            ctx.actions.flushStreamingVmLog?.();
            if (myGen !== ctx.state.bootGen) continue;
            ctx.state.remoteClusterPg = wdb.getRemoteClusterPg?.() || {
              host: desired.host,
              port: desired.port,
              dbName: desired.dbName,
              providerNodeId: String(desired.providerNodeId || ""),
              providerRole: String(desired.providerRole || "control"),
            };
            ctx.state.localPgDaemonStarted = false;
            if (Array.isArray(res?.changedFiles) && res.changedFiles.length > 0) {
              await ctx.state.clusterManagerInstance?.refreshCodeSyncManifest?.();
            }
            reconcilePgMutation(
              res,
              Boolean(res?.switched),
              `Connected to cluster PostgreSQL 17 (${desired.dbName})`
            );
            ctx.actions.completeDeferredClusterPgAttach?.(ctx.state.remoteClusterPg);
          } else if (wdb.getRemoteClusterPg?.()) {
            const disconnectedFromCluster =
              ctx.state.clusterManagerInstance?.getState?.()?.connectionState !== "connected";
            ctx.actions.logVm?.(
              "[cluster-pg] Shared PostgreSQL 17 disconnected; reverting to local database"
            );
            const res = await ctx.stores.fileBus.runWorkspaceExclusive("cluster_pg_detach", () =>
              wdb.detachRemoteClusterPostgres({
                revertToLocal: true,
                clearCustomEnv: disconnectedFromCluster,
                clearSlot: disconnectedFromCluster,
                onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk),
                onStep: (stepText) => {
                  if (myGen === ctx.state.bootGen) {
                    ctx.actions.setSaveMetric?.(stepText, "pending");
                  }
                },
              })
            );
            ctx.actions.flushStreamingVmLog?.();
            if (myGen !== ctx.state.bootGen) continue;
            ctx.state.remoteClusterPg = null;
            if (res?.db?.postgresRunning) ctx.state.localPgDaemonStarted = true;
            if (Array.isArray(res?.changedFiles) && res.changedFiles.length > 0) {
              await ctx.state.clusterManagerInstance?.refreshCodeSyncManifest?.();
            }
            reconcilePgMutation(res, Boolean(res?.detached), "Reverted to local database");
          }
          ctx.state.envPanelInstance?.updateState();
        } catch (err) {
          ctx.state.clusterPgAttachInFlight = false;
          ctx.actions.flushStreamingVmLog?.();
          if (err?.code === "WORKSPACE_DISPOSED" || myGen !== ctx.state.bootGen) continue;
          const msg = err?.message || String(err);
          ctx.actions.logVm?.(`[cluster-pg] Shared PostgreSQL sync failed (${msg})`);
          ctx.actions.setSaveMetric?.(`Cluster PostgreSQL sync failed (${msg})`, "err");
          if (ctx.state.deferredClusterPgActive && myGen === ctx.state.bootGen) {
            void ctx.actions.triggerLocalPgFallback?.("attach-failed");
          }
        }
      }
    } finally {
      clusterPgSyncInFlight = false;
      if (clusterPgSyncPending && ctx.state.vm && ctx.state.bootGen > 0) {
        void drainClusterPgChangeQueue();
      } else if (
        !clusterPgSyncPending &&
        clusterSlotEnvPending &&
        ctx.state.vm &&
        ctx.state.bootGen > 0 &&
        !ctx.state.deferredClusterPgActive
      ) {
        void drainClusterSlotEnvQueue();
      }
    }
  }

  function handleClusterSlotEnvChange(slotEnv) {
    ctx.state.envPanelInstance?.updateState();
    if (!slotEnv || slotEnv.apply !== true) return;
    clusterSlotEnvDesired = {
      ...slotEnv,
      env: slotEnv.env ? { ...slotEnv.env } : {},
    };
    clusterSlotEnvPending = true;
    if (clusterPgSyncInFlight || clusterPgSyncPending) return;
    if (ctx.state.deferredClusterPgActive) return;
    if (clusterSlotEnvInFlight) return;
    void drainClusterSlotEnvQueue();
  }

  async function drainClusterSlotEnvQueue() {
    if (clusterSlotEnvInFlight) return;
    if (ctx.state.deferredClusterPgActive) return;
    if (clusterPgSyncInFlight || clusterPgSyncPending) return;
    clusterSlotEnvInFlight = true;
    try {
      while (clusterSlotEnvPending) {
        if (ctx.state.deferredClusterPgActive) break;
        if (clusterPgSyncInFlight || clusterPgSyncPending) break;
        const myGen = ctx.state.bootGen;
        if (!ctx.state.vm || myGen <= 0) break;
        clusterSlotEnvPending = false;
        const desired = clusterSlotEnvDesired;

        const shouldBreak = await ctx.stores.fileBus.runWorkspaceExclusive(
          "slot_env_drain",
          async () => {
            try {
              await ctx.modules.waitForOpfsWorkspaceReady(myGen);
              if (
                myGen !== ctx.state.bootGen ||
                !ctx.state.vm ||
                ctx.state.deferredClusterPgActive ||
                clusterPgSyncInFlight ||
                clusterPgSyncPending
              ) {
                clusterSlotEnvPending = true;
                return true;
              }
              const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
              if (
                myGen !== ctx.state.bootGen ||
                !ctx.state.vm ||
                ctx.state.deferredClusterPgActive ||
                clusterPgSyncInFlight ||
                clusterPgSyncPending
              ) {
                clusterSlotEnvPending = true;
                return true;
              }

              const res = await wdb.setClusterCustomEnv(desired?.env || {}, {
                slot: typeof desired?.slot === "string" ? desired.slot : undefined,
                restartIfChanged: true,
                onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk),
              });
              ctx.actions.flushStreamingVmLog?.();
              if (myGen !== ctx.state.bootGen) {
                clusterSlotEnvPending = true;
                return true;
              }
              ctx.state.envPanelInstance?.updateState();
              if (res?.changed && res?.restart) {
                ctx.actions.afterPhoenixServerReload?.(
                  res.restart.ok !== false,
                  res.restart.error,
                  res.restart.nifHint
                );
              }
              return false;
            } catch (err) {
              ctx.actions.flushStreamingVmLog?.();
              if (err?.code === "WORKSPACE_DISPOSED" || myGen !== ctx.state.bootGen) {
                if (clusterSlotEnvDesired) clusterSlotEnvPending = true;
                return true;
              }
              const msg = err?.message || String(err);
              ctx.actions.logVm?.(`[cluster-env] Failed applying slot environment (${msg})`);
              return false;
            }
          }
        );
        if (shouldBreak) break;
      }
    } finally {
      clusterSlotEnvInFlight = false;
      if (
        clusterSlotEnvPending &&
        !ctx.state.deferredClusterPgActive &&
        ctx.state.vm &&
        ctx.state.bootGen > 0 &&
        !clusterPgSyncInFlight &&
        !clusterPgSyncPending
      ) {
        void drainClusterSlotEnvQueue();
      }
    }
  }

  async function maybeAutoStartDedicatedDbNode(st) {
    const myGen = ctx.state.bootGen;
    if (!ctx.state.vm || myGen <= 0) return;
    const dbKey = `${myGen}:${st?.activeCluster?.clusterId || ""}:${st?.activeCluster?.nodeId || ""}`;
    if (clusterDbAutoStartInFlight || clusterDbAutoStartAttemptedKey === dbKey) return;
    clusterDbAutoStartInFlight = true;
    clusterDbAutoStartAttemptedKey = dbKey;
    try {
      await ctx.modules.waitForOpfsWorkspaceReady(myGen);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;
      const wdb = await ctx.modules.getWorkspaceDb(myGen, ctx.state.vm);
      if (myGen !== ctx.state.bootGen || !ctx.state.vm) return;
      ctx.actions.logVm?.(
        "[cluster-pg] Auto-starting local PostgreSQL 17 for dedicated DB node (demo_dev)"
      );
      const pgRes = await wdb.startPostgres({ dbName: "demo_dev", ensureDb: true });
      if (myGen !== ctx.state.bootGen) return;
      if (pgRes?.db) ctx.actions.renderMachineDbStatus?.(pgRes.db);
      const curState = ctx.state.clusterManagerInstance?.getState?.();
      if (curState?.connectionState === "connected" && curState?.activeCluster?.role === "db") {
        ctx.state.clusterManagerInstance.setLocalPgProvider({
          active: true,
          dbName: "demo_dev",
        });
      }
    } catch (err) {
      if (err?.code !== "WORKSPACE_DISPOSED" && myGen === ctx.state.bootGen) {
        ctx.actions.logVm?.(
          `[cluster-pg] Dedicated DB node PostgreSQL 17 start failed (${err?.message || err})`
        );
      }
    } finally {
      clusterDbAutoStartInFlight = false;
    }
  }

  function syncClusterPgWithCurrentState(st = ctx.state.clusterManagerInstance?.getState?.()) {
    if (ctx.state.opfsWorkspaceInitDone && ctx.state.vm && ctx.state.bootGen > 0) {
      ctx.state.clusterManagerInstance?.notifyCodeSyncVmReady?.();
      if (clusterPgSyncPending && !clusterPgSyncInFlight) {
        void drainClusterPgChangeQueue();
      } else if (
        clusterSlotEnvPending &&
        !ctx.state.deferredClusterPgActive &&
        !clusterPgSyncInFlight &&
        !clusterSlotEnvInFlight
      ) {
        void drainClusterSlotEnvQueue();
      }
    }
    if (!st) return;
    const clusterEnvSyncBusy =
      clusterPgSyncInFlight ||
      clusterPgSyncPending ||
      clusterSlotEnvInFlight ||
      clusterSlotEnvPending;
    const wdb = ctx.state.workspaceDbInstance;
    if (st.connectionState !== "connected") {
      clusterDbAutoStartAttemptedKey = "";
      clusterCtrlPgAutoShareKey = "";
      if (!clusterEnvSyncBusy && wdb && !wdb.isDisposed?.() && wdb.getClusterSlot?.()) {
        void wdb.setClusterSlot("", { restartIfChanged: false }).catch(() => {});
      }
      return;
    }

    const resolveSlot = ctx.actions.resolveClusterNodeSlot || resolveClusterNodeSlotFallback;
    const activeSlot =
      st.activeCluster?.role !== "db"
        ? st.mesh?.localSlot ||
          resolveSlot(
            { nodeId: st.activeCluster?.nodeId, variant: st.activeCluster?.variant },
            st.routingPolicy
          )
        : "";
    if (
      !clusterEnvSyncBusy &&
      wdb &&
      !wdb.isDisposed?.() &&
      ctx.state.opfsWorkspaceInitDone &&
      activeSlot !== (wdb.getClusterSlot?.() || "")
    ) {
      void wdb.setClusterSlot(activeSlot, { restartIfChanged: false }).catch(() => {});
    }

    const lastDbInfo = ctx.stores.dbStore.getLastDbInfo();
    const storageState = ctx.stores.storageStore.getState();
    const hasRemotePgProvider =
      Boolean(st.mesh?.pg?.remote) ||
      (Array.isArray(st.mesh?.pg?.providers) && st.mesh.pg.providers.some((p) => !p.isSelf));
    const isEphemeralSecondaryPgTab = Boolean(
      ctx.state.joinPrefersPgPreboot ||
        (!storageState.opfsMountedInVm && storageState.opfsHeldByOtherTab)
    );
    const liveNodeCount = Array.isArray(st.nodes) ? st.nodes.length : 0;
    if (
      liveNodeCount >= 2 &&
      st.activeCluster?.role === "control" &&
      lastDbInfo.engine === "postgres" &&
      lastDbInfo.postgresRunning &&
      !lastDbInfo.remoteClusterPg &&
      !st.mesh?.pg?.providing &&
      !hasRemotePgProvider &&
      !isEphemeralSecondaryPgTab
    ) {
      const dbName = lastDbInfo.dbName || "demo_dev";
      const key = `${ctx.state.bootGen}:${st.activeCluster.clusterId || ""}:${st.activeCluster.nodeId || ""}:${dbName}`;
      if (clusterCtrlPgAutoShareKey !== key) {
        clusterCtrlPgAutoShareKey = key;
        try {
          ctx.state.clusterManagerInstance?.setLocalPgProvider?.({ active: true, dbName });
        } catch (err) {
          ctx.actions.logVm?.(
            `[cluster-pg] Failed advertising local PostgreSQL 17 (${err?.message || err})`
          );
        }
      }
    } else if (st.activeCluster?.role === "db" && !st.mesh?.pg?.providing && ctx.state.vm) {
      void maybeAutoStartDedicatedDbNode(st);
    }
  }

  function resetClusterPgAutoKeys() {
    clusterDbAutoStartAttemptedKey = "";
    clusterCtrlPgAutoShareKey = "";
  }

  function resetClusterCtrlPgAutoShareKey() {
    clusterCtrlPgAutoShareKey = "";
  }

  return {
    handleClusterPgChange,
    drainClusterPgChangeQueue,
    handleClusterSlotEnvChange,
    drainClusterSlotEnvQueue,
    maybeAutoStartDedicatedDbNode,
    syncClusterPgWithCurrentState,
    resetClusterPgAutoKeys,
    resetClusterCtrlPgAutoShareKey,
  };
}
