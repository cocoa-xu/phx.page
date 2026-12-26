// Cluster shared PostgreSQL loopback attach/detach queue, slot environment
// drain queue, dedicated DB node auto-start, and state synchronization.

import { SUPPORTED_PG_MAJORS } from "../../cluster/core/db_charter.js";
import { ensureClusterPgPhaseController } from "../workspace/cluster_pg_phase.js";

const VALID_CLUSTER_SLOTS = ["blue", "green", "canary"];

function resolveOptionalPgMajor(val) {
  return Number.isInteger(val) && SUPPORTED_PG_MAJORS.includes(val) ? val : null;
}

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
  const pgPhase = ensureClusterPgPhaseController(ctx);
  const isSlotEnvHeld = () =>
    Boolean(pgPhase.getState().slotEnvHeld || ctx.state.deferredClusterPgActive);
  let clusterPgSyncInFlight = false;
  let clusterPgSyncPending = false;
  let clusterPgDesiredInfo = null;
  let clusterSlotEnvInFlight = false;
  let clusterSlotEnvPending = false;
  let clusterSlotEnvDesired = null;
  let clusterDbAutoStartInFlight = false;
  let clusterDbAutoStartAttemptedKey = "";
  let clusterCtrlPgAutoShareKey = "";
  let incumbentHostClusterKey = "";
  let sawMultiNodeClusterKey = "";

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
            const stBeforeQueue = pgPhase.getState();
            const wasDeferred = Boolean(
              stBeforeQueue.previewParked || ctx.state.deferredClusterPgActive
            );
            const lastDb = ctx.stores.dbStore?.getLastDbInfo?.() || null;
            const localPgStartedOpt =
              stBeforeQueue.localPgRunning ||
              Boolean(lastDb?.postgresRunning && !lastDb?.remoteClusterPg);
            pgPhase.dispatch({ type: "pg_attach_start", bootGen: myGen });
            const desiredPgMajor = resolveOptionalPgMajor(desired.pgMajor);
            const pgLabel = desiredPgMajor ? `PostgreSQL ${desiredPgMajor}` : "PostgreSQL";
            ctx.actions.logVm?.(
              `[cluster-pg] Attaching shared ${pgLabel} (${desired.dbName}) via ${desired.providerNodeId} on 127.0.0.1:${desired.port}`
            );
            const res = await ctx.stores.fileBus.runWorkspaceExclusive("cluster_pg_attach", () => {
              pgPhase.dispatch({ type: "pg_attach_start", bootGen: myGen });
              return wdb.attachRemoteClusterPostgres(desired, {
                deferredClusterPgActive: wasDeferred,
                localPgDaemonStarted: localPgStartedOpt,
                onOutput: (chunk) => ctx.actions.appendStreamingVmLog?.(chunk),
                onStep: (stepText) => {
                  if (myGen === ctx.state.bootGen) {
                    ctx.actions.setSaveMetric?.(stepText, "pending");
                  }
                },
              });
            });
            ctx.actions.flushStreamingVmLog?.();
            if (myGen !== ctx.state.bootGen) {
              clusterPgSyncPending = true;
              continue;
            }
            ctx.state.remoteClusterPg = wdb.getRemoteClusterPg?.() || {
              host: desired.host,
              port: desired.port,
              dbName: desired.dbName,
              ...(desiredPgMajor ? { pgMajor: desiredPgMajor } : {}),
              providerNodeId: String(desired.providerNodeId || ""),
              providerRole: String(desired.providerRole || "control"),
            };
            if (Array.isArray(res?.changedFiles) && res.changedFiles.length > 0) {
              await ctx.state.clusterManagerInstance?.refreshCodeSyncManifest?.();
            }
            reconcilePgMutation(
              res,
              Boolean(res?.switched),
              `Connected to cluster ${pgLabel} (${desired.dbName})`
            );
            if (typeof ctx.actions.completeDeferredClusterPgAttach === "function") {
              ctx.actions.completeDeferredClusterPgAttach(ctx.state.remoteClusterPg);
            } else {
              pgPhase.dispatch({ type: "pg_attach_ok", bootGen: myGen });
            }
          } else if (wdb.getRemoteClusterPg?.()) {
            const disconnectedFromCluster =
              ctx.state.clusterManagerInstance?.getState?.()?.connectionState !== "connected";
            ctx.actions.logVm?.(
              "[cluster-pg] Shared PostgreSQL disconnected; reverting to local database"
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
            if (myGen !== ctx.state.bootGen) {
              clusterPgSyncPending = true;
              continue;
            }
            ctx.state.remoteClusterPg = null;
            pgPhase.dispatch({
              type: "pg_detached",
              bootGen: myGen,
              localPgRunning: Boolean(res?.db?.postgresRunning),
            });
            if (Array.isArray(res?.changedFiles) && res.changedFiles.length > 0) {
              await ctx.state.clusterManagerInstance?.refreshCodeSyncManifest?.();
            }
            reconcilePgMutation(res, Boolean(res?.detached), "Reverted to local database");
          }
          ctx.state.envPanelInstance?.updateState();
        } catch (err) {
          pgPhase.dispatch({ type: "pg_attach_failed", bootGen: myGen });
          ctx.state.clusterPgAttachInFlight = false;
          ctx.actions.flushStreamingVmLog?.();
          if (err?.code === "WORKSPACE_DISPOSED" || myGen !== ctx.state.bootGen) {
            if (myGen !== ctx.state.bootGen) clusterPgSyncPending = true;
            continue;
          }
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
        !isSlotEnvHeld()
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
    if (isSlotEnvHeld()) return;
    if (clusterSlotEnvInFlight) return;
    void drainClusterSlotEnvQueue();
  }

  async function drainClusterSlotEnvQueue() {
    if (clusterSlotEnvInFlight) return;
    if (isSlotEnvHeld()) return;
    if (clusterPgSyncInFlight || clusterPgSyncPending) return;
    clusterSlotEnvInFlight = true;
    try {
      while (clusterSlotEnvPending) {
        if (isSlotEnvHeld()) break;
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
                isSlotEnvHeld() ||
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
                isSlotEnvHeld() ||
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
        !isSlotEnvHeld() &&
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
      const desiredMajor =
        resolveOptionalPgMajor(ctx.state.joinPrefersPgMajor) ??
        resolveOptionalPgMajor(st?.dbHa?.pgMajor) ??
        resolveOptionalPgMajor(ctx.stores.dbStore?.getLastDbInfo?.()?.pgMajor);
      const pgLabel = desiredMajor ? `PostgreSQL ${desiredMajor}` : "PostgreSQL";
      ctx.actions.logVm?.(
        `[cluster-pg] Auto-starting local ${pgLabel} for dedicated DB node (demo_dev)`
      );
      const pgRes = await wdb.startPostgres({
        dbName: "demo_dev",
        ensureDb: true,
        ...(desiredMajor ? { pgMajor: desiredMajor } : {}),
      });
      if (myGen !== ctx.state.bootGen) return;
      pgPhase.dispatch({ type: "opfs_local_pg_started", bootGen: myGen });
      if (pgRes?.db) ctx.actions.renderMachineDbStatus?.(pgRes.db);
      const startedMajor = resolveOptionalPgMajor(pgRes?.db?.pgMajor) ?? desiredMajor;
      const curState = ctx.state.clusterManagerInstance?.getState?.();
      if (curState?.connectionState === "connected" && curState?.activeCluster?.role === "db") {
        ctx.state.clusterManagerInstance.setLocalPgProvider({
          active: true,
          dbName: "demo_dev",
          ...(startedMajor ? { pgMajor: startedMajor } : {}),
        });
      }
    } catch (err) {
      if (err?.code !== "WORKSPACE_DISPOSED" && myGen === ctx.state.bootGen) {
        ctx.actions.logVm?.(
          `[cluster-pg] Dedicated DB node PostgreSQL start failed (${err?.message || err})`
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
        !isSlotEnvHeld() &&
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
      incumbentHostClusterKey = "";
      sawMultiNodeClusterKey = "";
      if (!clusterEnvSyncBusy && wdb && !wdb.isDisposed?.() && wdb.getClusterSlot?.()) {
        void wdb.setClusterSlot?.("", { restartIfChanged: false })?.catch?.(() => {});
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
      void wdb.setClusterSlot?.(activeSlot, { restartIfChanged: false })?.catch?.(() => {});
    }

    const lastDbInfo = ctx.stores.dbStore.getLastDbInfo();
    const storageState = ctx.stores.storageStore.getState();
    const hasRemotePgProvider =
      Boolean(st.mesh?.pg?.remote) ||
      (Array.isArray(st.mesh?.pg?.providers) && st.mesh.pg.providers.some((p) => !p.isSelf));
    if (st.mesh && (st.mesh.pg || Array.isArray(st.nodes))) {
      pgPhase.dispatch({
        type: "mesh_roster_seen",
        bootGen: ctx.state.bootGen,
        hasProvider: hasRemotePgProvider,
      });
    }
    const selfNodeId = st.activeCluster?.nodeId || "";
    const liveNodeCount = Array.isArray(st.nodes) ? st.nodes.length : 0;
    const joinedAsMember = Boolean(
      ctx.state.joinPrefersPgPreboot ||
        ctx.state.activeBootJoinPrefersPg ||
        st.joinedAsLocalMember ||
        st.activeCluster?.joinedAsLocalMember
    );
    const currentHostKey =
      selfNodeId && st.activeCluster?.clusterId
        ? `${ctx.state.bootGen}:${st.activeCluster.clusterId}:${selfNodeId}`
        : "";
    if (currentHostKey && liveNodeCount >= 2) {
      sawMultiNodeClusterKey = currentHostKey;
    }
    if (
      currentHostKey &&
      st.activeCluster?.role === "control" &&
      liveNodeCount === 1 &&
      (!joinedAsMember || sawMultiNodeClusterKey === currentHostKey)
    ) {
      incumbentHostClusterKey = currentHostKey;
    }
    const otherNodes = Array.isArray(st.nodes) ? st.nodes.filter((n) => n && n.nodeId !== selfNodeId) : [];
    const soleEligiblePgHost =
      otherNodes.length > 0 && otherNodes.every((n) => n.role && n.role !== "control" && n.role !== "db");
    const promotedIncumbent = Boolean(currentHostKey && incumbentHostClusterKey === currentHostKey);
    const startedAsHost = Boolean(
      st.startedAsClusterHost ||
        st.activeCluster?.startedAsClusterHost ||
        promotedIncumbent
    );
    const isJoiningSecondaryPgTab = Boolean(
      (joinedAsMember && !promotedIncumbent) ||
        (!storageState.opfsMountedInVm && storageState.opfsHeldByOtherTab && !startedAsHost && !soleEligiblePgHost)
    );
    const dbHaMode = st.dbHa?.mode || "local_primary";
    if (dbHaMode !== "local_primary") {
      return;
    }
    if (
      liveNodeCount >= 2 &&
      st.activeCluster?.role === "control" &&
      lastDbInfo.engine === "postgres" &&
      lastDbInfo.postgresRunning &&
      !lastDbInfo.remoteClusterPg &&
      !st.mesh?.pg?.providing &&
      !hasRemotePgProvider &&
      !isJoiningSecondaryPgTab
    ) {
      const dbName = lastDbInfo.dbName || "demo_dev";
      const localPgMajor = resolveOptionalPgMajor(lastDbInfo.pgMajor);
      const key = `${ctx.state.bootGen}:${st.activeCluster.clusterId || ""}:${st.activeCluster.nodeId || ""}:${dbName}:${localPgMajor || ""}`;
      if (clusterCtrlPgAutoShareKey !== key) {
        clusterCtrlPgAutoShareKey = key;
        try {
          ctx.state.clusterManagerInstance?.setLocalPgProvider?.({
            active: true,
            dbName,
            ...(localPgMajor ? { pgMajor: localPgMajor } : {}),
          });
        } catch (err) {
          ctx.actions.logVm?.(
            `[cluster-pg] Failed advertising local ${localPgMajor ? `PostgreSQL ${localPgMajor}` : "PostgreSQL"} (${err?.message || err})`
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
    incumbentHostClusterKey = "";
    sawMultiNodeClusterKey = "";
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
