// Cluster Console lazy loader, vault lock bridge, modal lifecycle,
// startup enrollment URL handling, and topbar console button wiring.

import { createClusterCodeSyncAdapter } from "./cluster_code_sync_adapter.js";
import { createClusterAgentPresenceBridge } from "./cluster_agent_presence.js";
import { createClusterPgEnvSync } from "./cluster_pg_env_sync.js";
import { ensureClusterPgPhaseController } from "../workspace/cluster_pg_phase.js";
import { SUPPORTED_PG_MAJORS } from "../../cluster/core/db_charter.js";
import { getEffectiveNodeVariant } from "../../cluster/core/route_selector.js";

function parseStartupJoinDbHint(searchParams) {
  const rawDb = (searchParams.get("db") || "").trim().toLowerCase();
  const rawMajor = (searchParams.get("pgMajor") || "").trim();
  const parsedMajor = /^\d+$/.test(rawMajor) ? Number(rawMajor) : null;
  const validMajor = Number.isInteger(parsedMajor) && SUPPORTED_PG_MAJORS.includes(parsedMajor) ? parsedMajor : null;
  if (rawDb === "pg") return { wantsPg: true, pgMajor: validMajor };
  const m = /^pg(\d+)$/.exec(rawDb);
  if (m) {
    const n = Number(m[1]);
    if (SUPPORTED_PG_MAJORS.includes(n)) return { wantsPg: true, pgMajor: n };
  }
  return { wantsPg: false, pgMajor: null };
}

export function createClusterConsoleBridge(ctx, { loadClusterSuite = null } = {}) {
  let clusterSuitePromise = null;
  let lastMcpPresenceClusterKey = "";
  const pgPhase = ensureClusterPgPhaseController(ctx);
  const pgEnvSync = createClusterPgEnvSync(ctx);
  const remoteAgentPresence = createClusterAgentPresenceBridge(ctx);
  ctx.state.clusterAgentPresence = remoteAgentPresence;
  const {
    handleClusterPgChange,
    drainClusterPgChangeQueue,
    handleClusterSlotEnvChange,
    drainClusterSlotEnvQueue,
    maybeAutoStartDedicatedDbNode,
    syncClusterPgWithCurrentState,
    resetClusterPgAutoKeys,
    resetClusterCtrlPgAutoShareKey,
  } = pgEnvSync;

  function isClusterConsoleOpen() {
    const modal = ctx.$("cluster-console-modal");
    return Boolean(modal && !modal.classList.contains("hidden"));
  }

  function isClusterJoinDialogOpen() {
    const modal = ctx.$("cluster-join-modal");
    return Boolean(modal && !modal.classList.contains("hidden"));
  }

  function closeClusterConsoleModal() {
    ctx.state.clusterConsoleInstance?.close();
    ctx.$("cluster-console-modal")?.classList.add("hidden");
    ctx.stores.modalManager?.noteClosed?.("clusterConsole", { restoreFocus: true });
  }

  function hasUnlockedClusterVault() {
    const mgr = ctx.state.clusterManagerInstance;
    if (!mgr) return false;
    try {
      const st = mgr.getState();
      const vs = st?.vaultStatus;
      return Boolean(
        (st?.clusters && st.clusters.length > 0) ||
          (vs && vs.mode === "encrypted_idb" && !vs.locked)
      );
    } catch {
      return false;
    }
  }

  async function lockAndClearClusterVault() {
    const mgr = ctx.state.clusterManagerInstance;
    if (!mgr) return false;
    const hadVault = hasUnlockedClusterVault();
    try {
      closeClusterConsoleModal();
      ctx.state.clusterJoinDialogInstance?.hide();
      await mgr.lockEncryptedVault();
    } catch {}
    return hadVault;
  }

  function getClusterSuite() {
    if (typeof loadClusterSuite === "function") {
      return Promise.resolve().then(() => loadClusterSuite());
    }
    if (!clusterSuitePromise) {
      clusterSuitePromise = Promise.all([
        import("../../../cluster_manager.js"),
        import("../../../cluster_mesh.js"),
        import("../../../cluster_console.js"),
        import("../../../p2p_host.js"),
        import("../../../cluster_crypto.js"),
      ])
        .then(async ([mgrMod, meshMod, consoleMod, hostMod, cryptoMod]) => {
          const env = ctx.stores.runtimeEnv;
          const manager = mgrMod.createClusterManager({
            signalUrl: env.P2P_SIGNAL_URL,
            shareOrigin: env.P2P_SHARE_ORIGIN,
            clusterShareBaseHost: env.CLUSTER_SHARE_BASE_HOST,
            ideOrigin: ctx.win?.location?.origin || "",
            approvalMode: ctx.actions.getP2pApprovalMode?.() || "approval",
            deferBeamBootstrap: true,
            createP2pHost: (opts = {}) =>
              hostMod.createP2pHost({
                ...opts,
                vm: ctx.state.vm,
                getVm: () => ctx.state.vm,
                signalUrl: env.P2P_SIGNAL_URL,
                shareOrigin: env.P2P_SHARE_ORIGIN,
              }),
            createClusterMesh: (opts = {}) =>
              meshMod.createClusterMesh({
                ...opts,
                getVm: () => ctx.state.vm,
              }),
            onStateChange: (st) => {
              ctx.state.clusterConsoleInstance?.updateState(st);
              remoteAgentPresence.syncFromClusterState(st, manager);
              const effTag = st?.activeCluster
                ? getEffectiveNodeVariant({ nodeId: st.activeCluster.nodeId, variant: st.activeCluster.variant || "blue" }, st.routingPolicy)
                : "";
              const presKey = `${st?.connectionState || ""}:${st?.activeCluster?.nodeId || ""}:${effTag}`;
              if (presKey !== lastMcpPresenceClusterKey) {
                lastMcpPresenceClusterKey = presKey;
                if (st?.connectionState === "connected") ctx.state.mcpHostInstance?.syncClusterPresence?.();
              }
              ctx.actions.renderP2pShareUi?.(st);
              ctx.state.envPanelInstance?.updateState();
              syncClusterPgWithCurrentState(st);
              const permCount = Array.isArray(st?.clusters)
                ? st.clusters.filter((c) => c && !c.isEphemeral).length
                : 0;
              const isEncryptedIdb = Boolean(
                st?.vaultStatus?.mode === "encrypted_idb" && !st?.vaultStatus?.locked
              );
              if (
                ctx.state.knownPermanentClusterCount >= 0 &&
                isEncryptedIdb &&
                (permCount > ctx.state.knownPermanentClusterCount ||
                  !ctx.state.knownVaultWasEncryptedIdb)
              ) {
                void ctx.actions.onRealUserPersistAction?.();
              }
              if (ctx.state.knownPermanentClusterCount >= 0) {
                ctx.state.knownPermanentClusterCount = permCount;
                ctx.state.knownVaultWasEncryptedIdb = isEncryptedIdb;
              }
            },
            onClusterPgChange: (pgInfo) => void handleClusterPgChange(pgInfo),
            onSlotEnvChange: (slotEnv) => void handleClusterSlotEnvChange(slotEnv),
            onFreezeBeforeCutover: async () => {
              const wdb = ctx.state.workspaceDbInstance;
              if (wdb && !wdb.isDisposed?.()) {
                await wdb.stopPhoenixProcess?.().catch(() => {});
              }
            },
            onEnrollmentApprovalRequest: () => {
              ctx.actions.hideLiveQrHoverPopover?.();
              ctx.state.clusterConsoleInstance?.open();
            },
            onStatusLog: (line) => ctx.actions.logVm?.(line),
          });
          ctx.state.clusterManagerInstance = manager;
          manager.setVm(ctx.state.vm);
          const adapter =
            typeof ctx.actions.createCodeSyncVmAdapter === "function"
              ? ctx.actions.createCodeSyncVmAdapter()
              : createClusterCodeSyncAdapter(ctx);
          ctx.register("syncWorkbenchCrdtBridge", (wb) => adapter?.syncWorkbenchCrdtBridge?.(wb));
          manager.setCodeSyncVmAdapter(adapter);
          await manager.init();

          const initState = manager.getState();
          ctx.state.knownPermanentClusterCount = Array.isArray(initState?.clusters)
            ? initState.clusters.filter((c) => c && !c.isEphemeral).length
            : 0;
          ctx.state.knownVaultWasEncryptedIdb = Boolean(
            initState?.vaultStatus?.mode === "encrypted_idb" && !initState?.vaultStatus?.locked
          );

          const clusterConsoleModal = ctx.$("cluster-console-modal");
          const clusterConsoleRoot = ctx.$("cluster-console-root");
          if (clusterConsoleModal && clusterConsoleRoot) {
            ctx.state.clusterConsoleInstance = consoleMod.createClusterConsole({
              modalEl: clusterConsoleModal,
              rootEl: clusterConsoleRoot,
              manager,
              topbarBtnEl: ctx.$("btn-cluster-console"),
              topbarDotEl: ctx.$("cluster-btn-dot"),
              topbarLabelEl: ctx.$("cluster-btn-label"),
              getDbInfo: () => ctx.actions.buildClusterDbInfo?.(),
              isSessionTainted: () =>
                Boolean(ctx.stores.trustStore.getState().sessionTaintedByUntrustedImport),
              onVaultPersisted: () => void ctx.actions.onRealUserPersistAction?.(),
              onSwitchToPostgres: async (pgMajor = undefined) => {
                closeClusterConsoleModal();
                await ctx.actions.handleSwitchDatabaseEngine?.(
                  "postgres",
                  Number.isInteger(pgMajor) && SUPPORTED_PG_MAJORS.includes(pgMajor) ? { pgMajor } : undefined
                );
              },
              doc: ctx.doc,
            });
            ctx.state.clusterConsoleInstance.updateState(initState);
          }
          ctx.actions.renderP2pShareUi?.(initState);
          return {
            manager,
            console: ctx.state.clusterConsoleInstance,
            consoleMod,
            cryptoMod,
          };
        })
        .catch((err) => {
          clusterSuitePromise = null;
          throw err;
        });
    }
    return clusterSuitePromise;
  }

  async function openClusterConsoleModal() {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.closeMobileSheetsAndDrawer?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    try {
      const suite = await getClusterSuite();
      ctx.actions.hideLiveQrHoverPopover?.();
      suite.console?.open();
      ctx.stores.modalManager?.noteOpened?.("clusterConsole");
    } catch (err) {
      const msg = err?.message || String(err);
      ctx.actions.logVm?.(`[cluster] Failed to open Cluster Console (${msg})`);
    }
  }

  function cancelPendingClusterPgEnrollment(reason) {
    const { effects } = pgPhase.dispatch({
      type: "enrollment_failed",
      bootGen: ctx.state.bootGen,
      reason,
    });
    if (
      effects.some((e) => e.type === "start_local_pg_fallback") &&
      !pgPhase.hasEffectListeners()
    ) {
      void ctx.actions.triggerLocalPgFallback?.(reason);
    }
  }

  async function handleStartupClusterEnrollment() {
    let hasJoin = false;
    try {
      hasJoin = new URLSearchParams(ctx.win?.location?.search || "").has("join");
    } catch {
      pgPhase.dispatch({
        type: "enrollment_started",
        bootGen: ctx.state.bootGen,
        wantsPg: false,
        isDbRole: false,
      });
      return;
    }
    if (!hasJoin) {
      pgPhase.dispatch({
        type: "enrollment_started",
        bootGen: ctx.state.bootGen,
        wantsPg: false,
        isDbRole: false,
      });
      return;
    }

    const enrollmentHref = ctx.win?.location?.href || "";
    let wantsPg = false;
    let joinPgMajor = null;
    let isDbRole = false;
    try {
      const sp = new URLSearchParams(ctx.win?.location?.search || "");
      const dbHint = parseStartupJoinDbHint(sp);
      wantsPg = dbHint.wantsPg;
      joinPgMajor = dbHint.pgMajor;
      isDbRole = (sp.get("role") || "").trim() === "db";
      if (wantsPg) ctx.state.joinPrefersPgPreboot = true;
      if (joinPgMajor) ctx.state.joinPrefersPgMajor = joinPgMajor;
    } catch {}
    pgPhase.dispatch({
      type: "enrollment_started",
      bootGen: ctx.state.bootGen,
      wantsPg,
      ...(joinPgMajor ? { pgMajor: joinPgMajor } : {}),
      isDbRole,
    });
    // Strip #ek= and join query params immediately so secrets never remain in URL or history
    try {
      const clean = new URL(enrollmentHref);
      clean.searchParams.delete("join");
      clean.searchParams.delete("role");
      clean.searchParams.delete("variant");
      clean.searchParams.delete("label");
      clean.searchParams.delete("db");
      clean.searchParams.delete("pgMajor");
      clean.hash = "";
      ctx.win?.history?.replaceState?.(null, "", clean.pathname + clean.search);
    } catch {}

    const trust = ctx.stores.trustStore.getState();
    if (
      ctx.stores.runtimeEnv.IS_DEDICATED_SANDBOX_ORIGIN ||
      trust.sandboxStorageLocked ||
      trust.sessionTaintedByUntrustedImport
    ) {
      cancelPendingClusterPgEnrollment("sandbox-blocked");
      return;
    }

    try {
      const { manager, consoleMod, cryptoMod } = await getClusterSuite();
      const parsed = cryptoMod.parseEnrollmentLocation(enrollmentHref);
      if (!parsed) {
        cancelPendingClusterPgEnrollment("unparsed-enrollment");
        return;
      }

      const clusterJoinModal = ctx.$("cluster-join-modal");
      if (!ctx.state.clusterJoinDialogInstance && clusterJoinModal) {
        ctx.state.clusterJoinDialogInstance = consoleMod.createClusterJoinDialog({
          modalEl: clusterJoinModal,
          onOpenConsole: () => void openClusterConsoleModal(),
          doc: ctx.doc,
        });
      }

      if (!parsed.ok) {
        cancelPendingClusterPgEnrollment("invalid-enrollment");
        ctx.actions.hideLiveQrHoverPopover?.();
        ctx.state.clusterJoinDialogInstance?.show({});
        ctx.state.clusterJoinDialogInstance?.setError(
          parsed.error || "Invalid enrollment link"
        );
        return;
      }

      if (parsed.role === "db") {
        cancelPendingClusterPgEnrollment("db-role");
      }

      ctx.actions.hideLiveQrHoverPopover?.();
      ctx.state.clusterJoinDialogInstance?.show({
        clusterId: parsed.clusterId,
        role: parsed.role,
        variant: parsed.variant,
        label: parsed.label,
      });

      await manager.joinViaEnrollmentUrl(enrollmentHref, {
        autoConnect: true,
        onStatus: ({ detail }) => {
          if (detail) ctx.state.clusterJoinDialogInstance?.setStatus(detail);
        },
        onSasReady: (sasCode) => {
          ctx.state.clusterJoinDialogInstance?.setSasCode(sasCode);
        },
      });
      ctx.state.clusterJoinDialogInstance?.setSuccess(
        "Approved and connected as a live cluster node"
      );
      if (parsed.role !== "db") {
        pgPhase.dispatch({ type: "enrollment_connected", bootGen: ctx.state.bootGen });
        ctx.actions.onClusterEnrollmentConnected?.();
      }
    } catch (err) {
      cancelPendingClusterPgEnrollment("enrollment-failed");
      const msg = err?.message || String(err);
      ctx.state.clusterJoinDialogInstance?.setError(msg);
      ctx.actions.logVm?.(`[cluster] Enrollment failed (${msg})`);
    }
  }

  ctx.$("btn-cluster-console")?.addEventListener("click", () => {
    void openClusterConsoleModal();
  });

  ctx.stores.modalManager?.registerModal?.("clusterJoin", {
    el: ctx.$("cluster-join-modal"),
    isOpen: isClusterJoinDialogOpen,
    close: () => ctx.state.clusterJoinDialogInstance?.hide(),
    closeOnVmTeardown: false,
  });

  ctx.stores.modalManager?.registerModal?.("clusterConsole", {
    el: ctx.$("cluster-console-modal"),
    isOpen: isClusterConsoleOpen,
    close: closeClusterConsoleModal,
    closeOnVmTeardown: false,
  });

  const api = {
    hasUnlockedClusterVault,
    lockAndClearClusterVault,
    handleClusterPgChange,
    drainClusterPgChangeQueue,
    handleClusterSlotEnvChange,
    drainClusterSlotEnvQueue,
    maybeAutoStartDedicatedDbNode,
    syncClusterPgWithCurrentState,
    resetClusterPgAutoKeys,
    resetClusterCtrlPgAutoShareKey,
    isClusterConsoleOpen,
    isClusterJoinDialogOpen,
    closeClusterConsoleModal,
    getClusterSuite,
    openClusterConsoleModal,
    handleStartupClusterEnrollment,
  };

  ctx.register(api);

  return api;
}
