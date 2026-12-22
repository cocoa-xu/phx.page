// Live Share session lifecycle (unified 1-node/multi-node start, stop, quick-copy
// with synchronous ClipboardItem pre-WS binding) and preview toolbar controls.

import { P2P_ACCESS_MODE_STORAGE_KEY } from "./live_share_state.js";
import { createLiveShareRenderer } from "./live_share_render.js";

export function createLiveShareToolbarController(ctx, shareState) {
  function renderTopbarPill(proj, pendingCount, liveUrl, errMsg, hoverSupported) {
    const btnP2pLivePill = ctx.$("btn-p2p-live-pill");
    const p2pLivePillLabel = ctx.$("p2p-live-pill-label");
    if (!btnP2pLivePill) return;
    const { state, signalingOffline, isMember, isNonWebMember, viewerCount } = proj;
    const hidden = state === "off" || isNonWebMember;
    const pendingClass = pendingCount > 0 ? " has-pending" : "";
    const sigClass = state === "live" && signalingOffline ? " is-signaling-offline" : "";
    btnP2pLivePill.className = `p2p-live-pill state-${state}${pendingClass}${sigClass}${hidden ? " hidden" : ""}`;
    if (p2pLivePillLabel) {
      if (state === "live") {
        if (signalingOffline) {
          p2pLivePillLabel.textContent = "Signaling offline";
        } else if (pendingCount > 0) {
          p2pLivePillLabel.textContent =
            viewerCount > 0
              ? `Live (${viewerCount}, ${pendingCount} waiting)`
              : `Live (${pendingCount} waiting)`;
        } else if (isMember) {
          p2pLivePillLabel.textContent =
            viewerCount > 0 ? `Live (member, ${viewerCount})` : "Live (member)";
        } else {
          p2pLivePillLabel.textContent = viewerCount > 0 ? `Live (${viewerCount})` : "Live";
        }
      } else if (state === "starting") {
        p2pLivePillLabel.textContent = "Starting...";
      } else if (state === "error") {
        p2pLivePillLabel.textContent = "Share error";
      } else {
        p2pLivePillLabel.textContent = "Live";
      }
    }
    const livePillTitle =
      state === "live"
        ? signalingOffline
          ? "Signaling offline, connected viewers stay live, click to reconnect"
          : pendingCount > 0
            ? `${pendingCount} ${pendingCount === 1 ? "guest" : "guests"} waiting for approval, click to manage`
            : `Live Preview sharing active (${viewerCount} ${viewerCount === 1 ? "viewer" : "viewers"}), click to manage`
        : state === "error"
          ? `Live Share error (${errMsg || "disconnected"}), click to retry`
          : "Starting Live Share...";
    btnP2pLivePill.setAttribute("aria-label", livePillTitle);
    if (state === "live" && liveUrl && !signalingOffline && hoverSupported) {
      btnP2pLivePill.removeAttribute("title");
    } else {
      btnP2pLivePill.title = livePillTitle;
    }
  }

  function renderPreviewToolbarControls(proj, pendingCount, liveUrl, hoverSupported) {
    const btnPreviewShareStart = ctx.$("btn-preview-share-start");
    const btnPreviewShareCopy = ctx.$("btn-preview-share-copy");
    const btnPreviewShareStop = ctx.$("btn-preview-share-stop");
    if (!btnPreviewShareStart || !btnPreviewShareCopy || !btnPreviewShareStop) return;

    const btnPreviewSharePending = ctx.$("btn-preview-share-pending");
    const previewSharePendingLabel = ctx.$("preview-share-pending-label");
    const btnPreviewShareNodeRole = ctx.$("btn-preview-share-node-role");
    const previewShareCopyLabel = ctx.$("preview-share-copy-label");
    const previewShareIconLock = ctx.$("preview-share-icon-lock");
    const previewShareIconOpen = ctx.$("preview-share-icon-open");
    const previewShareStartLabel = ctx.$("preview-share-start-label");

    const {
      state,
      signalingOffline,
      isMultiNode,
      isMember,
      role,
      isNonWebMember,
      viewerCount,
      approvalMode: mode,
    } = proj;

    if (isNonWebMember) {
      shareState.resetPreviewShareCopyFeedback();
      btnPreviewShareStart.classList.add("hidden");
      btnPreviewShareCopy.classList.add("hidden");
      btnPreviewSharePending?.classList.add("hidden");
      btnPreviewShareStop.classList.add("hidden");
      if (btnPreviewShareNodeRole) {
        btnPreviewShareNodeRole.classList.remove("hidden");
        btnPreviewShareNodeRole.textContent = role === "db" ? "Database node" : "Worker node";
      }
      return;
    }

    if (state === "live") {
      btnPreviewShareNodeRole?.classList.add("hidden");
      btnPreviewShareStart.classList.add("hidden");
      btnPreviewShareCopy.classList.remove("hidden");
      btnPreviewShareCopy.classList.toggle("is-signaling-offline", signalingOffline);
      btnPreviewShareStop.classList.remove("hidden");
      btnPreviewShareStop.textContent = isMultiNode ? "Stop serving" : "Stop";
      btnPreviewShareStop.title = isMultiNode
        ? "Stop serving from this tab (keeps cluster mesh active)"
        : "Stop Live Share immediately";
      if (!shareState.state.previewCopyTimer && previewShareCopyLabel) {
        if (signalingOffline) {
          previewShareCopyLabel.textContent = "Signaling offline";
        } else if (isMember) {
          previewShareCopyLabel.textContent =
            viewerCount > 0 ? `Live (member, ${viewerCount})` : "Live (member)";
        } else {
          previewShareCopyLabel.textContent = viewerCount > 0 ? `Live (${viewerCount})` : "Live";
        }
      }
      btnPreviewShareCopy.setAttribute("aria-label", "Copy Live Share link");
      if (liveUrl && !signalingOffline && hoverSupported) {
        btnPreviewShareCopy.removeAttribute("title");
      } else {
        btnPreviewShareCopy.title = signalingOffline
          ? "Signaling offline, click to reconnect"
          : "Copy Live Share link";
      }
      if (btnPreviewSharePending) {
        if (pendingCount > 0) {
          btnPreviewSharePending.classList.remove("hidden");
          if (previewSharePendingLabel) {
            previewSharePendingLabel.textContent = `${pendingCount} waiting`;
          }
        } else {
          btnPreviewSharePending.classList.add("hidden");
        }
      }
      return;
    }

    shareState.resetPreviewShareCopyFeedback();
    btnPreviewShareNodeRole?.classList.add("hidden");
    const starting = state === "starting" || shareState.state.actionInFlight;
    btnPreviewShareStart.classList.remove("hidden");
    btnPreviewShareCopy.classList.add("hidden");
    btnPreviewShareCopy.classList.remove("is-signaling-offline");
    btnPreviewSharePending?.classList.add("hidden");
    btnPreviewShareStop.classList.toggle("hidden", !starting);
    btnPreviewShareStop.textContent = "Cancel";
    btnPreviewShareStop.title = "Cancel starting Live Share";
    btnPreviewShareStart.disabled = starting;
    const isOpenMode = mode === "open";
    previewShareIconLock?.classList.toggle("hidden", isOpenMode);
    previewShareIconOpen?.classList.toggle("hidden", !isOpenMode);
    if (previewShareStartLabel) {
      previewShareStartLabel.textContent = starting
        ? "Starting..."
        : isOpenMode
          ? "Share (Open)"
          : "Share";
    }
    btnPreviewShareStart.title =
      mode === "approval"
        ? "Start Live Preview and copy link (guests wait for approval)"
        : "Start Live Preview and copy link (open access, anyone with link can join)";
  }

  const renderer = createLiveShareRenderer(ctx, shareState, {
    renderToolbarControls: (proj, pendingCount, liveUrl, errMsg, hoverSupported) => {
      renderTopbarPill(proj, pendingCount, liveUrl, errMsg, hoverSupported);
      renderPreviewToolbarControls(proj, pendingCount, liveUrl, hoverSupported);
    },
  });
  const {
    makePendingGuestRow,
    makeConnectedViewerRow,
    renderP2pConnectedViewers,
    renderP2pPendingAndToast,
    renderP2pShareUi,
  } = renderer;

  function setP2pApprovalMode(nextMode) {
    const normalized = nextMode === "open" ? "open" : "approval";
    shareState.state.approvalMode = normalized;
    try {
      ctx.win?.localStorage?.setItem?.(P2P_ACCESS_MODE_STORAGE_KEY, normalized);
    } catch {}
    if (ctx.state.clusterManagerInstance) {
      ctx.state.clusterManagerInstance.setApprovalMode(normalized);
    } else {
      renderP2pShareUi({ ...shareState.state.lastState, approvalMode: normalized });
    }
  }

  function stopP2pShare({ closeModal = false } = {}) {
    ctx.state.p2pCancelGen++;
    shareState.state.actionGen++;
    shareState.state.actionInFlight = false;
    ctx.actions.hideLiveQrHoverPopover?.({ clearContent: true });
    shareState.state.unlockPromptPending = false;
    shareState.state.rotateConfirmPending = false;
    shareState.state.modalTransientError = "";
    shareState.resetP2pCopyButton();
    shareState.resetPreviewShareCopyFeedback();
    if (closeModal) {
      ctx.$("p2p-share-modal")?.classList.add("hidden");
      ctx.stores.modalManager?.noteClosed?.("p2pShare", { restoreFocus: true });
    }
    const mgr = ctx.state.clusterManagerInstance;
    const stopPromise = mgr
      ? Promise.resolve(mgr.stopSharing()).catch(() => {})
      : Promise.resolve();
    renderP2pShareUi(mgr ? mgr.getState() : shareState.createEmptyState());
    return stopPromise;
  }

  async function startUnifiedLiveShare({
    forceEphemeral = false,
    resolveClipboardUrl = null,
    rejectClipboardUrl = null,
    myCancelGen = ctx.state.p2pCancelGen,
  } = {}) {
    shareState.state.modalTransientError = "";
    shareState.state.rotateConfirmPending = false;
    const { manager } = await ctx.actions.getClusterSuite();
    manager.setVm(ctx.state.vm);
    if (myCancelGen !== ctx.state.p2pCancelGen) {
      rejectClipboardUrl?.(new Error("Cancelled"));
      return { cancelled: true };
    }

    const cur = manager.getState();

    // Never disconnect or replace a connected or connecting DB or Worker cluster member tab
    const activeRole = cur.activeCluster?.role || "";
    if (
      (cur.connectionState === "connected" || cur.connectionState === "connecting") &&
      (activeRole === "db" || activeRole === "worker")
    ) {
      rejectClipboardUrl?.(new Error("Non-web cluster node"));
      return { nonWebMember: true, role: activeRole, clusterId: cur.activeClusterId };
    }

    // Non-destructive signaling recovery while live viewers stay connected
    if (cur.signalingOffline && cur.activeClusterId) {
      const existingUrl =
        cur.activeCluster?.shareUrl || manager.getClusterShareUrl(cur.activeClusterId);
      if (existingUrl) resolveClipboardUrl?.(existingUrl);
      await manager.resumeSignaling(cur.activeClusterId);
      return { shareUrl: existingUrl, clusterId: cur.activeClusterId };
    }

    // Already live and serving web traffic
    if (cur.shareState === "live" && cur.activeCluster?.shareUrl) {
      resolveClipboardUrl?.(cur.activeCluster.shareUrl);
      return { shareUrl: cur.activeCluster.shareUrl, clusterId: cur.activeClusterId };
    }

    // Re-enable web serving in-place on a connected multi-node tab
    if (
      cur.connectionState === "connected" &&
      !cur.serveWeb &&
      cur.activeClusterId &&
      cur.activeCluster &&
      (cur.activeCluster.role === "control" || cur.activeCluster.role === "web")
    ) {
      const url = cur.activeCluster.shareUrl || manager.getClusterShareUrl(cur.activeClusterId);
      if (url) resolveClipboardUrl?.(url);
      await manager.connectCluster(cur.activeClusterId, {
        serveWeb: true,
        approvalMode: shareState.state.approvalMode,
      });
      return { shareUrl: url, clusterId: cur.activeClusterId };
    }

    const slug = shareState.getActiveProjectSlug();
    const vs = manager.getVaultStatus();
    const tainted = shareState.isSessionTainted();
    const preferredCid =
      !tainted && !forceEphemeral
        ? ctx.state.workspaceDbInstance?.getPreferredClusterId?.() || null
        : null;

    // Pinned project with locked encrypted Vault shows inline Unlock view
    if (preferredCid && (vs.needsUnlock || vs.vaultChangedInAnotherTab)) {
      shareState.state.unlockPromptPending = true;
      rejectClipboardUrl?.(new Error("Vault locked"));
      renderP2pShareUi(manager.getState());
      return { needsUnlock: true };
    }

    shareState.state.unlockPromptPending = false;
    let targetCid = null;

    // Strict two-way workspace match on unlocked Vault (preferredClusterId + encrypted boundProjectSlug)
    if (preferredCid) {
      const matched = (cur.clusters || []).find(
        (c) =>
          c &&
          c.clusterId === preferredCid &&
          !c.isEphemeral &&
          c.boundProjectSlug === slug
      );
      if (matched) {
        const probe = await manager.acquireFirstAvailableNodeLock(
          matched.clusterId,
          [matched.nodeId],
          { isCancelled: () => myCancelGen !== ctx.state.p2pCancelGen }
        );
        if (myCancelGen !== ctx.state.p2pCancelGen || probe?.cancelled) {
          if (probe?.acquired) {
            manager.releaseNodeLock?.();
          }
          rejectClipboardUrl?.(new Error("Cancelled"));
          return { cancelled: true };
        }
        if (probe.acquired) {
          targetCid = matched.clusterId;
        }
        // If another tab already holds this cluster node lock, fall through to an independent temporary link
      } else if (vs.vaultProbeState === "known") {
        void ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
      }
    }

    // Default ephemeral RAM-only 1-node cluster (zero Vault writes, zero passphrase prompts)
    if (!targetCid) {
      const tabCid = shareState.readTabShareClusterId(slug);
      const existingEphem = tabCid
        ? (cur.clusters || []).find((c) => c && c.clusterId === tabCid && c.isEphemeral)
        : null;
      if (existingEphem) {
        targetCid = existingEphem.clusterId;
      } else {
        if (tabCid && manager.isEphemeralCluster?.(tabCid)) {
          await manager.deleteCluster(tabCid).catch(() => {});
        }
        const created = await manager.createCluster({
          name: "Live Preview",
          variant: "blue",
          label: "node-1",
          ephemeral: true,
        });
        if (myCancelGen !== ctx.state.p2pCancelGen) {
          if (manager.isEphemeralCluster?.(created.clusterId)) {
            await manager.deleteCluster(created.clusterId).catch(() => {});
          }
          rejectClipboardUrl?.(new Error("Cancelled"));
          return { cancelled: true };
        }
        targetCid = created.clusterId;
        shareState.writeTabShareClusterId(targetCid, slug);
      }
    }

    const shareUrl = manager.getClusterShareUrl(targetCid);
    if (shareUrl) {
      // Resolve Safari/Firefox ClipboardItem immediately once deterministic URL is minted (before WS RTT)
      resolveClipboardUrl?.(shareUrl);
    } else {
      rejectClipboardUrl?.(new Error("No share URL"));
    }

    await manager.connectCluster(targetCid, {
      serveWeb: true,
      approvalMode: shareState.state.approvalMode,
    });
    if (myCancelGen !== ctx.state.p2pCancelGen) {
      await manager.stopSharing().catch(() => {});
      return { cancelled: true };
    }
    return { shareUrl, clusterId: targetCid };
  }

  async function quickStartP2pShareAndCopy() {
    if (shareState.state.actionInFlight) return;
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    if (proj.state === "live" && !proj.signalingOffline && proj.shareUrl) {
      const copied = await shareState.copyText(proj.shareUrl);
      if (copied) {
        shareState.flashPreviewShareCopied();
      } else {
        void ctx.actions.openP2pShareModal?.({ autoStart: false });
      }
      return;
    }

    const myCancelGen = ctx.state.p2pCancelGen;
    const myActionGen = ++shareState.state.actionGen;
    shareState.state.actionInFlight = true;
    renderP2pShareUi(shareState.createEmptyState({ shareState: "starting" }));

    // Preserve transient user activation for Safari/Firefox by binding a ClipboardItem promise synchronously
    let resolveShareUrlForClipboard = null;
    let rejectShareUrlForClipboard = null;
    let clipboardItemWritePromise = null;
    const ClipboardItemCtor =
      ctx.win?.ClipboardItem || (typeof ClipboardItem === "function" ? ClipboardItem : null);
    if (
      typeof ClipboardItemCtor === "function" &&
      ctx.nav?.clipboard &&
      typeof ctx.nav.clipboard.write === "function"
    ) {
      const urlPromise = new Promise((resolve, reject) => {
        resolveShareUrlForClipboard = resolve;
        rejectShareUrlForClipboard = reject;
      });
      const blobPromise = urlPromise.then((u) => new Blob([u], { type: "text/plain" }));
      try {
        clipboardItemWritePromise = ctx.nav.clipboard
          .write([new ClipboardItemCtor({ "text/plain": blobPromise })])
          .then(() => true)
          .catch(() => false);
      } catch {
        blobPromise.catch(() => {});
        clipboardItemWritePromise = null;
      }
    }

    let openModalFallback = false;
    try {
      const res = await startUnifiedLiveShare({
        resolveClipboardUrl: resolveShareUrlForClipboard,
        rejectClipboardUrl: rejectShareUrlForClipboard,
        myCancelGen,
      });
      if (myCancelGen !== ctx.state.p2pCancelGen || res?.cancelled) return;
      if (res?.needsUnlock) {
        rejectShareUrlForClipboard?.(new Error("Unlock required"));
        openModalFallback = true;
      } else if (res?.shareUrl) {
        let copied = false;
        if (clipboardItemWritePromise) {
          copied = await clipboardItemWritePromise;
        }
        if (!copied && myCancelGen === ctx.state.p2pCancelGen) {
          copied = await shareState.copyText(res.shareUrl);
        }
        if (myCancelGen !== ctx.state.p2pCancelGen) return;
        if (copied) {
          shareState.flashPreviewShareCopied();
        } else {
          openModalFallback = true;
        }
      }
    } catch (err) {
      rejectShareUrlForClipboard?.(err);
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      const msg = err?.message || String(err);
      shareState.state.modalTransientError = msg;
      ctx.actions.logVm?.(`[live-share] Start failed (${msg})`);
      openModalFallback = true;
    } finally {
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      renderP2pShareUi(shareState.getCurrentShareStateSnapshot());
    }
    if (openModalFallback && myCancelGen === ctx.state.p2pCancelGen) {
      void ctx.actions.openP2pShareModal?.({ autoStart: false });
    }
  }

  function handleSharePageHide(persisted = false) {
    ctx.state.p2pCancelGen++;
    void ctx.state.clusterManagerInstance?.stopSharing?.({ sync: true })?.catch?.(() => {});
    if (persisted) {
      renderP2pShareUi(shareState.getCurrentShareStateSnapshot());
    }
  }

  function handleSharePageShow() {
    const mgr = ctx.state.clusterManagerInstance;
    if (mgr) {
      const curClusterSt = mgr.getState();
      renderP2pShareUi(curClusterSt);
      ctx.state.clusterConsoleInstance?.updateState(curClusterSt);
    } else {
      renderP2pShareUi(shareState.state.lastState);
    }
  }

  ctx.$("btn-p2p-live-pill")?.addEventListener("click", () => {
    void ctx.actions.openP2pShareModal?.({ autoStart: false });
  });

  ctx.$("btn-preview-share-start")?.addEventListener("click", () => {
    void quickStartP2pShareAndCopy();
  });

  ctx.$("btn-preview-share-node-role")?.addEventListener("click", () => {
    void ctx.actions.openClusterConsoleModal?.();
  });

  ctx.$("btn-preview-share-copy")?.addEventListener("click", async () => {
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    if (proj.signalingOffline && proj.activeClusterId) {
      try {
        await ctx.state.clusterManagerInstance?.resumeSignaling(proj.activeClusterId);
      } catch {
        void ctx.actions.openP2pShareModal?.({ autoStart: false });
      }
      return;
    }
    const url = proj.shareUrl || "";
    if (!url) return;
    const myCancelGen = ctx.state.p2pCancelGen;
    const copied = await shareState.copyText(url);
    if (myCancelGen !== ctx.state.p2pCancelGen) return;
    if (copied) {
      shareState.flashPreviewShareCopied();
    } else {
      void ctx.actions.openP2pShareModal?.({ autoStart: false });
    }
  });

  ctx.$("btn-preview-share-pending")?.addEventListener("click", () => {
    void ctx.actions.openP2pShareModal?.({ autoStart: false });
  });

  ctx.$("btn-preview-share-stop")?.addEventListener("click", () => {
    void stopP2pShare({ closeModal: false });
  });

  ctx.register({
    setP2pApprovalMode,
    renderP2pConnectedViewers,
    renderP2pPendingAndToast,
    renderP2pShareUi,
    stopP2pShare,
    startUnifiedLiveShare,
    quickStartP2pShareAndCopy,
    handleSharePageHide,
    handleSharePageShow,
  });

  renderP2pShareUi(shareState.state.lastState);

  return {
    setP2pApprovalMode,
    makePendingGuestRow,
    makeConnectedViewerRow,
    renderP2pConnectedViewers,
    renderP2pPendingAndToast,
    renderP2pShareUi,
    stopP2pShare,
    startUnifiedLiveShare,
    quickStartP2pShareAndCopy,
    handleSharePageHide,
    handleSharePageShow,
  };
}
