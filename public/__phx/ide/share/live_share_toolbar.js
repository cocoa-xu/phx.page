// Live Share session lifecycle (unified 1-node/multi-node start, stop, quick-copy
// with synchronous ClipboardItem pre-WS binding) and preview toolbar controls.

import { P2P_ACCESS_MODE_STORAGE_KEY, nodeRoleLabel, plural } from "./live_share_state.js";
import { createLiveShareRenderer } from "./live_share_render.js";

export function createLiveShareToolbarController(ctx, shareState) {
  function renderTopbarPill(proj, pendingCount, liveUrl, errMsg, hoverSupported) {
    const btnP2pLivePill = ctx.$("btn-p2p-live-pill");
    if (!btnP2pLivePill) return;
    const { state, signalingOffline, isNonWebMember, viewerCount } = proj;
    btnP2pLivePill.className = [
      "p2p-live-pill", `state-${state}`,
      pendingCount > 0 && "has-pending",
      state === "live" && signalingOffline && "is-signaling-offline",
      (state === "off" || isNonWebMember) && "hidden",
    ].filter(Boolean).join(" ");

    const liveLabel = signalingOffline
      ? "Signaling offline"
      : pendingCount > 0
        ? (viewerCount > 0 ? `Live (${viewerCount}, ${pendingCount} waiting)` : `Live (${pendingCount} waiting)`)
        : (viewerCount > 0 ? `Live (${viewerCount})` : "Live");
    shareState.setText(
      "p2p-live-pill-label",
      state === "live" ? liveLabel : state === "starting" ? "Starting..." : state === "error" ? "Share error" : "Live"
    );

    const title =
      state === "live"
        ? signalingOffline
          ? "Signaling offline, connected viewers stay live, click to reconnect"
          : pendingCount > 0
            ? `${plural(pendingCount, "guest")} waiting for approval, click to manage`
            : `Live Preview sharing active (${plural(viewerCount, "viewer")}), click to manage`
        : state === "error"
          ? `Live Share error (${errMsg || "disconnected"}), click to retry`
          : "Starting Live Share...";
    btnP2pLivePill.setAttribute("aria-label", title);
    if (state === "live" && liveUrl && !signalingOffline && hoverSupported) btnP2pLivePill.removeAttribute("title");
    else btnP2pLivePill.title = title;
  }

  function renderPreviewToolbarControls(proj, pendingCount, liveUrl, hoverSupported) {
    const btnStart = ctx.$("btn-preview-share-start");
    const btnPreviewShareCopy = ctx.$("btn-preview-share-copy");
    const btnStop = ctx.$("btn-preview-share-stop");
    if (!btnStart || !btnPreviewShareCopy || !btnStop) return;
    const { state, signalingOffline, isMultiNode, role, isNonWebMember, viewerCount, approvalMode: mode } = proj;

    if (isNonWebMember) {
      shareState.resetPreviewShareCopyFeedback();
      shareState.setHiddenMany({
        "btn-preview-share-start": true, "btn-preview-share-copy": true,
        "btn-preview-share-pending": true, "btn-preview-share-stop": true,
        "btn-preview-share-node-role": false,
      });
      shareState.setText("btn-preview-share-node-role", nodeRoleLabel(role));
      return;
    }

    shareState.setHidden("btn-preview-share-node-role", true);
    if (state === "live") {
      btnStart.classList.add("hidden");
      btnPreviewShareCopy.classList.remove("hidden");
      btnPreviewShareCopy.classList.toggle("is-signaling-offline", signalingOffline);
      btnStop.classList.remove("hidden");
      btnStop.textContent = isMultiNode ? "Stop serving" : "Stop";
      btnStop.title = isMultiNode ? "Stop serving from this tab (keeps cluster mesh active)" : "Stop Live Share immediately";
      if (!shareState.state.previewCopyTimer) {
        shareState.setText(
          "preview-share-copy-label",
          signalingOffline ? "Signaling offline" : viewerCount > 0 ? `Live (${viewerCount})` : "Live"
        );
      }
      btnPreviewShareCopy.setAttribute("aria-label", "Copy Live Share link");
      if (liveUrl && !signalingOffline && hoverSupported) btnPreviewShareCopy.removeAttribute("title");
      else btnPreviewShareCopy.title = signalingOffline ? "Signaling offline, click to reconnect" : "Copy Live Share link";
      shareState.setHidden("btn-preview-share-pending", pendingCount <= 0);
      if (pendingCount > 0) shareState.setText("preview-share-pending-label", `${pendingCount} waiting`);
      return;
    }

    shareState.resetPreviewShareCopyFeedback();
    const starting = state === "starting" || shareState.state.actionInFlight;
    const isOpen = mode === "open";
    btnStart.classList.remove("hidden");
    btnPreviewShareCopy.classList.add("hidden");
    btnPreviewShareCopy.classList.remove("is-signaling-offline");
    btnStop.classList.toggle("hidden", !starting);
    btnStop.textContent = "Cancel";
    btnStop.title = "Cancel starting Live Share";
    btnStart.disabled = starting;
    shareState.setHiddenMany({
      "btn-preview-share-pending": true,
      "preview-share-icon-lock": isOpen,
      "preview-share-icon-open": !isOpen,
    });
    shareState.setText("preview-share-start-label", starting ? "Starting..." : isOpen ? "Share (Open)" : "Share");
    btnStart.title = mode === "approval"
      ? "Start Live Preview and copy link (guests wait for approval)"
      : "Start Live Preview and copy link (open access, anyone with link can join)";
  }

  const renderer = createLiveShareRenderer(ctx, shareState, {
    renderToolbarControls: (proj, pendingCount, liveUrl, errMsg, hoverSupported) => {
      renderTopbarPill(proj, pendingCount, liveUrl, errMsg, hoverSupported);
      renderPreviewToolbarControls(proj, pendingCount, liveUrl, hoverSupported);
    },
  });
  const { renderP2pShareUi } = renderer;

  function setP2pApprovalMode(nextMode) {
    const normalized =
      nextMode === "open" || nextMode === "public" ? "open" : nextMode === "secret" ? "secret" : "approval";
    shareState.state.approvalMode = normalized;
    shareState.state.rotateConfirmPending = false;
    try { ctx.win?.localStorage?.setItem?.(P2P_ACCESS_MODE_STORAGE_KEY, normalized); } catch {}
    if (ctx.state.clusterManagerInstance) ctx.state.clusterManagerInstance.setApprovalMode(normalized);
    else renderP2pShareUi({ ...shareState.state.lastState, approvalMode: normalized });
  }

  function stopP2pShare({ closeModal = false } = {}) {
    ctx.state.p2pCancelGen++;
    shareState.state.actionGen++;
    shareState.state.actionInFlight = false;
    ctx.actions.hideLiveQrHoverPopover?.({ clearContent: true });
    Object.assign(shareState.state, { unlockPromptPending: false, rotateConfirmPending: false, modalTransientError: "" });
    shareState.resetP2pCopyButton();
    shareState.resetPreviewShareCopyFeedback();
    if (closeModal) {
      shareState.setHidden("p2p-share-modal", true);
      ctx.stores.modalManager?.noteClosed?.("p2pShare", { restoreFocus: true });
    }
    const mgr = ctx.state.clusterManagerInstance;
    const stopPromise = mgr ? Promise.resolve(mgr.stopSharing()).catch(() => {}) : Promise.resolve();
    renderP2pShareUi(mgr ? mgr.getState() : shareState.createEmptyState());
    return stopPromise;
  }

  async function startUnifiedLiveShare({
    forceEphemeral = false, resolveClipboardUrl = null, rejectClipboardUrl = null,
    myCancelGen = ctx.state.p2pCancelGen,
  } = {}) {
    const isCancelled = () => myCancelGen !== ctx.state.p2pCancelGen;
    const cancel = () => { rejectClipboardUrl?.(new Error("Cancelled")); return { cancelled: true }; };
    shareState.state.modalTransientError = "";
    shareState.state.rotateConfirmPending = false;
    const { manager } = await ctx.actions.getClusterSuite();
    manager.setVm(ctx.state.vm);
    if (isCancelled()) return cancel();

    const cur = manager.getState();
    const activeRole = cur.activeCluster?.role || "";
    if ((cur.connectionState === "connected" || cur.connectionState === "connecting") && (activeRole === "db" || activeRole === "worker")) {
      rejectClipboardUrl?.(new Error("Non-web cluster node"));
      return { nonWebMember: true, role: activeRole, clusterId: cur.activeClusterId };
    }

    const existingUrl = cur.activeCluster?.shareUrl || (cur.activeClusterId ? manager.getClusterShareUrl(cur.activeClusterId) : "");
    if (cur.signalingOffline && cur.activeClusterId) {
      if (existingUrl) resolveClipboardUrl?.(existingUrl);
      await manager.resumeSignaling(cur.activeClusterId);
      return { shareUrl: existingUrl, clusterId: cur.activeClusterId };
    }
    if (cur.shareState === "live" && cur.activeCluster?.shareUrl) {
      resolveClipboardUrl?.(cur.activeCluster.shareUrl);
      return { shareUrl: cur.activeCluster.shareUrl, clusterId: cur.activeClusterId };
    }
    if (cur.connectionState === "connected" && !cur.serveWeb && cur.activeClusterId && (activeRole === "control" || activeRole === "web")) {
      if (existingUrl) resolveClipboardUrl?.(existingUrl);
      await manager.connectCluster(cur.activeClusterId, { serveWeb: true, approvalMode: shareState.state.approvalMode });
      return { shareUrl: existingUrl, clusterId: cur.activeClusterId };
    }

    const slug = shareState.getActiveProjectSlug();
    const vs = manager.getVaultStatus();
    const preferredCid = !shareState.isSessionTainted() && !forceEphemeral
      ? ctx.state.workspaceDbInstance?.getPreferredClusterId?.() || null
      : null;
    if (preferredCid && (vs.needsUnlock || vs.vaultChangedInAnotherTab)) {
      shareState.state.unlockPromptPending = true;
      rejectClipboardUrl?.(new Error("Vault locked"));
      renderP2pShareUi(manager.getState());
      return { needsUnlock: true };
    }

    shareState.state.unlockPromptPending = false;
    let targetCid = null;
    let targetMode = shareState.state.approvalMode;
    if (preferredCid) {
      const matched = (cur.clusters || []).find(
        (c) => c && c.clusterId === preferredCid && !c.isEphemeral && c.boundProjectSlug === slug
      );
      if (matched) {
        const probe = await manager.acquireFirstAvailableNodeLock(matched.clusterId, [matched.nodeId], {
          isCancelled: () => myCancelGen !== ctx.state.p2pCancelGen,
        });
        if (isCancelled() || probe?.cancelled) {
          if (probe?.acquired) manager.releaseNodeLock?.();
          return cancel();
        }
        if (probe.acquired) {
          targetCid = matched.clusterId;
          if (matched.approvalMode) targetMode = matched.approvalMode;
        }
      } else if (vs.vaultProbeState === "known") {
        void ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
      }
    }

    if (!targetCid) {
      const tabCid = shareState.readTabShareClusterId(slug);
      const existingEphem = tabCid ? (cur.clusters || []).find((c) => c && c.clusterId === tabCid && c.isEphemeral) : null;
      if (existingEphem) {
        targetCid = existingEphem.clusterId;
      } else {
        if (tabCid && manager.isEphemeralCluster?.(tabCid)) await manager.deleteCluster(tabCid).catch(() => {});
        const created = await manager.createCluster({
          name: "Live Preview", variant: "blue", label: "node-1", ephemeral: true, approvalMode: targetMode,
        });
        if (isCancelled()) {
          if (manager.isEphemeralCluster?.(created.clusterId)) await manager.deleteCluster(created.clusterId).catch(() => {});
          return cancel();
        }
        targetCid = created.clusterId;
        shareState.writeTabShareClusterId(targetCid, slug);
      }
    }

    const shareUrl = manager.getClusterShareUrl(targetCid, { accessMode: targetMode });
    if (shareUrl) resolveClipboardUrl?.(shareUrl);
    else rejectClipboardUrl?.(new Error("No share URL"));

    await manager.connectCluster(targetCid, { serveWeb: true, approvalMode: targetMode });
    if (isCancelled()) {
      await manager.stopSharing().catch(() => {});
      return { cancelled: true };
    }
    return { shareUrl, clusterId: targetCid };
  }

  async function quickStartP2pShareAndCopy() {
    if (shareState.state.actionInFlight) return;
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    if (proj.state === "live" && !proj.signalingOffline && proj.shareUrl) {
      return copyOrOpenModal(proj.shareUrl);
    }

    const myCancelGen = ctx.state.p2pCancelGen;
    const myActionGen = ++shareState.state.actionGen;
    shareState.state.actionInFlight = true;
    renderP2pShareUi(shareState.createEmptyState({ shareState: "starting" }));

    // Bind ClipboardItem synchronously to preserve transient user activation on Safari/Firefox
    let resolveShareUrl = null, rejectShareUrl = null, clipboardPromise = null;
    const ClipboardItemCtor = ctx.win?.ClipboardItem || (typeof ClipboardItem === "function" ? ClipboardItem : null);
    if (typeof ClipboardItemCtor === "function" && typeof ctx.nav?.clipboard?.write === "function") {
      const blobPromise = new Promise((resolve, reject) => { resolveShareUrl = resolve; rejectShareUrl = reject; })
        .then((u) => new Blob([u], { type: "text/plain" }));
      try {
        clipboardPromise = ctx.nav.clipboard
          .write([new ClipboardItemCtor({ "text/plain": blobPromise })]).then(() => true).catch(() => false);
      } catch {
        blobPromise.catch(() => {});
        clipboardPromise = null;
      }
    }

    let openModalFallback = false;
    try {
      const res = await startUnifiedLiveShare({
        resolveClipboardUrl: resolveShareUrl, rejectClipboardUrl: rejectShareUrl, myCancelGen,
      });
      if (myCancelGen !== ctx.state.p2pCancelGen || res?.cancelled) return;
      if (res?.needsUnlock) {
        rejectShareUrl?.(new Error("Unlock required"));
        openModalFallback = true;
      } else if (res?.shareUrl) {
        let copied = clipboardPromise ? await clipboardPromise : false;
        if (!copied && myCancelGen === ctx.state.p2pCancelGen) copied = await shareState.copyText(res.shareUrl);
        if (myCancelGen !== ctx.state.p2pCancelGen) return;
        if (copied) shareState.flashPreviewShareCopied();
        else openModalFallback = true;
      }
    } catch (err) {
      rejectShareUrl?.(err);
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      shareState.state.modalTransientError = err?.message || String(err);
      ctx.actions.logVm?.(`[live-share] Start failed (${shareState.state.modalTransientError})`);
      openModalFallback = true;
    } finally {
      if (myActionGen === shareState.state.actionGen) shareState.state.actionInFlight = false;
      renderP2pShareUi(shareState.getCurrentShareStateSnapshot());
    }
    if (openModalFallback && myCancelGen === ctx.state.p2pCancelGen) openModalPassive();
  }

  const openModalPassive = () => void ctx.actions.openP2pShareModal?.({ autoStart: false });
  async function copyOrOpenModal(url, cancelGen = null) {
    const copied = await shareState.copyText(url);
    if (cancelGen !== null && cancelGen !== ctx.state.p2pCancelGen) return;
    if (copied) shareState.flashPreviewShareCopied();
    else openModalPassive();
  }

  function handleSharePageHide(persisted = false) {
    ctx.state.p2pCancelGen++;
    void ctx.state.clusterManagerInstance?.stopSharing?.({ sync: true })?.catch?.(() => {});
    if (persisted) renderP2pShareUi(shareState.getCurrentShareStateSnapshot());
  }

  function handleSharePageShow() {
    const mgr = ctx.state.clusterManagerInstance;
    if (!mgr) return renderP2pShareUi(shareState.state.lastState);
    const curClusterSt = mgr.getState();
    renderP2pShareUi(curClusterSt);
    ctx.state.clusterConsoleInstance?.updateState(curClusterSt);
  }

  shareState.onClick("btn-p2p-live-pill", openModalPassive);
  shareState.onClick("btn-preview-share-pending", openModalPassive);
  shareState.onClick("btn-preview-share-start", () => void quickStartP2pShareAndCopy());
  shareState.onClick("btn-preview-share-node-role", () => void ctx.actions.openClusterConsoleModal?.());
  shareState.onClick("btn-preview-share-stop", () => void stopP2pShare({ closeModal: false }));
  shareState.onClick("btn-preview-share-copy", async () => {
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    if (proj.signalingOffline && proj.activeClusterId) {
      try { await ctx.state.clusterManagerInstance?.resumeSignaling(proj.activeClusterId); }
      catch { openModalPassive(); }
      return;
    }
    if (proj.shareUrl) await copyOrOpenModal(proj.shareUrl, ctx.state.p2pCancelGen);
  });

  const actions = {
    setP2pApprovalMode,
    renderP2pConnectedViewers: renderer.renderP2pConnectedViewers,
    renderP2pPendingAndToast: renderer.renderP2pPendingAndToast,
    renderP2pShareUi, stopP2pShare, startUnifiedLiveShare,
    quickStartP2pShareAndCopy, handleSharePageHide, handleSharePageShow,
  };
  ctx.register(actions);
  renderP2pShareUi(shareState.state.lastState);
  return { ...renderer, ...actions };
}
