// Live Share DOM renderer for modal header status, QR code, connected viewers
// list, and waiting-room knock toast.

import { createBtn, createEl, nodeRoleLabel, plural } from "./live_share_state.js";

const STATUS_LABELS = { starting: "Starting...", error: "Error", off: "Off" };

export function createLiveShareRenderer(ctx, shareState, { renderToolbarControls = null } = {}) {
  function resolveActiveLiveUrl() {
    if (typeof ctx.actions.getActiveP2pLiveUrl === "function") return ctx.actions.getActiveP2pLiveUrl();
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    return proj.state === "live" && typeof proj.shareUrl === "string" ? proj.shareUrl : "";
  }

  function makePendingGuestRow(guest) {
    const doc = ctx.doc;
    const row = createEl(doc, "div", "p2p-pending-row");
    const actions = createEl(doc, "div", "p2p-pending-actions");
    const guard = (fn) => () => { if (shareState.isP2pPendingActionArmed()) fn(); };
    actions.append(
      createBtn(doc, "btn sm", "Deny", guard(() => ctx.state.clusterManagerInstance?.denyPeer(guest.peerId, "declined"))),
      createBtn(doc, "btn sm primary", "Admit", guard(() => ctx.state.clusterManagerInstance?.admitPeer(guest.peerId)))
    );
    row.append(createEl(doc, "span", "p2p-pending-name", `Guest ${guest.shortId || "GUEST"}`), actions);
    return row;
  }

  function makeConnectedViewerRow(peer, approvalMode, isController) {
    const doc = ctx.doc;
    const shortId = peer.shortId || "GUEST";
    const shouldRotate = approvalMode === "secret" && isController;
    const row = createEl(doc, "div", "p2p-viewer-row");
    const actions = createEl(doc, "div", "p2p-viewer-actions");
    const removeBtn = createBtn(
      doc, "btn sm", shouldRotate ? "Remove & reset link" : "Remove",
      async () => {
        removeBtn.disabled = true;
        try {
          await ctx.state.clusterManagerInstance?.kickPeer(peer.peerId);
          if (shouldRotate) await ctx.state.clusterManagerInstance?.rotateViewerKey();
        } catch (err) {
          shareState.state.modalTransientError = err?.message || "Failed to remove viewer";
          renderP2pShareUi(shareState.getCurrentShareStateSnapshot());
        } finally {
          removeBtn.disabled = false;
        }
      },
      { "aria-label": shouldRotate ? `Remove Guest ${shortId} and reset link` : `Remove Guest ${shortId}` }
    );
    actions.append(removeBtn);
    row.append(createEl(doc, "span", "p2p-viewer-name", `Guest ${shortId}`), actions);
    return row;
  }

  function renderP2pConnectedViewers(state, activePeers, approvalMode, isController) {
    const section = ctx.$("p2p-viewers-section");
    const listEl = ctx.$("p2p-viewers-list");
    if (!section || !listEl || !ctx.doc) return;
    const list = state === "live" && Array.isArray(activePeers) ? activePeers : [];
    const key = `${state}|${approvalMode}|${isController ? 1 : 0}|${list.map((p) => p.peerId).join(",")}`;
    if (key === shareState.state.lastViewersRenderKey) return;
    shareState.state.lastViewersRenderKey = key;

    section.classList.toggle("hidden", list.length === 0);
    if (list.length === 0) return listEl.replaceChildren();
    shareState.setText("p2p-viewers-title", `Connected viewers (${list.length})`);
    const frag = ctx.doc.createDocumentFragment();
    for (const peer of list) frag.appendChild(makeConnectedViewerRow(peer, approvalMode, isController));
    listEl.replaceChildren(frag);
  }

  function renderP2pPendingAndToast(state, pendingPeers) {
    const doc = ctx.doc;
    if (!doc) return;
    const modalOpen = Boolean(ctx.actions.isP2pShareModalOpen?.());
    const list = state === "live" && Array.isArray(pendingPeers) ? pendingPeers : [];
    const count = list.length;
    const idsKey = list.map((g) => g.peerId).join(",");
    const renderKey = `${state}|${modalOpen ? 1 : 0}|${idsKey}`;
    if (renderKey === shareState.state.lastPendingRenderKey) return;
    const listChanged = idsKey !== shareState.state.lastPendingIdsKey;
    shareState.state.lastPendingRenderKey = renderKey;
    shareState.state.lastPendingIdsKey = idsKey;
    shareState.state.displayedPendingIds = list.map((g) => g.peerId);

    if (count > 0 && listChanged) shareState.armP2pPendingActions();
    else if (count === 0) shareState.disarmP2pPendingActions();

    const section = ctx.$("p2p-pending-section");
    const listEl = ctx.$("p2p-pending-list");
    if (section && listEl) {
      section.classList.toggle("hidden", count === 0);
      if (count === 0) {
        listEl.replaceChildren();
      } else {
        shareState.setText("p2p-pending-title", `${plural(count, "guest")} waiting to join`);
        shareState.setHidden("btn-p2p-admit-all", count < 2);
        const frag = doc.createDocumentFragment();
        for (const guest of list) frag.appendChild(makePendingGuestRow(guest));
        listEl.replaceChildren(frag);
      }
    }

    const toast = ctx.$("p2p-knock-toast");
    if (!toast) return;
    if (count === 0 || modalOpen) {
      toast.classList.add("hidden");
      return toast.replaceChildren();
    }

    toast.classList.remove("hidden");
    const frag = doc.createDocumentFragment();
    const head = createEl(doc, "div", "p2p-knock-head");
    const titleWrap = createEl(doc, "div", "p2p-knock-title-wrap");
    const dot = createEl(doc, "span", "p2p-knock-dot");
    dot.setAttribute("aria-hidden", "true");
    const titleText =
      count === 1 ? `Guest ${list[0].shortId || "GUEST"} wants to join` : `${count} guests waiting to join`;
    titleWrap.append(dot, createEl(doc, "span", "p2p-knock-title", titleText));
    head.append(
      titleWrap,
      createBtn(doc, "mp-link-btn", "Settings", () => void ctx.actions.openP2pShareModal?.({ autoStart: false }))
    );
    frag.append(head, createEl(doc, "div", "p2p-knock-sub", "Live Preview on port 4000"));

    // Always render stable per-guest rows so Admit never shifts into Admit all under the cursor
    const rowsWrap = createEl(doc, "div", "p2p-knock-rows");
    for (const guest of list.slice(0, 3)) rowsWrap.appendChild(makePendingGuestRow(guest));
    frag.appendChild(rowsWrap);
    if (count > 3) frag.appendChild(createEl(doc, "div", "p2p-knock-sub", `${count - 3} more waiting in Share settings`));
    if (count >= 2) {
      const snapshotIds = list.map((g) => g.peerId);
      const footer = createEl(doc, "div", "p2p-knock-footer");
      footer.appendChild(
        createBtn(doc, "btn sm", `Admit all (${snapshotIds.length})`, () => {
          if (shareState.isP2pPendingActionArmed()) ctx.state.clusterManagerInstance?.admitAllPending(snapshotIds);
        })
      );
      frag.appendChild(footer);
    }
    toast.replaceChildren(frag);
  }

  function renderModalQr(qrBox, liveUrl) {
    const draw = (renderFn) => {
      if (!qrBox || resolveActiveLiveUrl() !== liveUrl) return;
      try {
        qrBox.classList.remove("is-empty");
        qrBox.replaceChildren(renderFn(liveUrl, { size: 140, fg: "#09090b", bg: "#ffffff" }));
        shareState.state.lastQrUrl = liveUrl;
      } catch (err) {
        shareState.setP2pQrPlaceholder("QR unavailable");
        ctx.actions.logVm?.(`[p2p-qr] Render error (${err?.message || err})`);
      }
    };
    if (ctx.state.p2pRenderQrSvg) return draw(ctx.state.p2pRenderQrSvg);
    shareState.setP2pQrPlaceholder("Generating QR...");
    void ctx.actions.ensureQrSvgRenderer
      ?.()
      .then((renderFn) => { if (renderFn) draw(renderFn); })
      .catch(() => shareState.setP2pQrPlaceholder("QR unavailable"));
  }

  function renderP2pShareUi(rawSt = shareState.getCurrentShareStateSnapshot()) {
    const proj = shareState.deriveShareProjection(rawSt);
    shareState.syncLastState(proj);

    const {
      state, signalingOffline, activeCluster, isMultiNode, isController, isMember, role,
      isNonWebMember, isEphemeral, isPinnedPermanent, viewerCount, activePeers, pendingPeers,
      approvalMode: mode,
    } = proj;
    const pendingCount = state === "live" ? pendingPeers.length : 0;
    const liveUrl = state === "live" && proj.shareUrl ? proj.shareUrl : "";
    const errMsg = shareState.state.modalTransientError || (state === "error" && proj.error ? String(proj.error) : "");
    renderToolbarControls?.(proj, pendingCount, liveUrl, errMsg, Boolean(ctx.actions.supportsDesktopLiveQrHover?.()));

    const kindBadge = ctx.$("p2p-link-kind-badge");
    if (kindBadge) {
      if (activeCluster && state !== "off" && !isNonWebMember) {
        kindBadge.textContent = isPinnedPermanent ? "Permanent" : isEphemeral ? "Temporary" : "Session";
        kindBadge.className = `p2p-link-kind-badge ${isPinnedPermanent ? "is-perm" : "is-temp"}`;
      } else {
        kindBadge.classList.add("hidden");
      }
    }

    shareState.setHidden("p2p-signaling-offline-row", !(state === "live" && signalingOffline));
    if (activeCluster && state === "live") shareState.state.approvalMode = mode;
    shareState.setSegmented("p2p-access-segmented", "data-access-mode", mode, { disabled: isNonWebMember });
    const accessHint =
      mode === "approval"
        ? "You approve each guest"
        : mode === "secret"
          ? "Requires secret link (#k=)"
          : "Anyone with the URL";
    shareState.setText("p2p-access-hint", accessHint);
    shareState.setHidden("p2p-access-multinode-note", true);

    const badgeState = state === "live" && signalingOffline ? "starting" : state;
    const statusBadge = ctx.$("p2p-status-badge");
    const statusDot = ctx.$("p2p-status-dot");
    if (statusBadge) statusBadge.className = `p2p-status-badge state-${badgeState}`;
    if (statusDot) statusDot.className = `p2p-status-dot state-${badgeState}`;
    shareState.setText(
      "p2p-status-text",
      isNonWebMember ? nodeRoleLabel(role) : state === "live" ? (signalingOffline ? "Signaling offline" : "Live") : (STATUS_LABELS[state] || "Off")
    );
    shareState.setHidden("p2p-viewer-count", isNonWebMember);
    shareState.setText("p2p-viewer-count", plural(viewerCount, "viewer"));

    const urlEl = ctx.$("p2p-share-url");
    const copyBtn = ctx.$("btn-p2p-copy");
    const openLink = ctx.$("link-p2p-open");
    const qrBox = ctx.$("p2p-qr-box");
    if (liveUrl) {
      if (urlEl && urlEl.value !== liveUrl) { urlEl.value = liveUrl; shareState.resetP2pCopyButton(); }
      if (qrBox && shareState.state.lastQrUrl !== liveUrl) renderModalQr(qrBox, liveUrl);
    } else {
      if (urlEl) urlEl.value = "";
      shareState.resetP2pCopyButton();
      shareState.setP2pQrPlaceholder(state === "starting" ? "Generating QR..." : state === "error" ? "Unavailable" : "Not sharing");
    }
    if (copyBtn) copyBtn.disabled = !liveUrl;
    if (openLink) {
      openLink.href = liveUrl || "#";
      openLink.classList.toggle("disabled", !liveUrl);
      if (liveUrl) openLink.removeAttribute("aria-disabled");
      else openLink.setAttribute("aria-disabled", "true");
      openLink.tabIndex = liveUrl ? 0 : -1;
    }

    const stopBtn = ctx.$("btn-p2p-stop");
    if (stopBtn) {
      stopBtn.classList.toggle("hidden", isNonWebMember);
      stopBtn.disabled = isNonWebMember || (state === "off" && !shareState.state.actionInFlight);
      stopBtn.textContent = state === "starting" ? "Cancel" : isMultiNode && state === "live" ? "Stop serving from this tab" : "Stop";
    }
    const rotateBtn = ctx.$("btn-p2p-rotate");
    if (rotateBtn) {
      const showRotate = state === "error" || (mode === "secret" && !isMember && !shareState.state.unlockPromptPending && !isNonWebMember);
      rotateBtn.classList.toggle("hidden", !showRotate);
      rotateBtn.disabled = state === "starting" || state === "off" || shareState.state.actionInFlight;
      rotateBtn.textContent = state === "error" ? "Retry" : shareState.state.rotateConfirmPending && isMultiNode ? "Confirm reset" : "Reset link";
    }
    shareState.setHidden("p2p-rotate-warn", !(mode === "secret" && shareState.state.rotateConfirmPending && isMultiNode));

    ctx.actions.renderP2pModalViews?.(proj, errMsg);

    const modalOpen = Boolean(ctx.actions.isP2pShareModalOpen?.());
    if (typeof ctx.actions.syncLiveQrHoverForShareState === "function") {
      ctx.actions.syncLiveQrHoverForShareState({ state, liveUrl, modalOpen });
    } else if (state !== "live" || !liveUrl) {
      ctx.actions.hideLiveQrHoverPopover?.({ clearContent: true });
    } else if (modalOpen) {
      ctx.actions.hideLiveQrHoverPopover?.();
    }

    renderP2pPendingAndToast(state, pendingPeers);
    renderP2pConnectedViewers(state, activePeers, mode, isController);
  }

  return { makePendingGuestRow, makeConnectedViewerRow, renderP2pConnectedViewers, renderP2pPendingAndToast, renderP2pShareUi };
}
