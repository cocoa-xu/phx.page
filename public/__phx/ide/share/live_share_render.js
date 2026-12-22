// Live Share DOM renderer for modal header status, QR code, connected viewers
// list, and waiting-room knock toast.

export function createLiveShareRenderer(ctx, shareState, { renderToolbarControls = null } = {}) {
  function resolveActiveLiveUrl() {
    if (typeof ctx.actions.getActiveP2pLiveUrl === "function") {
      return ctx.actions.getActiveP2pLiveUrl();
    }
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    return proj.state === "live" && typeof proj.shareUrl === "string" ? proj.shareUrl : "";
  }

  function makePendingGuestRow(guest) {
    const doc = ctx.doc;
    const row = doc.createElement("div");
    row.className = "p2p-pending-row";

    const nameEl = doc.createElement("span");
    nameEl.className = "p2p-pending-name";
    nameEl.textContent = `Guest ${guest.shortId || "GUEST"}`;

    const actions = doc.createElement("div");
    actions.className = "p2p-pending-actions";

    const denyBtn = doc.createElement("button");
    denyBtn.type = "button";
    denyBtn.className = "btn sm";
    denyBtn.textContent = "Deny";
    denyBtn.addEventListener("click", () => {
      if (!shareState.isP2pPendingActionArmed()) return;
      ctx.state.clusterManagerInstance?.denyPeer(guest.peerId, "declined");
    });

    const admitBtn = doc.createElement("button");
    admitBtn.type = "button";
    admitBtn.className = "btn sm primary";
    admitBtn.textContent = "Admit";
    admitBtn.addEventListener("click", () => {
      if (!shareState.isP2pPendingActionArmed()) return;
      ctx.state.clusterManagerInstance?.admitPeer(guest.peerId);
    });

    actions.append(denyBtn, admitBtn);
    row.append(nameEl, actions);
    return row;
  }

  function makeConnectedViewerRow(peer, approvalMode, isController) {
    const doc = ctx.doc;
    const shortId = peer.shortId || "GUEST";
    const row = doc.createElement("div");
    row.className = "p2p-viewer-row";

    const nameEl = doc.createElement("span");
    nameEl.className = "p2p-viewer-name";
    nameEl.textContent = `Guest ${shortId}`;

    const actions = doc.createElement("div");
    actions.className = "p2p-viewer-actions";

    const removeBtn = doc.createElement("button");
    removeBtn.type = "button";
    removeBtn.className = "btn sm";
    const isOpenMode = approvalMode === "open";
    const shouldRotate = isOpenMode && isController;
    removeBtn.textContent = shouldRotate ? "Remove & reset link" : "Remove";
    removeBtn.setAttribute(
      "aria-label",
      shouldRotate ? `Remove Guest ${shortId} and reset link` : `Remove Guest ${shortId}`
    );
    removeBtn.addEventListener("click", async () => {
      removeBtn.disabled = true;
      try {
        await ctx.state.clusterManagerInstance?.kickPeer(peer.peerId);
        if (shouldRotate) {
          await ctx.state.clusterManagerInstance?.rotateViewerKey();
        }
      } catch (err) {
        shareState.state.modalTransientError = err?.message || "Failed to remove viewer";
        renderP2pShareUi(shareState.getCurrentShareStateSnapshot());
      } finally {
        removeBtn.disabled = false;
      }
    });

    actions.append(removeBtn);
    row.append(nameEl, actions);
    return row;
  }

  function renderP2pConnectedViewers(state, activePeers, approvalMode, isController) {
    const p2pViewersSection = ctx.$("p2p-viewers-section");
    const p2pViewersList = ctx.$("p2p-viewers-list");
    const p2pViewersTitle = ctx.$("p2p-viewers-title");
    if (!p2pViewersSection || !p2pViewersList || !ctx.doc) return;
    const list = state === "live" && Array.isArray(activePeers) ? activePeers : [];
    const key = `${state}|${approvalMode}|${isController ? 1 : 0}|${list.map((p) => p.peerId).join(",")}`;
    if (key === shareState.state.lastViewersRenderKey) return;
    shareState.state.lastViewersRenderKey = key;

    if (list.length === 0) {
      p2pViewersSection.classList.add("hidden");
      p2pViewersList.replaceChildren();
      return;
    }
    p2pViewersSection.classList.remove("hidden");
    if (p2pViewersTitle) {
      p2pViewersTitle.textContent =
        list.length === 1 ? "Connected viewers (1)" : `Connected viewers (${list.length})`;
    }
    const frag = ctx.doc.createDocumentFragment();
    for (const peer of list) {
      frag.appendChild(makeConnectedViewerRow(peer, approvalMode, isController));
    }
    p2pViewersList.replaceChildren(frag);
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

    if (count > 0 && listChanged) {
      shareState.armP2pPendingActions();
    } else if (count === 0) {
      shareState.disarmP2pPendingActions();
    }

    const p2pPendingSection = ctx.$("p2p-pending-section");
    const p2pPendingList = ctx.$("p2p-pending-list");
    const p2pPendingTitle = ctx.$("p2p-pending-title");
    const btnP2pAdmitAll = ctx.$("btn-p2p-admit-all");

    if (p2pPendingSection && p2pPendingList) {
      if (count === 0) {
        p2pPendingSection.classList.add("hidden");
        p2pPendingList.replaceChildren();
      } else {
        p2pPendingSection.classList.remove("hidden");
        if (p2pPendingTitle) {
          p2pPendingTitle.textContent =
            count === 1 ? "1 guest waiting to join" : `${count} guests waiting to join`;
        }
        if (btnP2pAdmitAll) {
          btnP2pAdmitAll.classList.toggle("hidden", count < 2);
        }
        const frag = doc.createDocumentFragment();
        for (const guest of list) {
          frag.appendChild(makePendingGuestRow(guest));
        }
        p2pPendingList.replaceChildren(frag);
      }
    }

    const p2pKnockToast = ctx.$("p2p-knock-toast");
    if (p2pKnockToast) {
      if (count === 0 || modalOpen) {
        p2pKnockToast.classList.add("hidden");
        p2pKnockToast.replaceChildren();
        return;
      }

      p2pKnockToast.classList.remove("hidden");
      const frag = doc.createDocumentFragment();

      const head = doc.createElement("div");
      head.className = "p2p-knock-head";

      const titleWrap = doc.createElement("div");
      titleWrap.className = "p2p-knock-title-wrap";

      const dot = doc.createElement("span");
      dot.className = "p2p-knock-dot";
      dot.setAttribute("aria-hidden", "true");

      const title = doc.createElement("span");
      title.className = "p2p-knock-title";
      title.textContent =
        count === 1
          ? `Guest ${list[0].shortId || "GUEST"} wants to join`
          : `${count} guests waiting to join`;

      titleWrap.append(dot, title);

      const manageBtn = doc.createElement("button");
      manageBtn.type = "button";
      manageBtn.className = "mp-link-btn";
      manageBtn.textContent = "Settings";
      manageBtn.addEventListener("click", () => {
        void ctx.actions.openP2pShareModal?.({ autoStart: false });
      });

      head.append(titleWrap, manageBtn);
      frag.appendChild(head);

      const sub = doc.createElement("div");
      sub.className = "p2p-knock-sub";
      sub.textContent = "Live Preview on port 4000";
      frag.appendChild(sub);

      // Always render stable per-guest rows so Admit never shifts into Admit all under the cursor
      const rowsWrap = doc.createElement("div");
      rowsWrap.className = "p2p-knock-rows";
      const visible = list.slice(0, 3);
      for (const guest of visible) {
        rowsWrap.appendChild(makePendingGuestRow(guest));
      }
      frag.appendChild(rowsWrap);

      if (count > 3) {
        const more = doc.createElement("div");
        more.className = "p2p-knock-sub";
        more.textContent = `${count - 3} more waiting in Share settings`;
        frag.appendChild(more);
      }

      if (count >= 2) {
        const snapshotIds = list.map((g) => g.peerId);
        const footer = doc.createElement("div");
        footer.className = "p2p-knock-footer";

        const admitAllBtn = doc.createElement("button");
        admitAllBtn.type = "button";
        admitAllBtn.className = "btn sm";
        admitAllBtn.textContent = `Admit all (${snapshotIds.length})`;
        admitAllBtn.addEventListener("click", () => {
          if (!shareState.isP2pPendingActionArmed()) return;
          ctx.state.clusterManagerInstance?.admitAllPending(snapshotIds);
        });

        footer.appendChild(admitAllBtn);
        frag.appendChild(footer);
      }

      p2pKnockToast.replaceChildren(frag);
    }
  }

  function renderP2pShareUi(rawSt = shareState.getCurrentShareStateSnapshot()) {
    const proj = shareState.deriveShareProjection(rawSt);
    shareState.state.lastState = {
      shareState: proj.state,
      activeCluster: proj.activeCluster,
      activeClusterId: proj.activeClusterId,
      connectionState: proj.connectionState,
      signalingOffline: proj.signalingOffline,
      nodes: proj.liveNodes,
      isEphemeral: proj.isEphemeral,
      isPinnedPermanent: proj.isPinnedPermanent,
      clusterViewerCount: proj.viewerCount,
      localViewerCount: proj.viewerCount,
      activePeers: proj.activePeers,
      pendingPeers: proj.pendingPeers,
      approvalMode: proj.approvalMode,
      lastError: proj.error,
      vaultStatus: proj.vaultStatus,
    };

    const {
      state,
      signalingOffline,
      activeCluster,
      isMultiNode,
      isController,
      isMember,
      role,
      isNonWebMember,
      isEphemeral,
      isPinnedPermanent,
      viewerCount,
      activePeers,
      pendingPeers,
      approvalMode: mode,
    } = proj;
    const pendingCount = state === "live" ? pendingPeers.length : 0;
    const liveUrl = state === "live" && proj.shareUrl ? proj.shareUrl : "";
    const errMsg =
      shareState.state.modalTransientError ||
      (state === "error" && proj.error ? String(proj.error) : "");
    const hoverSupported = Boolean(ctx.actions.supportsDesktopLiveQrHover?.());

    renderToolbarControls?.(proj, pendingCount, liveUrl, errMsg, hoverSupported);

    const p2pLinkKindBadge = ctx.$("p2p-link-kind-badge");
    if (p2pLinkKindBadge) {
      if (activeCluster && state !== "off" && !isNonWebMember) {
        p2pLinkKindBadge.classList.remove("hidden");
        if (isPinnedPermanent) {
          p2pLinkKindBadge.textContent = "Permanent";
          p2pLinkKindBadge.className = "p2p-link-kind-badge is-perm";
        } else if (isEphemeral) {
          p2pLinkKindBadge.textContent = "Temporary";
          p2pLinkKindBadge.className = "p2p-link-kind-badge is-temp";
        } else {
          p2pLinkKindBadge.textContent = "Session";
          p2pLinkKindBadge.className = "p2p-link-kind-badge is-temp";
        }
      } else {
        p2pLinkKindBadge.classList.add("hidden");
      }
    }

    ctx.$("p2p-signaling-offline-row")?.classList.toggle(
      "hidden",
      !(state === "live" && signalingOffline)
    );

    const p2pAccessSegmented = ctx.$("p2p-access-segmented");
    if (p2pAccessSegmented) {
      p2pAccessSegmented.querySelectorAll("[data-access-mode]").forEach((btn) => {
        const isAct = btn.getAttribute("data-access-mode") === mode;
        btn.classList.toggle("active", isAct);
        btn.setAttribute("aria-checked", isAct ? "true" : "false");
        btn.disabled = isMember;
      });
    }
    const p2pAccessHint = ctx.$("p2p-access-hint");
    if (p2pAccessHint) {
      p2pAccessHint.textContent = isMember
        ? "Managed by control tab"
        : mode === "approval"
          ? "You approve each guest"
          : "Anyone with link can join";
    }
    ctx.$("p2p-access-multinode-note")?.classList.toggle(
      "hidden",
      !(isMultiNode && mode === "approval" && isController)
    );

    const badgeState = state === "live" && signalingOffline ? "starting" : state;
    const p2pStatusBadge = ctx.$("p2p-status-badge");
    if (p2pStatusBadge) p2pStatusBadge.className = `p2p-status-badge state-${badgeState}`;
    const p2pStatusDot = ctx.$("p2p-status-dot");
    if (p2pStatusDot) p2pStatusDot.className = `p2p-status-dot state-${badgeState}`;
    const p2pStatusText = ctx.$("p2p-status-text");
    if (p2pStatusText) {
      p2pStatusText.textContent = isNonWebMember
        ? role === "db"
          ? "Database node"
          : "Worker node"
        : state === "live"
          ? signalingOffline
            ? "Signaling offline"
            : isMember
              ? "Live (member)"
              : "Live"
          : state === "starting"
            ? "Starting..."
            : state === "error"
              ? "Error"
              : "Off";
    }
    const p2pViewerCount = ctx.$("p2p-viewer-count");
    if (p2pViewerCount) {
      p2pViewerCount.classList.toggle("hidden", isNonWebMember);
      p2pViewerCount.textContent = `${viewerCount} ${viewerCount === 1 ? "viewer" : "viewers"}`;
    }

    const p2pShareUrlEl = ctx.$("p2p-share-url");
    const btnP2pCopy = ctx.$("btn-p2p-copy");
    const linkP2pOpen = ctx.$("link-p2p-open");
    const p2pQrBox = ctx.$("p2p-qr-box");

    if (liveUrl) {
      if (p2pShareUrlEl && p2pShareUrlEl.value !== liveUrl) {
        p2pShareUrlEl.value = liveUrl;
        shareState.resetP2pCopyButton();
      }
      if (btnP2pCopy) btnP2pCopy.disabled = false;
      if (linkP2pOpen) {
        linkP2pOpen.href = liveUrl;
        linkP2pOpen.classList.remove("disabled");
        linkP2pOpen.removeAttribute("aria-disabled");
        linkP2pOpen.tabIndex = 0;
      }
      if (p2pQrBox && shareState.state.lastQrUrl !== liveUrl) {
        const renderModalQr = (renderFn) => {
          if (!p2pQrBox || resolveActiveLiveUrl() !== liveUrl) return;
          try {
            const svg = renderFn(liveUrl, { size: 140, fg: "#09090b", bg: "#ffffff" });
            p2pQrBox.classList.remove("is-empty");
            p2pQrBox.replaceChildren(svg);
            shareState.state.lastQrUrl = liveUrl;
          } catch (err) {
            shareState.setP2pQrPlaceholder("QR unavailable");
            ctx.actions.logVm?.(`[p2p-qr] Render error (${err?.message || err})`);
          }
        };
        if (ctx.state.p2pRenderQrSvg) {
          renderModalQr(ctx.state.p2pRenderQrSvg);
        } else {
          shareState.setP2pQrPlaceholder("Generating QR...");
          const ensureQr = ctx.actions.ensureQrSvgRenderer;
          if (ensureQr) {
            void ensureQr()
              .then((renderFn) => {
                if (renderFn) renderModalQr(renderFn);
              })
              .catch(() => {
                shareState.setP2pQrPlaceholder("QR unavailable");
              });
          }
        }
      }
    } else {
      if (p2pShareUrlEl) p2pShareUrlEl.value = "";
      shareState.resetP2pCopyButton();
      if (btnP2pCopy) btnP2pCopy.disabled = true;
      if (linkP2pOpen) {
        linkP2pOpen.href = "#";
        linkP2pOpen.classList.add("disabled");
        linkP2pOpen.setAttribute("aria-disabled", "true");
        linkP2pOpen.tabIndex = -1;
      }
      shareState.setP2pQrPlaceholder(
        state === "starting" ? "Generating QR..." : state === "error" ? "Unavailable" : "Not sharing"
      );
    }

    const btnP2pStop = ctx.$("btn-p2p-stop");
    if (btnP2pStop) {
      btnP2pStop.classList.toggle("hidden", isNonWebMember);
      btnP2pStop.disabled =
        isNonWebMember || (state === "off" && !shareState.state.actionInFlight);
      btnP2pStop.textContent =
        state === "starting"
          ? "Cancel"
          : isMultiNode && state === "live"
            ? "Stop serving from this tab"
            : "Stop";
    }
    const btnP2pRotate = ctx.$("btn-p2p-rotate");
    if (btnP2pRotate) {
      const hideRotate =
        isMember || shareState.state.unlockPromptPending || isNonWebMember;
      btnP2pRotate.classList.toggle("hidden", hideRotate);
      btnP2pRotate.disabled =
        state === "starting" || state === "off" || shareState.state.actionInFlight;
      btnP2pRotate.textContent =
        state === "error"
          ? "Retry"
          : shareState.state.rotateConfirmPending && isMultiNode
            ? "Confirm reset"
            : "Reset link";
    }
    ctx.$("p2p-rotate-warn")?.classList.toggle(
      "hidden",
      !(shareState.state.rotateConfirmPending && isMultiNode)
    );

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

  return {
    makePendingGuestRow,
    makeConnectedViewerRow,
    renderP2pConnectedViewers,
    renderP2pPendingAndToast,
    renderP2pShareUi,
  };
}
