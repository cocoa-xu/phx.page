// Live Share modal controller handling sub-view transitions, Escape navigation,
// view rendering (main, promote, unlock, backup), and main modal actions.

import { createDefaultVaultStatus } from "./live_share_state.js";

export function createLiveShareModalController(ctx, shareState) {
  function isP2pShareModalOpen() {
    const modal = ctx.$("p2p-share-modal");
    return Boolean(modal && !modal.classList.contains("hidden"));
  }

  function clearP2pSubViewInputs(scope = "all") {
    if (scope === "all" || scope === "promote") {
      const pass = ctx.$("p2p-promote-pass");
      const code = ctx.$("p2p-promote-recovery-code");
      if (pass) pass.value = "";
      if (code) code.textContent = "";
      ctx.$("p2p-promote-recovery-box")?.classList.add("hidden");
    }
    if (scope === "all" || scope === "unlock") {
      shareState.state.showReplaceVaultBox = false;
      const pass = ctx.$("p2p-replace-vault-pass");
      const code = ctx.$("p2p-replace-recovery-code");
      if (pass) pass.value = "";
      if (code) code.textContent = "";
      ctx.$("p2p-replace-recovery-box")?.classList.add("hidden");
    }
    if (scope === "all" || scope === "backup") {
      const exportPass = ctx.$("p2p-export-pass");
      const exportCode = ctx.$("p2p-export-recovery-code");
      const importPass = ctx.$("p2p-import-pass");
      const importFile = ctx.$("p2p-import-file");
      if (exportPass) exportPass.value = "";
      if (exportCode) exportCode.textContent = "";
      ctx.$("p2p-export-recovery-box")?.classList.add("hidden");
      if (importPass) importPass.value = "";
      if (importFile) importFile.value = "";
      shareState.state.importFileText = "";
    }
  }

  function setP2pModalView(nextView, { backupTab = null, focusPrimary = true } = {}) {
    const prevView = shareState.state.modalView;
    shareState.state.modalView = nextView;
    if (backupTab === "export" || backupTab === "import") {
      shareState.state.backupTab = backupTab;
    }
    shareState.state.modalTransientError = "";
    shareState.state.rotateConfirmPending = false;
    shareState.setP2pPromoteError("");
    shareState.setP2pBackupMessage("");
    if (prevView !== nextView) {
      if (prevView === "promote") clearP2pSubViewInputs("promote");
      if (prevView === "unlock") clearP2pSubViewInputs("unlock");
      if (prevView === "backup") clearP2pSubViewInputs("backup");
    }
    const p2pPromoteName = ctx.$("p2p-promote-name");
    if (nextView === "promote" && p2pPromoteName && !p2pPromoteName.value.trim()) {
      p2pPromoteName.value = shareState.getActiveProjectName();
    }
    const p2pModalCard = ctx.$("p2p-modal-card");
    if (p2pModalCard) {
      p2pModalCard.scrollTop = 0;
    }
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    if (!focusPrimary) return;
    setTimeout(() => {
      const activeView = ctx.$("p2p-modal-card")?.dataset?.view || shareState.state.modalView;
      if (activeView === "promote") {
        ctx.$("p2p-promote-name")?.focus();
      } else if (activeView === "unlock") {
        ctx.$("p2p-unlock-pass")?.focus();
      } else if (activeView === "backup") {
        if (shareState.state.backupTab === "export") {
          ctx.$("p2p-export-pass")?.focus();
        } else {
          ctx.$("p2p-import-file")?.focus();
        }
      }
    }, 0);
  }

  function closeP2pShareModal(opts = null) {
    if (opts && opts.stop === true) {
      void ctx.actions.stopP2pShare?.({ closeModal: true });
      return;
    }
    shareState.resetP2pCopyButton();
    shareState.state.modalView = "main";
    shareState.state.backupTab = "export";
    shareState.state.unlockPromptPending = false;
    shareState.state.unlockUserBack = false;
    shareState.state.rotateConfirmPending = false;
    shareState.state.modalTransientError = "";
    clearP2pSubViewInputs("all");
    shareState.setP2pPromoteError("");
    shareState.setP2pBackupMessage("");
    const p2pModalCard = ctx.$("p2p-modal-card");
    if (p2pModalCard) p2pModalCard.scrollTop = 0;
    ctx.$("p2p-share-modal")?.classList.add("hidden");
    ctx.stores.modalManager?.noteClosed?.("p2pShare", {
      restoreFocus: opts?.restoreFocus !== false,
    });
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
  }

  function handleP2pModalEscape() {
    const activeView = ctx.$("p2p-modal-card")?.dataset?.view || shareState.state.modalView;
    if (activeView === "promote" || activeView === "backup") {
      setP2pModalView("main", { focusPrimary: false });
      return;
    }
    closeP2pShareModal();
  }

  function renderP2pModalViews(proj, errMsg) {
    const vs = proj.vaultStatus || createDefaultVaultStatus();
    const vaultChanged = Boolean(vs.vaultChangedInAnotherTab);
    if (vaultChanged && !shareState.state.lastVaultChanged) {
      shareState.state.unlockUserBack = false;
    }
    shareState.state.lastVaultChanged = vaultChanged;

    const tainted = shareState.isSessionTainted();
    const preferredCid = !tainted
      ? ctx.state.workspaceDbInstance?.getPreferredClusterId?.() || null
      : null;
    const unlockRequired = Boolean(
      !tainted &&
        !proj.isNonWebMember &&
        (shareState.state.unlockPromptPending ||
          vaultChanged ||
          (proj.state === "off" && preferredCid && vs.needsUnlock))
    );
    const canPromoteNow = Boolean(
      !tainted &&
        !proj.isNonWebMember &&
        proj.activeCluster &&
        proj.state !== "off" &&
        !proj.isPinnedPermanent &&
        proj.isController
    );
    const canBackupNow = Boolean(
      !proj.isNonWebMember && proj.isPinnedPermanent && proj.state !== "off"
    );

    let effectiveView = shareState.state.modalView;
    if (unlockRequired && !(proj.state === "live" && shareState.state.unlockUserBack)) {
      effectiveView = "unlock";
    } else if (effectiveView === "unlock" && !unlockRequired) {
      effectiveView = "main";
    } else if (effectiveView === "promote" && !canPromoteNow) {
      effectiveView = "main";
    } else if (effectiveView === "backup" && !canBackupNow) {
      effectiveView = "main";
    }
    shareState.state.modalView = effectiveView;

    const p2pModalCard = ctx.$("p2p-modal-card");
    const p2pShareModal = ctx.$("p2p-share-modal");
    if (p2pModalCard) {
      p2pModalCard.dataset.view = effectiveView;
    }
    if (p2pShareModal) {
      p2pShareModal.setAttribute(
        "aria-labelledby",
        effectiveView === "main" ? "p2p-share-title" : "p2p-sub-title"
      );
    }

    const isMain = effectiveView === "main";
    ctx.$("p2p-header-main")?.classList.toggle("hidden", !isMain);
    ctx.$("p2p-header-sub")?.classList.toggle("hidden", isMain);
    ctx.$("p2p-view-main")?.classList.toggle("hidden", effectiveView !== "main");
    ctx.$("p2p-view-promote")?.classList.toggle("hidden", effectiveView !== "promote");
    ctx.$("p2p-view-unlock")?.classList.toggle("hidden", effectiveView !== "unlock");
    ctx.$("p2p-view-backup")?.classList.toggle("hidden", effectiveView !== "backup");

    if (!isMain) {
      const showBack = effectiveView !== "unlock" || proj.state === "live";
      ctx.$("btn-p2p-sub-back")?.classList.toggle("hidden", !showBack);
      const p2pSubTitle = ctx.$("p2p-sub-title");
      if (p2pSubTitle) {
        if (effectiveView === "promote") {
          p2pSubTitle.textContent = "Save as permanent link";
        } else if (effectiveView === "unlock") {
          p2pSubTitle.textContent = vaultChanged ? "Vault changed" : "Unlock saved link";
        } else if (effectiveView === "backup") {
          p2pSubTitle.textContent = "Backup and restore";
        }
      }
    }

    const p2pShareError = ctx.$("p2p-share-error");
    if (p2pShareError) {
      const showMainErr = effectiveView === "main" && Boolean(errMsg);
      p2pShareError.textContent = showMainErr ? errMsg : "";
      p2pShareError.classList.toggle("hidden", !showMainErr);
    }
    const p2pUnlockError = ctx.$("p2p-unlock-error");
    if (p2pUnlockError) {
      const showUnlockErr = effectiveView === "unlock" && Boolean(errMsg);
      p2pUnlockError.textContent = showUnlockErr ? errMsg : "";
      p2pUnlockError.classList.toggle("hidden", !showUnlockErr);
    }

    if (effectiveView === "main") {
      const isNonWeb = Boolean(proj.isNonWebMember);
      ctx.$("p2p-nonweb-panel")?.classList.toggle("hidden", !isNonWeb);
      ctx.$("p2p-url-section")?.classList.toggle("hidden", isNonWeb);
      ctx.$("p2p-main-grid")?.classList.toggle("hidden", isNonWeb);
      if (isNonWeb) {
        const p2pNonwebCopy = ctx.$("p2p-nonweb-copy");
        if (p2pNonwebCopy) {
          p2pNonwebCopy.textContent =
            proj.role === "db"
              ? "This tab is connected as a Database node and does not serve web previews."
              : "This tab is connected as a Worker node and does not serve web previews.";
        }
        return;
      }

      const showPermanentStrip = Boolean(proj.isPinnedPermanent && proj.state !== "off");
      const showEphemeralStrip = Boolean(
        !showPermanentStrip && proj.activeCluster && proj.state !== "off"
      );
      ctx.$("p2p-permanence-section")?.classList.toggle(
        "hidden",
        !showPermanentStrip && !showEphemeralStrip
      );

      const p2pEphemeralStrip = ctx.$("p2p-ephemeral-strip");
      if (p2pEphemeralStrip) {
        p2pEphemeralStrip.classList.toggle("hidden", !showEphemeralStrip);
        if (showEphemeralStrip) {
          const p2pEphemeralCopy = ctx.$("p2p-ephemeral-copy");
          const btnP2pPromoteToggle = ctx.$("btn-p2p-promote-toggle");
          if (tainted) {
            if (p2pEphemeralCopy) {
              p2pEphemeralCopy.textContent =
                "Temporary link only for imported code. Reload to save permanent links.";
            }
            btnP2pPromoteToggle?.classList.add("hidden");
          } else {
            if (p2pEphemeralCopy) {
              p2pEphemeralCopy.textContent = "Temporary link for this tab";
            }
            btnP2pPromoteToggle?.classList.toggle("hidden", !proj.isController);
          }
        }
      }

      const p2pPermanentStrip = ctx.$("p2p-permanent-strip");
      if (p2pPermanentStrip) {
        p2pPermanentStrip.classList.toggle("hidden", !showPermanentStrip);
        const p2pPermanentCopy = ctx.$("p2p-permanent-copy");
        if (showPermanentStrip && p2pPermanentCopy) {
          p2pPermanentCopy.textContent =
            shareState.state.promoteBindingNote || "Permanent link saved on this device";
        }
      }
      return;
    }

    if (effectiveView === "promote") {
      const isVaultUnlocked = vs.mode === "encrypted_idb" && !vs.locked;
      ctx.$("p2p-promote-unlocked-note")?.classList.toggle("hidden", !isVaultUnlocked);
      ctx.$("p2p-promote-pass-wrap")?.classList.toggle("hidden", isVaultUnlocked);
      if (!isVaultUnlocked) {
        const hasExisting = Boolean(vs.hasEncryptedVault);
        const label = ctx.$("p2p-promote-pass-label");
        const hint = ctx.$("p2p-promote-pass-hint");
        const pass = ctx.$("p2p-promote-pass");
        if (label) {
          label.textContent = hasExisting ? "Unlock your browser vault" : "Vault passphrase";
        }
        if (hint) {
          hint.textContent = hasExisting
            ? "Enter your existing browser vault passphrase to save this permanent link."
            : "Protects this link's key in your browser. You can export an encrypted backup file anytime to move it to another device.";
        }
        if (pass) {
          pass.placeholder = hasExisting
            ? "Enter your vault passphrase"
            : "At least 10 characters";
          pass.autocomplete = hasExisting ? "current-password" : "new-password";
        }
        ctx.$("btn-p2p-promote-gen-key")?.classList.toggle("hidden", hasExisting);
      }
      return;
    }

    if (effectiveView === "unlock") {
      const p2pUnlockCopy = ctx.$("p2p-unlock-copy");
      if (p2pUnlockCopy) {
        p2pUnlockCopy.textContent = vaultChanged
          ? "Your browser vault changed in another tab. Enter the current passphrase to unlock."
          : "This project is linked to a saved permanent address. Enter your browser vault passphrase to restore the same link.";
      }
      ctx.$("p2p-replace-vault-box")?.classList.toggle(
        "hidden",
        !shareState.state.showReplaceVaultBox
      );
      return;
    }

    if (effectiveView === "backup") {
      const activeTab = shareState.state.backupTab === "import" ? "import" : "export";
      ctx.$("p2p-backup-tabs")
        ?.querySelectorAll("[data-backup-tab]")
        .forEach((btn) => {
          const isAct = btn.getAttribute("data-backup-tab") === activeTab;
          btn.classList.toggle("active", isAct);
          btn.setAttribute("aria-selected", isAct ? "true" : "false");
        });
      ctx.$("p2p-backup-export-pane")?.classList.toggle("hidden", activeTab !== "export");
      ctx.$("p2p-backup-import-pane")?.classList.toggle("hidden", activeTab !== "import");
    }
  }

  async function openP2pShareModal({ autoStart = true, forceEphemeral = false } = {}) {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.closeMobileSheetsAndDrawer?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    shareState.state.modalView = "main";
    shareState.state.unlockUserBack = false;
    const p2pModalCard = ctx.$("p2p-modal-card");
    if (p2pModalCard) p2pModalCard.scrollTop = 0;
    ctx.$("p2p-share-modal")?.classList.remove("hidden");
    ctx.stores.modalManager?.noteOpened?.("p2pShare");

    if (!ctx.state.clusterManagerInstance && autoStart) {
      ctx.actions.renderP2pShareUi?.(shareState.createEmptyState({ shareState: "starting" }));
    } else {
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }

    if (shareState.state.actionInFlight) return;
    const myCancelGen = ctx.state.p2pCancelGen;
    const myActionGen = ++shareState.state.actionGen;
    shareState.state.actionInFlight = true;
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    try {
      const { manager } = await ctx.actions.getClusterSuite();
      manager.setVm(ctx.state.vm);
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      const cur = manager.getState();
      const curProj = shareState.deriveShareProjection(cur);
      ctx.actions.renderP2pShareUi?.(cur);
      if (
        autoStart &&
        !curProj.isNonWebMember &&
        (cur.shareState === "off" || cur.shareState === "error" || cur.signalingOffline)
      ) {
        await ctx.actions.startUnifiedLiveShare?.({ forceEphemeral, myCancelGen });
      }
      if (shareState.state.modalView === "unlock") {
        setTimeout(() => ctx.$("p2p-unlock-pass")?.focus(), 0);
      }
    } catch (err) {
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      const msg = err?.message || String(err);
      shareState.state.modalTransientError = msg;
      ctx.actions.logVm?.(`[live-share] Start failed (${msg})`);
    } finally {
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  }

  // Bind main modal controls inside factory
  const btnP2pResumeSignal = ctx.$("btn-p2p-resume-signal");
  btnP2pResumeSignal?.addEventListener("click", async () => {
    const cur = ctx.state.clusterManagerInstance?.getState();
    if (!cur?.activeClusterId) return;
    btnP2pResumeSignal.disabled = true;
    shareState.state.modalTransientError = "";
    try {
      await ctx.state.clusterManagerInstance.resumeSignaling(cur.activeClusterId);
    } catch (err) {
      shareState.state.modalTransientError = err?.message || "Failed to reconnect signaling";
    } finally {
      btnP2pResumeSignal.disabled = false;
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  ctx.$("p2p-access-segmented")?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-access-mode]");
    if (!btn || btn.disabled) return;
    const nextMode = btn.getAttribute("data-access-mode");
    if (nextMode === "approval" || nextMode === "open") {
      ctx.actions.setP2pApprovalMode?.(nextMode);
    }
  });

  ctx.$("btn-p2p-admit-all")?.addEventListener("click", () => {
    if (!shareState.isP2pPendingActionArmed()) return;
    ctx.state.clusterManagerInstance?.admitAllPending(
      shareState.state.displayedPendingIds.slice()
    );
  });

  ctx.$("btn-p2p-sub-back")?.addEventListener("click", () => {
    const activeView = ctx.$("p2p-modal-card")?.dataset?.view || shareState.state.modalView;
    if (activeView === "unlock") {
      shareState.state.unlockUserBack = true;
    }
    setP2pModalView("main", { focusPrimary: false });
  });

  ctx.$("btn-p2p-nonweb-cluster")?.addEventListener("click", () => {
    closeP2pShareModal();
    void ctx.actions.openClusterConsoleModal?.();
  });

  ctx.$("btn-p2p-modal-close")?.addEventListener("click", () => closeP2pShareModal());
  ctx.$("btn-p2p-done")?.addEventListener("click", () => closeP2pShareModal());
  const p2pShareModal = ctx.$("p2p-share-modal");
  p2pShareModal?.addEventListener("click", (ev) => {
    if (ev.target === p2pShareModal) closeP2pShareModal();
  });

  const p2pShareUrlEl = ctx.$("p2p-share-url");
  p2pShareUrlEl?.addEventListener("click", () => {
    if (p2pShareUrlEl.value) p2pShareUrlEl.select();
  });

  const linkP2pOpen = ctx.$("link-p2p-open");
  linkP2pOpen?.addEventListener("click", (ev) => {
    if (linkP2pOpen.classList.contains("disabled")) {
      ev.preventDefault();
    }
  });

  const btnP2pCopy = ctx.$("btn-p2p-copy");
  btnP2pCopy?.addEventListener("click", async () => {
    const url = p2pShareUrlEl?.value || "";
    if (!url) return;
    const copied = await shareState.copyText(url, p2pShareUrlEl);
    if (!copied) return;
    shareState.resetP2pCopyButton();
    btnP2pCopy.textContent = "Copied";
    shareState.state.copyTimer = setTimeout(() => {
      shareState.state.copyTimer = null;
      const btn = ctx.$("btn-p2p-copy");
      if (btn) btn.textContent = "Copy link";
    }, 1800);
  });

  ctx.$("btn-p2p-stop")?.addEventListener("click", () => {
    void ctx.actions.stopP2pShare?.({ closeModal: true });
  });

  ctx.$("btn-p2p-rotate")?.addEventListener("click", async () => {
    if (shareState.state.actionInFlight) return;
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    if (proj.state === "error") {
      await openP2pShareModal({ autoStart: true });
      return;
    }
    const mgr = ctx.state.clusterManagerInstance;
    if (!mgr || !proj.activeClusterId) return;
    if (proj.isMultiNode && !shareState.state.rotateConfirmPending) {
      shareState.state.rotateConfirmPending = true;
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
      return;
    }
    shareState.state.rotateConfirmPending = false;
    shareState.state.modalTransientError = "";
    const myActionGen = ++shareState.state.actionGen;
    shareState.state.actionInFlight = true;
    shareState.resetP2pCopyButton();
    shareState.resetPreviewShareCopyFeedback();
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    try {
      await mgr.rotateViewerKey();
    } catch (err) {
      shareState.state.modalTransientError = err?.message || String(err);
      ctx.actions.logVm?.(
        `[live-share] Reset link failed (${shareState.state.modalTransientError})`
      );
    } finally {
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  ctx.$("btn-p2p-open-keys")?.addEventListener("click", async () => {
    closeP2pShareModal();
    const suite = await ctx.actions.getClusterSuite?.().catch(() => null);
    if (suite?.console) {
      suite.console.open();
      suite.console.switchTab("keys");
    }
  });

  ctx.$("btn-p2p-scale-up")?.addEventListener("click", () => {
    closeP2pShareModal();
    void ctx.actions.openClusterConsoleModal?.();
  });

  ctx.stores.modalManager?.registerModal?.("p2pShare", {
    el: p2pShareModal,
    isOpen: isP2pShareModalOpen,
    close: handleP2pModalEscape,
    closeOnVmTeardown: false,
  });

  const modalApi = {
    isP2pShareModalOpen,
    clearP2pSubViewInputs,
    setP2pModalView,
    handleP2pModalEscape,
    renderP2pModalViews,
    closeP2pShareModal,
    openP2pShareModal,
  };

  ctx.register(modalApi);

  return modalApi;
}
