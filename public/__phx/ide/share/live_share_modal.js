// Live Share modal controller handling sub-view transitions, Escape navigation,
// view rendering (main, promote, unlock, backup), and main modal actions.

import { createDefaultVaultStatus, nodeRoleLabel } from "./live_share_state.js";

const MODAL_VIEWS = ["main", "promote", "unlock", "backup"];
const RECOVERY_SCOPES = {
  promote: ["p2p-promote-pass", "p2p-promote-recovery-code", "p2p-promote-recovery-box"],
  unlock: ["p2p-replace-vault-pass", "p2p-replace-recovery-code", "p2p-replace-recovery-box"],
  backup: ["p2p-export-pass", "p2p-export-recovery-code", "p2p-export-recovery-box"],
};

export function createLiveShareModalController(ctx, shareState) {
  const getActiveView = () => ctx.$("p2p-modal-card")?.dataset?.view || shareState.state.modalView;
  const isP2pShareModalOpen = () => Boolean(ctx.$("p2p-share-modal") && !ctx.$("p2p-share-modal").classList.contains("hidden"));

  function clearP2pSubViewInputs(scope = "all") {
    const targets = scope === "all" ? Object.keys(RECOVERY_SCOPES) : RECOVERY_SCOPES[scope] ? [scope] : [];
    for (const key of targets) {
      const [passId, codeId, boxId] = RECOVERY_SCOPES[key];
      shareState.clearInputs([passId]);
      shareState.setText(codeId, "");
      shareState.setHidden(boxId, true);
      if (key === "unlock") shareState.state.showReplaceVaultBox = false;
      if (key === "backup") {
        shareState.clearInputs(["p2p-import-pass", "p2p-import-file"]);
        shareState.state.importFileText = "";
      }
    }
  }

  function setP2pModalView(nextView, { backupTab = null, focusPrimary = true } = {}) {
    const prevView = shareState.state.modalView;
    shareState.state.modalView = nextView;
    if (backupTab === "export" || backupTab === "import") shareState.state.backupTab = backupTab;
    Object.assign(shareState.state, { modalTransientError: "", rotateConfirmPending: false });
    shareState.setP2pPromoteError("");
    shareState.setP2pBackupMessage("");
    if (prevView !== nextView && prevView !== "main") clearP2pSubViewInputs(prevView);

    const promoteName = ctx.$("p2p-promote-name");
    if (nextView === "promote" && promoteName && !promoteName.value.trim()) {
      promoteName.value = shareState.getActiveProjectName();
    }
    shareState.scrollModalTop();
    shareState.renderUi();
    if (!focusPrimary) return;
    setTimeout(() => {
      const v = getActiveView();
      const target = v === "promote" ? "p2p-promote-name"
        : v === "unlock" ? "p2p-unlock-pass"
        : v === "backup" ? (shareState.state.backupTab === "export" ? "p2p-export-pass" : "p2p-import-file")
        : null;
      if (target) ctx.$(target)?.focus();
    }, 0);
  }

  function closeP2pShareModal(opts = null) {
    if (opts && opts.stop === true) return void ctx.actions.stopP2pShare?.({ closeModal: true });
    shareState.resetP2pCopyButton();
    Object.assign(shareState.state, {
      modalView: "main", backupTab: "export", unlockPromptPending: false,
      unlockUserBack: false, rotateConfirmPending: false, modalTransientError: "",
    });
    clearP2pSubViewInputs("all");
    shareState.setP2pPromoteError("");
    shareState.setP2pBackupMessage("");
    shareState.scrollModalTop();
    shareState.setHidden("p2p-share-modal", true);
    ctx.stores.modalManager?.noteClosed?.("p2pShare", { restoreFocus: opts?.restoreFocus !== false });
    shareState.renderUi();
  }

  function handleP2pModalEscape() {
    const view = getActiveView();
    if (view === "promote" || view === "backup") setP2pModalView("main", { focusPrimary: false });
    else closeP2pShareModal();
  }

  function renderP2pModalViews(proj, errMsg) {
    const vs = proj.vaultStatus || createDefaultVaultStatus();
    const vaultChanged = Boolean(vs.vaultChangedInAnotherTab);
    if (vaultChanged && !shareState.state.lastVaultChanged) shareState.state.unlockUserBack = false;
    shareState.state.lastVaultChanged = vaultChanged;

    const tainted = shareState.isSessionTainted();
    const preferredCid = !tainted ? ctx.state.workspaceDbInstance?.getPreferredClusterId?.() || null : null;
    const unlockRequired = Boolean(
      !tainted && !proj.isNonWebMember &&
      (shareState.state.unlockPromptPending || vaultChanged || (proj.state === "off" && preferredCid && vs.needsUnlock))
    );
    const canPromote = Boolean(
      !tainted && !proj.isNonWebMember && proj.activeCluster && proj.state !== "off" && !proj.isPinnedPermanent && proj.isController
    );
    const canBackup = Boolean(!proj.isNonWebMember && proj.isPinnedPermanent && proj.state !== "off");

    let view = shareState.state.modalView;
    if (unlockRequired && !(proj.state === "live" && shareState.state.unlockUserBack)) view = "unlock";
    else if ((view === "unlock" && !unlockRequired) || (view === "promote" && !canPromote) || (view === "backup" && !canBackup)) view = "main";
    shareState.state.modalView = view;

    const modalCard = ctx.$("p2p-modal-card");
    if (modalCard) modalCard.dataset.view = view;
    ctx.$("p2p-share-modal")?.setAttribute("aria-labelledby", view === "main" ? "p2p-share-title" : "p2p-sub-title");

    const isMain = view === "main";
    shareState.setHiddenMany({ "p2p-header-main": !isMain, "p2p-header-sub": isMain });
    for (const v of MODAL_VIEWS) shareState.setHidden(`p2p-view-${v}`, view !== v);
    if (!isMain) {
      shareState.setHidden("btn-p2p-sub-back", !(view !== "unlock" || proj.state === "live"));
      const subTitles = {
        promote: "Save as permanent link",
        unlock: vaultChanged ? "Vault changed" : "Unlock saved link",
        backup: "Backup and restore",
      };
      if (subTitles[view]) shareState.setText("p2p-sub-title", subTitles[view]);
    }
    shareState.setErrorBox("p2p-share-error", isMain ? errMsg : "");
    shareState.setErrorBox("p2p-unlock-error", view === "unlock" ? errMsg : "");

    if (isMain) {
      const isNonWeb = Boolean(proj.isNonWebMember);
      shareState.setHiddenMany({ "p2p-nonweb-panel": !isNonWeb, "p2p-url-section": isNonWeb, "p2p-main-grid": isNonWeb });
      if (isNonWeb) {
        return shareState.setText(
          "p2p-nonweb-copy",
          `This tab is connected as a ${nodeRoleLabel(proj.role)} and does not serve web previews.`
        );
      }
      const showPerm = Boolean(proj.isPinnedPermanent && proj.state !== "off");
      const showEphem = Boolean(!showPerm && proj.activeCluster && proj.state !== "off");
      shareState.setHiddenMany({
        "p2p-permanence-section": !showPerm && !showEphem,
        "p2p-ephemeral-strip": !showEphem,
        "p2p-permanent-strip": !showPerm,
      });
      if (showEphem) {
        shareState.setText(
          "p2p-ephemeral-copy",
          tainted ? "Temporary link only for imported code. Reload to save permanent links." : "Temporary link for this tab"
        );
        shareState.setHidden("btn-p2p-promote-toggle", tainted || !proj.isController);
      }
      if (showPerm) {
        shareState.setText("p2p-permanent-copy", shareState.state.promoteBindingNote || "Permanent link saved on this device");
      }
      return;
    }

    if (view === "promote") {
      const unlocked = vs.mode === "encrypted_idb" && !vs.locked;
      shareState.setHiddenMany({ "p2p-promote-unlocked-note": !unlocked, "p2p-promote-pass-wrap": unlocked });
      if (!unlocked) {
        const hasExisting = Boolean(vs.hasEncryptedVault);
        shareState.setText("p2p-promote-pass-label", hasExisting ? "Unlock your browser vault" : "Vault passphrase");
        shareState.setText(
          "p2p-promote-pass-hint",
          hasExisting
            ? "Enter your existing browser vault passphrase to save this permanent link."
            : "Protects this link's key in your browser. You can export an encrypted backup file anytime to move it to another device."
        );
        const pass = ctx.$("p2p-promote-pass");
        if (pass) {
          pass.placeholder = hasExisting ? "Enter your vault passphrase" : "At least 10 characters";
          pass.autocomplete = hasExisting ? "current-password" : "new-password";
        }
        shareState.setHidden("btn-p2p-promote-gen-key", hasExisting);
      }
      return;
    }

    if (view === "unlock") {
      shareState.setText(
        "p2p-unlock-copy",
        vaultChanged
          ? "Your browser vault changed in another tab. Enter the current passphrase to unlock."
          : "This project is linked to a saved permanent address. Enter your browser vault passphrase to restore the same link."
      );
      shareState.setHidden("p2p-replace-vault-box", !shareState.state.showReplaceVaultBox);
      return;
    }

    if (view === "backup") {
      const activeTab = shareState.state.backupTab === "import" ? "import" : "export";
      shareState.setSegmented("p2p-backup-tabs", "data-backup-tab", activeTab, { ariaAttr: "aria-selected" });
      shareState.setHiddenMany({
        "p2p-backup-export-pane": activeTab !== "export",
        "p2p-backup-import-pane": activeTab !== "import",
      });
    }
  }

  async function openP2pShareModal({ autoStart = true, forceEphemeral = false } = {}) {
    ctx.actions.closeAllDropdowns?.();
    ctx.actions.closeMobileSheetsAndDrawer?.();
    ctx.actions.setMachinePopoverOpen?.(false);
    ctx.actions.hideLiveQrHoverPopover?.();
    Object.assign(shareState.state, { modalView: "main", unlockUserBack: false });
    shareState.scrollModalTop();
    shareState.setHidden("p2p-share-modal", false);
    ctx.stores.modalManager?.noteOpened?.("p2pShare");
    shareState.renderUi(!ctx.state.clusterManagerInstance && autoStart ? shareState.createEmptyState({ shareState: "starting" }) : undefined);

    await shareState.runAction({
      preRender: true,
      respectCancel: true,
      run: async ({ myCancelGen, isCancelled }) => {
        const { manager } = await ctx.actions.getClusterSuite();
        manager.setVm(ctx.state.vm);
        if (isCancelled()) return;
        const cur = manager.getState();
        const curProj = shareState.deriveShareProjection(cur);
        shareState.renderUi(cur);
        if (autoStart && !curProj.isNonWebMember && (cur.shareState === "off" || cur.shareState === "error" || cur.signalingOffline)) {
          await ctx.actions.startUnifiedLiveShare?.({ forceEphemeral, myCancelGen });
        }
        if (shareState.state.modalView === "unlock") setTimeout(() => ctx.$("p2p-unlock-pass")?.focus(), 0);
      },
      onError: (err) => {
        shareState.state.modalTransientError = err?.message || String(err);
        ctx.actions.logVm?.(`[live-share] Start failed (${shareState.state.modalTransientError})`);
      },
    });
  }

  const btnResume = ctx.$("btn-p2p-resume-signal");
  btnResume?.addEventListener("click", async () => {
    const cid = ctx.state.clusterManagerInstance?.getState()?.activeClusterId;
    if (!cid) return;
    shareState.state.modalTransientError = "";
    await shareState.withDisabled(btnResume, async () => {
      try { await ctx.state.clusterManagerInstance.resumeSignaling(cid); }
      catch (err) { shareState.state.modalTransientError = err?.message || "Failed to reconnect signaling"; }
    }, { renderAfter: true });
  });

  shareState.bindSegmented("p2p-access-segmented", "data-access-mode", ["approval", "secret", "open"], (mode) =>
    ctx.actions.setP2pApprovalMode?.(mode)
  );
  shareState.onClick("btn-p2p-admit-all", () => {
    if (shareState.isP2pPendingActionArmed()) {
      ctx.state.clusterManagerInstance?.admitAllPending(shareState.state.displayedPendingIds.slice());
    }
  });
  shareState.onClick("btn-p2p-sub-back", () => {
    if (getActiveView() === "unlock") shareState.state.unlockUserBack = true;
    setP2pModalView("main", { focusPrimary: false });
  });

  const openClusterConsole = () => { closeP2pShareModal(); void ctx.actions.openClusterConsoleModal?.(); };
  shareState.onClick("btn-p2p-nonweb-cluster", openClusterConsole);
  shareState.onClick("btn-p2p-scale-up", openClusterConsole);
  shareState.onClick("btn-p2p-modal-close", () => closeP2pShareModal());
  shareState.onClick("btn-p2p-done", () => closeP2pShareModal());
  shareState.onClick("btn-p2p-stop", () => void ctx.actions.stopP2pShare?.({ closeModal: true }));

  const p2pShareModal = ctx.$("p2p-share-modal");
  p2pShareModal?.addEventListener("click", (ev) => { if (ev.target === p2pShareModal) closeP2pShareModal(); });

  const urlEl = ctx.$("p2p-share-url");
  urlEl?.addEventListener("click", () => { if (urlEl.value) urlEl.select(); });
  const linkOpen = ctx.$("link-p2p-open");
  linkOpen?.addEventListener("click", (ev) => { if (linkOpen.classList.contains("disabled")) ev.preventDefault(); });

  const btnCopy = ctx.$("btn-p2p-copy");
  btnCopy?.addEventListener("click", async () => {
    const url = urlEl?.value || "";
    if (!url || !(await shareState.copyText(url, urlEl))) return;
    shareState.resetP2pCopyButton();
    shareState.flashButtonCopied(btnCopy, "Copy link", 1800, "copyTimer");
  });

  shareState.onClick("btn-p2p-rotate", async () => {
    if (shareState.state.actionInFlight) return;
    const proj = shareState.deriveShareProjection(shareState.getCurrentShareStateSnapshot());
    if (proj.state === "error") return void (await openP2pShareModal({ autoStart: true }));
    const mgr = ctx.state.clusterManagerInstance;
    if (!mgr || !proj.activeClusterId) return;
    if (proj.isMultiNode && !shareState.state.rotateConfirmPending) {
      shareState.state.rotateConfirmPending = true;
      return shareState.renderUi();
    }
    Object.assign(shareState.state, { rotateConfirmPending: false, modalTransientError: "" });
    shareState.resetP2pCopyButton();
    shareState.resetPreviewShareCopyFeedback();
    await shareState.runAction({
      preRender: true,
      run: () => mgr.rotateViewerKey(),
      onError: (err) => {
        shareState.state.modalTransientError = err?.message || String(err);
        ctx.actions.logVm?.(`[live-share] Reset link failed (${shareState.state.modalTransientError})`);
      },
    });
  });

  shareState.onClick("btn-p2p-open-keys", async () => {
    closeP2pShareModal();
    const suite = await ctx.actions.getClusterSuite?.().catch(() => null);
    if (suite?.console) { suite.console.open(); suite.console.switchTab("keys"); }
  });

  ctx.stores.modalManager?.registerModal?.("p2pShare", {
    el: p2pShareModal, isOpen: isP2pShareModalOpen, close: handleP2pModalEscape, closeOnVmTeardown: false,
  });

  const modalApi = {
    isP2pShareModalOpen, clearP2pSubViewInputs, setP2pModalView,
    handleP2pModalEscape, renderP2pModalViews, closeP2pShareModal, openP2pShareModal,
  };
  ctx.register(modalApi);
  return modalApi;
}
