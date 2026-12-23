// Vault promote-to-permanent, unlock/replace vault, and .phx-vault.json backup
// export/import view handlers inside the Live Share modal.

import {
  MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH,
  MIN_NEW_VAULT_PASSPHRASE_LENGTH,
  plural,
} from "./live_share_state.js";

export function bindLiveShareVaultViews(ctx, shareState, modalApi) {
  function bindRecoveryKeyPair(prefix, passInputId) {
    const codeId = `p2p-${prefix}-recovery-code`;
    shareState.onClick(`btn-p2p-${prefix}-gen-key`, async () => {
      const { cryptoMod } = await ctx.actions.getClusterSuite();
      const key = cryptoMod.generateRecoveryKey();
      const passInput = ctx.$(passInputId);
      if (passInput) passInput.value = key;
      shareState.setText(codeId, key);
      shareState.setHidden(`p2p-${prefix}-recovery-box`, false);
    });
    const copyBtn = ctx.$(`btn-p2p-${prefix}-copy-key`);
    copyBtn?.addEventListener("click", async () => {
      const key = ctx.$(codeId)?.textContent || "";
      if (key && (await shareState.copyText(key))) shareState.flashButtonCopied(copyBtn, "Copy", 1600);
    });
  }

  function resetToMainView(clearUnlock = false) {
    if (clearUnlock) {
      Object.assign(shareState.state, {
        unlockPromptPending: false, unlockUserBack: false, showReplaceVaultBox: false,
      });
    }
    shareState.state.modalView = "main";
    shareState.scrollModalTop();
  }

  const setTransientError = (msg) => { shareState.state.modalTransientError = msg; shareState.renderUi(); };

  // Inline Unlock Saved Link, Use temporary link, and Replace saved vault handlers
  ctx.$("p2p-unlock-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (shareState.state.actionInFlight) return;
    if (shareState.isSessionTainted()) {
      return setTransientError("Reload this tab before unlocking saved links after importing external code");
    }
    const pass = ctx.$("p2p-unlock-pass")?.value || "";
    if (pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) {
      return setTransientError("Enter your vault passphrase (min 4 chars)");
    }
    shareState.state.modalTransientError = "";
    await shareState.runAction({
      btnId: "btn-p2p-unlock-submit", busyText: "Unlocking...", idleText: "Unlock", respectCancel: true,
      run: async ({ myCancelGen, isCancelled }) => {
        const { manager } = await ctx.actions.getClusterSuite();
        if (isCancelled()) return;
        await shareState.yieldBeforeHeavyCrypto();
        if (isCancelled()) return;
        await manager.unlockEncryptedVault(pass);
        shareState.clearInputs(["p2p-unlock-pass"]);
        resetToMainView(true);
        if (isCancelled()) return;
        void ctx.actions.onRealUserPersistAction?.();
        await ctx.actions.startUnifiedLiveShare?.({ myCancelGen });
      },
      onError: (err) => { shareState.state.modalTransientError = err?.message || "Failed to unlock saved vault"; },
    });
  });

  shareState.onClick("btn-p2p-use-temp", async () => {
    if (shareState.state.actionInFlight) return;
    resetToMainView(true);
    shareState.state.modalTransientError = "";
    await shareState.runAction({
      preRender: true,
      run: () => ctx.actions.startUnifiedLiveShare?.({ forceEphemeral: true }),
      onError: (err) => { shareState.state.modalTransientError = err?.message || "Failed to start temporary link"; },
    });
  });

  shareState.onClick("btn-p2p-replace-vault-toggle", () => {
    shareState.state.showReplaceVaultBox = !shareState.state.showReplaceVaultBox;
    setTransientError("");
    if (shareState.state.showReplaceVaultBox) setTimeout(() => ctx.$("p2p-replace-vault-pass")?.focus(), 0);
  });

  shareState.onClick("btn-p2p-replace-cancel", () => {
    modalApi.clearP2pSubViewInputs("unlock");
    setTransientError("");
  });

  bindRecoveryKeyPair("replace", "p2p-replace-vault-pass");

  shareState.onClick("btn-p2p-replace-confirm", async () => {
    if (shareState.state.actionInFlight) return;
    if (shareState.isSessionTainted()) {
      return setTransientError("Reload this tab before modifying the vault after importing external code");
    }
    const newPass = ctx.$("p2p-replace-vault-pass")?.value || "";
    if (newPass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      return setTransientError(`Enter a new vault passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`);
    }
    shareState.state.modalTransientError = "";
    await shareState.runAction({
      btnId: "btn-p2p-replace-confirm", respectCancel: true,
      run: async ({ myCancelGen, isCancelled }) => {
        const { manager } = await ctx.actions.getClusterSuite();
        if (isCancelled()) return;
        await shareState.yieldBeforeHeavyCrypto();
        if (isCancelled()) return;
        await manager.resetEncryptedVault(newPass);
        await ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
        modalApi.clearP2pSubViewInputs("unlock");
        resetToMainView(true);
        if (isCancelled()) return;
        void ctx.actions.onRealUserPersistAction?.();
        await ctx.actions.startUnifiedLiveShare?.({ forceEphemeral: true, myCancelGen });
      },
      onError: (err) => { shareState.state.modalTransientError = err?.message || "Failed to replace saved vault"; },
    });
  });

  // In-place promotion to permanent link keeping the exact same live URL
  shareState.onClick("btn-p2p-promote-toggle", () => { if (!shareState.isSessionTainted()) modalApi.setP2pModalView("promote"); });
  shareState.onClick("btn-p2p-promote-cancel", () => modalApi.setP2pModalView("main", { focusPrimary: false }));
  bindRecoveryKeyPair("promote", "p2p-promote-pass");

  ctx.$("p2p-promote-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (shareState.state.actionInFlight) return;
    if (shareState.isSessionTainted()) {
      return shareState.setP2pPromoteError("Reload this tab before saving a permanent link after importing external code");
    }
    const mgr = ctx.state.clusterManagerInstance;
    const cid = mgr?.getState()?.activeClusterId;
    if (!mgr || !cid) return;

    const vs = mgr.getVaultStatus();
    const unlocked = vs.mode === "encrypted_idb" && !vs.locked;
    const pass = ctx.$("p2p-promote-pass")?.value || "";
    if (!unlocked) {
      const minLen = vs.hasEncryptedVault ? MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH : MIN_NEW_VAULT_PASSPHRASE_LENGTH;
      if (pass.length < minLen) return shareState.setP2pPromoteError(`Enter a passphrase with at least ${minLen} characters`);
    }

    shareState.setP2pPromoteError("");
    shareState.state.promoteBindingNote = "";
    await shareState.runAction({
      btnId: "btn-p2p-promote-submit", busyText: "Saving...", idleText: "Save permanent link",
      run: async () => {
        await shareState.yieldBeforeHeavyCrypto();
        if (!unlocked) await mgr.unlockEncryptedVault(pass);
        const slug = shareState.getActiveProjectSlug();
        const name = (ctx.$("p2p-promote-name")?.value || "").trim() || shareState.getActiveProjectName();
        const promoted = await mgr.promoteClusterToPermanent(cid, { name, boundProjectSlug: slug });
        const wdb = ctx.state.workspaceDbInstance;
        if (typeof wdb?.setPreferredClusterId === "function") {
          const bindRes = await wdb.setPreferredClusterId(promoted.clusterId).catch(() => ({ ok: false, persisted: false }));
          if (bindRes?.persisted === false) {
            shareState.state.promoteBindingNote =
              "Saved in browser vault. Project auto-match skipped in temporary storage or remote Postgres.";
          } else if (bindRes?.persisted && typeof ctx.state.vm?.sync === "function") {
            await ctx.state.vm.sync({ timeout: 1500 }).catch(() => false);
          }
        }
        modalApi.clearP2pSubViewInputs("promote");
        resetToMainView();
        void ctx.actions.onRealUserPersistAction?.();
      },
      onError: (err) => shareState.setP2pPromoteError(err?.message || "Failed to save permanent link"),
    });
  });

  // Encrypted .phx-vault.json backup export and import sub-view
  shareState.onClick("btn-p2p-backup-open", () => modalApi.setP2pModalView("backup", { backupTab: "export" }));
  shareState.bindSegmented("p2p-backup-tabs", "data-backup-tab", ["export", "import"], (tab) => {
    shareState.state.backupTab = tab;
    shareState.setP2pBackupMessage("");
    shareState.renderUi();
    setTimeout(() => ctx.$(tab === "export" ? "p2p-export-pass" : "p2p-import-file")?.focus(), 0);
  });
  bindRecoveryKeyPair("export", "p2p-export-pass");

  const btnExport = ctx.$("btn-p2p-export-download");
  btnExport?.addEventListener("click", async () => {
    const mgr = ctx.state.clusterManagerInstance;
    const active = mgr?.getState()?.activeCluster;
    if (!mgr || !active) return;
    const pass = ctx.$("p2p-export-pass")?.value || "";
    if (pass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      return shareState.setP2pBackupMessage(`Enter a backup passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`, true);
    }
    shareState.setP2pBackupMessage("");
    await shareState.withDisabled(btnExport, async () => {
      try {
        await shareState.yieldBeforeHeavyCrypto();
        const blob = await mgr.exportClusterBackup(active.clusterId, pass);
        const fname = `${shareState.sanitizeVaultFilenameSlug(active.name || shareState.getActiveProjectSlug(), active.clusterId)}.phx-vault.json`;
        shareState.downloadVaultJson(fname, blob);
        shareState.setP2pBackupMessage(`Downloaded ${fname}`);
      } catch (err) {
        shareState.setP2pBackupMessage(err?.message || "Export failed", true);
      }
    });
  });

  const importFileInput = ctx.$("p2p-import-file");
  importFileInput?.addEventListener("change", async () => {
    const file = importFileInput.files?.[0];
    if (!file) { shareState.state.importFileText = ""; return; }
    try {
      shareState.state.importFileText = await file.text();
      shareState.setP2pBackupMessage("");
    } catch {
      shareState.state.importFileText = "";
      shareState.setP2pBackupMessage("Failed to read backup file", true);
    }
  });

  const btnImport = ctx.$("btn-p2p-import-submit");
  btnImport?.addEventListener("click", async () => {
    if (shareState.isSessionTainted()) {
      return shareState.setP2pBackupMessage("Reload this tab before importing saved links after importing external code", true);
    }
    if (!shareState.state.importFileText) return shareState.setP2pBackupMessage("Choose a .phx-vault.json file first", true);
    const pass = ctx.$("p2p-import-pass")?.value || "";
    if (pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) return shareState.setP2pBackupMessage("Enter the backup passphrase", true);
    shareState.setP2pBackupMessage("");
    await shareState.withDisabled(btnImport, async () => {
      try {
        const { manager } = await ctx.actions.getClusterSuite();
        await shareState.yieldBeforeHeavyCrypto();
        const res = await manager.importClusterBackup(shareState.state.importFileText, pass, {
          pinTab: false, requireEncryptedVault: true, mintFreshNodeId: true,
        });
        shareState.clearInputs(["p2p-import-pass", "p2p-import-file"]);
        shareState.state.importFileText = "";
        void ctx.actions.onRealUserPersistAction?.();
        shareState.setP2pBackupMessage(`Imported ${plural(res.count, "permanent link")} into browser vault`);
      } catch (err) {
        shareState.setP2pBackupMessage(err?.message || "Import failed", true);
      }
    }, { renderAfter: true });
  });

  return { bound: true };
}
