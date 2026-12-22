// Vault promote-to-permanent, unlock/replace vault, and .phx-vault.json backup
// export/import view handlers inside the Live Share modal.

import { copyTextWithFallback, triggerBlobDownload } from "../../shared/clipboard_download.js";
import {
  MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH,
  MIN_NEW_VAULT_PASSPHRASE_LENGTH,
} from "./live_share_state.js";

export function bindLiveShareVaultViews(ctx, shareState, modalApi) {
  function bindRecoveryKeyGenerator(btnId, passInputId, codeElId, boxElId) {
    ctx.$(btnId)?.addEventListener("click", async () => {
      const { cryptoMod } = await ctx.actions.getClusterSuite();
      const key = cryptoMod.generateRecoveryKey();
      const passInput = ctx.$(passInputId);
      const codeEl = ctx.$(codeElId);
      if (passInput) passInput.value = key;
      if (codeEl) codeEl.textContent = key;
      ctx.$(boxElId)?.classList.remove("hidden");
    });
  }

  function bindRecoveryKeyCopy(btnId, codeElId) {
    const btn = ctx.$(btnId);
    btn?.addEventListener("click", async () => {
      const key = ctx.$(codeElId)?.textContent || "";
      if (!key) return;
      const ok = await copyTextWithFallback(key, { nav: ctx.nav, doc: ctx.doc });
      if (ok && btn) {
        btn.textContent = "Copied";
        setTimeout(() => {
          if (btn) btn.textContent = "Copy";
        }, 1600);
      }
    });
  }

  // Inline Unlock Saved Link, Use temporary link, and Replace saved vault handlers
  ctx.$("p2p-unlock-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (shareState.state.actionInFlight) return;
    if (shareState.isSessionTainted()) {
      shareState.state.modalTransientError =
        "Reload this tab before unlocking saved links after importing external code";
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
      return;
    }
    const p2pUnlockPass = ctx.$("p2p-unlock-pass");
    const pass = p2pUnlockPass?.value || "";
    if (pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) {
      shareState.state.modalTransientError = "Enter your vault passphrase (min 4 chars)";
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
      return;
    }
    shareState.state.modalTransientError = "";
    const myActionGen = ++shareState.state.actionGen;
    const myCancelGen = ctx.state.p2pCancelGen;
    shareState.state.actionInFlight = true;
    const btnSubmit = ctx.$("btn-p2p-unlock-submit");
    if (btnSubmit) {
      btnSubmit.disabled = true;
      btnSubmit.textContent = "Unlocking...";
    }
    try {
      const { manager } = await ctx.actions.getClusterSuite();
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      await shareState.yieldBeforeHeavyCrypto();
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      await manager.unlockEncryptedVault(pass);
      if (p2pUnlockPass) p2pUnlockPass.value = "";
      shareState.state.unlockPromptPending = false;
      shareState.state.unlockUserBack = false;
      shareState.state.showReplaceVaultBox = false;
      shareState.state.modalView = "main";
      const modalCard = ctx.$("p2p-modal-card");
      if (modalCard) modalCard.scrollTop = 0;
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      void ctx.actions.onRealUserPersistAction?.();
      await ctx.actions.startUnifiedLiveShare?.({ myCancelGen });
    } catch (err) {
      if (myCancelGen === ctx.state.p2pCancelGen) {
        shareState.state.modalTransientError = err?.message || "Failed to unlock saved vault";
      }
    } finally {
      if (btnSubmit) {
        btnSubmit.disabled = false;
        btnSubmit.textContent = "Unlock";
      }
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  ctx.$("btn-p2p-use-temp")?.addEventListener("click", async () => {
    if (shareState.state.actionInFlight) return;
    shareState.state.unlockPromptPending = false;
    shareState.state.unlockUserBack = false;
    shareState.state.showReplaceVaultBox = false;
    shareState.state.modalView = "main";
    shareState.state.modalTransientError = "";
    const modalCard = ctx.$("p2p-modal-card");
    if (modalCard) modalCard.scrollTop = 0;
    const myActionGen = ++shareState.state.actionGen;
    shareState.state.actionInFlight = true;
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    try {
      await ctx.actions.startUnifiedLiveShare?.({ forceEphemeral: true });
    } catch (err) {
      shareState.state.modalTransientError = err?.message || "Failed to start temporary link";
    } finally {
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  ctx.$("btn-p2p-replace-vault-toggle")?.addEventListener("click", () => {
    shareState.state.showReplaceVaultBox = !shareState.state.showReplaceVaultBox;
    shareState.state.modalTransientError = "";
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    if (shareState.state.showReplaceVaultBox) {
      setTimeout(() => ctx.$("p2p-replace-vault-pass")?.focus(), 0);
    }
  });

  ctx.$("btn-p2p-replace-cancel")?.addEventListener("click", () => {
    modalApi.clearP2pSubViewInputs("unlock");
    shareState.state.modalTransientError = "";
    ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
  });

  bindRecoveryKeyGenerator(
    "btn-p2p-replace-gen-key",
    "p2p-replace-vault-pass",
    "p2p-replace-recovery-code",
    "p2p-replace-recovery-box"
  );
  bindRecoveryKeyCopy("btn-p2p-replace-copy-key", "p2p-replace-recovery-code");

  const btnReplaceConfirm = ctx.$("btn-p2p-replace-confirm");
  btnReplaceConfirm?.addEventListener("click", async () => {
    if (shareState.state.actionInFlight) return;
    if (shareState.isSessionTainted()) {
      shareState.state.modalTransientError =
        "Reload this tab before modifying the vault after importing external code";
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
      return;
    }
    const newPass = ctx.$("p2p-replace-vault-pass")?.value || "";
    if (newPass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      shareState.state.modalTransientError = `Enter a new vault passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`;
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
      return;
    }
    shareState.state.modalTransientError = "";
    const myActionGen = ++shareState.state.actionGen;
    const myCancelGen = ctx.state.p2pCancelGen;
    shareState.state.actionInFlight = true;
    btnReplaceConfirm.disabled = true;
    try {
      const { manager } = await ctx.actions.getClusterSuite();
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      await shareState.yieldBeforeHeavyCrypto();
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      await manager.resetEncryptedVault(newPass);
      await ctx.state.workspaceDbInstance?.setPreferredClusterId?.(null).catch(() => {});
      modalApi.clearP2pSubViewInputs("unlock");
      shareState.state.unlockPromptPending = false;
      shareState.state.unlockUserBack = false;
      shareState.state.modalView = "main";
      const modalCard = ctx.$("p2p-modal-card");
      if (modalCard) modalCard.scrollTop = 0;
      if (myCancelGen !== ctx.state.p2pCancelGen) return;
      void ctx.actions.onRealUserPersistAction?.();
      await ctx.actions.startUnifiedLiveShare?.({ forceEphemeral: true, myCancelGen });
    } catch (err) {
      if (myCancelGen === ctx.state.p2pCancelGen) {
        shareState.state.modalTransientError = err?.message || "Failed to replace saved vault";
      }
    } finally {
      btnReplaceConfirm.disabled = false;
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  // In-place promotion to permanent link keeping the exact same live URL
  ctx.$("btn-p2p-promote-toggle")?.addEventListener("click", () => {
    if (shareState.isSessionTainted()) return;
    modalApi.setP2pModalView("promote");
  });

  ctx.$("btn-p2p-promote-cancel")?.addEventListener("click", () => {
    modalApi.setP2pModalView("main", { focusPrimary: false });
  });

  bindRecoveryKeyGenerator(
    "btn-p2p-promote-gen-key",
    "p2p-promote-pass",
    "p2p-promote-recovery-code",
    "p2p-promote-recovery-box"
  );
  bindRecoveryKeyCopy("btn-p2p-promote-copy-key", "p2p-promote-recovery-code");

  ctx.$("p2p-promote-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    if (shareState.state.actionInFlight) return;
    if (shareState.isSessionTainted()) {
      shareState.setP2pPromoteError(
        "Reload this tab before saving a permanent link after importing external code"
      );
      return;
    }
    const mgr = ctx.state.clusterManagerInstance;
    const cur = mgr?.getState();
    const cid = cur?.activeClusterId;
    if (!mgr || !cid) return;

    const vs = mgr.getVaultStatus();
    const isVaultUnlocked = vs.mode === "encrypted_idb" && !vs.locked;
    const hasExisting = Boolean(vs.hasEncryptedVault);
    const pass = ctx.$("p2p-promote-pass")?.value || "";
    if (!isVaultUnlocked) {
      const minLen = hasExisting
        ? MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH
        : MIN_NEW_VAULT_PASSPHRASE_LENGTH;
      if (pass.length < minLen) {
        shareState.setP2pPromoteError(`Enter a passphrase with at least ${minLen} characters`);
        return;
      }
    }

    shareState.setP2pPromoteError("");
    shareState.state.promoteBindingNote = "";
    const myActionGen = ++shareState.state.actionGen;
    shareState.state.actionInFlight = true;
    const btnSubmit = ctx.$("btn-p2p-promote-submit");
    if (btnSubmit) {
      btnSubmit.disabled = true;
      btnSubmit.textContent = "Saving...";
    }
    try {
      await shareState.yieldBeforeHeavyCrypto();
      if (!isVaultUnlocked) {
        await mgr.unlockEncryptedVault(pass);
      }
      const slug = shareState.getActiveProjectSlug();
      const name =
        (ctx.$("p2p-promote-name")?.value || "").trim() || shareState.getActiveProjectName();
      const promoted = await mgr.promoteClusterToPermanent(cid, {
        name,
        boundProjectSlug: slug,
      });
      const wdb = ctx.state.workspaceDbInstance;
      if (wdb && typeof wdb.setPreferredClusterId === "function") {
        const bindRes = await wdb.setPreferredClusterId(promoted.clusterId).catch(() => ({
          ok: false,
          persisted: false,
        }));
        if (bindRes && bindRes.persisted === false) {
          shareState.state.promoteBindingNote =
            "Saved in browser vault. Project auto-match skipped in temporary storage or remote Postgres.";
        } else if (bindRes && bindRes.persisted && typeof ctx.state.vm?.sync === "function") {
          await ctx.state.vm.sync({ timeout: 1500 }).catch(() => false);
        }
      }
      modalApi.clearP2pSubViewInputs("promote");
      shareState.state.modalView = "main";
      const modalCard = ctx.$("p2p-modal-card");
      if (modalCard) modalCard.scrollTop = 0;
      void ctx.actions.onRealUserPersistAction?.();
    } catch (err) {
      shareState.setP2pPromoteError(err?.message || "Failed to save permanent link");
    } finally {
      if (btnSubmit) {
        btnSubmit.disabled = false;
        btnSubmit.textContent = "Save permanent link";
      }
      if (myActionGen === shareState.state.actionGen) {
        shareState.state.actionInFlight = false;
      }
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  // Encrypted .phx-vault.json backup export and import sub-view
  ctx.$("btn-p2p-backup-open")?.addEventListener("click", () => {
    modalApi.setP2pModalView("backup", { backupTab: "export" });
  });

  ctx.$("p2p-backup-tabs")?.addEventListener("click", (ev) => {
    const btn = ev.target?.closest?.("[data-backup-tab]");
    if (!btn) return;
    const tab = btn.getAttribute("data-backup-tab");
    if (tab === "export" || tab === "import") {
      shareState.state.backupTab = tab;
      shareState.setP2pBackupMessage("");
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
      setTimeout(() => {
        if (tab === "export") ctx.$("p2p-export-pass")?.focus();
        else ctx.$("p2p-import-file")?.focus();
      }, 0);
    }
  });

  bindRecoveryKeyGenerator(
    "btn-p2p-export-gen-key",
    "p2p-export-pass",
    "p2p-export-recovery-code",
    "p2p-export-recovery-box"
  );
  bindRecoveryKeyCopy("btn-p2p-export-copy-key", "p2p-export-recovery-code");

  const btnExportDownload = ctx.$("btn-p2p-export-download");
  btnExportDownload?.addEventListener("click", async () => {
    const mgr = ctx.state.clusterManagerInstance;
    const active = mgr?.getState()?.activeCluster;
    if (!mgr || !active) return;
    const pass = ctx.$("p2p-export-pass")?.value || "";
    if (pass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      shareState.setP2pBackupMessage(
        `Enter a backup passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`,
        true
      );
      return;
    }
    shareState.setP2pBackupMessage("");
    btnExportDownload.disabled = true;
    try {
      await shareState.yieldBeforeHeavyCrypto();
      const blob = await mgr.exportClusterBackup(active.clusterId, pass);
      const slug = shareState.sanitizeVaultFilenameSlug(
        active.name || shareState.getActiveProjectSlug(),
        active.clusterId
      );
      const fname = `${slug}.phx-vault.json`;
      const urlApi = ctx.win?.URL || (typeof URL !== "undefined" ? URL : null);
      triggerBlobDownload(blob, fname, {
        mimeType: "application/json",
        doc: ctx.doc,
        urlApi,
      });
      shareState.setP2pBackupMessage(`Downloaded ${fname}`);
    } catch (err) {
      shareState.setP2pBackupMessage(err?.message || "Export failed", true);
    } finally {
      btnExportDownload.disabled = false;
    }
  });

  const p2pImportFileInput = ctx.$("p2p-import-file");
  p2pImportFileInput?.addEventListener("change", async () => {
    const file = p2pImportFileInput.files?.[0];
    if (!file) {
      shareState.state.importFileText = "";
      return;
    }
    try {
      shareState.state.importFileText = await file.text();
      shareState.setP2pBackupMessage("");
    } catch {
      shareState.state.importFileText = "";
      shareState.setP2pBackupMessage("Failed to read backup file", true);
    }
  });

  const btnImportSubmit = ctx.$("btn-p2p-import-submit");
  btnImportSubmit?.addEventListener("click", async () => {
    if (shareState.isSessionTainted()) {
      shareState.setP2pBackupMessage(
        "Reload this tab before importing saved links after importing external code",
        true
      );
      return;
    }
    if (!shareState.state.importFileText) {
      shareState.setP2pBackupMessage("Choose a .phx-vault.json file first", true);
      return;
    }
    const importPass = ctx.$("p2p-import-pass");
    const pass = importPass?.value || "";
    if (pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) {
      shareState.setP2pBackupMessage("Enter the backup passphrase", true);
      return;
    }
    shareState.setP2pBackupMessage("");
    btnImportSubmit.disabled = true;
    try {
      const { manager } = await ctx.actions.getClusterSuite();
      await shareState.yieldBeforeHeavyCrypto();
      const res = await manager.importClusterBackup(shareState.state.importFileText, pass, {
        pinTab: false,
        requireEncryptedVault: true,
        mintFreshNodeId: true,
      });
      if (importPass) importPass.value = "";
      if (p2pImportFileInput) p2pImportFileInput.value = "";
      shareState.state.importFileText = "";
      void ctx.actions.onRealUserPersistAction?.();
      shareState.setP2pBackupMessage(
        `Imported ${res.count} permanent ${res.count === 1 ? "link" : "links"} into browser vault`
      );
    } catch (err) {
      shareState.setP2pBackupMessage(err?.message || "Import failed", true);
    } finally {
      btnImportSubmit.disabled = false;
      ctx.actions.renderP2pShareUi?.(shareState.getCurrentShareStateSnapshot());
    }
  });

  return { bound: true };
}
