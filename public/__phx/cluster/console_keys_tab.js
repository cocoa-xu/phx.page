// Cluster Console Keys Tab: encrypted browser vault unlock/save/replace/lock,
// .phx-vault.json backup export/import, recovery key generation, share link
// rotation, and cluster deletion.

import { generateRecoveryKey } from "./core/backup_codec.js";
import {
  sanitizeBackupFileSlug, copyText, triggerJsonDownload, makeSelectWidget,
  MIN_NEW_VAULT_PASSPHRASE_LENGTH, MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH,
} from "./ui_helpers.js";
import { createDom, makeAct, show, createRecoveryKeyField } from "./console_onboarding.js";

export function createKeysTab({
  doc, manager, getState, inFlightActions, runExclusive, setNotice,
  requestRender, isSessionTainted, onVaultPersisted, onOnboardingBack, onBackupImported,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  let showDeleteConfirm = false;
  let showReplaceVaultForm = false;
  const isTainted = () => Boolean(typeof isSessionTainted === "function" && isSessionTainted());

  const onboardingBackRow = d.h("div", "cc-onboarding-back hidden", d.btn("btn sm", "Back to Create Cluster", () => onOnboardingBack?.()));

  // 3a. Save Cluster Across Reloads (Encrypted Browser Vault)
  const vaultStatusPill = d.h("span", "cc-vault-pill", "Session only");
  const vaultDescNote = d.h("p", "cc-note", "By default, cluster keys stay only in this tab's memory. Set a passphrase (min 10 chars) to save permanent links encrypted in this browser.");
  const vaultTaintNote = d.h("div", "cc-taint-note hidden", "Vault unlock is disabled after importing external code. Reload this tab to use saved links.");
  const vaultChangedNote = d.h("div", "cc-taint-note hidden", "Vault changed in another tab. Re-enter your passphrase to unlock.");

  const btnVaultUnlockSubmit = d.btn("btn primary", "Save Encrypted in Browser", () => {
    setNotice("");
    if (isTainted()) return setNotice("Reload this tab before unlocking or saving the vault after importing external code", true);
    const isUnlockExisting = Boolean(getState().vaultStatus?.hasEncryptedVault);
    const minLen = isUnlockExisting ? MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH : MIN_NEW_VAULT_PASSPHRASE_LENGTH;
    const pass = vaultKeyField.input.value;
    if (!pass || pass.length < minLen) return setNotice(`Enter a passphrase with at least ${minLen} characters`, true);
    void act("vault-unlock", async () => {
      await manager.unlockEncryptedVault(pass);
      vaultKeyField.clear();
      showReplaceVaultForm = false;
      onVaultPersisted?.();
    }, isUnlockExisting ? "Unlocked saved encrypted vault" : "Cluster keys saved encrypted in this browser", "Failed to unlock encrypted vault");
  });

  const vaultKeyField = createRecoveryKeyField(d, {
    placeholder: "New vault passphrase (min 10 chars)", autocomplete: "new-password",
    generateKey: generateRecoveryKey, copyNotice: "Copied recovery key", setNotice, trailingEl: btnVaultUnlockSubmit,
  });

  const btnReplaceVaultToggle = d.btn("mp-link-btn danger", "Replace saved vault", () => {
    showReplaceVaultForm = !showReplaceVaultForm;
    requestRender();
  });
  const vaultReplaceToggleRow = d.h("div", "cc-inline-actions hidden", btnReplaceVaultToggle);

  const replaceKeyField = createRecoveryKeyField(d, {
    placeholder: "New vault passphrase (min 10 chars)", autocomplete: "new-password",
    generateKey: generateRecoveryKey, copyNotice: "Copied recovery key", setNotice,
  });
  const btnReplaceVaultConfirm = d.btn("btn sm ai-delete-btn", "Confirm Replace", () => {
    setNotice("");
    if (isTainted()) return setNotice("Reload this tab before modifying the vault after importing external code", true);
    const nextPass = replaceKeyField.input.value;
    if (!nextPass || nextPass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      return setNotice(`Enter a new passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`, true);
    }
    if (typeof manager.resetEncryptedVault !== "function") return setNotice("Replacing the browser vault is unavailable", true);
    void act("vault-replace", async () => {
      await manager.resetEncryptedVault(nextPass);
      replaceKeyField.clear();
      showReplaceVaultForm = false;
      onVaultPersisted?.();
    }, "Replaced encrypted browser vault", "Failed to replace encrypted vault");
  });
  const replaceVaultBox = d.h(
    "div", "cc-replace-vault-box hidden",
    d.h("p", "cc-note", "Creates a new encrypted browser vault (min 10 chars) and clears previously saved clusters in this browser."),
    replaceKeyField.row,
    replaceKeyField.box,
    d.h(
      "div",
      "cc-inline-actions",
      d.btn("btn sm", "Cancel", () => { showReplaceVaultForm = false; replaceKeyField.clear(); requestRender(); }),
      btnReplaceVaultConfirm
    )
  );

  const btnVaultLock = d.btn("btn ai-delete-btn", "Lock & Clear RAM", () =>
    act("vault-lock", () => manager.lockEncryptedVault(), "Vault locked, in-memory keys cleared, and any live temporary link stopped", "Failed to lock vault")
  );
  const vaultLockRow = d.h("div", "cc-inline-actions hidden", btnVaultLock, d.h("span", "cc-note", "Locking clears in-memory keys and ends any live temporary link."));

  const vaultSection = d.panel("Save Cluster Across Reloads", {
    right: vaultStatusPill,
    children: [
      vaultDescNote, vaultTaintNote, vaultChangedNote, vaultKeyField.row, vaultKeyField.box,
      vaultReplaceToggleRow, replaceVaultBox, vaultLockRow,
    ],
  });

  // 3b. Encrypted Backup File (Route A .phx-vault.json)
  const backupScopeDropdown = makeSelectWidget({
    doc, value: "selected", ariaLabel: "Backup scope", className: "cc-scope-dd",
    options: [{ value: "selected", label: "Active Permanent Link" }, { value: "all", label: "All Permanent Links" }],
  });
  const backupKeyField = createRecoveryKeyField(d, {
    placeholder: "Passphrase (min 10 chars to export, min 4 to import)", autocomplete: "off",
    generateKey: generateRecoveryKey, copyNotice: "Copied backup recovery key", setNotice, trailingEl: backupScopeDropdown.el,
  });

  const backupBlobTextarea = d.textarea("cc-textarea", "Paste encrypted .phx-vault.json backup here to import", { spellcheck: false });
  const backupFileInput = d.input("hidden", "file", "", {
    accept: ".json,.phx-vault.json,application/json",
    on: {
      change: async () => {
        const file = backupFileInput.files?.[0];
        backupFileInput.value = "";
        if (!file) return;
        try { backupBlobTextarea.value = await file.text(); setNotice(`Loaded backup file ${file.name}`); }
        catch { setNotice("Failed to read backup file", true); }
      },
    },
  });

  const runExport = (mode) => {
    setNotice("");
    const pass = backupKeyField.input.value;
    if (!pass || pass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      return setNotice(`Enter an export passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`, true);
    }
    const st = getState();
    const scope = backupScopeDropdown.getValue() === "all" ? "all" : st.activeClusterId;
    if (scope !== "all" && st.activeCluster?.isEphemeral) return setNotice("Save this temporary link as permanent before exporting", true);
    void act("backup-export", async () => {
      const blob = await manager.exportClusterBackup(scope, pass);
      backupBlobTextarea.value = blob;
      if (mode === "download") {
        const fname = scope === "all"
          ? "phx-vault-all.phx-vault.json"
          : `${sanitizeBackupFileSlug(getState().activeCluster?.name, scope)}.phx-vault.json`;
        triggerJsonDownload(fname, blob);
        return `Exported encrypted backup ${fname}`;
      }
      return (await copyText(blob, backupBlobTextarea)) ? "Copied encrypted backup JSON" : "Generated encrypted backup JSON below";
    }, (msg) => msg, "Backup export failed");
  };

  const btnBackupDownload = d.btn("btn primary", "Export Backup", () => runExport("download"));
  const btnBackupCopy = d.btn("btn", "Copy JSON", () => runExport("copy"));
  const btnBackupRestore = d.btn("btn primary", "Import Backup", () => {
    setNotice("");
    if (isTainted()) return setNotice("Reload this tab before importing saved links after importing external code", true);
    const pass = backupKeyField.input.value;
    const blob = backupBlobTextarea.value.trim();
    if (!blob) return setNotice("Paste an encrypted backup JSON or load a backup file first", true);
    if (!pass || pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) return setNotice("Enter the backup passphrase to decrypt", true);
    void act("backup-restore", async () => {
      const res = await manager.importClusterBackup(blob, pass, { pinTab: false, requireEncryptedVault: true, mintFreshNodeId: true });
      backupBlobTextarea.value = "";
      onBackupImported?.();
      onVaultPersisted?.();
      return res;
    }, (r) => `Imported ${r.count} permanent ${r.count === 1 ? "link" : "links"}`, "Backup import failed");
  });

  const backupSection = d.panel("Encrypted Backup File", {
    right: d.h("span", "cc-muted", ".phx-vault.json"),
    children: [
      backupKeyField.row, backupKeyField.box,
      d.h("div", "cc-inline-actions", btnBackupDownload, btnBackupCopy, d.btn("btn", "Load File", () => backupFileInput.click()), backupFileInput),
      backupBlobTextarea,
      d.h("div", "cc-inline-actions", btnBackupRestore),
    ],
  });

  // 3c. Share Link & Danger Zone
  const btnRotateKey = d.btn("btn", "Rotate Share Link", () =>
    act("rotate-key", () => manager.rotateViewerKey(), "Rotated share link and pushed signed viewer key update", "Failed to rotate share link")
  );
  const btnDeleteCluster = d.btn("btn ai-delete-btn", "Delete Cluster", () => {
    if (!getState().activeClusterId) return;
    if (!showDeleteConfirm) { showDeleteConfirm = true; return requestRender(); }
    void act("delete-cluster", async () => { await manager.deleteCluster(getState().activeClusterId); showDeleteConfirm = false; },
      "Cluster deleted from browser", "Failed to delete cluster");
  });
  const dangerSection = d.panel("Share Link & Danger Zone", {
    cls: "cc-panel hidden",
    children: [
      d.h("p", "cc-note", "Rotating the share link invalidates old visitor URLs immediately. Deleting removes this cluster from this browser."),
      d.h("div", "cc-inline-actions cc-spread", btnRotateKey, btnDeleteCluster),
    ],
  });

  const keysTabPane = d.h("div", "cc-tab-pane hidden", onboardingBackRow, vaultSection, backupSection, dangerSection);

  return {
    pane: keysTabPane,
    renderVaultControls(state, { tainted }) {
      const vs = state.vaultStatus || { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false };
      const isSaved = vs.mode === "encrypted_idb" && !vs.locked;
      const lockedExisting = Boolean((vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isSaved)) && vs.hasEncryptedVault);

      show(vaultTaintNote, tainted);
      show(vaultChangedNote, Boolean(vs.vaultChangedInAnotherTab));
      vaultStatusPill.textContent = lockedExisting ? "Locked" : isSaved ? "Saved encrypted" : "Session only";
      vaultStatusPill.className = lockedExisting ? "cc-vault-pill is-locked" : isSaved ? "cc-vault-pill is-unlocked" : "cc-vault-pill";
      vaultDescNote.textContent = lockedExisting
        ? "Enter your vault passphrase (min 4 chars) to unlock saved permanent links in this browser."
        : isSaved
          ? "Permanent links are encrypted in this browser. Temporary links stay in RAM until promoted."
          : "Set a new vault passphrase (min 10 chars) or generate a recovery key to save permanent links encrypted in this browser.";

      if (!isSaved) {
        vaultKeyField.input.placeholder = lockedExisting ? "Vault passphrase (min 4 chars)" : "New vault passphrase (min 10 chars)";
        vaultKeyField.input.autocomplete = lockedExisting ? "current-password" : "new-password";
        show(vaultKeyField.genBtn, !lockedExisting);
        btnVaultUnlockSubmit.textContent = lockedExisting ? "Unlock Saved Clusters" : "Save Encrypted in Browser";
      } else show(vaultKeyField.box, false);

      show(vaultKeyField.row, !isSaved);
      show(vaultLockRow, isSaved);
      show(vaultReplaceToggleRow, lockedExisting);
      show(replaceVaultBox, lockedExisting && showReplaceVaultForm);

      const unlockBusy = tainted || inFlightActions.has("vault-unlock");
      const replaceBusy = tainted || inFlightActions.has("vault-replace");
      btnVaultUnlockSubmit.disabled = unlockBusy;
      vaultKeyField.genBtn.disabled = unlockBusy;
      btnReplaceVaultToggle.disabled = replaceBusy;
      btnReplaceVaultConfirm.disabled = replaceBusy;
      btnVaultLock.disabled = inFlightActions.has("vault-lock");
    },
    renderSections({ state, hasCluster, isController, isVaultLocked, showOnboardingKeys, permanentClusters, tainted }) {
      const active = state.activeCluster;
      const noPerm = permanentClusters.length === 0;
      const exportBusy = noPerm || inFlightActions.has("backup-export");
      show(onboardingBackRow, !hasCluster && showOnboardingKeys);
      show(vaultSection, hasCluster || isVaultLocked);
      show(backupScopeDropdown.el, !noPerm);
      show(btnBackupDownload, !noPerm);
      show(btnBackupCopy, !noPerm);
      btnBackupDownload.disabled = exportBusy;
      btnBackupCopy.disabled = exportBusy;
      btnBackupRestore.disabled = tainted || inFlightActions.has("backup-restore");
      show(dangerSection, Boolean(active));
      show(btnRotateKey, Boolean(isController && active?.shareUrl));
      btnRotateKey.disabled = inFlightActions.has("rotate-key");
      show(btnDeleteCluster, Boolean(active));
      btnDeleteCluster.disabled = inFlightActions.has("delete-cluster");
      btnDeleteCluster.textContent = showDeleteConfirm ? "Confirm Delete" : "Delete Cluster";
    },
    focusVaultPassInput: () => vaultKeyField.input.focus(),
    focusBackupBlobTextarea: () => backupBlobTextarea.focus(),
    resetDeleteConfirm: () => { showDeleteConfirm = false; },
    destroy: () => backupScopeDropdown.destroy(),
  };
}
