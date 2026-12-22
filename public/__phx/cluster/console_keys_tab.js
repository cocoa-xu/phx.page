// Cluster Console Keys Tab: encrypted browser vault unlock/save/replace/lock,
// .phx-vault.json backup export/import, recovery key generation, share link
// rotation, and cluster deletion.

import { generateRecoveryKey } from "./core/backup_codec.js";
import {
  el,
  sanitizeBackupFileSlug,
  copyText,
  triggerJsonDownload,
  makeSelectWidget,
  MIN_NEW_VAULT_PASSPHRASE_LENGTH,
  MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH,
} from "./ui_helpers.js";

export function createKeysTab({
  doc,
  manager,
  getState,
  inFlightActions,
  runExclusive,
  setNotice,
  requestRender,
  isSessionTainted,
  onVaultPersisted,
  onOnboardingBack,
  onBackupImported,
}) {
  let showDeleteConfirm = false;
  let showReplaceVaultForm = false;

  const keysTabPane = el(doc, "div", "cc-tab-pane hidden");

  const onboardingBackRow = el(doc, "div", "cc-onboarding-back hidden");
  const btnOnboardingBack = el(doc, "button", "btn sm", "Back to Create Cluster");
  btnOnboardingBack.type = "button";
  btnOnboardingBack.addEventListener("click", () => onOnboardingBack?.());
  onboardingBackRow.appendChild(btnOnboardingBack);
  keysTabPane.appendChild(onboardingBackRow);

  // --------------------------------------------------------------------------
  // 3a. Save Cluster Across Reloads (Encrypted Browser Vault)
  // --------------------------------------------------------------------------
  const vaultSection = el(doc, "section", "cc-panel");
  const vaultHead = el(doc, "div", "cc-panel-head");
  vaultHead.appendChild(el(doc, "span", "cc-panel-title", "Save Cluster Across Reloads"));
  const vaultStatusPill = el(doc, "span", "cc-vault-pill", "Session only");
  vaultHead.appendChild(vaultStatusPill);
  vaultSection.appendChild(vaultHead);

  const vaultDescNote = el(
    doc,
    "p",
    "cc-note",
    "By default, cluster keys stay only in this tab's memory. Set a passphrase (min 10 chars) to save permanent links encrypted in this browser."
  );
  vaultSection.appendChild(vaultDescNote);

  const vaultTaintNote = el(
    doc,
    "div",
    "cc-taint-note hidden",
    "Vault unlock is disabled after importing external code. Reload this tab to use saved links."
  );
  vaultSection.appendChild(vaultTaintNote);

  const vaultChangedNote = el(
    doc,
    "div",
    "cc-taint-note hidden",
    "Vault changed in another tab. Re-enter your passphrase to unlock."
  );
  vaultSection.appendChild(vaultChangedNote);

  const vaultUnlockRow = el(doc, "div", "cc-form-row");
  const vaultPassInput = el(doc, "input", "ai-field-input");
  vaultPassInput.type = "password";
  vaultPassInput.placeholder = "New vault passphrase (min 10 chars)";
  vaultPassInput.autocomplete = "new-password";
  const btnVaultGenKey = el(doc, "button", "btn sm", "Generate recovery key");
  btnVaultGenKey.type = "button";
  btnVaultGenKey.addEventListener("click", () => {
    const key = generateRecoveryKey();
    vaultPassInput.value = key;
    vaultRecoveryCode.textContent = key;
    vaultRecoveryBox.classList.remove("hidden");
  });
  const btnVaultUnlockSubmit = el(doc, "button", "btn primary", "Save Encrypted in Browser");
  btnVaultUnlockSubmit.type = "button";
  btnVaultUnlockSubmit.addEventListener("click", () => {
    setNotice("");
    if (typeof isSessionTainted === "function" && isSessionTainted()) {
      setNotice(
        "Reload this tab before unlocking or saving the vault after importing external code",
        true
      );
      return;
    }
    const vs = getState().vaultStatus || { mode: "ram", locked: false, hasEncryptedVault: false };
    const isUnlockExisting = Boolean(vs.hasEncryptedVault);
    const minLen = isUnlockExisting
      ? MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH
      : MIN_NEW_VAULT_PASSPHRASE_LENGTH;
    const pass = vaultPassInput.value;
    if (!pass || pass.length < minLen) {
      setNotice(`Enter a passphrase with at least ${minLen} characters`, true);
      return;
    }
    void runExclusive("vault-unlock", async () => {
      try {
        await manager.unlockEncryptedVault(pass);
        vaultPassInput.value = "";
        vaultRecoveryCode.textContent = "";
        vaultRecoveryBox.classList.add("hidden");
        showReplaceVaultForm = false;
        onVaultPersisted?.();
        setNotice(
          isUnlockExisting
            ? "Unlocked saved encrypted vault"
            : "Cluster keys saved encrypted in this browser"
        );
      } catch (err) {
        setNotice(err?.message || "Failed to unlock encrypted vault", true);
      }
    });
  });
  vaultUnlockRow.appendChild(vaultPassInput);
  vaultUnlockRow.appendChild(btnVaultGenKey);
  vaultUnlockRow.appendChild(btnVaultUnlockSubmit);
  vaultSection.appendChild(vaultUnlockRow);

  const vaultRecoveryBox = el(doc, "div", "cc-recovery-box hidden");
  const vaultRecoveryCode = el(doc, "code", "cc-recovery-code", "");
  const btnVaultCopyRecovery = el(doc, "button", "mp-link-btn", "Copy");
  btnVaultCopyRecovery.type = "button";
  btnVaultCopyRecovery.addEventListener("click", async () => {
    if (!vaultRecoveryCode.textContent) return;
    const ok = await copyText(vaultRecoveryCode.textContent);
    if (ok) setNotice("Copied recovery key");
  });
  vaultRecoveryBox.appendChild(vaultRecoveryCode);
  vaultRecoveryBox.appendChild(btnVaultCopyRecovery);
  vaultSection.appendChild(vaultRecoveryBox);

  const vaultReplaceToggleRow = el(doc, "div", "cc-inline-actions hidden");
  const btnReplaceVaultToggle = el(doc, "button", "mp-link-btn danger", "Replace saved vault");
  btnReplaceVaultToggle.type = "button";
  btnReplaceVaultToggle.addEventListener("click", () => {
    showReplaceVaultForm = !showReplaceVaultForm;
    requestRender();
  });
  vaultReplaceToggleRow.appendChild(btnReplaceVaultToggle);
  vaultSection.appendChild(vaultReplaceToggleRow);

  const replaceVaultBox = el(doc, "div", "cc-replace-vault-box hidden");
  replaceVaultBox.appendChild(
    el(
      doc,
      "p",
      "cc-note",
      "Creates a new encrypted browser vault (min 10 chars) and clears previously saved clusters in this browser."
    )
  );
  const replaceVaultRow = el(doc, "div", "cc-form-row");
  const replaceVaultPassInput = el(doc, "input", "ai-field-input");
  replaceVaultPassInput.type = "password";
  replaceVaultPassInput.placeholder = "New vault passphrase (min 10 chars)";
  replaceVaultPassInput.autocomplete = "new-password";
  const btnReplaceGenKey = el(doc, "button", "btn sm", "Generate recovery key");
  btnReplaceGenKey.type = "button";
  btnReplaceGenKey.addEventListener("click", () => {
    const key = generateRecoveryKey();
    replaceVaultPassInput.value = key;
    replaceRecoveryCode.textContent = key;
    replaceRecoveryBox.classList.remove("hidden");
  });
  replaceVaultRow.appendChild(replaceVaultPassInput);
  replaceVaultRow.appendChild(btnReplaceGenKey);
  replaceVaultBox.appendChild(replaceVaultRow);

  const replaceRecoveryBox = el(doc, "div", "cc-recovery-box hidden");
  const replaceRecoveryCode = el(doc, "code", "cc-recovery-code", "");
  const btnReplaceCopyRecovery = el(doc, "button", "mp-link-btn", "Copy");
  btnReplaceCopyRecovery.type = "button";
  btnReplaceCopyRecovery.addEventListener("click", async () => {
    if (!replaceRecoveryCode.textContent) return;
    const ok = await copyText(replaceRecoveryCode.textContent);
    if (ok) setNotice("Copied recovery key");
  });
  replaceRecoveryBox.appendChild(replaceRecoveryCode);
  replaceRecoveryBox.appendChild(btnReplaceCopyRecovery);
  replaceVaultBox.appendChild(replaceRecoveryBox);

  const replaceVaultActions = el(doc, "div", "cc-inline-actions");
  const btnReplaceVaultCancel = el(doc, "button", "btn sm", "Cancel");
  btnReplaceVaultCancel.type = "button";
  btnReplaceVaultCancel.addEventListener("click", () => {
    showReplaceVaultForm = false;
    replaceVaultPassInput.value = "";
    replaceRecoveryCode.textContent = "";
    replaceRecoveryBox.classList.add("hidden");
    requestRender();
  });
  const btnReplaceVaultConfirm = el(doc, "button", "btn sm ai-delete-btn", "Confirm Replace");
  btnReplaceVaultConfirm.type = "button";
  btnReplaceVaultConfirm.addEventListener("click", () => {
    setNotice("");
    if (typeof isSessionTainted === "function" && isSessionTainted()) {
      setNotice("Reload this tab before modifying the vault after importing external code", true);
      return;
    }
    const nextPass = replaceVaultPassInput.value;
    if (!nextPass || nextPass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      setNotice(
        `Enter a new passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`,
        true
      );
      return;
    }
    if (typeof manager.resetEncryptedVault !== "function") {
      setNotice("Replacing the browser vault is unavailable", true);
      return;
    }
    void runExclusive("vault-replace", async () => {
      try {
        await manager.resetEncryptedVault(nextPass);
        replaceVaultPassInput.value = "";
        replaceRecoveryCode.textContent = "";
        replaceRecoveryBox.classList.add("hidden");
        showReplaceVaultForm = false;
        onVaultPersisted?.();
        setNotice("Replaced encrypted browser vault");
      } catch (err) {
        setNotice(err?.message || "Failed to replace encrypted vault", true);
      }
    });
  });
  replaceVaultActions.appendChild(btnReplaceVaultCancel);
  replaceVaultActions.appendChild(btnReplaceVaultConfirm);
  replaceVaultBox.appendChild(replaceVaultActions);
  vaultSection.appendChild(replaceVaultBox);

  const vaultLockRow = el(doc, "div", "cc-inline-actions hidden");
  const btnVaultLock = el(doc, "button", "btn ai-delete-btn", "Lock & Clear RAM");
  btnVaultLock.type = "button";
  btnVaultLock.addEventListener("click", () => {
    setNotice("");
    void runExclusive("vault-lock", async () => {
      try {
        await manager.lockEncryptedVault();
        setNotice("Vault locked, in-memory keys cleared, and any live temporary link stopped");
      } catch (err) {
        setNotice(err?.message || "Failed to lock vault", true);
      }
    });
  });
  vaultLockRow.appendChild(btnVaultLock);
  vaultLockRow.appendChild(
    el(doc, "span", "cc-note", "Locking clears in-memory keys and ends any live temporary link.")
  );
  vaultSection.appendChild(vaultLockRow);
  keysTabPane.appendChild(vaultSection);

  // --------------------------------------------------------------------------
  // 3b. Encrypted Backup File (Route A .phx-vault.json)
  // --------------------------------------------------------------------------
  const backupSection = el(doc, "section", "cc-panel");
  const backupHead = el(doc, "div", "cc-panel-head");
  backupHead.appendChild(el(doc, "span", "cc-panel-title", "Encrypted Backup File"));
  backupHead.appendChild(el(doc, "span", "cc-muted", ".phx-vault.json"));
  backupSection.appendChild(backupHead);

  const backupPassRow = el(doc, "div", "cc-form-row");
  const backupPassInput = el(doc, "input", "ai-field-input");
  backupPassInput.type = "password";
  backupPassInput.placeholder = "Passphrase (min 10 chars to export, min 4 to import)";
  backupPassInput.autocomplete = "off";
  const btnBackupGenKey = el(doc, "button", "btn sm", "Generate recovery key");
  btnBackupGenKey.type = "button";
  btnBackupGenKey.addEventListener("click", () => {
    const key = generateRecoveryKey();
    backupPassInput.value = key;
    backupRecoveryCode.textContent = key;
    backupRecoveryBox.classList.remove("hidden");
  });
  const backupScopeDropdown = makeSelectWidget({
    doc,
    value: "selected",
    options: [
      { value: "selected", label: "Active Permanent Link" },
      { value: "all", label: "All Permanent Links" },
    ],
    ariaLabel: "Backup scope",
    className: "cc-scope-dd",
  });
  backupPassRow.appendChild(backupPassInput);
  backupPassRow.appendChild(btnBackupGenKey);
  backupPassRow.appendChild(backupScopeDropdown.el);
  backupSection.appendChild(backupPassRow);

  const backupRecoveryBox = el(doc, "div", "cc-recovery-box hidden");
  const backupRecoveryCode = el(doc, "code", "cc-recovery-code", "");
  const btnBackupCopyRecovery = el(doc, "button", "mp-link-btn", "Copy");
  btnBackupCopyRecovery.type = "button";
  btnBackupCopyRecovery.addEventListener("click", async () => {
    if (!backupRecoveryCode.textContent) return;
    const ok = await copyText(backupRecoveryCode.textContent);
    if (ok) setNotice("Copied backup recovery key");
  });
  backupRecoveryBox.appendChild(backupRecoveryCode);
  backupRecoveryBox.appendChild(btnBackupCopyRecovery);
  backupSection.appendChild(backupRecoveryBox);

  const backupExportRow = el(doc, "div", "cc-inline-actions");
  const btnBackupDownload = el(doc, "button", "btn primary", "Export Backup");
  btnBackupDownload.type = "button";
  const btnBackupCopy = el(doc, "button", "btn", "Copy JSON");
  btnBackupCopy.type = "button";
  const btnBackupFile = el(doc, "button", "btn", "Load File");
  btnBackupFile.type = "button";
  const backupFileInput = el(doc, "input", "hidden");
  backupFileInput.type = "file";
  backupFileInput.accept = ".json,.phx-vault.json,application/json";
  backupFileInput.addEventListener("change", async () => {
    const file = backupFileInput.files?.[0];
    backupFileInput.value = "";
    if (!file) return;
    try {
      backupBlobTextarea.value = await file.text();
      setNotice(`Loaded backup file ${file.name}`);
    } catch {
      setNotice("Failed to read backup file", true);
    }
  });
  btnBackupFile.addEventListener("click", () => backupFileInput.click());

  const runExport = (mode) => {
    setNotice("");
    const pass = backupPassInput.value;
    if (!pass || pass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      setNotice(
        `Enter an export passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`,
        true
      );
      return;
    }
    const st = getState();
    const scope = backupScopeDropdown.getValue() === "all" ? "all" : st.activeClusterId;
    if (scope !== "all" && st.activeCluster?.isEphemeral) {
      setNotice("Save this temporary link as permanent before exporting", true);
      return;
    }
    void runExclusive("backup-export", async () => {
      try {
        const blob = await manager.exportClusterBackup(scope, pass);
        backupBlobTextarea.value = blob;
        if (mode === "download") {
          const fname =
            scope === "all"
              ? "phx-vault-all.phx-vault.json"
              : `${sanitizeBackupFileSlug(getState().activeCluster?.name, scope)}.phx-vault.json`;
          triggerJsonDownload(fname, blob);
          setNotice(`Exported encrypted backup ${fname}`);
        } else {
          const ok = await copyText(blob, backupBlobTextarea);
          setNotice(ok ? "Copied encrypted backup JSON" : "Generated encrypted backup JSON below");
        }
      } catch (err) {
        setNotice(err?.message || "Backup export failed", true);
      }
    });
  };
  btnBackupDownload.addEventListener("click", () => runExport("download"));
  btnBackupCopy.addEventListener("click", () => runExport("copy"));

  backupExportRow.appendChild(btnBackupDownload);
  backupExportRow.appendChild(btnBackupCopy);
  backupExportRow.appendChild(btnBackupFile);
  backupExportRow.appendChild(backupFileInput);
  backupSection.appendChild(backupExportRow);

  const backupBlobTextarea = el(doc, "textarea", "cc-textarea");
  backupBlobTextarea.rows = 3;
  backupBlobTextarea.placeholder = "Paste encrypted .phx-vault.json backup here to import";
  backupBlobTextarea.spellcheck = false;
  backupSection.appendChild(backupBlobTextarea);

  const backupRestoreRow = el(doc, "div", "cc-inline-actions");
  const btnBackupRestore = el(doc, "button", "btn primary", "Import Backup");
  btnBackupRestore.type = "button";
  btnBackupRestore.addEventListener("click", () => {
    setNotice("");
    if (typeof isSessionTainted === "function" && isSessionTainted()) {
      setNotice("Reload this tab before importing saved links after importing external code", true);
      return;
    }
    const pass = backupPassInput.value;
    const blob = backupBlobTextarea.value.trim();
    if (!blob) {
      setNotice("Paste an encrypted backup JSON or load a backup file first", true);
      return;
    }
    if (!pass || pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) {
      setNotice("Enter the backup passphrase to decrypt", true);
      return;
    }
    void runExclusive("backup-restore", async () => {
      try {
        const res = await manager.importClusterBackup(blob, pass, {
          pinTab: false,
          requireEncryptedVault: true,
          mintFreshNodeId: true,
        });
        backupBlobTextarea.value = "";
        onBackupImported?.();
        onVaultPersisted?.();
        setNotice(`Imported ${res.count} permanent ${res.count === 1 ? "link" : "links"}`);
      } catch (err) {
        setNotice(err?.message || "Backup import failed", true);
      }
    });
  });
  backupRestoreRow.appendChild(btnBackupRestore);
  backupSection.appendChild(backupRestoreRow);
  keysTabPane.appendChild(backupSection);

  // --------------------------------------------------------------------------
  // 3c. Share Link & Danger Zone
  // --------------------------------------------------------------------------
  const dangerSection = el(doc, "section", "cc-panel hidden");
  const dangerHead = el(doc, "div", "cc-panel-head");
  dangerHead.appendChild(el(doc, "span", "cc-panel-title", "Share Link & Danger Zone"));
  dangerSection.appendChild(dangerHead);

  dangerSection.appendChild(
    el(
      doc,
      "p",
      "cc-note",
      "Rotating the share link invalidates old visitor URLs immediately. Deleting removes this cluster from this browser."
    )
  );

  const dangerRow = el(doc, "div", "cc-inline-actions cc-spread");
  const btnRotateKey = el(doc, "button", "btn", "Rotate Share Link");
  btnRotateKey.type = "button";
  btnRotateKey.addEventListener("click", () => {
    setNotice("");
    void runExclusive("rotate-key", async () => {
      try {
        await manager.rotateViewerKey();
        setNotice("Rotated share link and pushed signed viewer key update");
      } catch (err) {
        setNotice(err?.message || "Failed to rotate share link", true);
      }
    });
  });

  const btnDeleteCluster = el(doc, "button", "btn ai-delete-btn", "Delete Cluster");
  btnDeleteCluster.type = "button";
  btnDeleteCluster.addEventListener("click", () => {
    const cid = getState().activeClusterId;
    if (!cid) return;
    if (!showDeleteConfirm) {
      showDeleteConfirm = true;
      requestRender();
      return;
    }
    void runExclusive("delete-cluster", async () => {
      try {
        await manager.deleteCluster(getState().activeClusterId);
        showDeleteConfirm = false;
        setNotice("Cluster deleted from browser");
      } catch (err) {
        setNotice(err?.message || "Failed to delete cluster", true);
      }
    });
  });
  dangerRow.appendChild(btnRotateKey);
  dangerRow.appendChild(btnDeleteCluster);
  dangerSection.appendChild(dangerRow);
  keysTabPane.appendChild(dangerSection);

  function renderVaultControls(state, { tainted }) {
    const vs = state.vaultStatus || {
      mode: "ram",
      locked: false,
      needsUnlock: false,
      vaultChangedInAnotherTab: false,
      hasEncryptedVault: false,
    };
    const isSaved = vs.mode === "encrypted_idb" && !vs.locked;
    const isLocked = Boolean(vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isSaved));
    const hasExistingVault = Boolean(vs.hasEncryptedVault);

    vaultTaintNote.classList.toggle("hidden", !tainted);
    vaultChangedNote.classList.toggle("hidden", !vs.vaultChangedInAnotherTab);

    if (isLocked && hasExistingVault) {
      vaultStatusPill.textContent = "Locked";
      vaultStatusPill.className = "cc-vault-pill is-locked";
      vaultDescNote.textContent =
        "Enter your vault passphrase (min 4 chars) to unlock saved permanent links in this browser.";
      vaultPassInput.placeholder = "Vault passphrase (min 4 chars)";
      vaultPassInput.autocomplete = "current-password";
      btnVaultGenKey.classList.add("hidden");
      btnVaultUnlockSubmit.textContent = "Unlock Saved Clusters";
      vaultUnlockRow.classList.remove("hidden");
      vaultLockRow.classList.add("hidden");
      vaultReplaceToggleRow.classList.remove("hidden");
      replaceVaultBox.classList.toggle("hidden", !showReplaceVaultForm);
    } else if (isSaved) {
      vaultStatusPill.textContent = "Saved encrypted";
      vaultStatusPill.className = "cc-vault-pill is-unlocked";
      vaultDescNote.textContent =
        "Permanent links are encrypted in this browser. Temporary links stay in RAM until promoted.";
      vaultUnlockRow.classList.add("hidden");
      vaultRecoveryBox.classList.add("hidden");
      vaultReplaceToggleRow.classList.add("hidden");
      replaceVaultBox.classList.add("hidden");
      vaultLockRow.classList.remove("hidden");
    } else {
      vaultStatusPill.textContent = "Session only";
      vaultStatusPill.className = "cc-vault-pill";
      vaultDescNote.textContent =
        "Set a new vault passphrase (min 10 chars) or generate a recovery key to save permanent links encrypted in this browser.";
      vaultPassInput.placeholder = "New vault passphrase (min 10 chars)";
      vaultPassInput.autocomplete = "new-password";
      btnVaultGenKey.classList.remove("hidden");
      btnVaultUnlockSubmit.textContent = "Save Encrypted in Browser";
      vaultUnlockRow.classList.remove("hidden");
      vaultLockRow.classList.add("hidden");
      vaultReplaceToggleRow.classList.add("hidden");
      replaceVaultBox.classList.add("hidden");
    }

    btnVaultUnlockSubmit.disabled = tainted || inFlightActions.has("vault-unlock");
    btnVaultGenKey.disabled = tainted || inFlightActions.has("vault-unlock");
    btnReplaceVaultToggle.disabled = tainted || inFlightActions.has("vault-replace");
    btnReplaceVaultConfirm.disabled = tainted || inFlightActions.has("vault-replace");
    btnVaultLock.disabled = inFlightActions.has("vault-lock");
  }

  function renderSections({
    state,
    hasCluster,
    isController,
    isVaultLocked,
    showOnboardingKeys,
    permanentClusters,
    tainted,
  }) {
    const active = state.activeCluster;
    onboardingBackRow.classList.toggle("hidden", hasCluster || !showOnboardingKeys);
    vaultSection.classList.toggle("hidden", !hasCluster && !isVaultLocked);
    backupScopeDropdown.el.classList.toggle("hidden", permanentClusters.length === 0);
    btnBackupDownload.classList.toggle("hidden", permanentClusters.length === 0);
    btnBackupCopy.classList.toggle("hidden", permanentClusters.length === 0);
    btnBackupDownload.disabled = permanentClusters.length === 0 || inFlightActions.has("backup-export");
    btnBackupCopy.disabled = permanentClusters.length === 0 || inFlightActions.has("backup-export");
    btnBackupRestore.disabled = tainted || inFlightActions.has("backup-restore");
    dangerSection.classList.toggle("hidden", !active);
    btnRotateKey.classList.toggle("hidden", !isController || !active?.shareUrl);
    btnRotateKey.disabled = inFlightActions.has("rotate-key");
    btnDeleteCluster.classList.toggle("hidden", !active);
    btnDeleteCluster.disabled = inFlightActions.has("delete-cluster");
    btnDeleteCluster.textContent = showDeleteConfirm ? "Confirm Delete" : "Delete Cluster";
  }

  function focusVaultPassInput() {
    vaultPassInput.focus();
  }

  function focusBackupBlobTextarea() {
    backupBlobTextarea.focus();
  }

  function resetDeleteConfirm() {
    showDeleteConfirm = false;
  }

  function destroy() {
    backupScopeDropdown.destroy();
  }

  return {
    pane: keysTabPane,
    renderVaultControls,
    renderSections,
    focusVaultPassInput,
    focusBackupBlobTextarea,
    resetDeleteConfirm,
    destroy,
  };
}
