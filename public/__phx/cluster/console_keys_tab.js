// Cluster Console Keys Tab: Browser Vault (save/unlock/lock/clear permanent
// links in this browser) and Transfer Backup File (Export / Import .phx-vault.json),
// plus Share Link rotation and cluster deletion.

import { generateRecoveryKey } from "./core/backup_codec.js";
import {
  sanitizeBackupFileSlug, copyText, triggerJsonDownload, makeSelectWidget,
  MIN_NEW_VAULT_PASSPHRASE_LENGTH, MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH,
} from "./ui_helpers.js";
import { createDom, makeAct, show, createRecoveryKeyField, createChevronSvg } from "./console_onboarding.js";

export function createKeysTab({
  doc, manager, getState, inFlightActions, runExclusive, setNotice,
  requestRender, isSessionTainted, onVaultPersisted, onOnboardingBack, onBackupImported,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  let showDeleteConfirm = false;
  let showClearVaultConfirm = false;
  let showReplaceVaultForm = false;
  let backupMode = null; // null (auto) | "export" | "import"
  let userToggledBackup = false;
  const isTainted = () => Boolean(typeof isSessionTainted === "function" && isSessionTainted());

  const onboardingBackRow = d.h("div", "cc-onboarding-back hidden", d.btn("btn sm", "Back to Create Cluster", () => onOnboardingBack?.()));

  // 1. Browser Vault (Keep permanent links saved in THIS browser across reloads)
  const vaultStatusPill = d.h("span", "cc-vault-pill", "Session only");
  const vaultDescNote = d.h("p", "cc-note", "");
  const vaultCustodyNote = d.h(
    "p",
    "cc-note cc-custody-note",
    "All cluster keys stay strictly in this browser. phx.page servers never store your keys or passphrases, so a forgotten passphrase cannot be recovered remotely."
  );
  const vaultTaintNote = d.h("div", "cc-taint-note hidden", "Vault unlock is disabled after importing external code. Reload this tab to use saved links.");
  const vaultChangedNote = d.h("div", "cc-taint-note hidden", "Vault changed in another tab. Re-enter your passphrase or recovery key to unlock.");
  const vaultErrorNote = d.h("div", "ai-form-error hidden", { attrs: { role: "alert" } });

  const setVaultError = (msg) => {
    vaultErrorNote.textContent = msg || "";
    show(vaultErrorNote, Boolean(msg));
  };

  const submitVaultUnlock = () => {
    setNotice("");
    setVaultError("");
    if (isTainted()) {
      const msg = "Reload this tab before unlocking or saving the vault after importing external code";
      setVaultError(msg);
      return setNotice(msg, true);
    }
    const isUnlockExisting = Boolean(getState().vaultStatus?.hasEncryptedVault);
    const minLen = isUnlockExisting ? MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH : MIN_NEW_VAULT_PASSPHRASE_LENGTH;
    const pass = vaultKeyField.input.value;
    if (!pass || pass.length < minLen) {
      const msg = isUnlockExisting
        ? `Enter your vault passphrase or recovery key (at least ${minLen} characters)`
        : `Enter a passphrase or recovery key with at least ${minLen} characters`;
      setVaultError(msg);
      return setNotice(msg, true);
    }
    void act("vault-unlock", async () => {
      await manager.unlockEncryptedVault(pass);
      vaultKeyField.clear();
      setVaultError("");
      showReplaceVaultForm = false;
      showClearVaultConfirm = false;
      onVaultPersisted?.();
    }, isUnlockExisting ? "Unlocked saved encrypted vault" : "Cluster keys saved encrypted in this browser", "Failed to unlock encrypted vault", (e) => {
      setVaultError(e?.message || "Incorrect passphrase or recovery key");
    });
  };

  const btnVaultUnlockSubmit = d.btn("btn primary", "Save Encrypted in Browser", submitVaultUnlock);
  const vaultKeyField = createRecoveryKeyField(d, {
    placeholder: "New vault passphrase (min 10 chars)", autocomplete: "new-password",
    generateKey: generateRecoveryKey, copyNotice: "Copied recovery key", setNotice,
    onEnter: submitVaultUnlock,
  });
  vaultKeyField.input.addEventListener("input", () => setVaultError(""));
  const vaultSubmitRow = d.h("div", "cc-inline-actions", btnVaultUnlockSubmit);

  const openClearVaultConfirm = () => {
    setNotice("");
    setVaultError("");
    if (isTainted()) return setNotice("Reload this tab before modifying the vault after importing external code", true);
    showClearVaultConfirm = !showClearVaultConfirm;
    showReplaceVaultForm = false;
    clearVaultInput.value = "";
    requestRender();
    if (showClearVaultConfirm) clearVaultInput.focus?.();
  };

  const executeClearVault = () => {
    setNotice("");
    setVaultError("");
    if (isTainted()) return setNotice("Reload this tab before modifying the vault after importing external code", true);
    if (clearVaultInput.value.trim() !== "RESET") {
      return setNotice("Type RESET to confirm clearing this browser vault", true);
    }
    if (typeof manager.clearEncryptedVault !== "function") return setNotice("Clearing the browser vault is unavailable", true);
    void act("vault-clear", async () => {
      await manager.clearEncryptedVault();
      vaultKeyField.clear();
      replaceKeyField.clear();
      clearVaultInput.value = "";
      showClearVaultConfirm = false;
      showReplaceVaultForm = false;
    }, "Cleared browser vault back to Session only", "Failed to clear browser vault");
  };

  const clearVaultInput = d.input("ai-field-input", "text", "Type RESET to confirm", {
    value: "",
    autocomplete: "off",
    spellcheck: false,
    on: {
      input: () => { btnClearVaultConfirm.disabled = String(clearVaultInput.value || "").trim() !== "RESET" || inFlightActions.has("vault-clear"); },
      keydown: (ev) => { if (ev.key === "Enter" && String(clearVaultInput.value || "").trim() === "RESET") { ev.preventDefault?.(); executeClearVault(); } },
    },
  });
  const btnClearVaultConfirm = d.btn("btn ai-delete-btn", "Clear Browser Vault", executeClearVault, { disabled: true });
  const clearVaultBox = d.h(
    "div", "cc-confirm-danger-box hidden",
    d.h("p", "cc-note", "Type RESET below to permanently wipe this browser's encrypted vault and return to Session only."),
    d.h(
      "div", "cc-form-row",
      clearVaultInput,
      d.btn("btn", "Cancel", () => { showClearVaultConfirm = false; clearVaultInput.value = ""; requestRender(); }),
      btnClearVaultConfirm
    )
  );

  const btnClearVaultLocked = d.btn("btn ai-delete-btn", "Reset & Clear Vault", openClearVaultConfirm);
  const btnReplaceVaultToggle = d.btn("btn", "Replace with New Passphrase", () => {
    showReplaceVaultForm = !showReplaceVaultForm;
    showClearVaultConfirm = false;
    requestRender();
  });
  const vaultRecoveryRow = d.h(
    "div", "cc-vault-recovery-row hidden",
    d.h("span", "cc-note", "Forgot your passphrase or recovery key? Wipe the saved browser vault or set a new passphrase."),
    d.h("div", "cc-inline-actions", btnClearVaultLocked, btnReplaceVaultToggle)
  );

  const submitReplaceVault = () => {
    setNotice("");
    setVaultError("");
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
      showClearVaultConfirm = false;
      onVaultPersisted?.();
    }, "Replaced encrypted browser vault", "Failed to replace encrypted vault");
  };
  const replaceKeyField = createRecoveryKeyField(d, {
    placeholder: "New vault passphrase (min 10 chars)", autocomplete: "new-password",
    generateKey: generateRecoveryKey, copyNotice: "Copied recovery key", setNotice,
    onEnter: submitReplaceVault,
  });
  const btnReplaceVaultConfirm = d.btn("btn ai-delete-btn", "Confirm Replace", submitReplaceVault);
  const replaceVaultBox = d.h(
    "div", "cc-replace-vault-box hidden",
    d.h("p", "cc-note", "Creates a fresh encrypted browser vault (min 10 chars) and removes previously saved clusters in this browser."),
    replaceKeyField.row,
    replaceKeyField.box,
    d.h(
      "div",
      "cc-inline-actions",
      d.btn("btn", "Cancel", () => { showReplaceVaultForm = false; replaceKeyField.clear(); requestRender(); }),
      btnReplaceVaultConfirm
    )
  );

  const btnVaultLock = d.btn("btn", "Lock & Clear RAM", () =>
    act("vault-lock", () => manager.lockEncryptedVault(), "Vault locked, in-memory keys cleared, and any live temporary link stopped", "Failed to lock vault")
  );
  const btnClearVaultUnlocked = d.btn("btn ai-delete-btn", "Reset & Clear Vault", openClearVaultConfirm);
  const vaultLockRow = d.h(
    "div", "cc-inline-actions hidden",
    btnVaultLock, btnClearVaultUnlocked
  );

  const vaultSection = d.panel("Browser Vault", {
    right: vaultStatusPill,
    children: [
      vaultDescNote, vaultCustodyNote, vaultTaintNote, vaultChangedNote, vaultErrorNote,
      vaultKeyField.row, vaultKeyField.box, vaultSubmitRow,
      vaultRecoveryRow, replaceVaultBox, vaultLockRow, clearVaultBox,
    ],
  });

  // 2. Transfer Backup File (Move permanent links to another device via .phx-vault.json)
  const backupModeSeg = d.segGroup("mp-seg cc-backup-mode-seg", {
    ariaLabel: "Backup file mode",
    items: [
      { key: "export", label: "Export to File", onClick: () => { backupMode = "export"; requestRender(); } },
      { key: "import", label: "Import from File", onClick: () => { backupMode = "import"; requestRender(); } },
    ],
  });

  const exportEmptyNote = d.h("p", "cc-note hidden", "Save a permanent link first (in Live Preview or Browser Vault above) before exporting a backup file.");
  const backupScopeDropdown = makeSelectWidget({
    doc, value: "selected", ariaLabel: "Backup scope", className: "cc-scope-dd",
    options: [{ value: "selected", label: "Active Permanent Link" }, { value: "all", label: "All Permanent Links" }],
  });

  const runExport = (mode) => {
    setNotice("");
    const pass = exportKeyField.input.value;
    if (!pass || pass.length < MIN_NEW_VAULT_PASSPHRASE_LENGTH) {
      return setNotice(`Enter an export passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`, true);
    }
    const st = getState();
    const scope = backupScopeDropdown.getValue() === "all" ? "all" : st.activeClusterId;
    if (scope !== "all" && st.activeCluster?.isEphemeral) return setNotice("Save this temporary link as permanent before exporting", true);
    void act("backup-export", async () => {
      const blob = await manager.exportClusterBackup(scope, pass);
      if (mode === "download") {
        const fname = scope === "all"
          ? "phx-vault-all.phx-vault.json"
          : `${sanitizeBackupFileSlug(getState().activeCluster?.name, scope)}.phx-vault.json`;
        triggerJsonDownload(fname, blob);
        return `Exported encrypted backup ${fname}`;
      }
      return (await copyText(blob)) ? "Copied encrypted backup JSON" : "Failed to copy backup JSON";
    }, (msg) => msg, "Backup export failed");
  };
  const exportKeyField = createRecoveryKeyField(d, {
    placeholder: "File password for this backup (min 10 chars)", autocomplete: "new-password",
    generateKey: generateRecoveryKey, copyNotice: "Copied backup file password", setNotice,
    genLabel: "Random file password", onEnter: () => runExport("download"),
  });

  const btnBackupDownload = d.btn("btn primary", "Export Backup", () => runExport("download"));
  const btnBackupCopy = d.btn("btn", "Copy JSON", () => runExport("copy"));
  const exportControls = d.h(
    "div", "cc-backup-subpane",
    exportKeyField.row,
    exportKeyField.box,
    d.h("div", "cc-form-row", backupScopeDropdown.el, btnBackupDownload, btnBackupCopy)
  );
  const exportPane = d.h("div", "cc-backup-subpane", exportEmptyNote, exportControls);

  const importVaultHint = d.h("div", "cc-taint-note hidden", "Save or unlock Browser Vault above before importing a backup file.");
  const importFileLabel = d.h("span", "cc-note", "Choose a .phx-vault.json file or paste JSON below.");
  const backupBlobTextarea = d.textarea("cc-textarea", "Paste encrypted .phx-vault.json backup here to import", { spellcheck: false });
  const backupFileInput = d.input("hidden", "file", "", {
    accept: ".json,.phx-vault.json,application/json",
    on: {
      change: async () => {
        const file = backupFileInput.files?.[0];
        backupFileInput.value = "";
        if (!file) return;
        try {
          backupBlobTextarea.value = await file.text();
          importFileLabel.textContent = `Loaded ${file.name}`;
          setNotice(`Loaded backup file ${file.name}`);
        } catch {
          setNotice("Failed to read backup file", true);
        }
      },
    },
  });
  const submitBackupImport = () => {
    setNotice("");
    if (isTainted()) return setNotice("Reload this tab before importing saved links after importing external code", true);
    const pass = importPassInput.value;
    const blob = backupBlobTextarea.value.trim();
    if (!blob) return setNotice("Paste an encrypted backup JSON or load a backup file first", true);
    if (!pass || pass.length < MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH) return setNotice("Enter the backup passphrase to decrypt", true);
    void act("backup-restore", async () => {
      const res = await manager.importClusterBackup(blob, pass, { pinTab: false, requireEncryptedVault: true, mintFreshNodeId: true });
      backupBlobTextarea.value = "";
      importPassInput.value = "";
      importFileLabel.textContent = "Choose a .phx-vault.json file or paste JSON below.";
      onBackupImported?.();
      onVaultPersisted?.();
      return res;
    }, (r) => `Imported ${r.count} permanent ${r.count === 1 ? "link" : "links"}`, "Backup import failed");
  };
  const importPassInput = d.input("ai-field-input", "password", "Backup file passphrase", {
    autocomplete: "off",
    on: { keydown: (ev) => { if (ev.key === "Enter") { ev.preventDefault?.(); submitBackupImport(); } } },
  });
  const btnBackupRestore = d.btn("btn primary", "Import Backup", submitBackupImport);
  const importPane = d.h(
    "div", "cc-backup-subpane hidden",
    importVaultHint,
    d.h("div", "cc-inline-actions", d.btn("btn", "Load File", () => backupFileInput.click()), importFileLabel, backupFileInput),
    backupBlobTextarea,
    d.h("div", "cc-form-row", importPassInput, btnBackupRestore)
  );

  const backupDetails = d.h(
    "details",
    "ai-advanced-protocol cc-panel cc-backup-details",
    d.h(
      "summary",
      "ai-advanced-summary cc-backup-summary",
      { on: { click: () => { userToggledBackup = true; } } },
      createChevronSvg(doc),
      d.h("span", "cc-panel-title", "Transfer Backup File"),
      d.h("span", "cc-muted cc-backup-ext", ".phx-vault.json")
    ),
    d.h(
      "div",
      "ai-advanced-body cc-backup-body",
      d.h("p", "cc-note", "Move permanent links to another computer or keep an offline backup. Uses its own file password."),
      backupModeSeg.el,
      exportPane,
      importPane
    )
  );

  // 3. Share Link & Danger Zone
  const btnRotateKey = d.btn("btn", "Rotate Share Link", () =>
    act("rotate-key", () => manager.rotateViewerKey(), "Rotated share link and pushed signed viewer key update", "Failed to rotate share link")
  );
  const deletePromptText = d.h("p", "cc-note", "");
  const executeDeleteCluster = () => {
    const active = getState().activeCluster;
    if (!active?.clusterId) return;
    const expectedName = String(active.name || active.clusterId).trim();
    if (deleteConfirmInput.value.trim() !== expectedName) {
      return setNotice(`Type "${expectedName}" to confirm deleting this cluster`, true);
    }
    void act("delete-cluster", async () => {
      await manager.deleteCluster(active.clusterId);
      deleteConfirmInput.value = "";
      showDeleteConfirm = false;
    }, "Cluster deleted from browser", "Failed to delete cluster");
  };
  const syncDeleteConfirmBtn = () => {
    const active = getState().activeCluster;
    const expected = String(active?.name || active?.clusterId || "").trim();
    btnDeleteClusterConfirm.disabled = !expected || String(deleteConfirmInput.value || "").trim() !== expected || inFlightActions.has("delete-cluster");
  };
  const deleteConfirmInput = d.input("ai-field-input", "text", "Type cluster name to confirm", {
    value: "",
    autocomplete: "off",
    spellcheck: false,
    on: {
      input: syncDeleteConfirmBtn,
      keydown: (ev) => { if (ev.key === "Enter" && !btnDeleteClusterConfirm.disabled) { ev.preventDefault?.(); executeDeleteCluster(); } },
    },
  });
  const btnDeleteClusterConfirm = d.btn("btn ai-delete-btn", "Confirm Delete", executeDeleteCluster, { disabled: true });
  const deleteConfirmBox = d.h(
    "div", "cc-confirm-danger-box hidden",
    deletePromptText,
    d.h(
      "div", "cc-form-row",
      deleteConfirmInput,
      d.btn("btn", "Cancel", () => { showDeleteConfirm = false; deleteConfirmInput.value = ""; requestRender(); }),
      btnDeleteClusterConfirm
    )
  );
  const btnDeleteCluster = d.btn("btn ai-delete-btn", "Delete Cluster", () => {
    if (!getState().activeClusterId) return;
    showDeleteConfirm = !showDeleteConfirm;
    deleteConfirmInput.value = "";
    requestRender();
    if (showDeleteConfirm) deleteConfirmInput.focus?.();
  });
  const dangerSection = d.panel("Share Link & Danger Zone", {
    cls: "cc-panel hidden",
    children: [
      d.h("p", "cc-note", "Rotating the share link invalidates old visitor URLs immediately. Deleting removes this cluster from this browser."),
      d.h("div", "cc-inline-actions cc-spread", btnRotateKey, btnDeleteCluster),
      deleteConfirmBox,
    ],
  });

  const keysTabPane = d.h("div", "cc-tab-pane hidden", onboardingBackRow, vaultSection, backupDetails, dangerSection);

  return {
    pane: keysTabPane,
    setBackupMode(mode) {
      if (mode === "export" || mode === "import") {
        backupMode = mode;
        backupDetails.open = true;
        userToggledBackup = true;
      }
    },
    renderVaultControls(state, { tainted }) {
      const vs = state.vaultStatus || { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false };
      const isSaved = vs.mode === "encrypted_idb" && !vs.locked;
      const lockedExisting = Boolean((vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isSaved)) && vs.hasEncryptedVault);

      show(vaultTaintNote, tainted);
      show(vaultChangedNote, Boolean(vs.vaultChangedInAnotherTab));
      vaultStatusPill.textContent = lockedExisting ? "Locked" : isSaved ? "Saved encrypted" : "Session only";
      vaultStatusPill.className = lockedExisting ? "cc-vault-pill is-locked" : isSaved ? "cc-vault-pill is-unlocked" : "cc-vault-pill";
      vaultDescNote.textContent = lockedExisting
        ? "Enter your vault passphrase or recovery key to unlock permanent links saved in this browser."
        : isSaved
          ? "Permanent links are saved encrypted in this browser across reloads. Temporary links stay in memory until promoted."
          : "Keep permanent links saved in this browser across reloads. Set a passphrase (min 10 chars) or generate a recovery key to unlock later.";

      if (!isSaved) {
        vaultKeyField.input.placeholder = lockedExisting ? "Vault passphrase or recovery key" : "New vault passphrase (min 10 chars)";
        vaultKeyField.input.autocomplete = lockedExisting ? "current-password" : "new-password";
        show(vaultKeyField.genBtn, !lockedExisting);
        btnVaultUnlockSubmit.textContent = lockedExisting ? "Unlock Saved Clusters" : "Save Encrypted in Browser";
      } else {
        show(vaultKeyField.box, false);
        setVaultError("");
      }

      show(vaultKeyField.row, !isSaved);
      show(vaultSubmitRow, !isSaved);
      show(vaultLockRow, isSaved);
      show(vaultRecoveryRow, lockedExisting);
      show(replaceVaultBox, lockedExisting && showReplaceVaultForm);
      show(clearVaultBox, (lockedExisting || isSaved) && showClearVaultConfirm);

      const unlockBusy = tainted || inFlightActions.has("vault-unlock");
      const replaceBusy = tainted || inFlightActions.has("vault-replace");
      const clearBusy = tainted || inFlightActions.has("vault-clear");
      btnVaultUnlockSubmit.disabled = unlockBusy;
      vaultKeyField.genBtn.disabled = unlockBusy;
      btnClearVaultLocked.disabled = clearBusy;
      btnClearVaultUnlocked.disabled = clearBusy;
      btnClearVaultConfirm.disabled = clearBusy || String(clearVaultInput.value || "").trim() !== "RESET";
      btnReplaceVaultToggle.disabled = replaceBusy;
      btnReplaceVaultConfirm.disabled = replaceBusy;
      btnVaultLock.disabled = inFlightActions.has("vault-lock");
    },
    renderSections({ state, hasCluster, isController, isVaultLocked, showOnboardingKeys, permanentClusters, tainted }) {
      const active = state.activeCluster;
      const vs = state.vaultStatus || { mode: "ram", locked: false };
      const isVaultSaved = vs.mode === "encrypted_idb" && !vs.locked;
      const noPerm = permanentClusters.length === 0;
      const activeMode = backupMode || (noPerm ? "import" : "export");
      backupModeSeg.setActive(activeMode);
      if (!userToggledBackup) {
        backupDetails.open = Boolean(isVaultSaved || (!hasCluster && showOnboardingKeys));
      }

      const exportBusy = noPerm || inFlightActions.has("backup-export");
      show(onboardingBackRow, !hasCluster && showOnboardingKeys);
      show(vaultSection, hasCluster || isVaultLocked);
      show(exportPane, activeMode === "export");
      show(importPane, activeMode === "import");
      show(exportEmptyNote, noPerm);
      show(exportControls, !noPerm);
      show(importVaultHint, !isVaultSaved && !tainted);
      btnBackupDownload.disabled = exportBusy;
      btnBackupCopy.disabled = exportBusy;
      exportKeyField.genBtn.disabled = exportBusy;
      btnBackupRestore.disabled = tainted || inFlightActions.has("backup-restore");
      show(dangerSection, Boolean(active));
      show(btnRotateKey, Boolean(isController && active?.shareUrl));
      btnRotateKey.disabled = inFlightActions.has("rotate-key");
      show(btnDeleteCluster, Boolean(active));
      btnDeleteCluster.disabled = inFlightActions.has("delete-cluster");
      show(deleteConfirmBox, Boolean(active && showDeleteConfirm));
      if (active && showDeleteConfirm) {
        const expectedName = String(active.name || active.clusterId).trim();
        deletePromptText.textContent = `Type "${expectedName}" to permanently remove this cluster from this browser.`;
        deleteConfirmInput.placeholder = expectedName;
        syncDeleteConfirmBtn();
      }
    },
    focusVaultPassInput: () => vaultKeyField.input.focus(),
    focusBackupBlobTextarea: () => { backupMode = "import"; backupDetails.open = true; userToggledBackup = true; requestRender(); backupBlobTextarea.focus(); },
    resetDeleteConfirm: () => { showDeleteConfirm = false; showClearVaultConfirm = false; clearVaultInput.value = ""; deleteConfirmInput.value = ""; },
    destroy: () => backupScopeDropdown.destroy(),
  };
}
