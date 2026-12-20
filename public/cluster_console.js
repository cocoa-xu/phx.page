// ============================================================================
// phx.page Post-Quantum Cluster Console & Joiner UI (Zero DOM XSS Sinks)
// ============================================================================
// Renders the Cluster Console modal and Joiner SAS verification modal strictly
// using document.createElement and textContent.
// Optimizations & hardening:
//   - Skips modal DOM rendering when hidden (updates topbar indicator only).
//   - Fingerprint-diffs selects, approval cards, and node cards so open menus
//     and Approve/Revoke buttons are never destroyed mid-click.
//   - Tracks per-action in-flight locks to prevent duplicate mutations.
//   - Exposes RAM-only / Encrypted Vault unlock & lock controls and explicit
//     role/variant overrides for Offline Manual CSR signing.

import { renderClusterQrSvg } from "./cluster_manager.js";

function el(doc, tag, className = "", text = null) {
  const node = doc.createElement(tag);
  if (className) node.className = className;
  if (text !== null && text !== undefined) node.textContent = String(text);
  return node;
}

function clearChildren(node) {
  if (!node) return;
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function formatExpiryDate(ms) {
  if (!Number.isSafeInteger(ms) || ms <= 0) return "Unknown";
  try {
    return new Date(ms).toISOString().slice(0, 10);
  } catch {
    return "Unknown";
  }
}

function formatCountdown(expiresAtMs) {
  const diffSec = Math.max(0, Math.ceil((expiresAtMs - Date.now()) / 1000));
  const mins = Math.floor(diffSec / 60);
  const secs = diffSec % 60;
  return `${mins}m ${String(secs).padStart(2, "0")}s`;
}

async function copyText(text, fallbackInput = null) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {}
  if (fallbackInput && typeof fallbackInput.select === "function") {
    try {
      fallbackInput.focus();
      fallbackInput.select();
      return document.execCommand("copy");
    } catch {}
  }
  return false;
}

function triggerJsonDownload(filename, jsonText) {
  const blob = new Blob([jsonText], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// ----------------------------------------------------------------------------
// Cluster Console Modal Controller
// ----------------------------------------------------------------------------

export function createClusterConsole({
  modalEl,
  rootEl,
  manager,
  topbarBtnEl = null,
  topbarDotEl = null,
  topbarLabelEl = null,
  onClose = null,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!doc || !modalEl || !rootEl || !manager) {
    throw new Error("createClusterConsole requires modalEl, rootEl, manager, and doc");
  }

  let currentState = manager.getState();
  let showCreateForm = false;
  let showBackupPanel = false;
  let showVaultUnlockRow = false;
  let showShareQr = false;
  let showDeleteConfirm = false;
  let selectedRouterTab = null;
  let abDraftBlue = 80;
  let abDraftGreen = 20;
  let abDraftCanary = 0;
  let inviteCountdownTimer = null;
  let lastRenderedInviteId = null;
  let lastRenderedShareUrl = null;
  let feedbackTimer = null;

  // CLAUDE-13: Fingerprint-diff trackers & per-action in-flight locks
  let lastClusterSelectFp = "";
  let lastPinSelectFp = "";
  let lastPendingApprovalsFp = "";
  let lastNodesListFp = "";
  let renderCount = 0;
  const inFlightActions = new Set();

  async function runExclusive(actionKey, fn) {
    if (inFlightActions.has(actionKey)) return false;
    inFlightActions.add(actionKey);
    render();
    try {
      await fn();
      return true;
    } finally {
      inFlightActions.delete(actionKey);
      render();
    }
  }

  clearChildren(rootEl);

  // --- Header ---
  const header = el(doc, "div", "ai-modal-header cc-modal-header");
  const headerTitleWrap = el(doc, "div", "cc-title-wrap");
  const titleH3 = el(doc, "h3", "", "Cluster Console");
  titleH3.id = "cluster-console-title";
  const subP = el(doc, "p", "ai-modal-sub", "Post-Quantum ML-DSA-87 Control Plane and Traffic Router");
  headerTitleWrap.appendChild(titleH3);
  headerTitleWrap.appendChild(subP);

  const btnClose = el(doc, "button", "icon-btn sm ai-modal-close", "×");
  btnClose.type = "button";
  btnClose.title = "Close (Esc)";
  btnClose.setAttribute("aria-label", "Close Cluster Console");
  btnClose.addEventListener("click", () => close());

  header.appendChild(headerTitleWrap);
  header.appendChild(btnClose);
  rootEl.appendChild(header);

  // --- Toolbar Row ---
  const toolbar = el(doc, "div", "cc-toolbar");
  const toolbarLeft = el(doc, "div", "cc-toolbar-left");
  const clusterSelect = el(doc, "select", "cc-select");
  clusterSelect.setAttribute("aria-label", "Select Cluster");
  clusterSelect.addEventListener("change", () => {
    const cid = clusterSelect.value;
    if (!cid) return;
    setNotice("");
    void runExclusive("select-cluster", async () => {
      try {
        await manager.selectCluster(cid);
      } catch (err) {
        setNotice(err?.message || "Failed to switch cluster", true);
      }
    });
  });

  const btnNewCluster = el(doc, "button", "btn sm", "+ New Cluster");
  btnNewCluster.type = "button";
  btnNewCluster.addEventListener("click", () => {
    showCreateForm = !showCreateForm;
    if (showCreateForm) showBackupPanel = false;
    render();
    if (showCreateForm) createNameInput.focus();
  });

  const btnBackupToggle = el(doc, "button", "btn sm", "Backup / Restore");
  btnBackupToggle.type = "button";
  btnBackupToggle.addEventListener("click", () => {
    showBackupPanel = !showBackupPanel;
    if (showBackupPanel) showCreateForm = false;
    showDeleteConfirm = false;
    render();
  });

  toolbarLeft.appendChild(clusterSelect);
  toolbarLeft.appendChild(btnNewCluster);
  toolbarLeft.appendChild(btnBackupToggle);

  const toolbarRight = el(doc, "div", "cc-toolbar-right");
  const statusPill = el(doc, "span", "p2p-status-badge state-off");
  const statusDot = el(doc, "span", "p2p-status-dot");
  statusDot.setAttribute("aria-hidden", "true");
  const statusText = el(doc, "span", "", "Offline");
  statusPill.appendChild(statusDot);
  statusPill.appendChild(statusText);

  const btnConnectToggle = el(doc, "button", "btn sm primary", "Connect");
  btnConnectToggle.type = "button";
  btnConnectToggle.addEventListener("click", () => {
    setNotice("");
    const st = currentState;
    if (st.connectionState === "connected" || st.connectionState === "connecting") {
      manager.disconnectCluster();
      return;
    }
    if (!st.activeClusterId) return;
    void runExclusive("connect-toggle", async () => {
      try {
        const role = st.activeCluster?.role || "web";
        const serveWeb = role === "web" || role === "control";
        await manager.connectCluster(st.activeClusterId, { serveWeb });
      } catch (err) {
        setNotice(err?.message || "Failed to connect to cluster", true);
      }
    });
  });

  toolbarRight.appendChild(statusPill);
  toolbarRight.appendChild(btnConnectToggle);
  toolbar.appendChild(toolbarLeft);
  toolbar.appendChild(toolbarRight);
  rootEl.appendChild(toolbar);

  // --- Vault Storage Protection Bar (HIGH-3 RAM-only default / Opt-in Encrypted Vault) ---
  const vaultBar = el(doc, "div", "cc-vault-bar");
  const vaultTopRow = el(doc, "div", "cc-inline-actions cc-spread");
  const vaultStatusPill = el(doc, "span", "cc-vault-pill", "RAM-only keys (cleared on reload)");
  const vaultBtns = el(doc, "div", "cc-inline-actions");
  const btnVaultSetup = el(doc, "button", "btn sm", "Enable Encrypted Vault");
  btnVaultSetup.type = "button";
  btnVaultSetup.addEventListener("click", () => {
    showVaultUnlockRow = !showVaultUnlockRow;
    render();
    if (showVaultUnlockRow) vaultPassInput.focus();
  });
  const btnVaultLock = el(doc, "button", "btn sm ai-delete-btn hidden", "Lock Vault");
  btnVaultLock.type = "button";
  btnVaultLock.addEventListener("click", () => {
    setNotice("");
    void runExclusive("vault-lock", async () => {
      try {
        await manager.lockEncryptedVault();
        showVaultUnlockRow = true;
        setNotice("Vault locked and all in-memory keys cleared");
      } catch (err) {
        setNotice(err?.message || "Failed to lock vault", true);
      }
    });
  });
  vaultBtns.appendChild(btnVaultSetup);
  vaultBtns.appendChild(btnVaultLock);
  vaultTopRow.appendChild(vaultStatusPill);
  vaultTopRow.appendChild(vaultBtns);
  vaultBar.appendChild(vaultTopRow);

  const vaultUnlockRow = el(doc, "div", "cc-vault-row hidden");
  const vaultPassInput = el(doc, "input", "ai-field-input");
  vaultPassInput.type = "password";
  vaultPassInput.placeholder = "Vault passphrase (scrypt + AES-256-GCM, min 4 chars)";
  vaultPassInput.autocomplete = "off";
  const btnVaultUnlockSubmit = el(doc, "button", "btn sm primary", "Unlock / Save");
  btnVaultUnlockSubmit.type = "button";
  btnVaultUnlockSubmit.addEventListener("click", () => {
    setNotice("");
    const pass = vaultPassInput.value;
    if (!pass || pass.length < 4) {
      setNotice("Enter a vault passphrase with at least 4 characters", true);
      return;
    }
    void runExclusive("vault-unlock", async () => {
      try {
        await manager.unlockEncryptedVault(pass);
        vaultPassInput.value = "";
        showVaultUnlockRow = false;
        setNotice("Encrypted IndexedDB vault unlocked");
      } catch (err) {
        setNotice(err?.message || "Failed to unlock encrypted vault", true);
      }
    });
  });
  vaultUnlockRow.appendChild(vaultPassInput);
  vaultUnlockRow.appendChild(btnVaultUnlockSubmit);
  vaultBar.appendChild(vaultUnlockRow);
  rootEl.appendChild(vaultBar);

  // --- Inline Feedback / Error Banner ---
  const noticeBox = el(doc, "div", "cc-notice hidden");
  noticeBox.setAttribute("role", "status");
  noticeBox.setAttribute("aria-live", "polite");
  rootEl.appendChild(noticeBox);

  function setNotice(msg, isError = false) {
    if (feedbackTimer) {
      clearTimeout(feedbackTimer);
      feedbackTimer = null;
    }
    if (!msg) {
      noticeBox.textContent = "";
      noticeBox.classList.add("hidden");
      noticeBox.classList.remove("is-error", "is-ok");
      return;
    }
    noticeBox.textContent = msg;
    noticeBox.classList.remove("hidden", "is-error", "is-ok");
    noticeBox.classList.add(isError ? "is-error" : "is-ok");
    if (!isError) {
      feedbackTimer = setTimeout(() => {
        feedbackTimer = null;
        noticeBox.classList.add("hidden");
      }, 4000);
    }
  }

  // --- Scrollable Body ---
  const scrollBody = el(doc, "div", "cc-body");
  rootEl.appendChild(scrollBody);

  // --- Pending Approval Banner (Mandatory SAS Secondary Confirmation) ---
  const approvalSection = el(doc, "section", "cc-approval-banner hidden");
  approvalSection.setAttribute("aria-live", "polite");
  scrollBody.appendChild(approvalSection);

  // --- Inline Create Cluster Form ---
  const createSection = el(doc, "section", "cc-panel hidden");
  const createHead = el(doc, "div", "cc-panel-head");
  createHead.appendChild(el(doc, "span", "cc-panel-title", "Create New ML-DSA-87 Cluster"));
  createSection.appendChild(createHead);

  const createGrid = el(doc, "div", "cc-form-grid");
  const createNameInput = el(doc, "input", "ai-field-input");
  createNameInput.type = "text";
  createNameInput.maxLength = 64;
  createNameInput.placeholder = "Cluster name (e.g. Production Blue-Green)";
  createNameInput.value = "My Cluster";

  const createVariantSelect = el(doc, "select", "cc-select");
  for (const v of ["blue", "green", "canary"]) {
    const opt = el(doc, "option", "", `Variant ${v}`);
    opt.value = v;
    createVariantSelect.appendChild(opt);
  }

  const createLabelInput = el(doc, "input", "ai-field-input");
  createLabelInput.type = "text";
  createLabelInput.maxLength = 64;
  createLabelInput.placeholder = "Control node label";
  createLabelInput.value = "web-blue";

  createVariantSelect.addEventListener("change", () => {
    if (/^web-(blue|green|canary)$/.test(createLabelInput.value.trim())) {
      createLabelInput.value = `web-${createVariantSelect.value}`;
    }
  });

  createGrid.appendChild(createNameInput);
  createGrid.appendChild(createVariantSelect);
  createGrid.appendChild(createLabelInput);
  createSection.appendChild(createGrid);

  const createActions = el(doc, "div", "cc-inline-actions");
  const btnCreateCancel = el(doc, "button", "btn sm", "Cancel");
  btnCreateCancel.type = "button";
  btnCreateCancel.addEventListener("click", () => {
    showCreateForm = false;
    render();
  });
  const btnCreateSubmit = el(doc, "button", "btn sm primary", "Create Cluster");
  btnCreateSubmit.type = "button";
  btnCreateSubmit.addEventListener("click", () => {
    setNotice("");
    void runExclusive("create-cluster", async () => {
      try {
        const rec = await manager.createCluster({
          name: createNameInput.value.trim() || "My Cluster",
          variant: createVariantSelect.value || "blue",
          label: createLabelInput.value.trim() || "web-blue",
        });
        showCreateForm = false;
        setNotice(`Created cluster ${rec.name} (${rec.clusterId})`);
      } catch (err) {
        setNotice(err?.message || "Failed to create cluster", true);
      }
    });
  });
  createActions.appendChild(btnCreateCancel);
  createActions.appendChild(btnCreateSubmit);
  createSection.appendChild(createActions);
  scrollBody.appendChild(createSection);

  // --- Inline Backup / Restore / Delete Panel ---
  const backupSection = el(doc, "section", "cc-panel hidden");
  const backupHead = el(doc, "div", "cc-panel-head");
  backupHead.appendChild(el(doc, "span", "cc-panel-title", "Encrypted Vault Backup and Restore"));
  backupHead.appendChild(el(doc, "span", "cc-muted", "scrypt and AES-256-GCM"));
  backupSection.appendChild(backupHead);

  const backupPassRow = el(doc, "div", "cc-form-row");
  const backupPassInput = el(doc, "input", "ai-field-input");
  backupPassInput.type = "password";
  backupPassInput.placeholder = "Backup passphrase (min 4 chars)";
  backupPassInput.autocomplete = "off";
  const backupScopeSelect = el(doc, "select", "cc-select");
  const optSelected = el(doc, "option", "", "Selected cluster");
  optSelected.value = "selected";
  const optAll = el(doc, "option", "", "All clusters");
  optAll.value = "all";
  backupScopeSelect.appendChild(optSelected);
  backupScopeSelect.appendChild(optAll);
  backupPassRow.appendChild(backupPassInput);
  backupPassRow.appendChild(backupScopeSelect);
  backupSection.appendChild(backupPassRow);

  const backupExportRow = el(doc, "div", "cc-inline-actions");
  const btnBackupDownload = el(doc, "button", "btn sm primary", "Download Backup");
  btnBackupDownload.type = "button";
  const btnBackupCopy = el(doc, "button", "btn sm", "Copy Backup JSON");
  btnBackupCopy.type = "button";
  const btnBackupFile = el(doc, "button", "btn sm", "Load File");
  btnBackupFile.type = "button";
  const backupFileInput = el(doc, "input", "hidden");
  backupFileInput.type = "file";
  backupFileInput.accept = ".json,application/json";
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
    if (!pass || pass.length < 4) {
      setNotice("Enter a passphrase with at least 4 characters", true);
      return;
    }
    const scope = backupScopeSelect.value === "all" ? "all" : currentState.activeClusterId;
    void runExclusive("backup-export", async () => {
      try {
        const blob = await manager.exportClusterBackup(scope, pass);
        backupBlobTextarea.value = blob;
        if (mode === "download") {
          const fname = scope === "all" ? "phx-clusters-backup.json" : `phx-cluster-${scope.slice(0, 8)}.json`;
          triggerJsonDownload(fname, blob);
          setNotice(`Downloaded encrypted backup ${fname}`);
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
  backupBlobTextarea.placeholder = "Paste encrypted cluster backup JSON here to restore";
  backupBlobTextarea.spellcheck = false;
  backupSection.appendChild(backupBlobTextarea);

  const backupRestoreRow = el(doc, "div", "cc-inline-actions cc-spread");
  const backupLeftActs = el(doc, "div", "cc-inline-actions");
  const btnBackupRestore = el(doc, "button", "btn sm primary", "Restore Backup");
  btnBackupRestore.type = "button";
  btnBackupRestore.addEventListener("click", () => {
    setNotice("");
    const pass = backupPassInput.value;
    const blob = backupBlobTextarea.value.trim();
    if (!blob) {
      setNotice("Paste an encrypted backup JSON or load a backup file first", true);
      return;
    }
    if (!pass || pass.length < 4) {
      setNotice("Enter the backup passphrase to decrypt", true);
      return;
    }
    void runExclusive("backup-restore", async () => {
      try {
        const res = await manager.importClusterBackup(blob, pass);
        backupBlobTextarea.value = "";
        showBackupPanel = false;
        setNotice(`Restored ${res.count} cluster(s) into vault`);
      } catch (err) {
        setNotice(err?.message || "Backup restore failed", true);
      }
    });
  });
  backupLeftActs.appendChild(btnBackupRestore);

  const backupDeleteWrap = el(doc, "div", "cc-inline-actions");
  const btnDeleteCluster = el(doc, "button", "btn sm ai-delete-btn", "Delete Cluster");
  btnDeleteCluster.type = "button";
  btnDeleteCluster.addEventListener("click", () => {
    if (!currentState.activeClusterId) return;
    if (!showDeleteConfirm) {
      showDeleteConfirm = true;
      render();
      return;
    }
    void runExclusive("delete-cluster", async () => {
      try {
        await manager.deleteCluster(currentState.activeClusterId);
        showDeleteConfirm = false;
        showBackupPanel = false;
        setNotice("Cluster deleted from vault");
      } catch (err) {
        setNotice(err?.message || "Failed to delete cluster", true);
      }
    });
  });
  backupDeleteWrap.appendChild(btnDeleteCluster);

  backupRestoreRow.appendChild(backupLeftActs);
  backupRestoreRow.appendChild(backupDeleteWrap);
  backupSection.appendChild(backupRestoreRow);
  scrollBody.appendChild(backupSection);

  // --- Empty Onboarding State ---
  const emptySection = el(doc, "section", "cc-empty-card hidden");
  emptySection.appendChild(el(doc, "h4", "cc-empty-title", "No Post-Quantum Clusters Yet"));
  emptySection.appendChild(
    el(
      doc,
      "p",
      "cc-empty-desc",
      "Create a browser-native ML-DSA-87 cluster for permanent URLs, Blue/Green deployments, and A/B traffic routing across tabs. Private keys stay RAM-only by default or encrypted with your vault passphrase, and never touch the VM."
    )
  );
  const emptyActions = el(doc, "div", "cc-inline-actions");
  const btnEmptyCreate = el(doc, "button", "btn primary", "Create First Cluster");
  btnEmptyCreate.type = "button";
  btnEmptyCreate.addEventListener("click", () => {
    showCreateForm = true;
    showBackupPanel = false;
    render();
    createNameInput.focus();
  });
  const btnEmptyRestore = el(doc, "button", "btn", "Restore Encrypted Backup");
  btnEmptyRestore.type = "button";
  btnEmptyRestore.addEventListener("click", () => {
    showBackupPanel = true;
    showCreateForm = false;
    render();
    backupPassInput.focus();
  });
  emptyActions.appendChild(btnEmptyCreate);
  emptyActions.appendChild(btnEmptyRestore);
  emptySection.appendChild(emptyActions);
  scrollBody.appendChild(emptySection);

  // --- Active Cluster Main Content ---
  const mainContent = el(doc, "div", "cc-main hidden");
  scrollBody.appendChild(mainContent);

  // 1. Persistent Share URL Section
  const shareSection = el(doc, "section", "cc-panel");
  const shareHead = el(doc, "div", "cc-panel-head");
  shareHead.appendChild(el(doc, "span", "cc-panel-title", "Persistent Share URL"));
  const shareMetaBadge = el(doc, "span", "cc-mono-pill", "");
  shareHead.appendChild(shareMetaBadge);
  shareSection.appendChild(shareHead);

  const shareUrlRow = el(doc, "div", "p2p-url-row cc-url-row");
  const shareUrlInput = el(doc, "input", "ai-field-input p2p-url-input");
  shareUrlInput.type = "text";
  shareUrlInput.readOnly = true;
  shareUrlInput.spellcheck = false;
  shareUrlInput.setAttribute("aria-label", "Persistent Cluster Share URL");
  shareUrlInput.addEventListener("click", () => {
    if (shareUrlInput.value) shareUrlInput.select();
  });

  const btnShareCopy = el(doc, "button", "btn sm primary", "Copy URL");
  btnShareCopy.type = "button";
  btnShareCopy.addEventListener("click", async () => {
    const val = shareUrlInput.value;
    if (!val) return;
    const ok = await copyText(val, shareUrlInput);
    btnShareCopy.textContent = ok ? "Copied" : "Copy URL";
    setTimeout(() => {
      btnShareCopy.textContent = "Copy URL";
    }, 1800);
  });

  const linkShareOpen = el(doc, "a", "btn sm p2p-open-link", "Open");
  linkShareOpen.target = "_blank";
  linkShareOpen.rel = "noopener noreferrer";

  const btnShareQr = el(doc, "button", "btn sm", "QR");
  btnShareQr.type = "button";
  btnShareQr.addEventListener("click", () => {
    showShareQr = !showShareQr;
    renderShareQr();
  });

  const btnRotateKey = el(doc, "button", "btn sm", "Rotate Key");
  btnRotateKey.type = "button";
  btnRotateKey.title = "Generate a fresh viewer secret key and sign updated viewer key policy";
  btnRotateKey.addEventListener("click", () => {
    setNotice("");
    void runExclusive("rotate-key", async () => {
      try {
        await manager.rotateViewerKey();
        setNotice("Rotated viewer key and pushed signed key policy");
      } catch (err) {
        setNotice(err?.message || "Failed to rotate viewer key", true);
      }
    });
  });

  shareUrlRow.appendChild(shareUrlInput);
  shareUrlRow.appendChild(btnShareCopy);
  shareUrlRow.appendChild(linkShareOpen);
  shareUrlRow.appendChild(btnShareQr);
  shareUrlRow.appendChild(btnRotateKey);
  shareSection.appendChild(shareUrlRow);

  const shareQrWrap = el(doc, "div", "cc-qr-drawer hidden");
  const shareQrBox = el(doc, "div", "p2p-qr-box cc-qr-box");
  shareQrWrap.appendChild(shareQrBox);
  shareSection.appendChild(shareQrWrap);

  const shareHonestNote = el(
    doc,
    "p",
    "cc-note",
    "Derived from your ML-DSA-87 root keypair. Stays yours permanently as long as you keep the backup key."
  );
  shareSection.appendChild(shareHonestNote);
  mainContent.appendChild(shareSection);

  // 2. Traffic Router Section
  const routerSection = el(doc, "section", "cc-panel");
  const routerHead = el(doc, "div", "cc-panel-head");
  routerHead.appendChild(el(doc, "span", "cc-panel-title", "Traffic Router"));
  const routerEpochPill = el(doc, "span", "cc-mono-pill", "Epoch 1");
  routerHead.appendChild(routerEpochPill);
  routerSection.appendChild(routerHead);

  const routerModeSeg = el(doc, "div", "mp-seg cc-mode-seg");
  routerModeSeg.setAttribute("role", "tablist");
  routerModeSeg.setAttribute("aria-label", "Traffic Router Mode");
  const routerModeButtons = new Map();
  for (const [modeKey, label] of [
    ["blue-green", "Blue / Green"],
    ["ab-weighted", "A/B Split"],
    ["manual-pin", "Manual Pin"],
  ]) {
    const btn = el(doc, "button", "mp-seg-btn", label);
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.dataset.mode = modeKey;
    btn.addEventListener("click", () => {
      selectedRouterTab = modeKey;
      render();
    });
    routerModeSeg.appendChild(btn);
    routerModeButtons.set(modeKey, btn);
  }
  routerSection.appendChild(routerModeSeg);

  // Blue / Green pane
  const bgPane = el(doc, "div", "cc-router-pane");
  const bgBtnRow = el(doc, "div", "cc-bg-row");
  const btnBgBlue = el(doc, "button", "btn cc-variant-btn is-blue", "100% Blue");
  btnBgBlue.type = "button";
  btnBgBlue.addEventListener("click", () => {
    setNotice("");
    void runExclusive("router-bg", async () => {
      try {
        await manager.setBlueGreen("blue");
        selectedRouterTab = "blue-green";
        setNotice("Switched live traffic policy to 100% Blue");
      } catch (err) {
        setNotice(err?.message || "Failed to update routing policy", true);
      }
    });
  });
  const btnBgGreen = el(doc, "button", "btn cc-variant-btn is-green", "100% Green");
  btnBgGreen.type = "button";
  btnBgGreen.addEventListener("click", () => {
    setNotice("");
    void runExclusive("router-bg", async () => {
      try {
        await manager.setBlueGreen("green");
        selectedRouterTab = "blue-green";
        setNotice("Switched live traffic policy to 100% Green");
      } catch (err) {
        setNotice(err?.message || "Failed to update routing policy", true);
      }
    });
  });
  bgBtnRow.appendChild(btnBgBlue);
  bgBtnRow.appendChild(btnBgGreen);
  bgPane.appendChild(bgBtnRow);
  routerSection.appendChild(bgPane);

  // A/B Split pane
  const abPane = el(doc, "div", "cc-router-pane hidden");
  const abBar = el(doc, "div", "cc-traffic-bar");
  const abBarBlue = el(doc, "div", "cc-bar-seg is-blue");
  const abBarGreen = el(doc, "div", "cc-bar-seg is-green");
  const abBarCanary = el(doc, "div", "cc-bar-seg is-canary");
  abBar.appendChild(abBarBlue);
  abBar.appendChild(abBarGreen);
  abBar.appendChild(abBarCanary);
  abPane.appendChild(abBar);

  const abLabelsRow = el(doc, "div", "cc-ab-labels");
  const abBlueLabel = el(doc, "span", "cc-ab-tag is-blue", "Blue 80%");
  const abGreenLabel = el(doc, "span", "cc-ab-tag is-green", "Green 20%");
  const abCanaryLabel = el(doc, "span", "cc-ab-tag is-canary hidden", "Canary 0%");
  abLabelsRow.appendChild(abBlueLabel);
  abLabelsRow.appendChild(abGreenLabel);
  abLabelsRow.appendChild(abCanaryLabel);
  abPane.appendChild(abLabelsRow);

  const abSliderRow = el(doc, "div", "cc-ab-slider-row");
  const abSlider = el(doc, "input", "cc-range");
  abSlider.type = "range";
  abSlider.min = "0";
  abSlider.max = "100";
  abSlider.step = "5";
  abSlider.value = "80";
  abSlider.setAttribute("aria-label", "Blue versus Green traffic split percentage");
  abSlider.addEventListener("input", () => {
    const blueVal = Number(abSlider.value) || 0;
    const canaryVal = Math.max(0, Math.min(100 - blueVal, Number(abCanaryInput.value) || 0));
    abDraftBlue = blueVal;
    abDraftCanary = canaryVal;
    abDraftGreen = Math.max(0, 100 - blueVal - canaryVal);
    syncAbDraftVisuals();
  });

  const abCanaryWrap = el(doc, "label", "cc-canary-wrap");
  abCanaryWrap.appendChild(el(doc, "span", "cc-muted", "Canary %"));
  const abCanaryInput = el(doc, "input", "ai-field-input cc-canary-input");
  abCanaryInput.type = "number";
  abCanaryInput.min = "0";
  abCanaryInput.max = "100";
  abCanaryInput.step = "5";
  abCanaryInput.value = "0";
  abCanaryInput.addEventListener("input", () => {
    const canaryVal = Math.max(0, Math.min(100, Math.round(Number(abCanaryInput.value) || 0)));
    const rem = 100 - canaryVal;
    const blueVal = Math.min(abDraftBlue, rem);
    abDraftCanary = canaryVal;
    abDraftBlue = blueVal;
    abDraftGreen = Math.max(0, rem - blueVal);
    abSlider.value = String(abDraftBlue);
    syncAbDraftVisuals();
  });
  abCanaryWrap.appendChild(abCanaryInput);
  abSliderRow.appendChild(abSlider);
  abSliderRow.appendChild(abCanaryWrap);
  abPane.appendChild(abSliderRow);

  const abFooterRow = el(doc, "div", "cc-inline-actions cc-spread");
  const stickyLabel = el(doc, "label", "cc-checkbox-label");
  const stickyCheckbox = el(doc, "input");
  stickyCheckbox.type = "checkbox";
  stickyCheckbox.checked = true;
  stickyCheckbox.addEventListener("change", () => {
    setNotice("");
    void runExclusive("router-sticky", async () => {
      try {
        await manager.setSticky(stickyCheckbox.checked);
        setNotice(`Sticky sessions ${stickyCheckbox.checked ? "enabled" : "disabled"}`);
      } catch (err) {
        setNotice(err?.message || "Failed to update sticky setting", true);
      }
    });
  });
  stickyLabel.appendChild(stickyCheckbox);
  stickyLabel.appendChild(el(doc, "span", "", "Sticky sessions"));

  const btnApplyAb = el(doc, "button", "btn sm primary", "Apply Split");
  btnApplyAb.type = "button";
  btnApplyAb.addEventListener("click", () => {
    setNotice("");
    void runExclusive("router-ab", async () => {
      try {
        await manager.setAbWeights({
          blue: abDraftBlue,
          green: abDraftGreen,
          canary: abDraftCanary > 0 ? abDraftCanary : undefined,
        });
        selectedRouterTab = "ab-weighted";
        setNotice("Applied signed A/B traffic split policy");
      } catch (err) {
        setNotice(err?.message || "Failed to apply A/B weights", true);
      }
    });
  });
  abFooterRow.appendChild(stickyLabel);
  abFooterRow.appendChild(btnApplyAb);
  abPane.appendChild(abFooterRow);
  routerSection.appendChild(abPane);

  // Manual Pin pane
  const pinPane = el(doc, "div", "cc-router-pane hidden");
  const pinRow = el(doc, "div", "cc-form-row");
  const pinNodeSelect = el(doc, "select", "cc-select");
  pinNodeSelect.setAttribute("aria-label", "Select node to pin");
  const btnApplyPin = el(doc, "button", "btn sm primary", "Pin Node");
  btnApplyPin.type = "button";
  btnApplyPin.addEventListener("click", () => {
    setNotice("");
    const nid = pinNodeSelect.value;
    if (!nid) return;
    void runExclusive("router-pin", async () => {
      try {
        await manager.setManualPin(nid);
        selectedRouterTab = "manual-pin";
        setNotice(`Pinned traffic to node ${nid}`);
      } catch (err) {
        setNotice(err?.message || "Failed to pin node", true);
      }
    });
  });
  pinRow.appendChild(pinNodeSelect);
  pinRow.appendChild(btnApplyPin);
  pinPane.appendChild(pinRow);
  routerSection.appendChild(pinPane);

  // Shared Migrate Active Viewers footer
  const routerFoot = el(doc, "div", "cc-router-foot");
  const routerReadonlyNote = el(doc, "span", "cc-muted", "Signed ML-DSA-87 routing policy");
  const btnMigrateViewers = el(doc, "button", "btn sm", "Migrate Active Viewers");
  btnMigrateViewers.type = "button";
  btnMigrateViewers.addEventListener("click", () => {
    setNotice("");
    try {
      manager.triggerRerouteViewers();
      setNotice("Requested active viewers to reroute to the latest policy");
    } catch (err) {
      setNotice(err?.message || "Failed to trigger viewer migration", true);
    }
  });
  routerFoot.appendChild(routerReadonlyNote);
  routerFoot.appendChild(btnMigrateViewers);
  routerSection.appendChild(routerFoot);
  mainContent.appendChild(routerSection);

  // 3. Nodes and Topology Section
  const nodesSection = el(doc, "section", "cc-panel");
  const nodesHead = el(doc, "div", "cc-panel-head");
  nodesHead.appendChild(el(doc, "span", "cc-panel-title", "Nodes and Topology"));
  const nodesCountPill = el(doc, "span", "cc-mono-pill", "0 online");
  nodesHead.appendChild(nodesCountPill);
  nodesSection.appendChild(nodesHead);

  const nodesListEl = el(doc, "div", "cc-nodes-list");
  nodesSection.appendChild(nodesListEl);
  mainContent.appendChild(nodesSection);

  // 4. Add Node Section (Online Invite Link & QR)
  const addNodeSection = el(doc, "section", "cc-panel");
  const addNodeHead = el(doc, "div", "cc-panel-head");
  addNodeHead.appendChild(el(doc, "span", "cc-panel-title", "Add Node"));
  addNodeHead.appendChild(el(doc, "span", "cc-muted", "MLKEM1024-P384 and SAS verification"));
  addNodeSection.appendChild(addNodeHead);

  const inviteForm = el(doc, "div", "cc-form-grid");
  const invRoleSelect = el(doc, "select", "cc-select");
  for (const r of ["web", "worker", "db"]) {
    const opt = el(doc, "option", "", `Role ${r}`);
    opt.value = r;
    invRoleSelect.appendChild(opt);
  }
  const invVariantSelect = el(doc, "select", "cc-select");
  for (const v of ["green", "blue", "canary"]) {
    const opt = el(doc, "option", "", `Variant ${v}`);
    opt.value = v;
    invVariantSelect.appendChild(opt);
  }
  const invLabelInput = el(doc, "input", "ai-field-input");
  invLabelInput.type = "text";
  invLabelInput.maxLength = 64;
  invLabelInput.placeholder = "Node label";
  invLabelInput.value = "web-green";

  const syncDefaultInvLabel = () => {
    if (/^(web|worker|db)-(blue|green|canary)$/.test(invLabelInput.value.trim())) {
      invLabelInput.value = `${invRoleSelect.value}-${invVariantSelect.value}`;
    }
  };
  invRoleSelect.addEventListener("change", syncDefaultInvLabel);
  invVariantSelect.addEventListener("change", syncDefaultInvLabel);

  inviteForm.appendChild(invRoleSelect);
  inviteForm.appendChild(invVariantSelect);
  inviteForm.appendChild(invLabelInput);
  addNodeSection.appendChild(inviteForm);

  const invActionRow = el(doc, "div", "cc-inline-actions");
  const btnGenInvite = el(doc, "button", "btn sm primary", "Generate 1-Time Invite");
  btnGenInvite.type = "button";
  btnGenInvite.addEventListener("click", () => {
    setNotice("");
    void runExclusive("gen-invite", async () => {
      try {
        await manager.startEnrollmentInvite({
          role: invRoleSelect.value,
          variant: invVariantSelect.value,
          label: invLabelInput.value.trim() || `${invRoleSelect.value}-${invVariantSelect.value}`,
        });
        setNotice("1-time enrollment invite ready. Share link or QR code with the joining tab.");
      } catch (err) {
        setNotice(err?.message || "Failed to generate enrollment invite", true);
      }
    });
  });
  invActionRow.appendChild(btnGenInvite);
  addNodeSection.appendChild(invActionRow);

  const activeInviteBox = el(doc, "div", "cc-invite-box hidden");
  const invMetaRow = el(doc, "div", "cc-inline-actions cc-spread");
  const invCountdownText = el(doc, "span", "cc-mono-pill", "");
  const btnCancelInvite = el(doc, "button", "btn sm ai-delete-btn", "Cancel Invite");
  btnCancelInvite.type = "button";
  btnCancelInvite.addEventListener("click", () => {
    const eid = currentState.activeInvite?.enrollId;
    if (eid) manager.cancelEnrollmentInvite(eid);
    render();
  });
  invMetaRow.appendChild(invCountdownText);
  invMetaRow.appendChild(btnCancelInvite);
  activeInviteBox.appendChild(invMetaRow);

  const invUrlRow = el(doc, "div", "p2p-url-row cc-url-row");
  const invUrlInput = el(doc, "input", "ai-field-input p2p-url-input");
  invUrlInput.type = "text";
  invUrlInput.readOnly = true;
  invUrlInput.spellcheck = false;
  invUrlInput.setAttribute("aria-label", "1-Time Node Join Link");
  invUrlInput.addEventListener("click", () => {
    if (invUrlInput.value) invUrlInput.select();
  });
  const btnCopyJoinLink = el(doc, "button", "btn sm primary", "Copy Join Link");
  btnCopyJoinLink.type = "button";
  btnCopyJoinLink.addEventListener("click", async () => {
    const url = invUrlInput.value;
    if (!url) return;
    const ok = await copyText(url, invUrlInput);
    btnCopyJoinLink.textContent = ok ? "Copied" : "Copy Join Link";
    setTimeout(() => {
      btnCopyJoinLink.textContent = "Copy Join Link";
    }, 1800);
  });
  invUrlRow.appendChild(invUrlInput);
  invUrlRow.appendChild(btnCopyJoinLink);
  activeInviteBox.appendChild(invUrlRow);

  const invQrWrap = el(doc, "div", "cc-invite-qr-wrap");
  const invQrBox = el(doc, "div", "p2p-qr-box cc-qr-box");
  invQrWrap.appendChild(invQrBox);
  invQrWrap.appendChild(
    el(doc, "p", "cc-note", "Scan QR or open the 1-time Join Link on another browser tab or device, then verify the 6-character SAS code.")
  );
  activeInviteBox.appendChild(invQrWrap);
  addNodeSection.appendChild(activeInviteBox);
  mainContent.appendChild(addNodeSection);

  // 5. Offline Manual CSR / Cert Fallback
  const offlineDetails = el(doc, "details", "ai-advanced-protocol cc-offline-details");
  const offlineSummary = el(doc, "summary", "ai-advanced-summary");
  offlineSummary.appendChild(el(doc, "span", "ai-advanced-chevron", "▸"));
  offlineSummary.appendChild(el(doc, "span", "", "Offline Manual CSR / Cert Fallback (Zero Signaling)"));
  offlineDetails.appendChild(offlineSummary);

  const offlineBody = el(doc, "div", "ai-advanced-body cc-offline-body");

  // 5a. Generate CSR
  const csrGenBlock = el(doc, "div", "cc-offline-block");
  csrGenBlock.appendChild(el(doc, "div", "cc-offline-title", "Generate CSR on Joining Tab"));
  const csrGenRow = el(doc, "div", "cc-form-grid");
  const csrRoleSel = el(doc, "select", "cc-select");
  for (const r of ["web", "worker", "db"]) {
    const o = el(doc, "option", "", `Role ${r}`);
    o.value = r;
    csrRoleSel.appendChild(o);
  }
  const csrVarSel = el(doc, "select", "cc-select");
  for (const v of ["green", "blue", "canary"]) {
    const o = el(doc, "option", "", `Variant ${v}`);
    o.value = v;
    csrVarSel.appendChild(o);
  }
  const csrLabelIn = el(doc, "input", "ai-field-input");
  csrLabelIn.type = "text";
  csrLabelIn.maxLength = 64;
  csrLabelIn.value = "web-green";
  csrGenRow.appendChild(csrRoleSel);
  csrGenRow.appendChild(csrVarSel);
  csrGenRow.appendChild(csrLabelIn);
  csrGenBlock.appendChild(csrGenRow);

  const csrOutArea = el(doc, "textarea", "cc-textarea");
  csrOutArea.rows = 3;
  csrOutArea.readOnly = true;
  csrOutArea.placeholder = "Generated public CSR JSON appears here (private key stays in vault)";

  const csrGenBtns = el(doc, "div", "cc-inline-actions");
  const btnGenCsr = el(doc, "button", "btn sm", "Generate CSR");
  btnGenCsr.type = "button";
  btnGenCsr.addEventListener("click", () => {
    setNotice("");
    void runExclusive("gen-csr", async () => {
      try {
        const res = await manager.generateManualCsr({
          role: csrRoleSel.value,
          variant: csrVarSel.value,
          label: csrLabelIn.value.trim() || `${csrRoleSel.value}-${csrVarSel.value}`,
        });
        csrOutArea.value = res.csrJson;
        setNotice(`Generated offline CSR for node ${res.nodeId}`);
      } catch (err) {
        setNotice(err?.message || "Failed to generate CSR", true);
      }
    });
  });
  const btnCopyCsr = el(doc, "button", "btn sm", "Copy CSR");
  btnCopyCsr.type = "button";
  btnCopyCsr.addEventListener("click", async () => {
    if (!csrOutArea.value) return;
    const ok = await copyText(csrOutArea.value, csrOutArea);
    if (ok) setNotice("Copied public CSR JSON");
  });
  csrGenBtns.appendChild(btnGenCsr);
  csrGenBtns.appendChild(btnCopyCsr);
  csrGenBlock.appendChild(csrGenBtns);
  csrGenBlock.appendChild(csrOutArea);
  offlineBody.appendChild(csrGenBlock);

  // 5b. Sign CSR (Controller only, HIGH-2 explicit Role & Variant selectors defaulting to web / green)
  const csrSignBlock = el(doc, "div", "cc-offline-block");
  csrSignBlock.appendChild(el(doc, "div", "cc-offline-title", "Sign CSR (Controller)"));

  const csrSignPolicyRow = el(doc, "div", "cc-form-row");
  const csrSignRoleSel = el(doc, "select", "cc-select");
  csrSignRoleSel.setAttribute("aria-label", "Signed certificate role");
  for (const r of ["web", "worker", "db", "control"]) {
    const o = el(doc, "option", "", `Assign role ${r}`);
    o.value = r;
    csrSignRoleSel.appendChild(o);
  }
  csrSignRoleSel.value = "web";

  const csrSignVarSel = el(doc, "select", "cc-select");
  csrSignVarSel.setAttribute("aria-label", "Signed certificate variant");
  for (const v of ["green", "blue", "canary"]) {
    const o = el(doc, "option", "", `Assign variant ${v}`);
    o.value = v;
    csrSignVarSel.appendChild(o);
  }
  csrSignVarSel.value = "green";
  csrSignPolicyRow.appendChild(csrSignRoleSel);
  csrSignPolicyRow.appendChild(csrSignVarSel);
  csrSignBlock.appendChild(csrSignPolicyRow);

  const csrInArea = el(doc, "textarea", "cc-textarea");
  csrInArea.rows = 3;
  csrInArea.placeholder = "Paste Joiner CSR JSON here to sign with Cluster Root ML-DSA-87";
  const signedCertOutArea = el(doc, "textarea", "cc-textarea");
  signedCertOutArea.rows = 3;
  signedCertOutArea.readOnly = true;
  signedCertOutArea.placeholder = "Signed certificate bundle JSON appears here";
  const csrSignBtns = el(doc, "div", "cc-inline-actions");
  const btnSignCsr = el(doc, "button", "btn sm primary", "Sign CSR");
  btnSignCsr.type = "button";
  btnSignCsr.addEventListener("click", () => {
    setNotice("");
    const raw = csrInArea.value.trim();
    if (!raw) {
      setNotice("Paste a CSR JSON payload first", true);
      return;
    }
    void runExclusive("sign-csr", async () => {
      try {
        const res = await manager.signManualCsr(currentState.activeClusterId, raw, {
          role: csrSignRoleSel.value,
          variant: csrSignVarSel.value,
        });
        signedCertOutArea.value = res.certBundleJson;
        setNotice(`Signed offline ML-DSA-87 certificate for node ${res.cert.payload.nodeId}`);
      } catch (err) {
        setNotice(err?.message || "Failed to sign CSR", true);
      }
    });
  });
  const btnCopySignedCert = el(doc, "button", "btn sm", "Copy Signed Cert");
  btnCopySignedCert.type = "button";
  btnCopySignedCert.addEventListener("click", async () => {
    if (!signedCertOutArea.value) return;
    const ok = await copyText(signedCertOutArea.value, signedCertOutArea);
    if (ok) setNotice("Copied signed certificate bundle JSON");
  });
  csrSignBtns.appendChild(btnSignCsr);
  csrSignBtns.appendChild(btnCopySignedCert);
  csrSignBlock.appendChild(csrInArea);
  csrSignBlock.appendChild(csrSignBtns);
  csrSignBlock.appendChild(signedCertOutArea);
  offlineBody.appendChild(csrSignBlock);

  // 5c. Import Signed Cert
  const certImportBlock = el(doc, "div", "cc-offline-block");
  certImportBlock.appendChild(el(doc, "div", "cc-offline-title", "Import Signed Cert on Joining Tab"));
  const certImportArea = el(doc, "textarea", "cc-textarea");
  certImportArea.rows = 3;
  certImportArea.placeholder = "Paste signed certificate bundle JSON from the Control Plane";
  const certImportBtns = el(doc, "div", "cc-inline-actions");
  const btnImportCert = el(doc, "button", "btn sm primary", "Import Signed Cert");
  btnImportCert.type = "button";
  btnImportCert.addEventListener("click", () => {
    setNotice("");
    const raw = certImportArea.value.trim();
    if (!raw) {
      setNotice("Paste a signed certificate bundle JSON first", true);
      return;
    }
    void runExclusive("import-cert", async () => {
      try {
        const res = await manager.importManualCert(raw, { autoConnect: true });
        certImportArea.value = "";
        setNotice(`Imported certificate for node ${res.nodeId} and connected`);
      } catch (err) {
        setNotice(err?.message || "Failed to import signed certificate", true);
      }
    });
  });
  certImportBtns.appendChild(btnImportCert);
  certImportBlock.appendChild(certImportArea);
  certImportBlock.appendChild(certImportBtns);
  offlineBody.appendChild(certImportBlock);

  offlineDetails.appendChild(offlineBody);
  scrollBody.appendChild(offlineDetails);

  // --- Rendering Helpers ---

  function syncAbDraftVisuals() {
    abBarBlue.style.width = `${abDraftBlue}%`;
    abBarGreen.style.width = `${abDraftGreen}%`;
    abBarCanary.style.width = `${abDraftCanary}%`;
    abBlueLabel.textContent = `Blue ${abDraftBlue}%`;
    abGreenLabel.textContent = `Green ${abDraftGreen}%`;
    if (abDraftCanary > 0) {
      abCanaryLabel.textContent = `Canary ${abDraftCanary}%`;
      abCanaryLabel.classList.remove("hidden");
    } else {
      abCanaryLabel.classList.add("hidden");
    }
  }

  function renderShareQr() {
    const shareUrl = currentState.activeCluster?.shareUrl || "";
    if (!showShareQr || !shareUrl) {
      shareQrWrap.classList.add("hidden");
      return;
    }
    shareQrWrap.classList.remove("hidden");
    if (lastRenderedShareUrl !== shareUrl) {
      clearChildren(shareQrBox);
      try {
        const svg = renderClusterQrSvg(shareUrl, {
          size: 168,
          doc,
          ariaLabel: "Persistent cluster share QR code",
        });
        if (svg) shareQrBox.appendChild(svg);
      } catch {}
      lastRenderedShareUrl = shareUrl;
    }
  }

  function renderPendingApprovals() {
    const pending = currentState.pendingEnrollments || [];
    const fp = JSON.stringify(
      pending.map((r) => [
        r.enrollId,
        r.sasCode,
        r.nodeId,
        r.requestedRole,
        r.requestedVariant,
        r.requestedLabel,
        inFlightActions.has(`approve:${r.enrollId}`),
        inFlightActions.has(`reject:${r.enrollId}`),
      ])
    );
    if (fp === lastPendingApprovalsFp) return;
    lastPendingApprovalsFp = fp;

    clearChildren(approvalSection);
    if (pending.length === 0) {
      approvalSection.classList.add("hidden");
      return;
    }
    approvalSection.classList.remove("hidden");

    for (const req of pending) {
      const card = el(doc, "div", "cc-approval-card");
      const top = el(doc, "div", "cc-approval-top");
      const titleGroup = el(doc, "div", "cc-approval-title-group");
      titleGroup.appendChild(el(doc, "span", "cc-approval-badge", "Approval Required"));
      titleGroup.appendChild(
        el(doc, "span", "cc-approval-title", `Node ${req.requestedLabel} wants to join`)
      );
      top.appendChild(titleGroup);

      const sasBox = el(doc, "div", "cc-sas-box");
      sasBox.appendChild(el(doc, "span", "cc-sas-caption", "SAS Code"));
      sasBox.appendChild(el(doc, "span", "cc-sas-code", req.sasCode));
      top.appendChild(sasBox);
      card.appendChild(top);

      const meta = el(doc, "div", "cc-approval-meta");
      meta.appendChild(el(doc, "span", "cc-mono-pill", `Node ${req.nodeId}`));
      meta.appendChild(el(doc, "span", "cc-role-badge", req.requestedRole));
      meta.appendChild(el(doc, "span", `cc-var-badge is-${req.requestedVariant}`, req.requestedVariant));
      card.appendChild(meta);

      card.appendChild(
        el(
          doc,
          "p",
          "cc-note",
          "Confirm this 6-character SAS code matches the joining tab before signing its ML-DSA-87 certificate."
        )
      );

      const busy =
        inFlightActions.has(`approve:${req.enrollId}`) ||
        inFlightActions.has(`reject:${req.enrollId}`);
      const btns = el(doc, "div", "cc-inline-actions");
      const btnApprove = el(doc, "button", "btn sm primary", "Approve Node");
      btnApprove.type = "button";
      btnApprove.disabled = busy;
      btnApprove.addEventListener("click", () => {
        setNotice("");
        void runExclusive(`approve:${req.enrollId}`, async () => {
          try {
            await manager.approvePendingEnrollment(req.enrollId);
            setNotice(`Approved and signed certificate for ${req.requestedLabel}`);
          } catch (err) {
            setNotice(err?.message || "Approval failed", true);
          }
        });
      });
      const btnReject = el(doc, "button", "btn sm ai-delete-btn", "Reject");
      btnReject.type = "button";
      btnReject.disabled = busy;
      btnReject.addEventListener("click", () => {
        setNotice("");
        void runExclusive(`reject:${req.enrollId}`, async () => {
          try {
            await manager.rejectPendingEnrollment(req.enrollId);
            setNotice(`Rejected join request from node ${req.nodeId}`);
          } catch (err) {
            setNotice(err?.message || "Reject failed", true);
          }
        });
      });
      btns.appendChild(btnApprove);
      btns.appendChild(btnReject);
      card.appendChild(btns);
      approvalSection.appendChild(card);
    }
  }

  function renderNodesList() {
    const active = currentState.activeCluster;
    if (!active) return;

    const live = Array.isArray(currentState.nodes) ? currentState.nodes : [];
    const displayNodes = live.length > 0
      ? live
      : [
          {
            nodeId: active.nodeId,
            label: active.label,
            role: active.role,
            variant: active.variant,
            viewerCount: currentState.localViewerCount || 0,
            expiresAt: active.certExpiresAt,
            draining: currentState.draining,
            offlineLocal: true,
          },
        ];

    nodesCountPill.textContent = `${live.length} online`;

    const fp = JSON.stringify({
      selfId: active.nodeId,
      isCtrl: active.isController,
      conn: currentState.connectionState,
      draining: currentState.draining,
      nodes: displayNodes.map((n) => [
        n.nodeId,
        n.label,
        n.role,
        n.variant,
        n.viewerCount || 0,
        n.expiresAt || n.certExpiresAt || 0,
        Boolean(n.draining),
        Boolean(n.offlineLocal),
        inFlightActions.has(`revoke:${n.nodeId}`),
      ]),
    });
    if (fp === lastNodesListFp) return;
    lastNodesListFp = fp;

    clearChildren(nodesListEl);
    for (const node of displayNodes) {
      const isSelf = node.nodeId === active.nodeId;
      const card = el(doc, "div", `cc-node-card${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`);

      const left = el(doc, "div", "cc-node-left");
      const titleRow = el(doc, "div", "cc-node-head");
      titleRow.appendChild(el(doc, "span", "cc-node-label", node.label || node.nodeId));
      if (isSelf) {
        titleRow.appendChild(el(doc, "span", "cc-self-tag", "This tab"));
      }
      if (node.draining) {
        titleRow.appendChild(el(doc, "span", "cc-drain-tag", "Draining"));
      }
      if (node.offlineLocal) {
        titleRow.appendChild(el(doc, "span", "cc-muted", "Offline"));
      }
      left.appendChild(titleRow);

      const metaRow = el(doc, "div", "cc-node-meta");
      metaRow.appendChild(el(doc, "span", "cc-mono-pill", node.nodeId));
      metaRow.appendChild(el(doc, "span", "cc-role-badge", node.role || "web"));
      metaRow.appendChild(el(doc, "span", `cc-var-badge is-${node.variant || "primary"}`, node.variant || "primary"));
      const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
      metaRow.appendChild(el(doc, "span", "cc-muted", `${vc} ${vc === 1 ? "viewer" : "viewers"}`));
      const nodeExp = node.expiresAt || node.certExpiresAt;
      if (nodeExp) {
        metaRow.appendChild(el(doc, "span", "cc-muted", `Expires ${formatExpiryDate(nodeExp)}`));
      }
      left.appendChild(metaRow);
      card.appendChild(left);

      const right = el(doc, "div", "cc-node-actions");
      if (isSelf && currentState.connectionState === "connected") {
        const btnDrain = el(doc, "button", "btn sm", currentState.draining ? "Resume" : "Drain");
        btnDrain.type = "button";
        btnDrain.addEventListener("click", () => {
          manager.toggleDrain(!currentState.draining);
          render();
        });
        right.appendChild(btnDrain);
      }
      if (!isSelf && active.isController) {
        const btnRevoke = el(doc, "button", "btn sm ai-delete-btn", "Revoke");
        btnRevoke.type = "button";
        btnRevoke.disabled = inFlightActions.has(`revoke:${node.nodeId}`);
        btnRevoke.addEventListener("click", () => {
          setNotice("");
          void runExclusive(`revoke:${node.nodeId}`, async () => {
            try {
              await manager.revokeNode(node.nodeId);
              setNotice(`Revoked node ${node.label || node.nodeId}`);
            } catch (err) {
              setNotice(err?.message || "Failed to revoke node", true);
            }
          });
        });
        right.appendChild(btnRevoke);
      }
      card.appendChild(right);
      nodesListEl.appendChild(card);
    }
  }

  function renderInviteCountdown() {
    const inv = currentState.activeInvite;
    if (!inv) {
      if (inviteCountdownTimer) {
        clearInterval(inviteCountdownTimer);
        inviteCountdownTimer = null;
      }
      return;
    }
    invCountdownText.textContent = `Expires in ${formatCountdown(inv.expiresAt)}`;
  }

  function syncTopbarButton() {
    const st = currentState;
    const pendingCount = (st.pendingEnrollments || []).length;
    if (topbarDotEl) {
      topbarDotEl.className = "cc-topbar-dot";
      if (pendingCount > 0) {
        topbarDotEl.classList.add("is-pending");
      } else if (st.connectionState === "connected") {
        topbarDotEl.classList.add("is-live");
      } else if (st.connectionState === "connecting") {
        topbarDotEl.classList.add("is-connecting");
      } else if (st.connectionState === "error") {
        topbarDotEl.classList.add("is-error");
      } else {
        topbarDotEl.classList.add("hidden");
      }
    }
    if (topbarLabelEl) {
      if (pendingCount > 0) {
        topbarLabelEl.textContent = `Cluster (${pendingCount})`;
      } else if (st.connectionState === "connected") {
        const count = Array.isArray(st.nodes) && st.nodes.length > 0 ? st.nodes.length : 1;
        topbarLabelEl.textContent = `Cluster (${count})`;
      } else {
        topbarLabelEl.textContent = "Cluster";
      }
    }
    if (topbarBtnEl) {
      topbarBtnEl.classList.toggle("is-cluster-live", st.connectionState === "connected");
      topbarBtnEl.classList.toggle("is-cluster-pending", pendingCount > 0);
    }
  }

  function renderVaultBar() {
    const vs = currentState.vaultStatus || { mode: "ram", locked: false, hasEncryptedVault: false };
    if (vs.locked || (vs.hasEncryptedVault && vs.mode === "ram")) {
      vaultStatusPill.textContent = "Encrypted vault locked";
      vaultStatusPill.className = "cc-vault-pill is-locked";
      btnVaultSetup.textContent = showVaultUnlockRow ? "Hide Unlock" : "Unlock Vault";
      btnVaultSetup.classList.remove("hidden");
      btnVaultLock.classList.add("hidden");
    } else if (vs.mode === "encrypted_idb") {
      vaultStatusPill.textContent = "Encrypted vault unlocked (AES-256-GCM)";
      vaultStatusPill.className = "cc-vault-pill is-unlocked";
      btnVaultSetup.classList.add("hidden");
      btnVaultLock.classList.remove("hidden");
      btnVaultLock.disabled = inFlightActions.has("vault-lock");
    } else {
      vaultStatusPill.textContent = "RAM-only keys (cleared on reload)";
      vaultStatusPill.className = "cc-vault-pill";
      btnVaultSetup.textContent = showVaultUnlockRow ? "Cancel" : "Enable Encrypted Vault";
      btnVaultSetup.classList.remove("hidden");
      btnVaultLock.classList.add("hidden");
    }
    vaultUnlockRow.classList.toggle("hidden", !showVaultUnlockRow);
    btnVaultUnlockSubmit.disabled = inFlightActions.has("vault-unlock");
  }

  function render() {
    renderCount += 1;
    const st = currentState;
    const clusters = st.clusters || [];
    const active = st.activeCluster;
    const isController = Boolean(active?.isController);

    syncTopbarButton();
    renderVaultBar();

    // CLAUDE-13: Fingerprint-diff cluster selector options so open dropdowns stay open
    const clusterFp = JSON.stringify({
      activeId: st.activeClusterId || "",
      list: clusters.map((c) => [c.clusterId, c.name, c.isController, c.role]),
    });
    if (clusterFp !== lastClusterSelectFp) {
      lastClusterSelectFp = clusterFp;
      clearChildren(clusterSelect);
      if (clusters.length === 0) {
        const opt = el(doc, "option", "", "No clusters");
        opt.value = "";
        clusterSelect.appendChild(opt);
        clusterSelect.disabled = true;
      } else {
        clusterSelect.disabled = false;
        for (const c of clusters) {
          const opt = el(doc, "option", "", `${c.name} (${c.isController ? "Control" : c.role})`);
          opt.value = c.clusterId;
          if (c.clusterId === st.activeClusterId) opt.selected = true;
          clusterSelect.appendChild(opt);
        }
      }
    }

    // Status pill & connect button
    const connState = st.connectionState || "offline";
    const badgeClass =
      connState === "connected"
        ? "state-live"
        : connState === "connecting"
          ? "state-starting"
          : connState === "error"
            ? "state-error"
            : "state-off";
    statusPill.className = `p2p-status-badge ${badgeClass}`;
    statusDot.className = `p2p-status-dot ${badgeClass}`;
    statusText.textContent =
      connState === "connected"
        ? "Connected"
        : connState === "connecting"
          ? "Connecting"
          : connState === "error"
            ? "Error"
            : "Offline";

    btnConnectToggle.disabled = !active || inFlightActions.has("connect-toggle");
    btnConnectToggle.textContent =
      connState === "connected"
        ? "Disconnect"
        : connState === "connecting"
          ? "Cancel"
          : "Connect";
    btnConnectToggle.classList.toggle("primary", connState === "offline" || connState === "error");

    createSection.classList.toggle("hidden", !showCreateForm);
    btnCreateSubmit.disabled = inFlightActions.has("create-cluster");
    backupSection.classList.toggle("hidden", !showBackupPanel);
    btnDeleteCluster.classList.toggle("hidden", !active);
    btnDeleteCluster.disabled = inFlightActions.has("delete-cluster");
    btnDeleteCluster.textContent = showDeleteConfirm ? "Confirm Delete" : "Delete Cluster";
    btnBackupDownload.disabled = clusters.length === 0 || inFlightActions.has("backup-export");
    btnBackupCopy.disabled = clusters.length === 0 || inFlightActions.has("backup-export");
    btnBackupRestore.disabled = inFlightActions.has("backup-restore");

    renderPendingApprovals();

    if (!active) {
      emptySection.classList.remove("hidden");
      mainContent.classList.add("hidden");
      csrSignBlock.classList.add("hidden");
      return;
    }

    emptySection.classList.add("hidden");
    mainContent.classList.remove("hidden");
    csrSignBlock.classList.toggle("hidden", !isController);

    // Persistent Share URL (only shown when node holds a viewer share URL)
    const hasShareUrl = Boolean(active.shareUrl);
    shareSection.classList.toggle("hidden", !hasShareUrl);
    if (hasShareUrl) {
      shareMetaBadge.textContent = active.clusterId.slice(0, 12);
      shareMetaBadge.title = active.clusterId;
      shareUrlInput.value = active.shareUrl;
      linkShareOpen.href = active.shareUrl;
      btnRotateKey.classList.toggle("hidden", !isController);
      btnRotateKey.disabled = inFlightActions.has("rotate-key");
      renderShareQr();
    }

    // Traffic Router
    const pol = st.routingPolicy?.payload || {
      policyEpoch: 1,
      mode: "blue-green",
      activeVariant: "blue",
      weights: { blue: 100, green: 0 },
      sticky: true,
      pinnedNodeId: null,
    };
    routerEpochPill.textContent = `Epoch ${pol.policyEpoch || 1}`;
    const activeTab = selectedRouterTab || pol.mode || "blue-green";
    for (const [key, btn] of routerModeButtons.entries()) {
      const isAct = key === activeTab;
      btn.classList.toggle("active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    }

    bgPane.classList.toggle("hidden", activeTab !== "blue-green");
    abPane.classList.toggle("hidden", activeTab !== "ab-weighted");
    pinPane.classList.toggle("hidden", activeTab !== "manual-pin");

    btnBgBlue.classList.toggle("is-active", pol.mode === "blue-green" && pol.activeVariant === "blue");
    btnBgGreen.classList.toggle("is-active", pol.mode === "blue-green" && pol.activeVariant === "green");
    btnBgBlue.disabled = !isController || inFlightActions.has("router-bg");
    btnBgGreen.disabled = !isController || inFlightActions.has("router-bg");

    if (doc.activeElement !== abSlider && doc.activeElement !== abCanaryInput) {
      abDraftBlue = Number(pol.weights?.blue) || 0;
      abDraftGreen = Number(pol.weights?.green) || 0;
      abDraftCanary = Number(pol.weights?.canary) || 0;
      if (abDraftBlue + abDraftGreen + abDraftCanary !== 100) {
        abDraftBlue = 80;
        abDraftGreen = 20;
        abDraftCanary = 0;
      }
      abSlider.value = String(abDraftBlue);
      abCanaryInput.value = String(abDraftCanary);
      syncAbDraftVisuals();
    }
    abSlider.disabled = !isController;
    abCanaryInput.disabled = !isController;
    stickyCheckbox.checked = pol.sticky !== false;
    stickyCheckbox.disabled = !isController || inFlightActions.has("router-sticky");
    btnApplyAb.disabled = !isController || inFlightActions.has("router-ab");

    // CLAUDE-13: Fingerprint-diff Manual Pin node dropdown options
    const pinCandidates = (st.nodes && st.nodes.length > 0 ? st.nodes : Object.values(active.knownNodes || {}))
      .filter((n) => n && n.nodeId);
    const pinFp = JSON.stringify({
      pinned: pol.pinnedNodeId || "",
      list: pinCandidates.map((n) => [n.nodeId, n.label || "", n.variant || ""]),
    });
    if (pinFp !== lastPinSelectFp) {
      lastPinSelectFp = pinFp;
      const prevPinVal = pinNodeSelect.value || pol.pinnedNodeId || "";
      clearChildren(pinNodeSelect);
      if (pinCandidates.length === 0) {
        const o = el(doc, "option", "", "No nodes available");
        o.value = "";
        pinNodeSelect.appendChild(o);
      } else {
        for (const n of pinCandidates) {
          const o = el(doc, "option", "", `${n.label || n.nodeId} (${n.variant || "primary"})`);
          o.value = n.nodeId;
          if (n.nodeId === prevPinVal || n.nodeId === pol.pinnedNodeId) o.selected = true;
          pinNodeSelect.appendChild(o);
        }
      }
    }
    pinNodeSelect.disabled = !isController || pinCandidates.length === 0;
    btnApplyPin.disabled = !isController || pinCandidates.length === 0 || inFlightActions.has("router-pin");

    btnMigrateViewers.disabled = !isController || connState !== "connected";
    routerReadonlyNote.textContent = isController
      ? "Signed ML-DSA-87 routing policy"
      : "Read-only member view (managed by Control Plane)";

    renderNodesList();

    // Add Node panel (Controller only)
    addNodeSection.classList.toggle("hidden", !isController);
    btnGenInvite.disabled = inFlightActions.has("gen-invite");
    btnGenCsr.disabled = inFlightActions.has("gen-csr");
    btnSignCsr.disabled = inFlightActions.has("sign-csr");
    btnImportCert.disabled = inFlightActions.has("import-cert");

    const inv = st.activeInvite;
    if (isController && inv) {
      activeInviteBox.classList.remove("hidden");
      invUrlInput.value = inv.joinUrl || "";
      if (lastRenderedInviteId !== inv.enrollId) {
        clearChildren(invQrBox);
        try {
          const svg = renderClusterQrSvg(inv.joinUrl, {
            size: 184,
            doc,
            ariaLabel: "Cluster node enrollment QR code",
          });
          if (svg) invQrBox.appendChild(svg);
        } catch {}
        lastRenderedInviteId = inv.enrollId;
      }
      renderInviteCountdown();
      if (!inviteCountdownTimer) {
        inviteCountdownTimer = setInterval(renderInviteCountdown, 1000);
        inviteCountdownTimer.unref?.();
      }
    } else {
      activeInviteBox.classList.add("hidden");
      lastRenderedInviteId = null;
      if (inviteCountdownTimer) {
        clearInterval(inviteCountdownTimer);
        inviteCountdownTimer = null;
      }
    }
  }

  function isOpen() {
    return !modalEl.classList.contains("hidden");
  }

  function updateState(nextState) {
    currentState = nextState || manager.getState();
    syncTopbarButton();
    // CLAUDE-13: Skip full modal DOM rebuild when modal is hidden!
    if (!isOpen()) {
      return;
    }
    if (currentState.lastError && currentState.connectionState === "error") {
      setNotice(currentState.lastError, true);
    }
    render();
  }

  function open() {
    modalEl.classList.remove("hidden");
    render();
  }

  function close() {
    modalEl.classList.add("hidden");
    onClose?.();
  }

  modalEl.addEventListener("click", (ev) => {
    if (ev.target === modalEl) close();
  });

  function destroy() {
    if (inviteCountdownTimer) {
      clearInterval(inviteCountdownTimer);
      inviteCountdownTimer = null;
    }
    if (feedbackTimer) {
      clearTimeout(feedbackTimer);
      feedbackTimer = null;
    }
  }

  syncTopbarButton();

  return {
    open,
    close,
    isOpen,
    updateState,
    getRenderCount: () => renderCount,
    destroy,
  };
}

// ----------------------------------------------------------------------------
// Joiner Enrollment Dialog (Shows 6-Char SAS Code While Awaiting Approval)
// ----------------------------------------------------------------------------

export function createClusterJoinDialog({
  modalEl,
  onOpenConsole = null,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!doc || !modalEl) {
    throw new Error("createClusterJoinDialog requires modalEl and doc");
  }

  clearChildren(modalEl);
  const card = el(doc, "div", "modal-card ai-modal-card cc-join-card");

  const header = el(doc, "div", "ai-modal-header");
  const titleWrap = el(doc, "div");
  const title = el(doc, "h3", "", "Joining Post-Quantum Cluster");
  title.id = "cluster-join-title";
  const sub = el(doc, "p", "ai-modal-sub", "Verifying MLKEM1024-P384 and ML-DSA-87 handshake");
  titleWrap.appendChild(title);
  titleWrap.appendChild(sub);
  const btnClose = el(doc, "button", "icon-btn sm ai-modal-close", "×");
  btnClose.type = "button";
  btnClose.setAttribute("aria-label", "Close Cluster Join Dialog");
  btnClose.addEventListener("click", () => hide());
  header.appendChild(titleWrap);
  header.appendChild(btnClose);
  card.appendChild(header);

  const metaRow = el(doc, "div", "cc-approval-meta");
  const clusterPill = el(doc, "span", "cc-mono-pill", "");
  const rolePill = el(doc, "span", "cc-role-badge", "");
  const varPill = el(doc, "span", "cc-var-badge", "");
  metaRow.appendChild(clusterPill);
  metaRow.appendChild(rolePill);
  metaRow.appendChild(varPill);
  card.appendChild(metaRow);

  const statusLine = el(doc, "div", "cc-join-status", "Preparing local ML-DSA-87 keypair...");
  card.appendChild(statusLine);

  const sasWrap = el(doc, "div", "cc-join-sas-wrap hidden");
  sasWrap.appendChild(el(doc, "div", "cc-sas-caption", "SAS Verification Code"));
  const sasCodeEl = el(doc, "div", "cc-sas-code cc-sas-code-lg", "");
  sasWrap.appendChild(sasCodeEl);
  sasWrap.appendChild(
    el(doc, "p", "cc-note", "Verify this code matches your Control Plane tab before approving.")
  );
  card.appendChild(sasWrap);

  const errorBox = el(doc, "div", "ai-form-error hidden");
  errorBox.setAttribute("role", "alert");
  card.appendChild(errorBox);

  const footer = el(doc, "div", "modal-actions");
  const btnOpenConsole = el(doc, "button", "btn primary hidden", "Open Cluster Console");
  btnOpenConsole.type = "button";
  btnOpenConsole.addEventListener("click", () => {
    hide();
    onOpenConsole?.();
  });
  const btnDone = el(doc, "button", "btn", "Close");
  btnDone.type = "button";
  btnDone.addEventListener("click", () => hide());
  footer.appendChild(btnDone);
  footer.appendChild(btnOpenConsole);
  card.appendChild(footer);
  modalEl.appendChild(card);

  function show({ clusterId = "", role = "web", variant = "green", label = "" } = {}) {
    clusterPill.textContent = clusterId ? `Cluster ${clusterId.slice(0, 12)}` : "Cluster";
    clusterPill.title = clusterId;
    rolePill.textContent = role;
    varPill.className = `cc-var-badge is-${variant}`;
    varPill.textContent = label ? `${variant} (${label})` : variant;
    sasWrap.classList.add("hidden");
    sasCodeEl.textContent = "";
    errorBox.classList.add("hidden");
    errorBox.textContent = "";
    btnOpenConsole.classList.add("hidden");
    statusLine.textContent = "Generating local ML-DSA-87 node identity...";
    modalEl.classList.remove("hidden");
  }

  function setStatus(text) {
    statusLine.textContent = String(text || "");
  }

  function setSasCode(sasCode) {
    sasCodeEl.textContent = String(sasCode || "");
    sasWrap.classList.remove("hidden");
    statusLine.textContent = "Waiting for Control Plane approval...";
  }

  function setSuccess(text = "Approved and connected to live cluster") {
    statusLine.textContent = text;
    errorBox.classList.add("hidden");
    btnOpenConsole.classList.remove("hidden");
  }

  function setError(errMsg) {
    errorBox.textContent = String(errMsg || "Enrollment failed");
    errorBox.classList.remove("hidden");
    statusLine.textContent = "Enrollment did not complete";
  }

  function hide() {
    modalEl.classList.add("hidden");
  }

  function isOpen() {
    return !modalEl.classList.contains("hidden");
  }

  return {
    show,
    setStatus,
    setSasCode,
    setSuccess,
    setError,
    hide,
    isOpen,
  };
}
