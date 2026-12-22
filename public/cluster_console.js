// ============================================================================
// phx.page Post-Quantum Cluster Console & Joiner UI (Zero DOM XSS Sinks)
// ============================================================================
// Renders the 3-Tab Cluster Console modal (Nodes / Traffic / Keys) and Joiner
// SAS verification dialog strictly using document.createElement and textContent.
// Optimizations & hardening:
//   - Skips modal DOM rendering when hidden (updates topbar indicator only).
//   - Fingerprint-diffs dropdowns, approval cards, and node cards so open menus
//     and Approve/Revoke buttons are never destroyed mid-click.
//   - Tracks per-action in-flight locks to prevent duplicate mutations.
//   - Uses custom dark IDE dropdowns (ui_dropdown.js) with zero native selects.
//   - 1-click Create & Connect, auto Blue/Green Standby staging, live dynamic
//     slot assignment, and calm progressive disclosure for Traffic & Keys.

import { renderClusterQrSvg } from "./cluster_manager.js";
import { getEffectiveNodeVariant, generateRecoveryKey } from "./cluster_crypto.js";
import { createDropdown, closeAllDropdowns } from "./ui_dropdown.js";

const MIN_NEW_VAULT_PASSPHRASE_LENGTH = 10;
const MIN_LEGACY_UNLOCK_PASSPHRASE_LENGTH = 4;

function sanitizeBackupFileSlug(name, fallbackId = "") {
  const raw = String(name || "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
  return raw || (fallbackId ? `cluster-${fallbackId.slice(0, 8)}` : "cluster");
}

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

function capitalizeWord(word) {
  const s = String(word || "");
  return s ? s[0].toUpperCase() + s.slice(1) : "";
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

const INVITE_ROLE_OPTIONS = Object.freeze([
  { value: "web", label: "Web Node", sub: "Serves live Phoenix app traffic" },
  { value: "worker", label: "Worker Node", sub: "Background compute member" },
  { value: "db", label: "Database Node", sub: "Storage member" },
]);

const SIGN_CSR_ROLE_OPTIONS = Object.freeze([
  { value: "web", label: "Assign Web Node" },
  { value: "worker", label: "Assign Worker Node" },
  { value: "db", label: "Assign Database Node" },
  { value: "control", label: "Assign Control Plane" },
]);

const DEPLOYMENT_SLOT_OPTIONS = Object.freeze([
  { value: "blue", label: "Blue", shortLabel: "Blue" },
  { value: "green", label: "Green", shortLabel: "Green" },
  { value: "canary", label: "Canary", shortLabel: "Canary" },
]);

function roleDisplayLabel(role) {
  if (role === "control") return "Control plane";
  if (role === "worker") return "Worker";
  if (role === "db") return "Database";
  return "Web node";
}

function syncStatusCssClass(status) {
  if (status === "Live") return "is-live";
  if (status === "Synced") return "is-synced";
  if (status === "Staged") return "is-staged";
  if (status === "Stale") return "is-stale";
  if (status === "Syncing...") return "is-syncing";
  if (status === "Error") return "is-error";
  return "is-syncing";
}

function formatCodeSyncTooltip(tagState, relStatus) {
  const parts = [];
  if (tagState && Number.isSafeInteger(tagState.codeEpoch)) {
    const shortHash =
      typeof tagState.codeHash === "string" && tagState.codeHash.length >= 8
        ? tagState.codeHash.slice(0, 8)
        : "";
    parts.push(shortHash ? `rev ${tagState.codeEpoch} (${shortHash})` : `rev ${tagState.codeEpoch}`);
    if (tagState.lastRebaseFromTag) {
      parts.push(`from ${tagState.lastRebaseFromTag}`);
    }
  }
  if (
    relStatus?.status === "Syncing..." &&
    Number.isFinite(relStatus.done) &&
    Number.isFinite(relStatus.total)
  ) {
    parts.push(`${relStatus.done}/${relStatus.total} nodes`);
  }
  if (relStatus?.status === "Error" && relStatus.reason) {
    parts.push(`reason ${relStatus.reason}`);
  }
  return parts.join(" ");
}

function createCodeSyncPill(doc, relStatus, tagState) {
  if (!relStatus || !relStatus.status) return null;
  const pill = el(
    doc,
    "span",
    `cc-sync-pill ${syncStatusCssClass(relStatus.status)}`,
    relStatus.label || relStatus.status
  );
  const tip = formatCodeSyncTooltip(tagState, relStatus);
  if (tip) pill.title = tip;
  return pill;
}

function isHealthyOnlineWebNode(n) {
  if (!n || typeof n !== "object") return false;
  if (n.offlineLocal || n.healthy === false || n.draining) return false;
  if (n.serveWeb === false) return false;
  const r = n.role || "web";
  return r === "web" || r === "control";
}

export function getNodeTrafficStatus(node, policy, allWebNodes = null) {
  if (node?.offlineLocal) {
    return { state: "standby", label: "Offline", percent: 0, isFallback: false };
  }
  if (node?.serveWeb === false) {
    return { state: "standby", label: "Not serving", percent: 0, isFallback: false };
  }
  if (node?.draining) {
    return { state: "draining", label: "Draining", percent: 0, isFallback: false };
  }
  if (node?.healthy === false) {
    return { state: "standby", label: "Unhealthy", percent: 0, isFallback: false };
  }
  const pol = policy?.payload || policy || { mode: "blue-green", activeVariant: "blue" };
  const mode = pol.mode || "blue-green";
  const healthyPool = Array.isArray(allWebNodes)
    ? allWebNodes.filter((n) => isHealthyOnlineWebNode(n))
    : null;
  const nodeIsHealthy = isHealthyOnlineWebNode(node);

  if (mode === "manual-pin") {
    const pinned = Boolean(pol.pinnedNodeId && pol.pinnedNodeId === node?.nodeId);
    if (pinned) {
      return { state: "accepting", label: "Accepting traffic", percent: 100, isFallback: false };
    }
    if (healthyPool && nodeIsHealthy) {
      const pinnedHealthy = Boolean(
        pol.pinnedNodeId && healthyPool.some((n) => n.nodeId === pol.pinnedNodeId)
      );
      if (!pinnedHealthy) {
        return {
          state: "fallback",
          label: "Accepting traffic (fallback)",
          percent: 100,
          isFallback: true,
        };
      }
    }
    return { state: "standby", label: "Standby", percent: 0, isFallback: false };
  }

  const slot = getEffectiveNodeVariant(node, policy);

  if (mode === "ab-weighted") {
    const weights = pol.weights && typeof pol.weights === "object" ? pol.weights : {};
    const weight = Number(weights[slot]) || 0;
    if (healthyPool) {
      let totalHealthyWeight = 0;
      for (const n of healthyPool) {
        const s = getEffectiveNodeVariant(n, policy);
        const w = Number(weights[s]) || 0;
        if (w > 0) totalHealthyWeight += w;
      }
      if (totalHealthyWeight === 0) {
        if (nodeIsHealthy) {
          return {
            state: "fallback",
            label: "Accepting traffic (fallback)",
            percent: 100,
            isFallback: true,
          };
        }
        return { state: "standby", label: "Standby", percent: 0, isFallback: false };
      }
    }
    return weight > 0
      ? { state: "accepting", label: `Accepting ${weight}%`, percent: weight, isFallback: false }
      : { state: "standby", label: "Standby", percent: 0, isFallback: false };
  }

  const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
  if (slot === activeSlot) {
    return { state: "accepting", label: "Accepting traffic", percent: 100, isFallback: false };
  }
  if (healthyPool && nodeIsHealthy) {
    const hasActiveHealthy = healthyPool.some(
      (n) => getEffectiveNodeVariant(n, policy) === activeSlot
    );
    if (!hasActiveHealthy) {
      const otherSlot = activeSlot === "blue" ? "green" : "blue";
      const hasOtherHealthy = healthyPool.some(
        (n) => getEffectiveNodeVariant(n, policy) === otherSlot
      );
      if (slot === otherSlot || !hasOtherHealthy) {
        return {
          state: "fallback",
          label: "Accepting traffic (fallback)",
          percent: 100,
          isFallback: true,
        };
      }
    }
  }
  return { state: "standby", label: "Standby", percent: 0, isFallback: false };
}

function rolePlaceholderLabel(role) {
  if (role === "worker") return "worker-1";
  if (role === "db") return "db-1";
  return "node-2";
}

function makeSelectWidget({
  doc,
  value = "",
  options = [],
  placeholder = "Select",
  ariaLabel = "",
  compact = false,
  align = "left",
  className = "",
  onChange = () => {},
} = {}) {
  const clsParts = ["cc-dd-wrap"];
  if (compact) clsParts.push("is-compact");
  if (className) clsParts.push(className);
  const wrap = el(doc, "div", clsParts.join(" "));

  const useRealDropdown =
    typeof globalThis.document !== "undefined" &&
    doc === globalThis.document &&
    typeof wrap.replaceChildren === "function";

  if (useRealDropdown) {
    const dd = createDropdown(wrap, {
      options,
      value,
      placeholder,
      align,
      onChange: (nextVal, opt) => onChange(nextVal, opt),
    });
    if (ariaLabel) {
      dd.trigger.setAttribute("aria-label", ariaLabel);
    }
    return {
      el: wrap,
      trigger: dd.trigger,
      menu: dd.menu,
      getValue: () => dd.getValue(),
      setValue: (v, silent = true) => dd.setValue(v, silent),
      setOptions: (nextOpts, nextVal) => dd.setOptions(nextOpts, nextVal),
      setDisabled(dis) {
        const d = Boolean(dis);
        dd.trigger.disabled = d;
        wrap.classList.toggle("is-disabled", d);
        if (d) dd.close();
      },
      close: () => dd.close(),
      destroy: () => dd.destroy(),
    };
  }

  let currentValue = value;
  let currentOptions = Array.isArray(options) ? options.slice() : [];
  let isDisabled = false;

  const trigger = el(doc, "button", "cdd-trigger");
  trigger.type = "button";
  trigger.setAttribute("aria-haspopup", "menu");
  trigger.setAttribute("aria-expanded", "false");
  if (ariaLabel) trigger.setAttribute("aria-label", ariaLabel);
  const labelEl = el(doc, "span", "cdd-label", "");
  trigger.appendChild(labelEl);

  const menu = el(doc, "div", "cdd-menu hidden");
  menu.setAttribute("role", "menu");
  wrap.appendChild(trigger);
  wrap.appendChild(menu);

  function renderLabel() {
    const match = currentOptions.find((o) => o && !o.divider && o.value === currentValue);
    labelEl.textContent = match ? (match.shortLabel || match.label) : (currentValue || placeholder);
  }

  function renderMenu() {
    clearChildren(menu);
    for (const opt of currentOptions) {
      if (!opt || opt.divider) continue;
      const item = el(doc, "button", `cdd-item${opt.value === currentValue ? " selected" : ""}`, opt.label);
      item.type = "button";
      item.setAttribute("role", "menuitem");
      item.dataset.value = String(opt.value ?? "");
      item.addEventListener("click", () => {
        if (isDisabled) return;
        const changed = currentValue !== opt.value;
        currentValue = opt.value;
        renderLabel();
        renderMenu();
        menu.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
        if (changed) onChange(currentValue, opt);
      });
      menu.appendChild(item);
    }
  }

  trigger.addEventListener("click", () => {
    if (isDisabled) return;
    const opening = menu.classList.contains("hidden");
    menu.classList.toggle("hidden", !opening);
    trigger.setAttribute("aria-expanded", opening ? "true" : "false");
  });

  renderLabel();
  renderMenu();

  return {
    el: wrap,
    trigger,
    menu,
    getValue: () => currentValue,
    setValue(v, silent = true) {
      const changed = currentValue !== v;
      currentValue = v;
      renderLabel();
      renderMenu();
      if (!silent && changed) onChange(currentValue);
    },
    setOptions(nextOpts, nextVal) {
      currentOptions = Array.isArray(nextOpts) ? nextOpts.slice() : [];
      if (nextVal !== undefined) currentValue = nextVal;
      renderLabel();
      renderMenu();
    },
    setDisabled(dis) {
      isDisabled = Boolean(dis);
      trigger.disabled = isDisabled;
      wrap.classList.toggle("is-disabled", isDisabled);
      if (isDisabled) {
        menu.classList.add("hidden");
        trigger.setAttribute("aria-expanded", "false");
      }
    },
    close() {
      menu.classList.add("hidden");
      trigger.setAttribute("aria-expanded", "false");
    },
    destroy() {
      menu.classList.add("hidden");
    },
  };
}

// ----------------------------------------------------------------------------
// Cluster Console Modal Controller (3-Tab Architecture: Nodes | Traffic | Keys)
// ----------------------------------------------------------------------------

export function createClusterConsole({
  modalEl,
  rootEl,
  manager,
  topbarBtnEl = null,
  topbarDotEl = null,
  topbarLabelEl = null,
  getDbInfo = null,
  onSwitchToPostgres = null,
  isSessionTainted = null,
  onVaultPersisted = null,
  onClose = null,
  doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!doc || !modalEl || !rootEl || !manager) {
    throw new Error("createClusterConsole requires modalEl, rootEl, manager, and doc");
  }

  let currentState = manager.getState();
  let dbInfo = typeof getDbInfo === "function" ? getDbInfo() : null;
  let activeTab = "nodes"; // "nodes" | "traffic" | "keys"
  let showOnboardingKeys = false;
  let showCreateForm = false;
  let showShareQr = false;
  let showDeleteConfirm = false;
  let showReplaceVaultForm = false;
  let selectedRouterTab = null;
  let selectedInvitePool = null; // null (auto) | "live" | "standby"
  let abDraftBlue = 80;
  let abDraftGreen = 20;
  let abDraftCanary = 0;
  let inviteCountdownTimer = null;
  let syncStatusTickTimer = null;
  let lastRenderedInviteId = null;
  let lastRenderedShareUrl = null;
  let feedbackTimer = null;

  // Fingerprint-diff trackers & per-action in-flight locks
  let lastClusterSelectFp = "";
  let lastPinSelectFp = "";
  let lastPendingApprovalsFp = "";
  let lastNodesListFp = "";
  let lastTrafficSlotsFp = "";
  let lastTrafficFlowFp = "";
  let renderCount = 0;
  const inFlightActions = new Set();
  const pendingRebaseTags = new Map();
  const activeNodeSlotDropdowns = [];
  const activeNodeSyncPills = [];
  const activeTrafficSlotDropdowns = [];

  function clearSyncStatusTickTimer() {
    if (syncStatusTickTimer) {
      clearInterval(syncStatusTickTimer);
      syncStatusTickTimer = null;
    }
  }

  function syncStallTickTimer() {
    const relMap = currentState?.tagReleaseStatus || {};
    const anySyncing = Object.values(relMap).some((r) => r && r.status === "Syncing...");
    if (isOpen() && anySyncing) {
      if (!syncStatusTickTimer) {
        syncStatusTickTimer = setInterval(() => {
          if (!isOpen()) {
            clearSyncStatusTickTimer();
            return;
          }
          const nextSt = typeof manager.getState === "function" ? manager.getState() : null;
          if (nextSt) {
            currentState = nextSt;
          }
          render();
        }, 1500);
        syncStatusTickTimer.unref?.();
      }
    } else {
      clearSyncStatusTickTimer();
    }
  }

  function stableTagCodeStateForFp(codeMap) {
    const out = {};
    for (const [tag, st] of Object.entries(codeMap || {})) {
      if (!st) continue;
      out[tag] = {
        rebaseEpoch: st.rebaseEpoch || 0,
        codeEpoch: st.codeEpoch || 0,
        codeHash: st.codeHash || "",
        baseCodeHash: st.baseCodeHash || "",
        lastRebaseFromTag: st.lastRebaseFromTag || "",
      };
    }
    return out;
  }

  function stableTagReleaseStatusForFp(relMap) {
    const out = {};
    for (const [tag, st] of Object.entries(relMap || {})) {
      if (!st) continue;
      out[tag] = {
        status: st.status || "",
        reason: st.reason || "",
        actionKind: st.action?.kind || "",
        sourceTag: st.action?.sourceTag || "",
      };
    }
    return out;
  }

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

  function switchTab(nextTab) {
    if (nextTab !== "nodes" && nextTab !== "traffic" && nextTab !== "keys") return;
    closeAllDropdowns();
    if (!currentState.activeCluster) {
      if (nextTab === "keys") {
        showOnboardingKeys = true;
        activeTab = "keys";
      } else {
        showOnboardingKeys = false;
        activeTab = "nodes";
      }
    } else {
      showOnboardingKeys = false;
      activeTab = nextTab;
    }
    showDeleteConfirm = false;
    render();
  }

  clearChildren(rootEl);

  // ==========================================================================
  // 1. Compact Top Header (Cluster Switcher + New | Status + Key Pill + Connect + Close)
  // ==========================================================================
  const headerBar = el(doc, "div", "cc-header-bar");
  const titleSr = el(doc, "h3", "cc-sr-only", "Cluster Console");
  titleSr.id = "cluster-console-title";
  headerBar.appendChild(titleSr);

  const headerLeft = el(doc, "div", "cc-header-left");
  const emptyHeaderTitle = el(doc, "span", "cc-header-title hidden", "Cluster");
  const clusterDropdown = makeSelectWidget({
    doc,
    value: "",
    options: [],
    placeholder: "No clusters",
    ariaLabel: "Select Cluster",
    compact: true,
    className: "cc-cluster-dd",
    onChange: (cid) => {
      if (!cid) return;
      setNotice("");
      void runExclusive("select-cluster", async () => {
        try {
          await manager.selectCluster(cid);
        } catch (err) {
          setNotice(err?.message || "Failed to switch cluster", true);
        }
      });
    },
  });

  const btnNewCluster = el(doc, "button", "btn sm", "+ New");
  btnNewCluster.type = "button";
  btnNewCluster.addEventListener("click", () => {
    showCreateForm = !showCreateForm;
    render();
    if (showCreateForm) createNameInput.focus();
  });

  headerLeft.appendChild(emptyHeaderTitle);
  headerLeft.appendChild(clusterDropdown.el);
  headerLeft.appendChild(btnNewCluster);

  const headerRight = el(doc, "div", "cc-header-right");
  const statusPill = el(doc, "span", "p2p-status-badge state-off");
  const statusDot = el(doc, "span", "p2p-status-dot");
  statusDot.setAttribute("aria-hidden", "true");
  const statusText = el(doc, "span", "", "Offline");
  statusPill.appendChild(statusDot);
  statusPill.appendChild(statusText);

  const keyStateBtn = el(doc, "button", "cc-key-pill", "Session only");
  keyStateBtn.type = "button";
  keyStateBtn.title = "Manage browser vault encryption and cluster backups";
  keyStateBtn.addEventListener("click", () => {
    showCreateForm = false;
    switchTab("keys");
  });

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

  const btnClose = el(doc, "button", "icon-btn sm ai-modal-close cc-close-btn", "×");
  btnClose.type = "button";
  btnClose.title = "Close (Esc)";
  btnClose.setAttribute("aria-label", "Close Cluster Console");
  btnClose.addEventListener("click", () => close());

  headerRight.appendChild(statusPill);
  headerRight.appendChild(keyStateBtn);
  headerRight.appendChild(btnConnectToggle);
  headerRight.appendChild(btnClose);

  headerBar.appendChild(headerLeft);
  headerBar.appendChild(headerRight);
  rootEl.appendChild(headerBar);

  // ==========================================================================
  // 2. Primary 3-Tab Navigation Bar (Nodes | Traffic | Keys)
  // ==========================================================================
  const tabBar = el(doc, "div", "cc-tab-bar");
  tabBar.setAttribute("role", "tablist");
  tabBar.setAttribute("aria-label", "Cluster Console Sections");
  const tabButtons = new Map();
  let nodesPendingBadge = null;

  for (const [tabKey, label] of [
    ["nodes", "Nodes"],
    ["traffic", "Traffic"],
    ["keys", "Keys"],
  ]) {
    const btn = el(doc, "button", "cc-tab-btn");
    btn.type = "button";
    btn.setAttribute("role", "tab");
    btn.dataset.tab = tabKey;
    btn.appendChild(el(doc, "span", "", label));
    if (tabKey === "nodes") {
      nodesPendingBadge = el(doc, "span", "cc-tab-badge hidden", "0");
      btn.appendChild(nodesPendingBadge);
    }
    btn.addEventListener("click", () => switchTab(tabKey));
    tabBar.appendChild(btn);
    tabButtons.set(tabKey, btn);
  }
  rootEl.appendChild(tabBar);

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

  // ==========================================================================
  // Inline Create & Connect Form (Triggered by "+ New")
  // ==========================================================================
  async function handleCreateAndConnect(nameInput, labelInput) {
    setNotice("");
    await runExclusive("create-cluster", async () => {
      try {
        const rec = await manager.createCluster({
          name: nameInput.value.trim() || "My Cluster",
          label: labelInput.value.trim() || "node-1",
        });
        nameInput.value = "";
        labelInput.value = "";
        showCreateForm = false;
        activeTab = "nodes";
        try {
          await manager.connectCluster(rec.clusterId, { serveWeb: true });
          setNotice(`Created and connected ${rec.name}`);
        } catch {
          setNotice(`Created ${rec.name}. Click Connect when signaling is available.`);
        }
      } catch (err) {
        setNotice(err?.message || "Failed to create cluster", true);
      }
    });
  }

  const createSection = el(doc, "section", "cc-panel hidden");
  const createHead = el(doc, "div", "cc-panel-head");
  createHead.appendChild(el(doc, "span", "cc-panel-title", "Create New Cluster"));
  createSection.appendChild(createHead);

  const createGrid = el(doc, "div", "cc-form-grid is-two");
  const createNameInput = el(doc, "input", "ai-field-input");
  createNameInput.type = "text";
  createNameInput.maxLength = 64;
  createNameInput.placeholder = "My Cluster";
  createNameInput.value = "";
  createNameInput.setAttribute("aria-label", "Cluster name");

  const createLabelInput = el(doc, "input", "ai-field-input");
  createLabelInput.type = "text";
  createLabelInput.maxLength = 64;
  createLabelInput.placeholder = "node-1";
  createLabelInput.value = "";
  createLabelInput.setAttribute("aria-label", "Optional node name");

  createGrid.appendChild(createNameInput);
  createGrid.appendChild(createLabelInput);
  createSection.appendChild(createGrid);

  const createActions = el(doc, "div", "cc-inline-actions");
  const btnCreateCancel = el(doc, "button", "btn", "Cancel");
  btnCreateCancel.type = "button";
  btnCreateCancel.addEventListener("click", () => {
    showCreateForm = false;
    render();
  });
  const btnCreateSubmit = el(doc, "button", "btn primary", "Create & Connect");
  btnCreateSubmit.type = "button";
  btnCreateSubmit.addEventListener("click", () => {
    void handleCreateAndConnect(createNameInput, createLabelInput);
  });
  createActions.appendChild(btnCreateCancel);
  createActions.appendChild(btnCreateSubmit);
  createSection.appendChild(createActions);
  scrollBody.appendChild(createSection);

  // --- Restrained SQLite -> PostgreSQL 17 recommendation strip ---
  const dbHintBar = el(doc, "div", "cc-db-hint hidden");
  const dbHintText = el(
    doc,
    "span",
    "cc-db-hint-text",
    "Using local SQLite (demo tasks sync via primary). Switch to PostgreSQL 17 for full multi-node database sharing."
  );
  const btnSwitchPg17 = el(doc, "button", "btn sm", "Switch to PG 17");
  btnSwitchPg17.type = "button";
  btnSwitchPg17.addEventListener("click", () => {
    if (btnSwitchPg17.disabled) return;
    if (typeof onSwitchToPostgres === "function") {
      void Promise.resolve(onSwitchToPostgres()).catch((err) => {
        setNotice(err?.message || "Failed to switch to PostgreSQL 17", true);
      });
    }
  });
  dbHintBar.appendChild(dbHintText);
  dbHintBar.appendChild(btnSwitchPg17);
  scrollBody.appendChild(dbHintBar);

  // ==========================================================================
  // Empty Onboarding State (Shown on Nodes / Traffic when no clusters exist)
  // ==========================================================================
  const emptySection = el(doc, "section", "cc-empty-card hidden");
  emptySection.appendChild(el(doc, "h4", "cc-empty-title", "Create a Multi-Tab Cluster"));
  emptySection.appendChild(
    el(
      doc,
      "p",
      "cc-empty-desc",
      "Run your Phoenix app across multiple browser tabs with a permanent share link, Blue/Green deployments, and A/B traffic routing."
    )
  );

  const emptyLockedHint = el(doc, "div", "cc-empty-locked hidden");
  emptyLockedHint.appendChild(
    el(doc, "span", "cc-vault-pill is-locked", "Saved encrypted clusters are locked in this browser.")
  );
  const btnEmptyUnlock = el(doc, "button", "btn sm primary", "Unlock Saved Clusters");
  btnEmptyUnlock.type = "button";
  btnEmptyUnlock.addEventListener("click", () => {
    switchTab("keys");
    vaultPassInput.focus();
  });
  emptyLockedHint.appendChild(btnEmptyUnlock);
  emptySection.appendChild(emptyLockedHint);

  const emptyFormGrid = el(doc, "div", "cc-form-grid is-two");
  const emptyNameInput = el(doc, "input", "ai-field-input");
  emptyNameInput.type = "text";
  emptyNameInput.maxLength = 64;
  emptyNameInput.placeholder = "My Cluster";
  emptyNameInput.value = "";
  emptyNameInput.setAttribute("aria-label", "Cluster name");

  const emptyLabelInput = el(doc, "input", "ai-field-input");
  emptyLabelInput.type = "text";
  emptyLabelInput.maxLength = 64;
  emptyLabelInput.placeholder = "node-1";
  emptyLabelInput.value = "";
  emptyLabelInput.setAttribute("aria-label", "Optional node name");
  emptyFormGrid.appendChild(emptyNameInput);
  emptyFormGrid.appendChild(emptyLabelInput);
  emptySection.appendChild(emptyFormGrid);

  const emptyActions = el(doc, "div", "cc-inline-actions");
  const btnEmptyCreate = el(doc, "button", "btn primary", "Create & Connect");
  btnEmptyCreate.type = "button";
  btnEmptyCreate.addEventListener("click", () => {
    void handleCreateAndConnect(emptyNameInput, emptyLabelInput);
  });
  const btnEmptyRestore = el(doc, "button", "btn", "Import Backup");
  btnEmptyRestore.type = "button";
  btnEmptyRestore.addEventListener("click", () => {
    switchTab("keys");
    backupBlobTextarea.focus();
  });
  emptyActions.appendChild(btnEmptyCreate);
  emptyActions.appendChild(btnEmptyRestore);
  emptySection.appendChild(emptyActions);
  scrollBody.appendChild(emptySection);

  // ==========================================================================
  // TAB 1: NODES PANE (Default Landing Screen)
  // ==========================================================================
  const nodesTabPane = el(doc, "div", "cc-tab-pane hidden");
  scrollBody.appendChild(nodesTabPane);

  // 1a. Pending Approval Banner (Mandatory SAS Secondary Confirmation)
  const approvalSection = el(doc, "section", "cc-approval-banner hidden");
  approvalSection.setAttribute("aria-live", "polite");
  nodesTabPane.appendChild(approvalSection);

  // 1b. Compact Share URL Card
  const shareSection = el(doc, "section", "cc-panel");
  const shareHead = el(doc, "div", "cc-panel-head");
  shareHead.appendChild(el(doc, "span", "cc-panel-title", "Share Link"));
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

  const btnShareCopy = el(doc, "button", "btn primary", "Copy");
  btnShareCopy.type = "button";
  btnShareCopy.addEventListener("click", async () => {
    const val = shareUrlInput.value;
    if (!val) return;
    const ok = await copyText(val, shareUrlInput);
    btnShareCopy.textContent = ok ? "Copied" : "Copy";
    setTimeout(() => {
      btnShareCopy.textContent = "Copy";
    }, 1800);
  });

  const linkShareOpen = el(doc, "a", "btn p2p-open-link", "Open");
  linkShareOpen.target = "_blank";
  linkShareOpen.rel = "noopener noreferrer";

  const btnShareQr = el(doc, "button", "btn", "QR");
  btnShareQr.type = "button";
  btnShareQr.addEventListener("click", () => {
    showShareQr = !showShareQr;
    renderShareQr();
  });

  shareUrlRow.appendChild(shareUrlInput);
  shareUrlRow.appendChild(btnShareCopy);
  shareUrlRow.appendChild(linkShareOpen);
  shareUrlRow.appendChild(btnShareQr);
  shareSection.appendChild(shareUrlRow);

  const shareQrWrap = el(doc, "div", "cc-qr-drawer hidden");
  const shareQrBox = el(doc, "div", "p2p-qr-box cc-qr-box");
  shareQrWrap.appendChild(shareQrBox);
  shareSection.appendChild(shareQrWrap);

  const shareHonestNote = el(
    doc,
    "p",
    "cc-note",
    "Permanent URL derived from your cluster key. Save your key in the Keys tab to keep it after reloading."
  );
  shareSection.appendChild(shareHonestNote);
  nodesTabPane.appendChild(shareSection);

  // 1c. Nodes List Card
  const nodesSection = el(doc, "section", "cc-panel");
  const nodesHead = el(doc, "div", "cc-panel-head");
  nodesHead.appendChild(el(doc, "span", "cc-panel-title", "Nodes"));
  const nodesCountPill = el(doc, "span", "cc-mono-pill", "0 online");
  nodesHead.appendChild(nodesCountPill);
  nodesSection.appendChild(nodesHead);

  const nodesFallbackBanner = el(doc, "div", "cc-fallback-banner hidden");
  const nodesFallbackText = el(doc, "span", "cc-fallback-text", "");
  const btnNodesSwitchFallback = el(doc, "button", "btn sm primary cc-fallback-switch-btn", "Switch live traffic to Blue");
  btnNodesSwitchFallback.type = "button";
  btnNodesSwitchFallback.addEventListener("click", () => {
    const targetSlot = btnNodesSwitchFallback.dataset.targetSlot === "green" ? "green" : "blue";
    setNotice("");
    void runExclusive("router-bg", async () => {
      try {
        await manager.setBlueGreen(targetSlot);
        selectedRouterTab = "blue-green";
        setNotice(`Switched live traffic to ${capitalizeWord(targetSlot)}`);
      } catch (err) {
        setNotice(err?.message || "Failed to update live traffic slot", true);
      }
    });
  });
  nodesFallbackBanner.appendChild(nodesFallbackText);
  nodesFallbackBanner.appendChild(btnNodesSwitchFallback);
  nodesSection.appendChild(nodesFallbackBanner);

  const nodesListEl = el(doc, "div", "cc-nodes-list");
  nodesSection.appendChild(nodesListEl);
  const pgCohostNote = el(
    doc,
    "p",
    "cc-note cc-pg-cohost-note hidden",
    "PostgreSQL 17 is shared from this tab. Add a Database node anytime to separate Web and DB, then stage it in the Env panel."
  );
  nodesSection.appendChild(pgCohostNote);
  nodesTabPane.appendChild(nodesSection);

  // 1d. Add Node Card (Online Invite Link & QR + Same-Browser Join + Collapsed Manual Offline Pairing)
  const addNodeSection = el(doc, "section", "cc-panel");
  const addNodeHead = el(doc, "div", "cc-panel-head");
  addNodeHead.appendChild(el(doc, "span", "cc-panel-title", "Add Node"));
  addNodeHead.appendChild(el(doc, "span", "cc-muted", "Verified with 6-character SAS code"));
  addNodeSection.appendChild(addNodeHead);

  const localJoinStrip = el(doc, "div", "cc-local-join-strip hidden");
  const localJoinCopy = el(doc, "div", "cc-local-join-copy");
  const localJoinTitle = el(doc, "span", "cc-local-join-title", "Join this tab as Node 2");
  const localJoinSub = el(
    doc,
    "span",
    "cc-note",
    "Connect this tab directly using your unlocked browser vault."
  );
  localJoinCopy.appendChild(localJoinTitle);
  localJoinCopy.appendChild(localJoinSub);
  const btnJoinNode2 = el(doc, "button", "btn sm primary cc-join-node2-btn", "Join as Node 2");
  btnJoinNode2.type = "button";
  btnJoinNode2.addEventListener("click", () => {
    setNotice("");
    if (typeof isSessionTainted === "function" && isSessionTainted()) {
      setNotice("Reload this tab before joining a saved cluster after importing external code", true);
      return;
    }
    const activeCid = currentState.activeClusterId;
    if (!activeCid || typeof manager.joinLocalClusterAsMember !== "function") return;
    const controllerApproval =
      currentState.activeCluster?.approvalMode === "approval" ||
      currentState.activeCluster?.approvalMode === "open"
        ? currentState.activeCluster.approvalMode
        : currentState.approvalMode === "approval" || currentState.approvalMode === "open"
          ? currentState.approvalMode
          : "open";
    void runExclusive("join-node-2", async () => {
      try {
        const res = await manager.joinLocalClusterAsMember(activeCid, {
          role: "web",
          autoConnect: true,
          approvalMode: controllerApproval,
        });
        setNotice(`Connected this tab as ${res.label} (${capitalizeWord(res.variant)})`);
      } catch (err) {
        setNotice(err?.message || "Failed to join as Node 2", true);
      }
    });
  });
  localJoinStrip.appendChild(localJoinCopy);
  localJoinStrip.appendChild(btnJoinNode2);
  addNodeSection.appendChild(localJoinStrip);

  const ephemeralAddNodeNote = el(
    doc,
    "p",
    "cc-note hidden",
    "Temporary link stays in this tab's memory. Save it as permanent in Live Preview to unlock same-browser Join as Node 2 and keep the URL across reloads."
  );
  addNodeSection.appendChild(ephemeralAddNodeNote);

  const approvalMultiNodeNote = el(
    doc,
    "p",
    "cc-note hidden",
    "Guest approval currently applies on the control tab. Member tabs accept open visitors."
  );
  addNodeSection.appendChild(approvalMultiNodeNote);

  const inviteForm = el(doc, "div", "cc-form-grid is-two");
  const invLabelInput = el(doc, "input", "ai-field-input");
  invLabelInput.type = "text";
  invLabelInput.maxLength = 64;
  invLabelInput.placeholder = "node-2";
  invLabelInput.value = "";
  invLabelInput.setAttribute("aria-label", "Optional node name");

  const invRoleDropdown = makeSelectWidget({
    doc,
    value: "web",
    options: INVITE_ROLE_OPTIONS,
    ariaLabel: "Node role",
    onChange: (nextRole) => {
      invLabelInput.placeholder = rolePlaceholderLabel(nextRole);
      render();
    },
  });

  inviteForm.appendChild(invRoleDropdown.el);
  inviteForm.appendChild(invLabelInput);
  addNodeSection.appendChild(inviteForm);

  // Explicit deployment pool intent for new web nodes (Scale live pool vs Stage standby release)
  const invitePoolWrap = el(doc, "div", "cc-invite-pool-wrap");
  const invitePoolSeg = el(doc, "div", "mp-seg cc-pool-seg");
  invitePoolSeg.setAttribute("role", "radiogroup");
  invitePoolSeg.setAttribute("aria-label", "Target deployment pool");

  const btnPoolLive = el(doc, "button", "mp-seg-btn", "Scale live (Blue)");
  btnPoolLive.type = "button";
  btnPoolLive.dataset.pool = "live";
  btnPoolLive.addEventListener("click", () => {
    selectedInvitePool = "live";
    render();
  });

  const btnPoolStandby = el(doc, "button", "mp-seg-btn", "Stage standby (Green)");
  btnPoolStandby.type = "button";
  btnPoolStandby.dataset.pool = "standby";
  btnPoolStandby.addEventListener("click", () => {
    selectedInvitePool = "standby";
    render();
  });

  invitePoolSeg.appendChild(btnPoolLive);
  invitePoolSeg.appendChild(btnPoolStandby);
  invitePoolWrap.appendChild(invitePoolSeg);
  const invitePoolNote = el(
    doc,
    "p",
    "cc-note cc-compact-note",
    "Joins active Blue pool and shares live visitors automatically."
  );
  invitePoolWrap.appendChild(invitePoolNote);
  addNodeSection.appendChild(invitePoolWrap);

  function resolveInvitePoolIntent() {
    const pol = currentState.routingPolicy?.payload || {};
    const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    if (selectedInvitePool === "live" || selectedInvitePool === "standby") {
      return {
        intent: selectedInvitePool,
        activeSlot,
        standbySlot,
        targetSlot: selectedInvitePool === "live" ? activeSlot : standbySlot,
      };
    }
    const active = currentState.activeCluster;
    const webNodes = getDisplayNodes(active).filter((n) => {
      const r = n.role || "web";
      return r === "web" || r === "control";
    });
    const activeCount = webNodes.filter(
      (n) => getEffectiveNodeVariant(n, currentState.routingPolicy) === activeSlot
    ).length;
    const standbyCount = webNodes.filter(
      (n) => getEffectiveNodeVariant(n, currentState.routingPolicy) === standbySlot
    ).length;
    const defaultIntent = activeCount >= 1 && standbyCount === 0 ? "standby" : "live";
    return {
      intent: defaultIntent,
      activeSlot,
      standbySlot,
      targetSlot: defaultIntent === "live" ? activeSlot : standbySlot,
    };
  }

  function openAddNodeForPool(poolIntent) {
    selectedInvitePool = poolIntent === "standby" ? "standby" : "live";
    invRoleDropdown.setValue("web", true);
    invLabelInput.placeholder = rolePlaceholderLabel("web");
    switchTab("nodes");
    invLabelInput.focus();
  }

  const invActionRow = el(doc, "div", "cc-inline-actions");
  const btnGenInvite = el(doc, "button", "btn primary", "+ Add Node");
  btnGenInvite.type = "button";
  btnGenInvite.addEventListener("click", () => {
    setNotice("");
    const role = invRoleDropdown.getValue() || "web";
    const poolInfo = resolveInvitePoolIntent();
    const explicitVariant = role === "web" ? poolInfo.targetSlot : undefined;
    void runExclusive("gen-invite", async () => {
      try {
        await manager.startEnrollmentInvite({
          role,
          variant: explicitVariant,
          label: invLabelInput.value.trim() || undefined,
        });
        const slotHint =
          role === "web"
            ? ` (targets ${capitalizeWord(poolInfo.targetSlot)} ${poolInfo.intent === "live" ? "live" : "standby"} pool)`
            : "";
        setNotice(`1-time join invite ready${slotHint}. Share link or QR with the joining tab.`);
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
  const btnCancelInvite = el(doc, "button", "btn sm ai-delete-btn", "Cancel");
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
  const btnCopyJoinLink = el(doc, "button", "btn primary", "Copy Join Link");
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
    el(
      doc,
      "p",
      "cc-note",
      "Scan QR or open the 1-time Join Link on another browser tab or device, then verify the 6-character SAS code."
    )
  );
  activeInviteBox.appendChild(invQrWrap);
  addNodeSection.appendChild(activeInviteBox);

  // Quietly tucked manual offline pairing inside Add Node section (or accessible for joining tabs)
  const offlineDetails = el(doc, "details", "ai-advanced-protocol cc-offline-details");
  const offlineSummary = el(doc, "summary", "ai-advanced-summary");
  offlineSummary.appendChild(el(doc, "span", "ai-advanced-chevron", "▸"));
  offlineSummary.appendChild(el(doc, "span", "", "Manual offline pairing (no signaling)"));
  offlineDetails.appendChild(offlineSummary);

  const offlineBody = el(doc, "div", "ai-advanced-body cc-offline-body");

  // Offline 1: Generate CSR
  const csrGenBlock = el(doc, "div", "cc-offline-block");
  csrGenBlock.appendChild(el(doc, "div", "cc-offline-title", "Generate CSR on Joining Tab"));
  const csrGenRow = el(doc, "div", "cc-form-grid is-two");
  const csrLabelIn = el(doc, "input", "ai-field-input");
  csrLabelIn.type = "text";
  csrLabelIn.maxLength = 64;
  csrLabelIn.placeholder = "node-2";
  csrLabelIn.value = "";
  csrLabelIn.setAttribute("aria-label", "Offline node name");

  const csrRoleDropdown = makeSelectWidget({
    doc,
    value: "web",
    options: INVITE_ROLE_OPTIONS,
    ariaLabel: "Offline node role",
    onChange: (nextRole) => {
      csrLabelIn.placeholder = rolePlaceholderLabel(nextRole);
    },
  });
  csrGenRow.appendChild(csrRoleDropdown.el);
  csrGenRow.appendChild(csrLabelIn);
  csrGenBlock.appendChild(csrGenRow);

  const csrOutArea = el(doc, "textarea", "cc-textarea");
  csrOutArea.rows = 3;
  csrOutArea.readOnly = true;
  csrOutArea.placeholder = "Generated public CSR JSON appears here";

  const csrGenBtns = el(doc, "div", "cc-inline-actions");
  const btnGenCsr = el(doc, "button", "btn sm", "Generate CSR");
  btnGenCsr.type = "button";
  btnGenCsr.addEventListener("click", () => {
    setNotice("");
    void runExclusive("gen-csr", async () => {
      try {
        const res = await manager.generateManualCsr({
          role: csrRoleDropdown.getValue() || "web",
          label: csrLabelIn.value.trim() || undefined,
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

  // Offline 2: Sign CSR (Controller only, HIGH-2 explicit Role selector defaulting to web)
  const csrSignBlock = el(doc, "div", "cc-offline-block");
  csrSignBlock.appendChild(el(doc, "div", "cc-offline-title", "Sign CSR (Controller)"));

  const csrSignPolicyRow = el(doc, "div", "cc-form-row");
  const csrSignRoleDropdown = makeSelectWidget({
    doc,
    value: "web",
    options: SIGN_CSR_ROLE_OPTIONS,
    ariaLabel: "Signed certificate role",
  });
  csrSignPolicyRow.appendChild(csrSignRoleDropdown.el);
  csrSignBlock.appendChild(csrSignPolicyRow);

  const csrInArea = el(doc, "textarea", "cc-textarea");
  csrInArea.rows = 3;
  csrInArea.placeholder = "Paste Joiner CSR JSON here to sign";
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
          role: csrSignRoleDropdown.getValue() || "web",
        });
        signedCertOutArea.value = res.certBundleJson;
        setNotice(`Signed offline certificate for node ${res.cert.payload.nodeId}`);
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

  // Offline 3: Import Signed Cert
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
  nodesTabPane.appendChild(addNodeSection);
  scrollBody.appendChild(offlineDetails);

  // ==========================================================================
  // TAB 2: TRAFFIC PANE (Calm Empty State for 1 Node | Full Router for 2+ Web Nodes)
  // ==========================================================================
  const trafficTabPane = el(doc, "div", "cc-tab-pane hidden");
  scrollBody.appendChild(trafficTabPane);

  // 2a. Calm Empty State (Only shown if cluster has zero web-capable nodes)
  const trafficEmptyCard = el(doc, "section", "cc-empty-card hidden");
  trafficEmptyCard.appendChild(el(doc, "h4", "cc-empty-title", "No web nodes in this cluster"));
  trafficEmptyCard.appendChild(
    el(
      doc,
      "p",
      "cc-empty-desc",
      "Add a web node to accept live visitors, load-balance across multiple nodes, or run Blue/Green releases."
    )
  );
  const trafficEmptyActions = el(doc, "div", "cc-inline-actions");
  const btnGoAddNode = el(doc, "button", "btn primary", "Go to Add Node");
  btnGoAddNode.type = "button";
  btnGoAddNode.addEventListener("click", () => switchTab("nodes"));
  trafficEmptyActions.appendChild(btnGoAddNode);
  trafficEmptyCard.appendChild(trafficEmptyActions);
  trafficTabPane.appendChild(trafficEmptyCard);

  // 2b. Full Traffic Router Panel (Live Flow Diagram + Mode Controls + Node Pool & Drain Controls)
  const routerSection = el(doc, "section", "cc-panel hidden");
  const routerHead = el(doc, "div", "cc-panel-head");
  routerHead.appendChild(el(doc, "span", "cc-panel-title", "Traffic Router"));
  const routerEpochPill = el(doc, "span", "cc-mono-pill", "Policy v1");
  routerHead.appendChild(routerEpochPill);
  routerSection.appendChild(routerHead);

  const routerModeSeg = el(doc, "div", "mp-seg cc-mode-seg");
  routerModeSeg.setAttribute("role", "tablist");
  routerModeSeg.setAttribute("aria-label", "Traffic Router Mode");
  const routerModeButtons = new Map();
  for (const [modeKey, label] of [
    ["blue-green", "Blue / Green"],
    ["ab-weighted", "A/B Split"],
    ["manual-pin", "Single Node"],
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

  // Visual Live Traffic Flow Diagram (Visitors -> Weighted Wires -> Blue/Green/Canary Pools)
  const trafficFlowEl = el(doc, "div", "cc-flow-diagram");
  routerSection.appendChild(trafficFlowEl);

  // Blue / Green Pane
  const bgPane = el(doc, "div", "cc-router-pane");
  const bgActionsRow = el(doc, "div", "cc-inline-actions cc-bg-actions");
  const btnBgSwitch = el(doc, "button", "btn primary", "Switch to Green");
  btnBgSwitch.type = "button";
  btnBgSwitch.addEventListener("click", () => {
    setNotice("");
    const pol = currentState.routingPolicy?.payload || {};
    const targetSlot = pol.mode === "blue-green" && pol.activeVariant === "green" ? "blue" : "green";
    void runExclusive("router-bg", async () => {
      try {
        await manager.setBlueGreen(targetSlot);
        selectedRouterTab = "blue-green";
        setNotice(`Switched live traffic to 100% ${capitalizeWord(targetSlot)}`);
      } catch (err) {
        setNotice(err?.message || "Failed to update routing policy", true);
      }
    });
  });

  const btnBgMigrate = el(doc, "button", "btn", "Move connected viewers");
  btnBgMigrate.type = "button";
  btnBgMigrate.addEventListener("click", () => {
    setNotice("");
    try {
      manager.triggerRerouteViewers();
      setNotice("Requested connected viewers to reconnect on the active pool");
    } catch (err) {
      setNotice(err?.message || "Failed to move connected viewers", true);
    }
  });

  bgActionsRow.appendChild(btnBgSwitch);
  bgActionsRow.appendChild(btnBgMigrate);
  bgPane.appendChild(bgActionsRow);

  const bgBriefNote = el(
    doc,
    "p",
    "cc-note cc-compact-note",
    "Switch routes new visitors. Click Move connected viewers to reconnect existing visitors immediately."
  );
  bgPane.appendChild(bgBriefNote);
  routerSection.appendChild(bgPane);

  // A/B Split Pane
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
        setNotice(`Keep visitors on the same variant ${stickyCheckbox.checked ? "enabled" : "disabled"}`);
      } catch (err) {
        setNotice(err?.message || "Failed to update sticky setting", true);
      }
    });
  });
  stickyLabel.appendChild(stickyCheckbox);
  stickyLabel.appendChild(el(doc, "span", "", "Keep visitors on the same variant"));

  const btnApplyAb = el(doc, "button", "btn primary", "Apply Split");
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
        setNotice("Applied signed A/B traffic split");
      } catch (err) {
        setNotice(err?.message || "Failed to apply A/B split", true);
      }
    });
  });
  abFooterRow.appendChild(stickyLabel);
  abFooterRow.appendChild(btnApplyAb);
  abPane.appendChild(abFooterRow);
  routerSection.appendChild(abPane);

  // Single Node Pane
  const pinPane = el(doc, "div", "cc-router-pane hidden");
  const pinRow = el(doc, "div", "cc-form-row");
  const pinNodeDropdown = makeSelectWidget({
    doc,
    value: "",
    options: [],
    placeholder: "No nodes available",
    ariaLabel: "Select single node for all traffic",
    className: "cc-pin-dd",
  });
  const btnApplyPin = el(doc, "button", "btn primary", "Use Single Node");
  btnApplyPin.type = "button";
  btnApplyPin.addEventListener("click", () => {
    setNotice("");
    const nid = pinNodeDropdown.getValue();
    if (!nid) return;
    void runExclusive("router-pin", async () => {
      try {
        await manager.setManualPin(nid);
        selectedRouterTab = "manual-pin";
        setNotice(`Routed 100% traffic to node ${nid}`);
      } catch (err) {
        setNotice(err?.message || "Failed to route to single node", true);
      }
    });
  });
  pinRow.appendChild(pinNodeDropdown.el);
  pinRow.appendChild(btnApplyPin);
  pinPane.appendChild(pinRow);
  routerSection.appendChild(pinPane);

  // Shared Web Nodes Assignment & Drain List (Always accessible in Traffic tab)
  const trafficSlotsWrap = el(doc, "div", "cc-traffic-slots");
  const trafficSlotsHead = el(doc, "div", "cc-panel-head");
  trafficSlotsHead.appendChild(el(doc, "span", "cc-offline-title", "Web Nodes & Drain"));
  trafficSlotsHead.appendChild(
    el(doc, "span", "cc-muted", "Drain stops new visitors without dropping active ones")
  );
  trafficSlotsWrap.appendChild(trafficSlotsHead);
  const trafficSlotListEl = el(doc, "div", "cc-nodes-list");
  trafficSlotsWrap.appendChild(trafficSlotListEl);
  routerSection.appendChild(trafficSlotsWrap);

  const routerFoot = el(doc, "div", "cc-router-foot");
  const routerReadonlyNote = el(doc, "span", "cc-muted", "Signed routing policy");
  routerFoot.appendChild(routerReadonlyNote);
  routerSection.appendChild(routerFoot);
  trafficTabPane.appendChild(routerSection);

  // ==========================================================================
  // TAB 3: KEYS PANE (Browser Encrypted Vault | Backup File | Share Link & Danger Zone)
  // ==========================================================================
  const keysTabPane = el(doc, "div", "cc-tab-pane hidden");
  scrollBody.appendChild(keysTabPane);

  const onboardingBackRow = el(doc, "div", "cc-onboarding-back hidden");
  const btnOnboardingBack = el(doc, "button", "btn sm", "Back to Create Cluster");
  btnOnboardingBack.type = "button";
  btnOnboardingBack.addEventListener("click", () => {
    showOnboardingKeys = false;
    activeTab = "nodes";
    render();
  });
  onboardingBackRow.appendChild(btnOnboardingBack);
  keysTabPane.appendChild(onboardingBackRow);

  // 3a. Save Cluster Across Reloads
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
      setNotice("Reload this tab before unlocking or saving the vault after importing external code", true);
      return;
    }
    const vs = currentState.vaultStatus || { mode: "ram", locked: false, hasEncryptedVault: false };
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
    render();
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
    render();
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
      setNotice(`Enter a new passphrase with at least ${MIN_NEW_VAULT_PASSPHRASE_LENGTH} characters`, true);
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

  // 3b. Encrypted Backup File (Route A .phx-vault.json)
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
    const scope = backupScopeDropdown.getValue() === "all" ? "all" : currentState.activeClusterId;
    if (scope !== "all" && currentState.activeCluster?.isEphemeral) {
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
              : `${sanitizeBackupFileSlug(currentState.activeCluster?.name, scope)}.phx-vault.json`;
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
        activeTab = "nodes";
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

  // 3c. Share Link & Danger Zone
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

  // ==========================================================================
  // Rendering Helpers
  // ==========================================================================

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
      if (req.requestedVariant && req.requestedVariant !== "primary") {
        meta.appendChild(el(doc, "span", `cc-var-badge is-${req.requestedVariant}`, req.requestedVariant));
      }
      card.appendChild(meta);

      card.appendChild(
        el(
          doc,
          "p",
          "cc-note",
          "Confirm this 6-character SAS code matches the joining tab before approving."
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
            setNotice(`Approved ${req.requestedLabel}`);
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

  function createSlotWidgetForNode(node, effectiveSlot) {
    const slotVal = ["blue", "green", "canary"].includes(effectiveSlot) ? effectiveSlot : "blue";
    const slotWidget = makeSelectWidget({
      doc,
      value: slotVal,
      options: DEPLOYMENT_SLOT_OPTIONS,
      ariaLabel: `Deployment slot for ${node.label || node.nodeId}`,
      compact: true,
      align: "right",
      className: `cc-node-slot-dd is-${slotVal}`,
      onChange: (nextSlot) => {
        setNotice("");
        void runExclusive(`slot:${node.nodeId}`, async () => {
          try {
            await manager.assignNodeSlot(node.nodeId, nextSlot);
            setNotice(`Assigned ${node.label || node.nodeId} to ${capitalizeWord(nextSlot)} slot`);
          } catch (err) {
            setNotice(err?.message || "Failed to update node slot", true);
          }
        });
      },
    });
    slotWidget.setDisabled(inFlightActions.has(`slot:${node.nodeId}`));
    return slotWidget;
  }

  function getDisplayNodes(active) {
    const live = Array.isArray(currentState.nodes) ? currentState.nodes : [];
    if (live.length > 0) return live;
    if (!active) return [];
    return [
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
  }

  function renderNodesList() {
    const active = currentState.activeCluster;
    if (!active) return;

    const live = Array.isArray(currentState.nodes) ? currentState.nodes : [];
    const displayNodes = getDisplayNodes(active);
    const pol = currentState.routingPolicy?.payload || { mode: "blue-green", activeVariant: "blue" };

    nodesCountPill.textContent = `${live.length} online`;

    const mesh = currentState.mesh || null;
    const slotEnvConfig = mesh?.slotEnvConfig || currentState.slotEnvConfig || null;
    const providersList = Array.isArray(mesh?.pg?.providers) ? mesh.pg.providers : [];
    const hasDedicatedDbOnline =
      displayNodes.some((n) => !n.offlineLocal && n.role === "db") ||
      providersList.some((p) => p && p.role === "db");
    const showCohostNote = Boolean(
      active.isController && mesh?.pg?.providing && !hasDedicatedDbOnline
    );
    pgCohostNote.classList.toggle("hidden", !showCohostNote);

    const resolveNodeBadges = (n) => {
      const isSelfNode = n.nodeId === active.nodeId;
      const roleVal = n.role || "web";
      const effSlot = getEffectiveNodeVariant(n, currentState.routingPolicy);
      const peerMesh = !isSelfNode ? mesh?.peers?.[n.nodeId] || null : null;
      const isPgHost = Boolean(
        (isSelfNode && mesh?.pg?.providing) ||
          (!isSelfNode && peerMesh?.pgRole) ||
          Boolean(n.pgProviding) ||
          providersList.some((p) => p && p.nodeId === n.nodeId)
      );
      const isPgRemote = Boolean(
        (isSelfNode && mesh?.pg?.remote && mesh.pg.remote.active !== false) ||
          (!isSelfNode && (Boolean(peerMesh?.pgRemote) || Boolean(n.pgRemote)))
      );
      const slotCfg = roleVal !== "db" ? slotEnvConfig?.slots?.[effSlot] || null : null;
      const slotStagedEpoch = Number.isFinite(slotCfg?.stagedEpoch) ? slotCfg.stagedEpoch : 0;
      const nodeAppliedEpoch = Number.isFinite(n.appliedEnvEpoch)
        ? n.appliedEnvEpoch
        : Number.isFinite(peerMesh?.appliedEnvEpoch)
          ? peerMesh.appliedEnvEpoch
          : isSelfNode && Number.isFinite(currentState.appliedEnvEpoch)
            ? currentState.appliedEnvEpoch
            : 0;
      const isNodeStale = Boolean(
        !n.offlineLocal &&
          roleVal !== "db" &&
          (Boolean(n.stale) ||
            Boolean(peerMesh?.stale) ||
            (slotStagedEpoch > 0 && nodeAppliedEpoch < slotStagedEpoch))
      );
      const hostDbName =
        (isSelfNode ? mesh?.pg?.localDbName : peerMesh?.pgDbName) ||
        providersList.find((p) => p && p.nodeId === n.nodeId)?.dbName ||
        "";
      const remoteDbName =
        (isSelfNode ? mesh?.pg?.remote?.dbName : peerMesh?.pgRemoteDbName) || "";
      return { isPgHost, isPgRemote, isNodeStale, hostDbName, remoteDbName };
    };

    const tagCodeState = currentState.tagCodeState || {};
    const tagReleaseStatus = currentState.tagReleaseStatus || {};

    const displayWebNodes = displayNodes.filter((n) => {
      if (!n || !n.nodeId) return false;
      const r = n.role || "web";
      return r === "web" || r === "control";
    });
    const selfNode = displayWebNodes.find((n) => n.nodeId === active.nodeId) || null;
    const selfTrafficSt = selfNode
      ? getNodeTrafficStatus(selfNode, currentState.routingPolicy, displayWebNodes)
      : null;
    const localEffectiveSlot = selfNode
      ? getEffectiveNodeVariant(selfNode, currentState.routingPolicy)
      : active.variant === "green"
        ? "green"
        : active.variant === "canary"
          ? "canary"
          : "blue";
    const canSwitchBgSlot = localEffectiveSlot === "blue" || localEffectiveSlot === "green";
    const showFallbackBanner = Boolean(
      active.isController &&
        currentState.connectionState === "connected" &&
        selfTrafficSt?.isFallback
    );
    nodesFallbackBanner.classList.toggle("hidden", !showFallbackBanner);
    if (showFallbackBanner) {
      const configuredSlot = pol.activeVariant === "green" ? "Green" : "Blue";
      nodesFallbackText.textContent =
        pol.mode === "blue-green"
          ? `Active ${configuredSlot} pool has no online nodes. This tab (${capitalizeWord(localEffectiveSlot)}) is serving fallback traffic.`
          : `Configured traffic target has no online nodes. This tab (${capitalizeWord(localEffectiveSlot)}) is serving fallback traffic.`;
      btnNodesSwitchFallback.classList.toggle("hidden", !canSwitchBgSlot);
      if (canSwitchBgSlot) {
        btnNodesSwitchFallback.dataset.targetSlot = localEffectiveSlot;
        btnNodesSwitchFallback.textContent = `Switch live traffic to ${capitalizeWord(localEffectiveSlot)}`;
        btnNodesSwitchFallback.disabled = inFlightActions.has("router-bg");
      } else {
        delete btnNodesSwitchFallback.dataset.targetSlot;
        btnNodesSwitchFallback.disabled = true;
      }
    }

    const fp = JSON.stringify({
      selfId: active.nodeId,
      isCtrl: active.isController,
      conn: currentState.connectionState,
      draining: currentState.draining,
      activeVar: pol.activeVariant || "blue",
      mode: pol.mode || "blue-green",
      weights: pol.weights || null,
      pinnedNodeId: pol.pinnedNodeId || "",
      meshBeamReady: Boolean(mesh?.beamReady),
      meshErlNode: mesh?.erlNode || "",
      meshPgProviding: Boolean(mesh?.pg?.providing),
      meshPgRemote: Boolean(mesh?.pg?.remote && mesh.pg.remote.active !== false),
      slotEnvEpoch: slotEnvConfig?.epoch || 0,
      tagCodeState: stableTagCodeStateForFp(tagCodeState),
      tagReleaseStatus: stableTagReleaseStatusForFp(tagReleaseStatus),
      nodes: displayNodes.map((n) => {
        const badges = resolveNodeBadges(n);
        const effSlot = getEffectiveNodeVariant(n, currentState.routingPolicy);
        return [
          n.nodeId,
          n.label,
          n.role,
          effSlot,
          n.viewerCount || 0,
          n.expiresAt || n.certExpiresAt || 0,
          Boolean(n.draining),
          Boolean(n.offlineLocal),
          n.serveWeb !== false,
          mesh?.peers?.[n.nodeId]?.pqcState || "",
          Boolean(mesh?.peers?.[n.nodeId]?.beamLinked),
          badges.isPgHost,
          badges.isPgRemote,
          badges.isNodeStale,
          badges.hostDbName,
          badges.remoteDbName,
          inFlightActions.has(`revoke:${n.nodeId}`),
          inFlightActions.has(`code-sync-retry:${effSlot}`),
        ];
      }),
    });
    if (fp === lastNodesListFp) {
      for (const item of activeNodeSyncPills) {
        const rel = tagReleaseStatus[item.slot] || null;
        const st = tagCodeState[item.slot] || null;
        if (!rel) continue;
        const nextLabel = rel.label || rel.status || "";
        if (item.el.textContent !== nextLabel) {
          item.el.textContent = nextLabel;
        }
        const nextTip = formatCodeSyncTooltip(st, rel);
        if (item.el.title !== nextTip) {
          item.el.title = nextTip;
        }
      }
      return;
    }
    lastNodesListFp = fp;

    while (activeNodeSlotDropdowns.length > 0) {
      try { activeNodeSlotDropdowns.pop().destroy(); } catch {}
    }
    activeNodeSyncPills.length = 0;
    clearChildren(nodesListEl);

    for (const node of displayNodes) {
      const isSelf = node.nodeId === active.nodeId;
      const role = node.role || "web";
      const isWebCapable = role === "web" || role === "control";
      const effectiveSlot = getEffectiveNodeVariant(node, currentState.routingPolicy);
      const trafficSt = isWebCapable
        ? getNodeTrafficStatus(node, currentState.routingPolicy, displayWebNodes)
        : null;
      const nodeBadges = resolveNodeBadges(node);
      const card = el(
        doc,
        "div",
        `cc-node-card${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`
      );

      const left = el(doc, "div", "cc-node-left");
      const titleRow = el(doc, "div", "cc-node-head");
      titleRow.appendChild(el(doc, "span", "cc-node-label", node.label || node.nodeId));
      if (isSelf) {
        titleRow.appendChild(el(doc, "span", "cc-self-tag", "This tab"));
      }
      if (isSelf && mesh?.beamReady) {
        const beamBadge = el(doc, "span", "cc-mesh-pill is-linked", "BEAM");
        if (mesh.erlNode) beamBadge.title = `Distributed Erlang node ${mesh.erlNode}`;
        titleRow.appendChild(beamBadge);
      } else if (!isSelf && mesh?.peers?.[node.nodeId]) {
        const mp = mesh.peers[node.nodeId];
        if (mp.beamLinked) {
          const beamBadge = el(doc, "span", "cc-mesh-pill is-linked", "BEAM");
          beamBadge.title = `Connected via Erlang Node.connect (${mp.erlNode || node.nodeId})`;
          titleRow.appendChild(beamBadge);
        } else if (mp.pqcState === "pqc_ready") {
          titleRow.appendChild(el(doc, "span", "cc-mesh-pill", "Mesh"));
        } else if (mp.pqcState === "connecting" || mp.pqcState === "handshaking") {
          titleRow.appendChild(el(doc, "span", "cc-mesh-pill", "Linking"));
        }
      }
      if (nodeBadges.isPgHost) {
        const pgHostPill = el(doc, "span", "cc-pg-pill is-host", "PG 17 host");
        if (nodeBadges.hostDbName) {
          pgHostPill.title = `Sharing PostgreSQL 17 (${nodeBadges.hostDbName})`;
        }
        titleRow.appendChild(pgHostPill);
      }
      if (nodeBadges.isPgRemote) {
        const pgRemotePill = el(doc, "span", "cc-pg-pill is-remote", "PG 17");
        if (nodeBadges.remoteDbName) {
          pgRemotePill.title = `Connected to cluster PostgreSQL 17 (${nodeBadges.remoteDbName})`;
        }
        titleRow.appendChild(pgRemotePill);
      }
      if (nodeBadges.isNodeStale) {
        const stalePill = el(doc, "span", "cc-stale-pill", "Env stale");
        stalePill.title = "Staged slot environment updates pending apply";
        titleRow.appendChild(stalePill);
      }
      const nodeCodeRelStatus = role !== "db" ? tagReleaseStatus[effectiveSlot] || null : null;
      const nodeCodeState = role !== "db" ? tagCodeState[effectiveSlot] || null : null;
      const showNodeCodePill =
        nodeCodeRelStatus &&
        nodeCodeRelStatus.status !== "Live" &&
        nodeCodeRelStatus.status !== "Synced";
      if (showNodeCodePill) {
        const codePill = createCodeSyncPill(doc, nodeCodeRelStatus, nodeCodeState);
        if (codePill) {
          titleRow.appendChild(codePill);
          activeNodeSyncPills.push({ el: codePill, slot: effectiveSlot });
        }
      }
      if (node.offlineLocal) {
        titleRow.appendChild(el(doc, "span", "cc-muted", "Offline"));
      }
      left.appendChild(titleRow);

      const metaRow = el(doc, "div", "cc-node-meta");
      metaRow.appendChild(el(doc, "span", "cc-role-text", roleDisplayLabel(role)));
      if (isWebCapable) {
        metaRow.appendChild(
          el(doc, "span", `cc-var-badge is-${effectiveSlot}`, capitalizeWord(effectiveSlot))
        );
      }
      const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
      metaRow.appendChild(el(doc, "span", "cc-muted", `${vc} ${vc === 1 ? "viewer" : "viewers"}`));
      const nodeExp = node.expiresAt || node.certExpiresAt;
      if (nodeExp) {
        metaRow.appendChild(el(doc, "span", "cc-muted", `Expires ${formatExpiryDate(nodeExp)}`));
      }
      left.appendChild(metaRow);
      card.appendChild(left);

      const right = el(doc, "div", "cc-node-actions");
      if (trafficSt && !node.offlineLocal) {
        const stPill = el(doc, "span", `cc-traffic-pill is-${trafficSt.state}`);
        const stDot = el(doc, "span", "cc-traffic-dot");
        stDot.setAttribute("aria-hidden", "true");
        stPill.appendChild(stDot);
        stPill.appendChild(el(doc, "span", "", trafficSt.label));
        right.appendChild(stPill);
      }
      if (
        isSelf &&
        nodeCodeRelStatus?.status === "Error" &&
        typeof manager.retryTagCodeSync === "function"
      ) {
        const btnRetry = el(doc, "button", "btn sm cc-sync-retry-btn", "Retry Sync");
        btnRetry.type = "button";
        btnRetry.disabled = inFlightActions.has(`code-sync-retry:${effectiveSlot}`);
        btnRetry.addEventListener("click", () => {
          setNotice("");
          void runExclusive(`code-sync-retry:${effectiveSlot}`, async () => {
            try {
              await manager.retryTagCodeSync();
              setNotice(`Retrying code sync for ${effectiveSlot}`);
            } catch (err) {
              setNotice(err?.message || "Failed to retry code sync", true);
            }
          });
        });
        right.appendChild(btnRetry);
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

  function renderTrafficFlowDiagram(webNodes, pol, activeModeTab, isController) {
    const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    const totalViewers = webNodes.reduce(
      (sum, n) => sum + (Number.isFinite(n.viewerCount) ? n.viewerCount : 0),
      0
    );

    const bySlot = { blue: [], green: [], canary: [] };
    const extraTags = [];
    for (const n of webNodes) {
      const slot = getEffectiveNodeVariant(n, currentState.routingPolicy);
      if (Object.hasOwn(bySlot, slot)) {
        bySlot[slot].push(n);
      } else if (slot) {
        bySlot[slot] = [n];
        extraTags.push(slot);
      } else {
        bySlot.blue.push(n);
      }
    }
    extraTags.sort();

    const tagCodeState = currentState.tagCodeState || {};
    const tagReleaseStatus = currentState.tagReleaseStatus || {};

    const lanes = [];
    if (activeModeTab === "manual-pin") {
      const pinnedId = pol.pinnedNodeId || webNodes[0]?.nodeId || "";
      const pinnedNode = webNodes.find((n) => n.nodeId === pinnedId) || webNodes[0] || null;
      const otherNodes = webNodes.filter((n) => !pinnedNode || n.nodeId !== pinnedNode.nodeId);
      const pinnedSlot = pinnedNode ? getEffectiveNodeVariant(pinnedNode, currentState.routingPolicy) : "blue";
      lanes.push({
        key: "pinned",
        tag: pinnedSlot,
        tone: pinnedSlot,
        title: pinnedNode ? pinnedNode.label || pinnedNode.nodeId : "Single Node",
        percent: pinnedNode && !pinnedNode.draining && !pinnedNode.offlineLocal ? 100 : 0,
        nodes: pinnedNode ? [pinnedNode] : [],
        isAccepting: Boolean(pinnedNode && !pinnedNode.draining && !pinnedNode.offlineLocal),
        badgeText:
          pinnedNode && !pinnedNode.draining && !pinnedNode.offlineLocal
            ? "Accepting traffic (100%)"
            : pinnedNode?.draining
              ? "Draining (0%)"
              : "Offline (0%)",
        quickAddPool: null,
        quickAddLabel: "",
      });
      if (otherNodes.length > 0) {
        lanes.push({
          key: "others",
          tag: null,
          tone: "muted",
          title: "Other Web Nodes",
          percent: 0,
          nodes: otherNodes,
          isAccepting: false,
          badgeText: "Standby (0%)",
          quickAddPool: null,
          quickAddLabel: "",
        });
      }
    } else if (activeModeTab === "ab-weighted") {
      const wBlue = Number(pol.weights?.blue) || 0;
      const wGreen = Number(pol.weights?.green) || 0;
      const wCanary = Number(pol.weights?.canary) || 0;
      const abSlots = [
        ["blue", wBlue, activeSlot === "blue" ? "live" : "standby"],
        ["green", wGreen, activeSlot === "green" ? "live" : "standby"],
      ];
      if (wCanary > 0 || bySlot.canary.length > 0) {
        abSlots.push(["canary", wCanary, null]);
      }
      for (const extraTag of extraTags) {
        abSlots.push([extraTag, Number(pol.weights?.[extraTag]) || 0, null]);
      }
      for (const [slotName, pct, addPool] of abSlots) {
        const list = bySlot[slotName] || [];
        const readyCount = list.filter((n) => !n.draining && !n.offlineLocal).length;
        const accepting = pct > 0 && readyCount > 0;
        lanes.push({
          key: slotName,
          tag: slotName,
          tone: slotName,
          title: capitalizeWord(slotName),
          percent: pct,
          nodes: list,
          isAccepting: accepting,
          badgeText: accepting
            ? `Accepting traffic (${pct}%)`
            : pct > 0
              ? `No ready nodes (${pct}%)`
              : "Standby (0%)",
          quickAddPool: addPool,
          quickAddLabel: addPool ? `+ Add to ${capitalizeWord(slotName)}` : "",
        });
      }
    } else {
      // Blue / Green mode shows Active pool on top and Standby pool underneath
      const activePoolReady = (bySlot[activeSlot] || []).filter(
        (n) => isHealthyOnlineWebNode(n)
      ).length;
      for (const [slotName, isPrimary] of [
        [activeSlot, true],
        [standbySlot, false],
      ]) {
        const list = bySlot[slotName] || [];
        const readyCount = list.filter((n) => isHealthyOnlineWebNode(n)).length;
        const accepting = isPrimary && readyCount > 0;
        const isFallback = !isPrimary && activePoolReady === 0 && readyCount > 0;
        const pct = isPrimary ? (activePoolReady > 0 ? 100 : 0) : isFallback ? 100 : 0;
        const standbyReady = !isPrimary && !isFallback && readyCount > 0;
        lanes.push({
          key: slotName,
          tag: slotName,
          tone: slotName,
          title: capitalizeWord(slotName),
          percent: pct,
          nodes: list,
          isAccepting: accepting,
          isFallback,
          standbyReady,
          badgeText: accepting
            ? "Accepting traffic (100%)"
            : isFallback
              ? "Accepting traffic (fallback)"
              : isPrimary
                ? "No ready nodes"
                : standbyReady
                  ? "Standby (0%) Ready to switch"
                  : "Standby (0%)",
          quickAddPool: isPrimary ? "live" : "standby",
          quickAddLabel: isPrimary
            ? `+ Scale ${capitalizeWord(slotName)}`
            : `+ Stage in ${capitalizeWord(slotName)}`,
        });
      }
      if (bySlot.canary.length > 0) {
        lanes.push({
          key: "canary",
          tag: "canary",
          tone: "canary",
          title: "Canary",
          percent: 0,
          nodes: bySlot.canary,
          isAccepting: false,
          badgeText: "Standby (0%)",
          quickAddPool: null,
          quickAddLabel: "",
        });
      }
      for (const extraTag of extraTags) {
        lanes.push({
          key: extraTag,
          tag: extraTag,
          tone: "canary",
          title: capitalizeWord(extraTag),
          percent: 0,
          nodes: bySlot[extraTag] || [],
          isAccepting: false,
          badgeText: "Standby (0%)",
          quickAddPool: null,
          quickAddLabel: "",
        });
      }
    }

    const localEffectiveTag = currentState.activeCluster
      ? getEffectiveNodeVariant(
          {
            nodeId: currentState.activeCluster.nodeId,
            variant: currentState.activeCluster.variant || "blue",
          },
          currentState.routingPolicy
        )
      : "";

    const nowMs = Date.now();
    for (const [pTag, info] of Array.from(pendingRebaseTags.entries())) {
      const curRel = tagReleaseStatus[pTag] || null;
      const curCode = tagCodeState[pTag] || null;
      const landed =
        curRel?.status !== "Stale" ||
        (curCode &&
          ((curCode.rebaseEpoch || 0) !== info.rebaseEpoch ||
            (curCode.codeHash || "") !== info.codeHash));
      if (landed || nowMs - info.atMs > 15_000) {
        pendingRebaseTags.delete(pTag);
      }
    }

    const fp = JSON.stringify({
      activeModeTab,
      isController,
      activeRole: currentState.activeCluster?.role || "",
      localEffectiveTag,
      totalViewers,
      tagCodeState,
      tagReleaseStatus,
      lanes: lanes.map((l) => [
        l.key,
        l.tag || "",
        l.tone,
        l.title,
        l.percent,
        l.isAccepting,
        Boolean(l.isFallback),
        Boolean(l.standbyReady),
        l.badgeText,
        l.quickAddPool,
        l.tag ? inFlightActions.has(`code-sync:${l.tag}`) || pendingRebaseTags.has(l.tag) : false,
        l.tag ? inFlightActions.has(`code-sync-retry:${l.tag}`) : false,
        l.nodes.map((n) => [n.nodeId, n.label, n.viewerCount || 0, Boolean(n.draining), Boolean(n.offlineLocal)]),
      ]),
    });
    if (fp === lastTrafficFlowFp) return;
    lastTrafficFlowFp = fp;

    clearChildren(trafficFlowEl);

    const sourceBox = el(doc, "div", "cc-flow-source");
    sourceBox.appendChild(el(doc, "span", "cc-flow-source-kicker", "Visitors"));
    sourceBox.appendChild(
      el(doc, "span", "cc-flow-source-count", `${totalViewers} ${totalViewers === 1 ? "viewer" : "viewers"}`)
    );
    sourceBox.appendChild(el(doc, "span", "cc-flow-source-sub", "Least-loaded per pool"));
    trafficFlowEl.appendChild(sourceBox);

    const lanesCol = el(doc, "div", "cc-flow-lanes");
    for (const lane of lanes) {
      const laneRow = el(doc, "div", "cc-flow-lane");
      const laneRelStatus = lane.tag ? tagReleaseStatus[lane.tag] || null : null;
      const laneCodeState = lane.tag ? tagCodeState[lane.tag] || null : null;

      const wire = el(
        doc,
        "div",
        `cc-flow-wire is-${lane.tone}${lane.isAccepting ? " is-live" : ""}`
      );
      wire.appendChild(el(doc, "span", "cc-flow-wire-line"));
      wire.appendChild(el(doc, "span", "cc-flow-pct", `${lane.percent}%`));
      wire.appendChild(el(doc, "span", "cc-flow-arrow", ">"));
      laneRow.appendChild(wire);

      const poolCard = el(
        doc,
        "div",
        `cc-flow-pool is-${lane.tone}${lane.isAccepting ? " is-accepting" : ""}${lane.isFallback ? " is-fallback" : ""}${lane.standbyReady ? " is-ready" : ""}`
      );
      if (lane.tag) {
        poolCard.dataset.tag = lane.tag;
      }
      const poolTop = el(doc, "div", "cc-flow-pool-top");
      const poolTitleGroup = el(doc, "div", "cc-flow-pool-title-group");
      poolTitleGroup.appendChild(el(doc, "span", "cc-flow-pool-name", lane.title));
      const showLaneSyncPill =
        laneRelStatus && !(lane.isAccepting && laneRelStatus.status === "Live");
      if (showLaneSyncPill) {
        const syncPill = createCodeSyncPill(doc, laneRelStatus, laneCodeState);
        if (syncPill) poolTitleGroup.appendChild(syncPill);
      }
      const badge = el(
        doc,
        "span",
        `cc-flow-status${lane.isAccepting ? " is-accepting" : lane.isFallback ? " is-fallback" : lane.standbyReady ? " is-ready" : ""}`
      );
      if (!showLaneSyncPill && laneRelStatus) {
        const liveTip = formatCodeSyncTooltip(laneCodeState, laneRelStatus);
        if (liveTip) badge.title = liveTip;
      }
      if (lane.isAccepting || lane.isFallback) {
        const dot = el(doc, "span", "cc-traffic-dot");
        dot.setAttribute("aria-hidden", "true");
        badge.appendChild(dot);
      }
      badge.appendChild(el(doc, "span", "", lane.badgeText));
      poolTitleGroup.appendChild(badge);
      poolTop.appendChild(poolTitleGroup);

      const poolActions = el(doc, "div", "cc-flow-pool-actions");
      if (
        isController &&
        lane.tag &&
        laneRelStatus?.status === "Stale" &&
        laneRelStatus?.action?.kind === "sync-from" &&
        laneRelStatus.action.sourceTag
      ) {
        const sourceTag = laneRelStatus.action.sourceTag;
        const btnSyncFrom = el(
          doc,
          "button",
          "btn xs cc-sync-from-btn",
          laneRelStatus.action.label || `Sync from ${sourceTag}`
        );
        btnSyncFrom.type = "button";
        btnSyncFrom.dataset.targetTag = lane.tag;
        btnSyncFrom.dataset.sourceTag = sourceTag;
        btnSyncFrom.disabled =
          inFlightActions.has(`code-sync:${lane.tag}`) ||
          pendingRebaseTags.has(lane.tag) ||
          laneRelStatus?.status === "Syncing...";
        btnSyncFrom.addEventListener("click", () => {
          setNotice("");
          void runExclusive(`code-sync:${lane.tag}`, async () => {
            try {
              await manager.syncTagFrom(lane.tag, sourceTag);
              pendingRebaseTags.set(lane.tag, {
                rebaseEpoch: laneCodeState?.rebaseEpoch || 0,
                codeHash: laneCodeState?.codeHash || "",
                atMs: Date.now(),
              });
              setNotice(`Syncing ${lane.tag} from ${sourceTag}`);
            } catch (err) {
              pendingRebaseTags.delete(lane.tag);
              setNotice(err?.message || "Failed to sync tag", true);
            }
          });
        });
        poolActions.appendChild(btnSyncFrom);
      }

      if (
        lane.tag &&
        currentState.activeCluster?.role !== "db" &&
        lane.tag === localEffectiveTag &&
        laneRelStatus?.status === "Error" &&
        typeof manager.retryTagCodeSync === "function"
      ) {
        const btnRetry = el(doc, "button", "btn xs cc-sync-retry-btn", "Retry Sync");
        btnRetry.type = "button";
        btnRetry.disabled = inFlightActions.has(`code-sync-retry:${lane.tag}`);
        btnRetry.addEventListener("click", () => {
          setNotice("");
          void runExclusive(`code-sync-retry:${lane.tag}`, async () => {
            try {
              await manager.retryTagCodeSync();
              setNotice(`Retrying code sync for ${lane.tag}`);
            } catch (err) {
              setNotice(err?.message || "Failed to retry code sync", true);
            }
          });
        });
        poolActions.appendChild(btnRetry);
      }

      if (isController && lane.quickAddPool) {
        const btnQuick = el(doc, "button", "btn xs cc-flow-add-btn", lane.quickAddLabel);
        btnQuick.type = "button";
        btnQuick.addEventListener("click", () => openAddNodeForPool(lane.quickAddPool));
        poolActions.appendChild(btnQuick);
      }

      if (poolActions.children.length > 0) {
        poolTop.appendChild(poolActions);
      }
      poolCard.appendChild(poolTop);

      const chipsRow = el(doc, "div", "cc-flow-chips");
      const readyNodes = lane.nodes.filter((n) => !n.draining && !n.offlineLocal);
      if (lane.nodes.length === 0) {
        chipsRow.appendChild(el(doc, "span", "cc-muted", "No nodes yet"));
      } else {
        for (const n of lane.nodes) {
          const chip = el(
            doc,
            "span",
            `cc-flow-node-chip${n.draining ? " is-draining" : ""}${n.offlineLocal ? " is-offline" : ""}`
          );
          chip.appendChild(el(doc, "span", "", n.label || n.nodeId.slice(0, 8)));
          const vc = Number.isFinite(n.viewerCount) ? n.viewerCount : 0;
          if (n.draining) {
            chip.appendChild(el(doc, "span", "cc-flow-chip-sub", "draining"));
          } else if (n.offlineLocal) {
            chip.appendChild(el(doc, "span", "cc-flow-chip-sub", "offline"));
          } else {
            chip.appendChild(el(doc, "span", "cc-flow-chip-sub", String(vc)));
          }
          chipsRow.appendChild(chip);
        }
        if (lane.isAccepting && readyNodes.length >= 2) {
          chipsRow.appendChild(
            el(doc, "span", "cc-flow-balanced-note", `Balanced across ${readyNodes.length} nodes`)
          );
        }
      }
      poolCard.appendChild(chipsRow);
      laneRow.appendChild(poolCard);
      lanesCol.appendChild(laneRow);
    }

    trafficFlowEl.appendChild(lanesCol);
  }

  function renderTrafficSlotAssignments(webNodes, isController) {
    const active = currentState.activeCluster;
    const selfId = active?.nodeId || "";
    const pol = currentState.routingPolicy?.payload || {};
    const fp = JSON.stringify({
      selfId,
      isCtrl: isController,
      conn: currentState.connectionState,
      draining: currentState.draining,
      mode: pol.mode || "blue-green",
      activeVar: pol.activeVariant || "blue",
      weights: pol.weights || null,
      pinnedNodeId: pol.pinnedNodeId || "",
      nodes: webNodes.map((n) => [
        n.nodeId,
        n.label || "",
        getEffectiveNodeVariant(n, currentState.routingPolicy),
        n.viewerCount || 0,
        Boolean(n.draining),
        Boolean(n.offlineLocal),
        inFlightActions.has(`slot:${n.nodeId}`),
      ]),
    });
    if (fp === lastTrafficSlotsFp) return;
    lastTrafficSlotsFp = fp;

    while (activeTrafficSlotDropdowns.length > 0) {
      try { activeTrafficSlotDropdowns.pop().destroy(); } catch {}
    }
    clearChildren(trafficSlotListEl);

    for (const node of webNodes) {
      const isSelf = node.nodeId === selfId;
      const effectiveSlot = getEffectiveNodeVariant(node, currentState.routingPolicy);
      const trafficSt = getNodeTrafficStatus(node, currentState.routingPolicy, webNodes);
      const row = el(
        doc,
        "div",
        `cc-node-card cc-slot-row${isSelf ? " is-self" : ""}${node.draining ? " is-draining" : ""}`
      );
      const left = el(doc, "div", "cc-node-left");
      const head = el(doc, "div", "cc-node-head");
      head.appendChild(el(doc, "span", "cc-node-label", node.label || node.nodeId));
      if (isSelf) {
        head.appendChild(el(doc, "span", "cc-self-tag", "This tab"));
      }
      if (!node.offlineLocal) {
        const stPill = el(doc, "span", `cc-traffic-pill is-${trafficSt.state}`);
        const stDot = el(doc, "span", "cc-traffic-dot");
        stDot.setAttribute("aria-hidden", "true");
        stPill.appendChild(stDot);
        stPill.appendChild(el(doc, "span", "", trafficSt.label));
        head.appendChild(stPill);
      }
      const vc = Number.isFinite(node.viewerCount) ? node.viewerCount : 0;
      head.appendChild(el(doc, "span", "cc-muted", `${vc} ${vc === 1 ? "viewer" : "viewers"}`));
      left.appendChild(head);
      row.appendChild(left);

      const right = el(doc, "div", "cc-node-actions");
      if (isController) {
        const slotWidget = createSlotWidgetForNode(node, effectiveSlot);
        activeTrafficSlotDropdowns.push(slotWidget);
        right.appendChild(slotWidget.el);
      } else {
        right.appendChild(
          el(doc, "span", `cc-var-badge is-${effectiveSlot}`, capitalizeWord(effectiveSlot))
        );
      }
      if (isSelf && currentState.connectionState === "connected") {
        const btnDrain = el(doc, "button", "btn sm", currentState.draining ? "Resume" : "Drain");
        btnDrain.type = "button";
        btnDrain.addEventListener("click", () => {
          manager.toggleDrain(!currentState.draining);
          render();
        });
        right.appendChild(btnDrain);
      }
      row.appendChild(right);
      trafficSlotListEl.appendChild(row);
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
    const liveCount = Array.isArray(st.nodes) ? st.nodes.length : 0;
    const knownCount = Object.keys(st.activeCluster?.knownNodes || {}).length;
    const isMultiNodeLive = st.connectionState === "connected" && liveCount >= 2;
    const isMultiNodeCluster =
      liveCount >= 2 || knownCount >= 2 || Boolean(st.activeCluster && !st.activeCluster.isController);

    if (topbarDotEl) {
      topbarDotEl.className = "cc-topbar-dot";
      if (pendingCount > 0) {
        topbarDotEl.classList.add("is-pending");
      } else if (isMultiNodeLive) {
        topbarDotEl.classList.add("is-live");
      } else if (st.connectionState === "connecting" && isMultiNodeCluster) {
        topbarDotEl.classList.add("is-connecting");
      } else if (st.connectionState === "error" && isMultiNodeCluster) {
        topbarDotEl.classList.add("is-error");
      } else {
        topbarDotEl.classList.add("hidden");
      }
    }
    if (topbarLabelEl) {
      if (pendingCount > 0) {
        topbarLabelEl.textContent = `Cluster (${pendingCount})`;
      } else if (isMultiNodeLive) {
        topbarLabelEl.textContent = `Cluster (${liveCount})`;
      } else {
        topbarLabelEl.textContent = "Cluster";
      }
    }
    if (topbarBtnEl) {
      topbarBtnEl.classList.toggle("is-cluster-live", isMultiNodeLive);
      topbarBtnEl.classList.toggle("is-cluster-pending", pendingCount > 0);
    }
  }

  function renderVaultControls() {
    const vs = currentState.vaultStatus || {
      mode: "ram",
      locked: false,
      needsUnlock: false,
      vaultChangedInAnotherTab: false,
      hasEncryptedVault: false,
    };
    const isSaved = vs.mode === "encrypted_idb" && !vs.locked;
    const isLocked = Boolean(vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isSaved));
    const hasExistingVault = Boolean(vs.hasEncryptedVault);
    const tainted = Boolean(typeof isSessionTainted === "function" && isSessionTainted());

    // Subtle clickable header key-state pill
    if (isLocked) {
      keyStateBtn.textContent = "Locked";
      keyStateBtn.className = "cc-key-pill is-locked";
    } else if (isSaved) {
      keyStateBtn.textContent = "Saved";
      keyStateBtn.className = "cc-key-pill is-saved";
    } else {
      keyStateBtn.textContent = "Session only";
      keyStateBtn.className = "cc-key-pill";
    }

    vaultTaintNote.classList.toggle("hidden", !tainted);
    vaultChangedNote.classList.toggle("hidden", !vs.vaultChangedInAnotherTab);

    // Keys tab browser vault card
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
    emptyLockedHint.classList.toggle("hidden", !isLocked);
    btnEmptyUnlock.disabled = tainted;
  }

  function render() {
    renderCount += 1;
    const st = currentState;
    const clusters = st.clusters || [];
    const active = st.activeCluster;
    const hasCluster = Boolean(active);
    const isController = Boolean(active?.isController);
    const pendingCount = (st.pendingEnrollments || []).length;
    const vs = st.vaultStatus || {
      mode: "ram",
      locked: false,
      needsUnlock: false,
      hasEncryptedVault: false,
    };
    const isVaultSaved = vs.mode === "encrypted_idb" && !vs.locked;
    const isVaultLocked = Boolean(vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isVaultSaved));
    const tainted = Boolean(typeof isSessionTainted === "function" && isSessionTainted());
    const permanentClusters = clusters.filter((c) => c && !c.isEphemeral);

    if (hasCluster) {
      showOnboardingKeys = false;
    } else {
      showCreateForm = false;
      if (!showOnboardingKeys && activeTab !== "nodes") {
        activeTab = "nodes";
      }
    }

    syncTopbarButton();
    renderVaultControls();

    // Hide redundant cluster controls and 3-tab bar when no cluster exists yet
    headerBar.classList.toggle("is-empty", !hasCluster);
    emptyHeaderTitle.classList.toggle("hidden", hasCluster);
    clusterDropdown.el.classList.toggle("hidden", !hasCluster);
    btnNewCluster.classList.toggle("hidden", !hasCluster);
    statusPill.classList.toggle("hidden", !hasCluster);
    btnConnectToggle.classList.toggle("hidden", !hasCluster);
    keyStateBtn.classList.toggle("hidden", !hasCluster && !isVaultLocked);
    tabBar.classList.toggle("hidden", !hasCluster);

    // Fingerprint-diff cluster selector options so open dropdowns stay open
    const clusterFp = JSON.stringify({
      activeId: st.activeClusterId || "",
      list: clusters.map((c) => [c.clusterId, c.name, c.isController, c.role]),
    });
    if (clusterFp !== lastClusterSelectFp) {
      lastClusterSelectFp = clusterFp;
      if (clusters.length === 0) {
        clusterDropdown.setOptions([], "");
        clusterDropdown.setDisabled(true);
      } else {
        clusterDropdown.setDisabled(false);
        const opts = clusters.map((c) => ({
          value: c.clusterId,
          label: c.name,
          shortLabel: c.name,
          sub: c.isController ? "Control Plane" : `${c.role} node`,
        }));
        clusterDropdown.setOptions(opts, st.activeClusterId || clusters[0].clusterId);
      }
    }

    // Status pill & connect button
    const connState = st.connectionState || "offline";
    const liveCount = Array.isArray(st.nodes) && st.nodes.length > 0 ? st.nodes.length : 1;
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
        ? `Online (${liveCount} ${liveCount === 1 ? "node" : "nodes"})`
        : connState === "connecting"
          ? "Connecting"
          : connState === "error"
            ? "Error"
            : "Offline (0 nodes)";

    btnConnectToggle.disabled = !active || inFlightActions.has("connect-toggle");
    btnConnectToggle.textContent =
      connState === "connected"
        ? "Disconnect"
        : connState === "connecting"
          ? "Cancel"
          : !active?.isEphemeral && isVaultSaved
            ? "Resume"
            : "Connect";
    btnConnectToggle.classList.toggle("primary", connState === "offline" || connState === "error");

    // 3-Tab state & pending approval alert badge on Nodes tab
    for (const [key, btn] of tabButtons.entries()) {
      const isAct = key === activeTab;
      btn.classList.toggle("is-active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    }
    if (nodesPendingBadge) {
      nodesPendingBadge.textContent = String(pendingCount);
      nodesPendingBadge.classList.toggle("hidden", pendingCount === 0);
    }

    createSection.classList.toggle("hidden", !showCreateForm);
    btnCreateSubmit.disabled = inFlightActions.has("create-cluster");
    btnEmptyCreate.disabled = inFlightActions.has("create-cluster");

    // Backup & Danger controls on Keys tab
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

    // Tab pane visibility
    const showEmpty = !hasCluster && !showOnboardingKeys;
    const showKeys = hasCluster ? activeTab === "keys" : showOnboardingKeys;
    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : dbInfo;
    const liveMesh = st.mesh || null;
    const usingRemotePg = Boolean(
      liveDb?.remoteClusterPg || (liveMesh?.pg?.remote && liveMesh.pg.remote.active !== false)
    );
    const hasClusterPgProvider = Boolean(
      liveMesh?.pg?.providing ||
        (Array.isArray(liveMesh?.pg?.providers) && liveMesh.pg.providers.length > 0)
    );
    const isSqliteLocal = Boolean(liveDb && liveDb.engine !== "postgres" && !usingRemotePg);
    const showMemberSqliteHint = Boolean(
      hasCluster && !isController && activeTab === "nodes" && isSqliteLocal && !hasClusterPgProvider
    );
    const showControllerSqliteHint = Boolean(
      isSqliteLocal &&
        liveDb.canUsePostgres &&
        typeof onSwitchToPostgres === "function" &&
        (showEmpty || (hasCluster && isController && activeTab === "nodes"))
    );
    const showSqliteHint = showMemberSqliteHint || showControllerSqliteHint;
    dbHintBar.classList.toggle("hidden", !showSqliteHint);
    if (showMemberSqliteHint) {
      dbHintText.textContent =
        "Cluster is using SQLite. Switch to PostgreSQL 17 on the control tab to upgrade all nodes.";
      btnSwitchPg17.classList.add("hidden");
    } else if (showControllerSqliteHint) {
      dbHintText.textContent =
        "Using local SQLite (demo tasks sync via primary). Switch to PostgreSQL 17 for full multi-node database sharing.";
      btnSwitchPg17.classList.remove("hidden");
      const switching = Boolean(liveDb.busy);
      btnSwitchPg17.disabled = switching;
      btnSwitchPg17.textContent = switching ? "Switching..." : "Switch to PG 17";
    }
    emptySection.classList.toggle("hidden", !showEmpty);
    nodesTabPane.classList.toggle("hidden", !hasCluster || activeTab !== "nodes");
    trafficTabPane.classList.toggle("hidden", !hasCluster || activeTab !== "traffic");
    keysTabPane.classList.toggle("hidden", !showKeys);
    offlineDetails.classList.toggle("hidden", showKeys || (hasCluster && activeTab !== "nodes"));
    btnGenCsr.disabled = inFlightActions.has("gen-csr");
    btnSignCsr.disabled = inFlightActions.has("sign-csr");
    btnImportCert.disabled = inFlightActions.has("import-cert");

    renderPendingApprovals();

    if (!active) {
      csrSignBlock.classList.add("hidden");
      return;
    }

    csrSignBlock.classList.toggle("hidden", !isController);

    // --- TAB 1 Nodes ---
    const hasShareUrl = Boolean(active.shareUrl);
    shareSection.classList.toggle("hidden", !hasShareUrl);
    if (hasShareUrl) {
      shareMetaBadge.textContent = active.clusterId.slice(0, 12);
      shareMetaBadge.title = active.clusterId;
      shareUrlInput.value = active.shareUrl;
      linkShareOpen.href = active.shareUrl;
      shareHonestNote.textContent = active.isEphemeral
        ? "Temporary link for this tab. Save it as permanent in Live Preview to keep it across reloads."
        : isVaultSaved
          ? "Permanent link saved in your encrypted browser vault."
          : "Permanent URL derived from your cluster key. Save your key in the Keys tab to keep it after reloading.";
      renderShareQr();
    }

    renderNodesList();

    // Add Node panel (Controller only; offline CSR remains accessible inside it for controllers)
    addNodeSection.classList.toggle("hidden", !isController);
    const canJoinNode2 = Boolean(
      isController &&
        !active.isEphemeral &&
        isVaultSaved &&
        connState !== "connected" &&
        !tainted &&
        typeof manager.joinLocalClusterAsMember === "function"
    );
    localJoinStrip.classList.toggle("hidden", !canJoinNode2);
    if (canJoinNode2) {
      localJoinTitle.textContent = `Join "${active.name}" as Node 2`;
      btnJoinNode2.disabled = inFlightActions.has("join-node-2");
    }
    ephemeralAddNodeNote.classList.toggle("hidden", !active.isEphemeral);
    approvalMultiNodeNote.classList.toggle("hidden", st.approvalMode !== "approval");
    const invRole = invRoleDropdown.getValue() || "web";
    invitePoolWrap.classList.toggle("hidden", invRole !== "web");
    if (invRole === "web") {
      const poolInfo = resolveInvitePoolIntent();
      btnPoolLive.textContent = `Scale live (${capitalizeWord(poolInfo.activeSlot)})`;
      btnPoolStandby.textContent = `Stage standby (${capitalizeWord(poolInfo.standbySlot)})`;
      btnPoolLive.classList.toggle("active", poolInfo.intent === "live");
      btnPoolStandby.classList.toggle("active", poolInfo.intent === "standby");
      btnPoolLive.setAttribute("aria-checked", poolInfo.intent === "live" ? "true" : "false");
      btnPoolStandby.setAttribute("aria-checked", poolInfo.intent === "standby" ? "true" : "false");
      invitePoolNote.textContent =
        poolInfo.intent === "live"
          ? `Joins active ${capitalizeWord(poolInfo.activeSlot)} pool and shares live visitors automatically.`
          : `Joins standby ${capitalizeWord(poolInfo.standbySlot)} pool at 0% traffic until you switch in Traffic.`;
    }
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

    // --- TAB 2: Traffic ---
    const trafficWebNodes = getDisplayNodes(active).filter((n) => {
      if (!n || !n.nodeId) return false;
      const r = n.role || "web";
      return r === "web" || r === "control";
    });
    const hasWebNodes = trafficWebNodes.length >= 1;
    trafficEmptyCard.classList.toggle("hidden", hasWebNodes);
    routerSection.classList.toggle("hidden", !hasWebNodes);

    if (hasWebNodes) {
      const pol = st.routingPolicy?.payload || {
        policyEpoch: 1,
        mode: "blue-green",
        activeVariant: "blue",
        weights: { blue: 100, green: 0 },
        sticky: true,
        pinnedNodeId: null,
      };
      routerEpochPill.textContent = `Policy v${pol.policyEpoch || 1}`;
      const activeModeTab = selectedRouterTab || pol.mode || "blue-green";
      for (const [key, btn] of routerModeButtons.entries()) {
        const isAct = key === activeModeTab;
        btn.classList.toggle("active", isAct);
        btn.setAttribute("aria-selected", isAct ? "true" : "false");
      }

      renderTrafficFlowDiagram(trafficWebNodes, pol, activeModeTab, isController);

      bgPane.classList.toggle("hidden", activeModeTab !== "blue-green");
      abPane.classList.toggle("hidden", activeModeTab !== "ab-weighted");
      pinPane.classList.toggle("hidden", activeModeTab !== "manual-pin");

      const activeSlot = pol.activeVariant === "green" ? "green" : "blue";
      const standbySlot = activeSlot === "green" ? "blue" : "green";
      const activeReadyCount = trafficWebNodes.filter(
        (n) =>
          getEffectiveNodeVariant(n, st.routingPolicy) === activeSlot &&
          isHealthyOnlineWebNode(n)
      ).length;
      const standbyReadyCount = trafficWebNodes.filter(
        (n) =>
          getEffectiveNodeVariant(n, st.routingPolicy) === standbySlot &&
          isHealthyOnlineWebNode(n)
      ).length;

      btnBgSwitch.textContent =
        standbyReadyCount > 0 && activeReadyCount === 0
          ? `Switch live traffic to ${capitalizeWord(standbySlot)}`
          : standbyReadyCount > 0
            ? `Switch to ${capitalizeWord(standbySlot)} (${standbyReadyCount} ${standbyReadyCount === 1 ? "node" : "nodes"})`
            : `Stage a ${capitalizeWord(standbySlot)} node first`;
      btnBgSwitch.disabled = !isController || standbyReadyCount === 0 || inFlightActions.has("router-bg");
      btnBgMigrate.disabled = !isController || connState !== "connected";

      renderTrafficSlotAssignments(trafficWebNodes, isController);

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

      // Fingerprint-diff Single Node dropdown options
      const pinFp = JSON.stringify({
        pinned: pol.pinnedNodeId || "",
        list: trafficWebNodes.map((n) => [
          n.nodeId,
          n.label || "",
          getEffectiveNodeVariant(n, st.routingPolicy),
        ]),
      });
      if (pinFp !== lastPinSelectFp) {
        lastPinSelectFp = pinFp;
        const prevPinVal = pinNodeDropdown.getValue();
        const nextPinVal = trafficWebNodes.some((n) => n.nodeId === prevPinVal)
          ? prevPinVal
          : trafficWebNodes.some((n) => n.nodeId === pol.pinnedNodeId)
            ? pol.pinnedNodeId
            : trafficWebNodes[0].nodeId;
        pinNodeDropdown.setOptions(
          trafficWebNodes.map((n) => {
            const slot = getEffectiveNodeVariant(n, st.routingPolicy);
            return {
              value: n.nodeId,
              label: n.label || n.nodeId,
              shortLabel: `${n.label || n.nodeId} (${capitalizeWord(slot)})`,
              sub: `${capitalizeWord(slot)} pool`,
            };
          }),
          nextPinVal
        );
      }
      pinNodeDropdown.setDisabled(!isController || trafficWebNodes.length === 0);
      btnApplyPin.disabled =
        !isController || trafficWebNodes.length === 0 || inFlightActions.has("router-pin");

      routerReadonlyNote.textContent = isController
        ? "Signed routing policy"
        : "Read-only member view (managed by Control Plane)";
    }

    syncStallTickTimer();
  }

  function isOpen() {
    return !modalEl.classList.contains("hidden");
  }

  function updateState(nextState) {
    currentState = nextState || manager.getState();
    syncTopbarButton();
    // Skip full modal DOM rebuild when modal is hidden
    if (!isOpen()) {
      return;
    }
    if (currentState.lastError && currentState.connectionState === "error") {
      setNotice(currentState.lastError, true);
    }
    render();
  }

  function updateDbInfo(nextDbInfo) {
    dbInfo = nextDbInfo || null;
    if (isOpen()) {
      render();
    }
  }

  function open() {
    if (typeof getDbInfo === "function") {
      dbInfo = getDbInfo();
    }
    modalEl.classList.remove("hidden");
    render();
  }

  function close() {
    clearSyncStatusTickTimer();
    closeAllDropdowns();
    modalEl.classList.add("hidden");
    onClose?.();
  }

  modalEl.addEventListener("click", (ev) => {
    if (ev.target === modalEl) close();
  });

  function destroy() {
    clearSyncStatusTickTimer();
    pendingRebaseTags.clear();
    activeNodeSyncPills.length = 0;
    closeAllDropdowns();
    clusterDropdown.destroy();
    backupScopeDropdown.destroy();
    pinNodeDropdown.destroy();
    invRoleDropdown.destroy();
    csrRoleDropdown.destroy();
    csrSignRoleDropdown.destroy();
    while (activeNodeSlotDropdowns.length > 0) {
      try { activeNodeSlotDropdowns.pop().destroy(); } catch {}
    }
    while (activeTrafficSlotDropdowns.length > 0) {
      try { activeTrafficSlotDropdowns.pop().destroy(); } catch {}
    }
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
    updateDbInfo,
    switchTab,
    getActiveTab: () => activeTab,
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
  const title = el(doc, "h3", "", "Joining Cluster");
  title.id = "cluster-join-title";
  const sub = el(doc, "p", "ai-modal-sub", "Verifying encrypted handshake");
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

  const statusLine = el(doc, "div", "cc-join-status", "Preparing node keypair...");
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
    varPill.textContent = label ? `${capitalizeWord(variant)} (${label})` : capitalizeWord(variant);
    sasWrap.classList.add("hidden");
    sasCodeEl.textContent = "";
    errorBox.classList.add("hidden");
    errorBox.textContent = "";
    btnOpenConsole.classList.add("hidden");
    statusLine.textContent = "Generating node identity...";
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
