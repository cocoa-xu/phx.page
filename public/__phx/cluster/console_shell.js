// Cluster Console Modal Shell (Topbar indicator, 3-Tab navigation, hidden
// render skip, fingerprint diffing, and wiring for Nodes / Traffic / Keys).

import { closeAllDropdowns } from "../../ui_dropdown.js";
import { el, clearChildren, makeSelectWidget } from "./ui_helpers.js";
import { createOnboardingForms } from "./console_onboarding.js";
import { createNodesTab } from "./console_nodes_tab.js";
import { createTrafficTab } from "./console_traffic_tab.js";
import { createKeysTab } from "./console_keys_tab.js";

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
  let syncStatusTickTimer = null;
  let feedbackTimer = null;
  let lastClusterSelectFp = "";
  let renderCount = 0;
  const inFlightActions = new Set();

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
    keysTab.resetDeleteConfirm();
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
    if (showCreateForm) onboarding.focusCreateName();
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
  // Mount Onboarding Forms & Tab Modules in Exact DOM Order
  // ==========================================================================
  let trafficTab = null;
  let keysTab = null;

  const onboarding = createOnboardingForms({
    doc,
    manager,
    inFlightActions,
    runExclusive,
    setNotice,
    onCancelCreate: () => {
      showCreateForm = false;
      render();
    },
    onCreatedCluster: () => {
      showCreateForm = false;
      activeTab = "nodes";
    },
    onOpenKeysUnlock: () => {
      switchTab("keys");
      keysTab?.focusVaultPassInput();
    },
    onOpenKeysBackup: () => {
      switchTab("keys");
      keysTab?.focusBackupBlobTextarea();
    },
  });
  scrollBody.appendChild(onboarding.createSection);

  const nodesTab = createNodesTab({
    doc,
    manager,
    getState: () => currentState,
    getDbInfo: () => (typeof getDbInfo === "function" ? getDbInfo() : dbInfo),
    inFlightActions,
    runExclusive,
    setNotice,
    requestRender: () => render(),
    isSessionTainted,
    onSwitchToPostgres,
    onSelectRouterTab: (tab) => trafficTab?.setSelectedRouterTab(tab),
  });

  scrollBody.appendChild(nodesTab.dbHintBar);
  scrollBody.appendChild(onboarding.emptySection);
  scrollBody.appendChild(nodesTab.pane);
  scrollBody.appendChild(nodesTab.offlineDetails);

  trafficTab = createTrafficTab({
    doc,
    manager,
    getState: () => currentState,
    inFlightActions,
    runExclusive,
    setNotice,
    requestRender: () => render(),
    onSwitchTab: switchTab,
    onOpenAddNodeForPool: (poolIntent) => {
      nodesTab.prepareAddNodeForPool(poolIntent);
      switchTab("nodes");
      nodesTab.focusAddNodeLabel();
    },
  });
  scrollBody.appendChild(trafficTab.pane);

  keysTab = createKeysTab({
    doc,
    manager,
    getState: () => currentState,
    inFlightActions,
    runExclusive,
    setNotice,
    requestRender: () => render(),
    isSessionTainted,
    onVaultPersisted,
    onOnboardingBack: () => {
      showOnboardingKeys = false;
      activeTab = "nodes";
      render();
    },
    onBackupImported: () => {
      showOnboardingKeys = false;
      activeTab = "nodes";
    },
  });
  scrollBody.appendChild(keysTab.pane);

  // ==========================================================================
  // Topbar Sync & Full Render Loop
  // ==========================================================================
  function syncTopbarButton() {
    const st = currentState;
    const pendingCount = (st.pendingEnrollments || []).length;
    const liveCount = Array.isArray(st.nodes) ? st.nodes.length : 0;
    const knownCount = Object.keys(st.activeCluster?.knownNodes || {}).length;
    const isMultiNodeLive = st.connectionState === "connected" && liveCount >= 2;
    const isMultiNodeCluster =
      liveCount >= 2 ||
      knownCount >= 2 ||
      Boolean(st.activeCluster && !st.activeCluster.isController);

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
    const isVaultLocked = Boolean(
      vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isVaultSaved)
    );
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

    if (isVaultLocked) {
      keyStateBtn.textContent = "Locked";
      keyStateBtn.className = "cc-key-pill is-locked";
    } else if (isVaultSaved) {
      keyStateBtn.textContent = "Saved";
      keyStateBtn.className = "cc-key-pill is-saved";
    } else {
      keyStateBtn.textContent = "Session only";
      keyStateBtn.className = "cc-key-pill";
    }
    keysTab.renderVaultControls(st, { tainted });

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
          sub: c.role === "db" ? "Database" : c.role === "worker" ? "Worker" : "Web node",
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

    for (const [key, btn] of tabButtons.entries()) {
      const isAct = key === activeTab;
      btn.classList.toggle("is-active", isAct);
      btn.setAttribute("aria-selected", isAct ? "true" : "false");
    }
    if (nodesPendingBadge) {
      nodesPendingBadge.textContent = String(pendingCount);
      nodesPendingBadge.classList.toggle("hidden", pendingCount === 0);
    }

    const showEmpty = !hasCluster && !showOnboardingKeys;
    const showKeys = hasCluster ? activeTab === "keys" : showOnboardingKeys;
    onboarding.render({ showCreateForm, showEmpty, isVaultLocked, tainted });

    keysTab.renderSections({
      state: st,
      hasCluster,
      isController,
      isVaultLocked,
      showOnboardingKeys,
      permanentClusters,
      tainted,
    });

    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : dbInfo;
    nodesTab.renderDbHint({
      state: st,
      liveDb,
      hasCluster,
      isController,
      activeTab,
      showEmpty,
    });

    nodesTab.pane.classList.toggle("hidden", !hasCluster || activeTab !== "nodes");
    trafficTab.pane.classList.toggle("hidden", !hasCluster || activeTab !== "traffic");
    keysTab.pane.classList.toggle("hidden", !showKeys);
    nodesTab.renderOfflineVisibility({
      showOffline: !(showKeys || (hasCluster && activeTab !== "nodes")),
      isController: Boolean(active && isController),
    });

    nodesTab.renderPendingApprovals(st);

    if (!active) {
      nodesTab.stopInviteTimer();
      syncStallTickTimer();
      return;
    }

    const canManageTraffic = Boolean(isController || st.canControlCluster);
    nodesTab.renderActive(st, { isController, isVaultSaved, tainted });
    trafficTab.render(st, { isController, canManageTraffic });
    syncStallTickTimer();
  }

  function isOpen() {
    return !modalEl.classList.contains("hidden");
  }

  function updateState(nextState) {
    currentState = nextState || manager.getState();
    syncTopbarButton();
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
    closeAllDropdowns();
    clusterDropdown.destroy();
    nodesTab.destroy();
    trafficTab.destroy();
    keysTab.destroy();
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
