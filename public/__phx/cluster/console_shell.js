// Cluster Console Modal Shell (Topbar indicator, 3-Tab navigation, hidden
// render skip, fingerprint diffing, and wiring for Nodes / Traffic / Keys).

import { closeAllDropdowns } from "../../ui_dropdown.js";
import { getEffectiveNodeVariant } from "./core/route_selector.js";
import { clearChildren, makeSelectWidget, roleDisplayLabel } from "./ui_helpers.js";
import {
  createDom, isWebRole, plural, setActiveAttr, makeAct, show, createOnboardingForms,
} from "./console_onboarding.js";
import { createNodesTab } from "./console_nodes_tab.js";
import { createTrafficTab } from "./console_traffic_tab.js";
import { createDatabaseTab } from "./console_db_tab.js";
import { createKeysTab } from "./console_keys_tab.js";
import { createClusterTopbarPopover } from "./topbar_popover.js";

export function createClusterConsole({
  modalEl, rootEl, manager, topbarBtnEl = null, topbarDotEl = null, topbarLabelEl = null,
  getDbInfo = null, onSwitchToPostgres = null, isSessionTainted = null, onVaultPersisted = null,
  onClose = null, doc = typeof document !== "undefined" ? document : null,
} = {}) {
  if (!doc || !modalEl || !rootEl || !manager) {
    throw new Error("createClusterConsole requires modalEl, rootEl, manager, and doc");
  }

  const d = createDom(doc);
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

  const clearSyncTimer = () => {
    if (syncStatusTickTimer) { clearInterval(syncStatusTickTimer); syncStatusTickTimer = null; }
  };

  function syncStallTickTimer() {
    const anySyncing = Object.values(currentState?.tagReleaseStatus || {}).some((r) => r?.status === "Syncing...");
    if (!isOpen() || !anySyncing) return clearSyncTimer();
    if (!syncStatusTickTimer) {
      syncStatusTickTimer = setInterval(() => {
        if (!isOpen()) return clearSyncTimer();
        const nextSt = manager.getState?.();
        if (nextSt) currentState = nextSt;
        render();
      }, 1500);
      syncStatusTickTimer.unref?.();
    }
  }

  async function runExclusive(actionKey, fn) {
    if (inFlightActions.has(actionKey)) return false;
    inFlightActions.add(actionKey);
    render();
    try { await fn(); return true; }
    finally { inFlightActions.delete(actionKey); render(); }
  }

  function switchTab(nextTab) {
    if (nextTab !== "nodes" && nextTab !== "traffic" && nextTab !== "database" && nextTab !== "keys") return;
    closeAllDropdowns();
    if (!currentState.activeCluster) {
      showOnboardingKeys = nextTab === "keys";
      activeTab = showOnboardingKeys ? "keys" : "nodes";
    } else {
      showOnboardingKeys = false;
      activeTab = nextTab;
    }
    keysTab.resetDeleteConfirm();
    render();
  }

  const noticeBox = d.h("div", "cc-notice hidden", { attrs: { role: "status", "aria-live": "polite" } });
  function setNotice(msg, isError = false) {
    if (feedbackTimer) { clearTimeout(feedbackTimer); feedbackTimer = null; }
    noticeBox.classList.remove("is-error", "is-ok");
    if (!msg) { noticeBox.textContent = ""; return show(noticeBox, false); }
    noticeBox.textContent = msg;
    show(noticeBox, true);
    noticeBox.classList.add(isError ? "is-error" : "is-ok");
    if (!isError) {
      feedbackTimer = setTimeout(() => { feedbackTimer = null; show(noticeBox, false); }, 4000);
    }
  }

  const act = makeAct(runExclusive, setNotice);
  clearChildren(rootEl);

  // 1. Compact Top Header (Cluster Switcher + New | Status + Key Pill + Connect + Close)
  const emptyHeaderTitle = d.h("span", "cc-header-title hidden", "Cluster");
  const clusterDropdown = makeSelectWidget({
    doc, value: "", options: [], placeholder: "No clusters", ariaLabel: "Select Cluster",
    compact: true, className: "cc-cluster-dd",
    onChange: (cid) => { if (cid) void act("select-cluster", () => manager.selectCluster(cid), null, "Failed to switch cluster"); },
  });
  const btnNewCluster = d.btn("btn sm", "+ New", () => {
    showCreateForm = !showCreateForm;
    render();
    if (showCreateForm) onboarding.focusCreateName();
  });

  const statusDot = d.h("span", "p2p-status-dot", { attrs: { "aria-hidden": "true" } });
  const statusText = d.h("span", "", "Offline");
  const statusPill = d.h("span", "p2p-status-badge state-off", statusDot, statusText);
  const createEphemeralIcon = () => {
    if (!doc || typeof doc.createElementNS !== "function") return null;
    const ns = "http://www.w3.org/2000/svg";
    const svg = doc.createElementNS(ns, "svg");
    svg.setAttribute("class", "phx-ephemeral-icon");
    svg.setAttribute("width", "12");
    svg.setAttribute("height", "12");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.45");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("aria-hidden", "true");
    const ring = doc.createElementNS(ns, "circle");
    ring.setAttribute("cx", "8");
    ring.setAttribute("cy", "8");
    ring.setAttribute("r", "5.5");
    ring.setAttribute("stroke-dasharray", "2.4 2.4");
    const dot = doc.createElementNS(ns, "circle");
    dot.setAttribute("cx", "8");
    dot.setAttribute("cy", "8");
    dot.setAttribute("r", "1.75");
    dot.setAttribute("fill", "currentColor");
    dot.setAttribute("stroke", "none");
    svg.appendChild(ring);
    svg.appendChild(dot);
    return svg;
  };
  const keyStateIcon = createEphemeralIcon();
  const keyStateLabel = d.h("span", "", "Session only");
  const keyStateBtn = d.h(
    "button",
    "cc-key-pill phx-tip",
    {
      type: "button",
      attrs: {
        "data-phx-tip": "Cluster keys live in this tab only and clear on close. Click to save in Browser Vault.",
      },
      on: { click: () => { showCreateForm = false; switchTab("keys"); } },
    },
    keyStateIcon,
    keyStateLabel
  );
  const btnConnectToggle = d.btn("btn sm primary", "Connect", () => {
    setNotice("");
    const st = currentState;
    if (st.connectionState === "connected" || st.connectionState === "connecting") return manager.disconnectCluster();
    if (!st.activeClusterId) return;
    void act(
      "connect-toggle",
      () => manager.connectCluster(st.activeClusterId, { serveWeb: isWebRole(st.activeCluster?.role) }),
      null,
      "Failed to connect to cluster"
    );
  });

  const headerBar = d.h(
    "div", "cc-header-bar",
    d.h("h3", "cc-sr-only", { id: "cluster-console-title", text: "Cluster Console" }),
    d.h("div", "cc-header-left", emptyHeaderTitle, clusterDropdown.el, btnNewCluster),
    d.h(
      "div", "cc-header-right", statusPill, keyStateBtn, btnConnectToggle,
      d.btn("icon-btn sm ai-modal-close cc-close-btn", "×", () => close(), { title: "Close (Esc)", attrs: { "aria-label": "Close Cluster Console" } })
    )
  );

  // 2. Primary 4-Tab Navigation Bar (Nodes | Traffic | Database | Keys)
  const nodesPendingBadge = d.h("span", "cc-tab-badge hidden", "0");
  const tabButtons = new Map();
  const tabBar = d.h(
    "div", "cc-tab-bar", { attrs: { role: "tablist", "aria-label": "Cluster Console Sections" } },
    ...["nodes", "traffic", "database", "keys"].map((tabKey) => {
      const b = d.h(
        "button", "cc-tab-btn",
        { type: "button", attrs: { role: "tab" }, data: { tab: tabKey }, on: { click: () => switchTab(tabKey) } },
        d.h("span", "", tabKey[0].toUpperCase() + tabKey.slice(1)),
        tabKey === "nodes" && nodesPendingBadge
      );
      tabButtons.set(tabKey, b);
      return b;
    })
  );

  // 3. Mount Onboarding Forms & Tab Modules in Exact DOM Order
  let trafficTab = null;
  let keysTab = null;
  const sharedOpts = { doc, manager, getState: () => currentState, inFlightActions, runExclusive, setNotice, requestRender: () => render() };

  const onboarding = createOnboardingForms({
    ...sharedOpts,
    onCancelCreate: () => { showCreateForm = false; render(); },
    onCreatedCluster: () => { showCreateForm = false; activeTab = "nodes"; },
    onOpenKeysUnlock: () => { switchTab("keys"); keysTab?.focusVaultPassInput(); },
    onOpenKeysBackup: () => { keysTab?.setBackupMode("import"); switchTab("keys"); keysTab?.focusBackupBlobTextarea(); },
  });
  const nodesTab = createNodesTab({
    ...sharedOpts,
    getDbInfo: () => (typeof getDbInfo === "function" ? getDbInfo() : dbInfo),
    isSessionTainted, onSwitchToPostgres,
    onSelectRouterTab: (tab) => trafficTab?.setSelectedRouterTab(tab),
  });
  trafficTab = createTrafficTab({
    ...sharedOpts, onSwitchTab: switchTab,
    onOpenAddNodeForPool: (poolIntent) => { nodesTab.prepareAddNodeForPool(poolIntent); switchTab("nodes"); nodesTab.focusAddNodeLabel(); },
  });
  const databaseTab = createDatabaseTab({
    ...sharedOpts,
    getDbInfo: () => (typeof getDbInfo === "function" ? getDbInfo() : dbInfo),
    onSwitchToPostgres,
  });
  keysTab = createKeysTab({
    ...sharedOpts, isSessionTainted, onVaultPersisted,
    onOnboardingBack: () => { showOnboardingKeys = false; activeTab = "nodes"; render(); },
    onBackupImported: () => { showOnboardingKeys = false; activeTab = "nodes"; },
  });

  const scrollBody = d.h(
    "div", "cc-body",
    onboarding.createSection, nodesTab.dbHintBar, onboarding.emptySection,
    nodesTab.pane, nodesTab.offlineDetails, trafficTab.pane, keysTab.pane, databaseTab.pane
  );
  d.append(rootEl, headerBar, tabBar, noticeBox, scrollBody);

  // Topbar Sync & Full Render Loop
  let topbarPopover = null;
  function syncTopbarButton() {
    const st = currentState;
    const active = st.activeCluster;
    const pendingCount = (st.pendingEnrollments || []).length;
    const liveCount = Array.isArray(st.nodes) ? st.nodes.length : 0;
    const knownCount = Object.keys(active?.knownNodes || {}).length;
    const isMultiNodeLive = st.connectionState === "connected" && liveCount >= 2;
    const isMultiNodeCluster = liveCount >= 2 || knownCount >= 2 || Boolean(active && !active.isController);
    const localSlot = active && active.role !== "db"
      ? getEffectiveNodeVariant({ nodeId: active.nodeId, variant: active.variant || "blue" }, st.routingPolicy)
      : "";
    const localRelStatus = localSlot ? st.tagReleaseStatus?.[localSlot]?.status || "" : "";
    const isLocalStale = Boolean(st.connectionState === "connected" && localRelStatus === "Stale");
    const isLocalError = Boolean(st.connectionState === "connected" && localRelStatus === "Error");

    if (topbarDotEl) {
      const mod = pendingCount > 0 ? "is-pending"
        : isLocalError || (st.connectionState === "error" && isMultiNodeCluster) ? "is-error"
          : isLocalStale ? "is-stale"
            : isMultiNodeLive ? "is-live"
              : st.connectionState === "connecting" && isMultiNodeCluster ? "is-connecting"
                : "hidden";
      topbarDotEl.className = `cc-topbar-dot ${mod}`;
    }
    if (topbarLabelEl) {
      topbarLabelEl.textContent = pendingCount > 0 ? `Cluster (${pendingCount})` : isMultiNodeLive ? `Cluster (${liveCount})` : "Cluster";
    }
    if (topbarBtnEl) {
      topbarBtnEl.classList.toggle("is-cluster-live", isMultiNodeLive && !isLocalStale);
      topbarBtnEl.classList.toggle("is-cluster-stale", isLocalStale);
      topbarBtnEl.classList.toggle("is-cluster-pending", pendingCount > 0);
    }
    topbarPopover?.updateState(st);
  }

  function render() {
    renderCount += 1;
    const st = currentState;
    const clusters = st.clusters || [];
    const active = st.activeCluster;
    const hasCluster = Boolean(active);
    const isController = Boolean(active?.isController);
    const pendingCount = (st.pendingEnrollments || []).length;
    const vs = st.vaultStatus || { mode: "ram", locked: false, needsUnlock: false, hasEncryptedVault: false };
    const isVaultSaved = vs.mode === "encrypted_idb" && !vs.locked;
    const isVaultLocked = Boolean(vs.needsUnlock || vs.locked || (vs.hasEncryptedVault && !isVaultSaved));
    const tainted = Boolean(typeof isSessionTainted === "function" && isSessionTainted());
    const permanentClusters = clusters.filter((c) => c && !c.isEphemeral);

    if (hasCluster) showOnboardingKeys = false;
    else { showCreateForm = false; if (!showOnboardingKeys && activeTab !== "nodes") activeTab = "nodes"; }

    syncTopbarButton();
    const isSessionOnly = !isVaultLocked && !isVaultSaved;
    keyStateLabel.textContent = isVaultLocked ? "Locked" : isVaultSaved ? "Saved" : "Session only";
    if (keyStateIcon) show(keyStateIcon, isSessionOnly);
    keyStateBtn.className = isVaultLocked ? "cc-key-pill is-locked phx-tip" : isVaultSaved ? "cc-key-pill is-saved phx-tip" : "cc-key-pill phx-tip";
    keyStateBtn.setAttribute(
      "data-phx-tip",
      isVaultLocked
        ? "Encrypted Browser Vault is locked. Click to unlock saved clusters."
        : isVaultSaved
          ? "Saved encrypted in this browser's local vault. Click to manage backups."
          : "Cluster keys live in this tab only and clear on close. Click to save in Browser Vault."
    );
    keysTab.renderVaultControls(st, { tainted });

    headerBar.classList.toggle("is-empty", !hasCluster);
    show(emptyHeaderTitle, !hasCluster);
    for (const node of [clusterDropdown.el, btnNewCluster, statusPill, btnConnectToggle, tabBar]) show(node, hasCluster);
    show(keyStateBtn, hasCluster || isVaultLocked);

    const clusterFp = JSON.stringify({ activeId: st.activeClusterId || "", list: clusters.map((c) => [c.clusterId, c.name, c.isController, c.role]) });
    if (clusterFp !== lastClusterSelectFp) {
      lastClusterSelectFp = clusterFp;
      clusterDropdown.setDisabled(clusters.length === 0);
      clusterDropdown.setOptions(
        clusters.map((c) => ({ value: c.clusterId, label: c.name, shortLabel: c.name, sub: roleDisplayLabel(c.role) })),
        clusters.length > 0 ? st.activeClusterId || clusters[0].clusterId : ""
      );
    }

    const connState = st.connectionState || "offline";
    const liveCount = Array.isArray(st.nodes) && st.nodes.length > 0 ? st.nodes.length : 1;
    const badgeClass = { connected: "state-live", connecting: "state-starting", error: "state-error" }[connState] || "state-off";
    statusPill.className = `p2p-status-badge ${badgeClass}`;
    statusDot.className = `p2p-status-dot ${badgeClass}`;
    statusText.textContent = {
      connected: `Online (${plural(liveCount, "node")})`,
      connecting: "Connecting",
      error: "Error",
    }[connState] || "Offline (0 nodes)";

    btnConnectToggle.disabled = !active || inFlightActions.has("connect-toggle");
    btnConnectToggle.textContent =
      connState === "connected"
        ? "Disconnect"
        : connState === "connecting"
          ? "Cancel"
          : !active?.isEphemeral && isVaultSaved ? "Resume" : "Connect";
    btnConnectToggle.classList.toggle("primary", connState === "offline" || connState === "error");

    for (const [key, b] of tabButtons.entries()) setActiveAttr(b, key === activeTab, "is-active", "aria-selected");
    nodesPendingBadge.textContent = String(pendingCount);
    show(nodesPendingBadge, pendingCount > 0);

    const showEmpty = !hasCluster && !showOnboardingKeys;
    const showKeys = hasCluster ? activeTab === "keys" : showOnboardingKeys;
    onboarding.render({ showCreateForm, showEmpty, isVaultLocked, tainted });
    keysTab.renderSections({ state: st, hasCluster, isController, isVaultLocked, showOnboardingKeys, permanentClusters, tainted });
    nodesTab.renderDbHint({ state: st, liveDb: typeof getDbInfo === "function" ? getDbInfo() : dbInfo, hasCluster, isController, activeTab, showEmpty });

    show(nodesTab.pane, hasCluster && activeTab === "nodes");
    show(trafficTab.pane, hasCluster && activeTab === "traffic");
    show(databaseTab.pane, hasCluster && activeTab === "database");
    show(keysTab.pane, showKeys);
    nodesTab.renderOfflineVisibility({ showOffline: !(showKeys || (hasCluster && activeTab !== "nodes")), isController: Boolean(active && isController) });
    nodesTab.renderPendingApprovals(st);

    if (!active) { nodesTab.stopInviteTimer(); return syncStallTickTimer(); }
    nodesTab.renderActive(st, { isController, isVaultSaved, tainted });
    trafficTab.render(st, { isController, canManageTraffic: Boolean(isController || st.canControlCluster) });
    databaseTab.render(st, { isController });
    syncStallTickTimer();
  }

  const isOpen = () => !modalEl.classList.contains("hidden");
  function openConsole() {
    topbarPopover?.hide();
    if (typeof getDbInfo === "function") dbInfo = getDbInfo();
    show(modalEl, true);
    render();
  }
  function close() { clearSyncTimer(); closeAllDropdowns(); show(modalEl, false); onClose?.(); }
  modalEl.addEventListener("click", (ev) => { if (ev.target === modalEl) close(); });
  topbarPopover = createClusterTopbarPopover({
    doc, anchorEl: topbarBtnEl, manager, isModalOpen: isOpen, onOpenConsole: openConsole,
  });
  syncTopbarButton();

  return {
    open: openConsole,
    close,
    isOpen,
    updateState(nextState) {
      currentState = nextState || manager.getState();
      syncTopbarButton();
      if (!isOpen()) return;
      if (currentState.lastError && currentState.connectionState === "error") setNotice(currentState.lastError, true);
      render();
    },
    updateDbInfo(nextDbInfo) { dbInfo = nextDbInfo || null; if (isOpen()) render(); },
    switchTab,
    getActiveTab: () => activeTab,
    getRenderCount: () => renderCount,
    destroy() {
      clearSyncTimer();
      closeAllDropdowns();
      topbarPopover?.destroy();
      clusterDropdown.destroy();
      nodesTab.destroy();
      trafficTab.destroy();
      databaseTab.destroy();
      keysTab.destroy();
      if (feedbackTimer) { clearTimeout(feedbackTimer); feedbackTimer = null; }
    },
  };
}
