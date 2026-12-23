// Cluster Console Nodes Tab: SQLite -> PG 17 recommendation strip, Share Link card,
// fallback traffic banner, fingerprint-diffed Nodes list, local Join as Node 2 strip,
// and Add Node / SAS / Offline CSR controls.

import { getEffectiveNodeVariant } from "./core/route_selector.js";
import { pickAutoEnrollmentVariant, pickAutoEnrollmentLabel } from "./policy_controller.js";
import {
  el,
  clearChildren,
  capitalizeWord,
  copyText,
  formatCodeSyncTooltip,
  stableTagCodeStateForFp,
  stableTagReleaseStatusForFp,
  renderClusterQrSvg,
  getNodeTrafficStatus,
  getDisplayNodes,
  resolveNodeGroupMeta,
} from "./ui_helpers.js";
import { createAddNodeControls } from "./console_add_node.js";
import { resolveNodeBadges, createNodeCard } from "./console_node_cards.js";

export function createNodesTab({
  doc,
  manager,
  getState,
  getDbInfo = null,
  inFlightActions,
  runExclusive,
  setNotice,
  requestRender,
  isSessionTainted,
  onSwitchToPostgres,
  onSelectRouterTab,
}) {
  let showShareQr = false;
  let lastRenderedShareUrl = null;
  let lastNodesListFp = "";
  let localJoinPreferred = null;
  let lastLocalJoinClusterId = null;
  const activeNodeSyncPills = [];

  function resolveLocalJoinInfo(state) {
    const active = state?.activeCluster || null;
    const routingPolicy = state?.routingPolicy || active?.routingPolicy || null;
    const activeSlot = routingPolicy?.payload?.activeVariant === "green" ? "green" : "blue";
    const standbySlot = activeSlot === "green" ? "blue" : "green";
    if (!active) {
      return {
        activeSlot,
        standbySlot,
        targetSlot: activeSlot,
        selectedIntent: "active",
        nextLabel: "node-2",
        nodeDisplay: "Node 2",
      };
    }
    const joinRecord = {
      ...active,
      routingPolicy,
      revocationList:
        active.revocationList ||
        (Array.isArray(active.revokedNodeIds)
          ? { payload: { revokedNodeIds: active.revokedNodeIds } }
          : null),
    };
    const autoCtx = {
      activeClusterId: state?.activeClusterId || active.clusterId || null,
      liveNodes: Array.isArray(state?.nodes) ? state.nodes : [],
    };
    const targetSlot = pickAutoEnrollmentVariant("control", joinRecord, autoCtx, {
      preferred: localJoinPreferred,
    });
    const selectedIntent = targetSlot === standbySlot ? "standby" : "active";
    const nextLabel = pickAutoEnrollmentLabel("control", joinRecord, autoCtx);
    const labelMatch = /^node-(\d+)$/i.exec(String(nextLabel || "").trim());
    const nodeDisplay = labelMatch ? `Node ${labelMatch[1]}` : nextLabel || "Node 2";
    return {
      activeSlot,
      standbySlot,
      targetSlot,
      selectedIntent,
      nextLabel,
      nodeDisplay,
    };
  }

  // --------------------------------------------------------------------------
  // Restrained SQLite -> PostgreSQL 17 recommendation strip (mounted in scrollBody)
  // --------------------------------------------------------------------------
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

  // --------------------------------------------------------------------------
  // Local Same-Browser Join Strip (mounted inside Add Node card)
  // --------------------------------------------------------------------------
  const localJoinStrip = el(doc, "div", "cc-local-join-strip hidden");
  const localJoinCopy = el(doc, "div", "cc-local-join-copy");
  const localJoinTitle = el(doc, "span", "cc-local-join-title", "Join this tab as Node 2");
  const localJoinSub = el(
    doc,
    "span",
    "cc-note",
    "Connect this tab with full cluster control using your unlocked browser vault."
  );
  localJoinCopy.appendChild(localJoinTitle);
  localJoinCopy.appendChild(localJoinSub);

  const localJoinActions = el(doc, "div", "cc-inline-actions cc-local-join-actions");
  const localJoinPoolSeg = el(doc, "div", "mp-seg mp-seg-2 cc-pool-seg cc-local-join-seg");
  localJoinPoolSeg.setAttribute("role", "radiogroup");
  localJoinPoolSeg.setAttribute("aria-label", "Target deployment slot");

  const btnLocalPoolActive = el(doc, "button", "mp-seg-btn", "Blue (Live)");
  btnLocalPoolActive.type = "button";
  btnLocalPoolActive.setAttribute("role", "radio");
  btnLocalPoolActive.dataset.slotPreference = "active";
  btnLocalPoolActive.style.padding = "0 8px";
  btnLocalPoolActive.style.whiteSpace = "nowrap";
  btnLocalPoolActive.addEventListener("click", () => {
    if (btnLocalPoolActive.disabled) return;
    localJoinPreferred = "active";
    requestRender();
  });

  const btnLocalPoolStandby = el(doc, "button", "mp-seg-btn", "Green (Standby)");
  btnLocalPoolStandby.type = "button";
  btnLocalPoolStandby.setAttribute("role", "radio");
  btnLocalPoolStandby.dataset.slotPreference = "standby";
  btnLocalPoolStandby.style.padding = "0 8px";
  btnLocalPoolStandby.style.whiteSpace = "nowrap";
  btnLocalPoolStandby.addEventListener("click", () => {
    if (btnLocalPoolStandby.disabled) return;
    localJoinPreferred = "standby";
    requestRender();
  });

  localJoinPoolSeg.appendChild(btnLocalPoolActive);
  localJoinPoolSeg.appendChild(btnLocalPoolStandby);

  const btnJoinNode2 = el(doc, "button", "btn sm primary cc-join-node2-btn", "Join as Node 2");
  btnJoinNode2.type = "button";
  btnJoinNode2.addEventListener("click", () => {
    setNotice("");
    if (typeof isSessionTainted === "function" && isSessionTainted()) {
      setNotice("Reload this tab before joining a saved cluster after importing external code", true);
      return;
    }
    const st = getState();
    const activeCid = st.activeClusterId;
    if (!activeCid || typeof manager.joinLocalClusterAsMember !== "function") return;
    const joinInfo = resolveLocalJoinInfo(st);
    const controllerApproval =
      st.activeCluster?.approvalMode === "approval" ||
      st.activeCluster?.approvalMode === "open"
        ? st.activeCluster.approvalMode
        : st.approvalMode === "approval" || st.approvalMode === "open"
          ? st.approvalMode
          : "open";
    void runExclusive("join-node-2", async () => {
      try {
        const res = await manager.joinLocalClusterAsMember(activeCid, {
          role: "control",
          variant: joinInfo.targetSlot,
          autoConnect: true,
          approvalMode: controllerApproval,
        });
        setNotice(`Connected this tab as ${res.label} (${capitalizeWord(res.variant)})`);
      } catch (err) {
        setNotice(err?.message || `Failed to join as ${joinInfo.nodeDisplay}`, true);
      }
    });
  });
  localJoinActions.appendChild(localJoinPoolSeg);
  localJoinActions.appendChild(btnJoinNode2);
  localJoinStrip.appendChild(localJoinCopy);
  localJoinStrip.appendChild(localJoinActions);

  // --------------------------------------------------------------------------
  // Add Node / SAS Approval / Offline CSR Controls
  // --------------------------------------------------------------------------
  const addNodeControls = createAddNodeControls({
    doc,
    manager,
    getState,
    getDbInfo,
    inFlightActions,
    runExclusive,
    setNotice,
    requestRender,
    topStripEl: localJoinStrip,
  });

  // --------------------------------------------------------------------------
  // TAB 1: NODES PANE
  // --------------------------------------------------------------------------
  const nodesTabPane = el(doc, "div", "cc-tab-pane hidden");
  nodesTabPane.appendChild(addNodeControls.approvalSection);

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
    renderShareQr(getState());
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
  const btnNodesSwitchFallback = el(
    doc,
    "button",
    "btn sm primary cc-fallback-switch-btn",
    "Switch live traffic to Blue"
  );
  btnNodesSwitchFallback.type = "button";
  btnNodesSwitchFallback.addEventListener("click", () => {
    const targetSlot = btnNodesSwitchFallback.dataset.targetSlot === "green" ? "green" : "blue";
    setNotice("");
    void runExclusive("router-bg", async () => {
      try {
        await manager.setBlueGreen(targetSlot);
        onSelectRouterTab?.("blue-green");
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
  nodesTabPane.appendChild(addNodeControls.addNodeSection);

  function renderShareQr(state) {
    const shareUrl = state.activeCluster?.shareUrl || "";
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

  function renderDbHint({ state, liveDb, hasCluster, isController, activeTab, showEmpty }) {
    const liveMesh = state.mesh || null;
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
        "Cluster is using SQLite. Switch to PostgreSQL 17 on a tab with the cluster key to upgrade all nodes.";
      btnSwitchPg17.classList.add("hidden");
    } else if (showControllerSqliteHint) {
      dbHintText.textContent =
        "Using local SQLite (demo tasks sync via primary). Switch to PostgreSQL 17 for full multi-node database sharing.";
      btnSwitchPg17.classList.remove("hidden");
      const switching = Boolean(liveDb.busy);
      btnSwitchPg17.disabled = switching;
      btnSwitchPg17.textContent = switching ? "Switching..." : "Switch to PG 17";
    }
  }

  function renderNodesList(state) {
    const active = state.activeCluster;
    if (!active) return;

    const live = Array.isArray(state.nodes) ? state.nodes : [];
    const displayNodes = getDisplayNodes(state, active);
    const pol = state.routingPolicy?.payload || { mode: "blue-green", activeVariant: "blue" };

    nodesCountPill.textContent = `${live.length} online`;

    const mesh = state.mesh || null;
    const slotEnvConfig = mesh?.slotEnvConfig || state.slotEnvConfig || null;
    const providersList = Array.isArray(mesh?.pg?.providers) ? mesh.pg.providers : [];
    const hasDedicatedDbOnline =
      displayNodes.some((n) => !n.offlineLocal && n.role === "db") ||
      providersList.some((p) => p && p.role === "db");
    const showCohostNote = Boolean(
      active.isController && mesh?.pg?.providing && !hasDedicatedDbOnline
    );
    pgCohostNote.classList.toggle("hidden", !showCohostNote);

    const badgesFor = (node) =>
      resolveNodeBadges({
        node,
        active,
        mesh,
        slotEnvConfig,
        providersList,
        routingPolicy: state.routingPolicy,
        appliedEnvEpoch: state.appliedEnvEpoch,
      });

    const tagCodeState = state.tagCodeState || {};
    const tagReleaseStatus = state.tagReleaseStatus || {};

    const displayWebNodes = displayNodes.filter((n) => {
      if (!n || !n.nodeId) return false;
      const r = n.role || "web";
      return r === "web" || r === "control";
    });
    const selfNode = displayWebNodes.find((n) => n.nodeId === active.nodeId) || null;
    const selfTrafficSt = selfNode
      ? getNodeTrafficStatus(selfNode, state.routingPolicy, displayWebNodes)
      : null;
    const localEffectiveSlot = selfNode
      ? getEffectiveNodeVariant(selfNode, state.routingPolicy)
      : active.variant === "green"
        ? "green"
        : active.variant === "canary"
          ? "canary"
          : "blue";
    const canSwitchBgSlot = localEffectiveSlot === "blue" || localEffectiveSlot === "green";
    const showFallbackBanner = Boolean(
      active.isController &&
        state.connectionState === "connected" &&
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
      conn: state.connectionState,
      draining: state.draining,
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
        const badges = badgesFor(n);
        const effSlot = getEffectiveNodeVariant(n, state.routingPolicy);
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

    activeNodeSyncPills.length = 0;
    clearChildren(nodesListEl);

    const groupKeys = new Set(displayNodes.map((n) => resolveNodeGroupMeta(n, state.routingPolicy).key));
    const showGroupHeaders = groupKeys.size > 1;
    let lastGroupKey = "";

    for (const node of displayNodes) {
      if (showGroupHeaders) {
        const gMeta = resolveNodeGroupMeta(node, state.routingPolicy);
        if (gMeta.key !== lastGroupKey) {
          lastGroupKey = gMeta.key;
          const gHead = el(doc, "div", `cc-node-group-head is-${gMeta.tone}`, gMeta.title);
          nodesListEl.appendChild(gHead);
        }
      }
      const role = node.role || "web";
      const isWebCapable = role === "web" || role === "control";
      const effectiveSlot = getEffectiveNodeVariant(node, state.routingPolicy);
      const trafficSt = isWebCapable
        ? getNodeTrafficStatus(node, state.routingPolicy, displayWebNodes)
        : null;
      const card = createNodeCard({
        doc,
        node,
        active,
        mesh,
        nodeBadges: badgesFor(node),
        effectiveSlot,
        trafficSt,
        nodeCodeRelStatus: role !== "db" ? tagReleaseStatus[effectiveSlot] || null : null,
        nodeCodeState: role !== "db" ? tagCodeState[effectiveSlot] || null : null,
        inFlightActions,
        manager,
        runExclusive,
        setNotice,
        onSyncPill: (entry) => activeNodeSyncPills.push(entry),
      });
      nodesListEl.appendChild(card);
    }
  }

  function renderActive(state, { isController, isVaultSaved, tainted }) {
    const active = state.activeCluster;
    const connState = state.connectionState || "offline";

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
      renderShareQr(state);
    }

    renderNodesList(state);

    if (lastLocalJoinClusterId !== active.clusterId) {
      lastLocalJoinClusterId = active.clusterId;
      localJoinPreferred = null;
    }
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
      const joinInfo = resolveLocalJoinInfo(state);
      const activeSelected = joinInfo.selectedIntent === "active";
      const joinBusy = inFlightActions.has("join-node-2");
      localJoinTitle.textContent = `Join "${active.name}" as ${joinInfo.nodeDisplay}`;
      btnJoinNode2.textContent = `Join as ${joinInfo.nodeDisplay}`;
      btnLocalPoolActive.textContent = `${capitalizeWord(joinInfo.activeSlot)} (Live)`;
      btnLocalPoolStandby.textContent = `${capitalizeWord(joinInfo.standbySlot)} (Standby)`;
      btnLocalPoolActive.dataset.slot = joinInfo.activeSlot;
      btnLocalPoolStandby.dataset.slot = joinInfo.standbySlot;
      btnLocalPoolActive.classList.toggle("active", activeSelected);
      btnLocalPoolStandby.classList.toggle("active", !activeSelected);
      btnLocalPoolActive.setAttribute("aria-checked", activeSelected ? "true" : "false");
      btnLocalPoolStandby.setAttribute("aria-checked", activeSelected ? "false" : "true");
      btnLocalPoolActive.disabled = joinBusy;
      btnLocalPoolStandby.disabled = joinBusy;
      btnJoinNode2.disabled = joinBusy;
    }

    addNodeControls.renderAddNode(state, { isController });
  }

  function destroy() {
    activeNodeSyncPills.length = 0;
    addNodeControls.destroy();
  }

  return {
    dbHintBar,
    pane: nodesTabPane,
    offlineDetails: addNodeControls.offlineDetails,
    renderDbHint,
    renderPendingApprovals: addNodeControls.renderPendingApprovals,
    renderOfflineVisibility: addNodeControls.renderOfflineVisibility,
    renderActive,
    prepareAddNodeForPool: addNodeControls.prepareForPool,
    focusAddNodeLabel: addNodeControls.focusLabelInput,
    stopInviteTimer: addNodeControls.stopInviteTimer,
    destroy,
  };
}
