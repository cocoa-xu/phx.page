// Cluster Console Nodes Tab: SQLite -> PostgreSQL recommendation strip, Share Link card,
// fallback traffic banner, fingerprint-diffed Nodes list, local Join as Node 2 strip,
// and Add Node / SAS / Offline CSR controls.

import { DEFAULT_PG_MAJOR } from "./core/db_charter.js";
import { getEffectiveNodeVariant } from "./core/route_selector.js";
import { pickAutoEnrollmentVariant, pickAutoEnrollmentLabel } from "./policy_controller.js";
import {
  clearChildren, capitalizeWord, formatCodeSyncTooltip,
  stableTagCodeStateForFp, stableTagReleaseStatusForFp,
  getNodeTrafficStatus, getDisplayNodes, resolveNodeGroupMeta, resolveDisplayPgMajor,
} from "./ui_helpers.js";
import {
  createDom, isWebRole, getSlotPair, makeAct, show, renderQrInto,
} from "./console_onboarding.js";
import { createAddNodeControls } from "./console_add_node.js";
import { resolveNodeBadges, createNodeCard } from "./console_node_cards.js";

export function createNodesTab({
  doc, manager, getState, getDbInfo = null, inFlightActions,
  runExclusive, setNotice, requestRender, isSessionTainted, onSwitchToPostgres, onSelectRouterTab,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  let showShareQr = false;
  let lastRenderedShareUrl = null;
  let lastNodesListFp = "";
  let localJoinPreferred = null;
  let lastLocalJoinClusterId = null;
  let lockProbeClusterId = null;
  let lockProbeInFlight = false;
  let lockProbeLastMs = 0;
  let otherTabHoldingCluster = null; // null (unknown/unsupported) | boolean
  const activeNodeSyncPills = [];

  function probeOtherTabClusterLock(clusterId) {
    const webLocks = doc?.defaultView?.navigator?.locks;
    if (!clusterId || !webLocks || typeof webLocks.query !== "function") {
      otherTabHoldingCluster = null;
      return;
    }
    const now = Date.now();
    if (lockProbeInFlight && lockProbeClusterId === clusterId) return;
    if (lockProbeClusterId === clusterId && now - lockProbeLastMs < 400) return;
    lockProbeClusterId = clusterId;
    lockProbeInFlight = true;
    lockProbeLastMs = now;
    const prefix = `phx_cluster_node_${clusterId}_`;
    void webLocks.query()
      .then((snap) => {
        if (lockProbeClusterId !== clusterId) return;
        const held = Array.isArray(snap?.held) ? snap.held : [];
        const next = held.some((entry) => typeof entry?.name === "string" && entry.name.startsWith(prefix));
        if (next !== otherTabHoldingCluster) {
          otherTabHoldingCluster = next;
          requestRender();
        }
      })
      .catch(() => {
        if (lockProbeClusterId === clusterId) otherTabHoldingCluster = null;
      })
      .finally(() => {
        if (lockProbeClusterId === clusterId) lockProbeInFlight = false;
      });
  }

  function resolveLocalJoinInfo(state) {
    const active = state?.activeCluster || null;
    const routingPolicy = state?.routingPolicy || active?.routingPolicy || null;
    const [activeSlot, standbySlot] = getSlotPair(routingPolicy?.payload);
    if (!active) {
      return { activeSlot, standbySlot, targetSlot: activeSlot, selectedIntent: "active", nextLabel: "node-2", nodeDisplay: "Node 2" };
    }
    const joinRecord = {
      ...active,
      routingPolicy,
      revocationList: active.revocationList || (Array.isArray(active.revokedNodeIds) ? { payload: { revokedNodeIds: active.revokedNodeIds } } : null),
    };
    const autoCtx = { activeClusterId: state?.activeClusterId || active.clusterId || null, liveNodes: Array.isArray(state?.nodes) ? state.nodes : [] };
    const targetSlot = pickAutoEnrollmentVariant("control", joinRecord, autoCtx, { preferred: localJoinPreferred });
    const nextLabel = pickAutoEnrollmentLabel("control", joinRecord, autoCtx);
    const m = /^node-(\d+)$/i.exec(String(nextLabel || "").trim());
    return {
      activeSlot, standbySlot, targetSlot,
      selectedIntent: targetSlot === standbySlot ? "standby" : "active",
      nextLabel, nodeDisplay: m ? `Node ${m[1]}` : nextLabel || "Node 2",
    };
  }

  // Restrained SQLite -> PostgreSQL recommendation strip (mounted in scrollBody)
  const dbHintText = d.h("span", "cc-db-hint-text", `Using local SQLite (demo tasks sync via primary). Switch to PostgreSQL ${DEFAULT_PG_MAJOR} for full multi-node database sharing.`);
  const btnSwitchPg = d.btn("btn sm", "Switch to PG 17", () => {
    if (btnSwitchPg.disabled || typeof onSwitchToPostgres !== "function") return;
    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : null;
    const targetMajor = resolveDisplayPgMajor(liveDb?.pgMajor, DEFAULT_PG_MAJOR);
    void Promise.resolve(onSwitchToPostgres(targetMajor)).catch((err) => setNotice(err?.message || `Failed to switch to PostgreSQL ${targetMajor}`, true));
  });
  const dbHintBar = d.h("div", "cc-db-hint hidden", dbHintText, btnSwitchPg);

  // Local Same-Browser Join Strip (mounted inside Add Node card)
  const localJoinTitle = d.h("span", "cc-local-join-title", "Join this tab as Node 2");
  const pillStyle = { padding: "0 8px", whiteSpace: "nowrap" };
  const localJoinSeg = d.segGroup("mp-seg mp-seg-2 cc-pool-seg cc-local-join-seg", {
    role: "radiogroup",
    itemRole: "radio",
    ariaLabel: "Target deployment slot",
    items: [
      {
        key: "active", label: "Blue (Live)", data: { slotPreference: "active" }, style: pillStyle,
        onClick: () => { if (!btnLocalPoolActive.disabled) { localJoinPreferred = "active"; requestRender(); } },
      },
      {
        key: "standby", label: "Green (Standby)", data: { slotPreference: "standby" }, style: pillStyle,
        onClick: () => { if (!btnLocalPoolStandby.disabled) { localJoinPreferred = "standby"; requestRender(); } },
      },
    ],
  });
  const btnLocalPoolActive = localJoinSeg.buttons.get("active");
  const btnLocalPoolStandby = localJoinSeg.buttons.get("standby");

  const btnJoinNode2 = d.btn("btn sm primary cc-join-node2-btn", "Join as Node 2", () => {
    setNotice("");
    if (typeof isSessionTainted === "function" && isSessionTainted()) {
      return setNotice("Reload this tab before joining a saved cluster after importing external code", true);
    }
    const st = getState();
    const activeCid = st.activeClusterId;
    if (!activeCid || typeof manager.joinLocalClusterAsMember !== "function") return;
    const info = resolveLocalJoinInfo(st);
    const activeMode = st.activeCluster?.approvalMode;
    const isValidMode = (m) => m === "approval" || m === "secret" || m === "open";
    const approvalMode = isValidMode(activeMode)
      ? activeMode
      : isValidMode(st.approvalMode) ? st.approvalMode : "open";
    void act("join-node-2", () => manager.joinLocalClusterAsMember(activeCid, {
      role: "control", variant: info.targetSlot, autoConnect: true, approvalMode,
    }), (res) => `Connected this tab as ${res.label} (${capitalizeWord(res.variant)})`, `Failed to join as ${info.nodeDisplay}`);
  });

  const resumeStripTitle = d.h("span", "cc-local-join-title", "Resume cluster on this tab");
  const btnResumeCluster = d.btn("btn sm primary cc-resume-cluster-btn", "Resume Cluster", () => {
    setNotice("");
    const st = getState();
    if (!st.activeClusterId) return;
    void act(
      "connect-toggle",
      () => manager.connectCluster(st.activeClusterId, { serveWeb: isWebRole(st.activeCluster?.role) }),
      null,
      "Failed to resume cluster"
    );
  });
  const localResumeStrip = d.h(
    "div",
    "cc-local-resume-strip hidden",
    d.h("div", "cc-local-join-copy", resumeStripTitle, d.h("span", "cc-note", "No other tab is currently running this cluster. Resume as your primary node.")),
    d.h("div", "cc-inline-actions cc-local-join-actions", btnResumeCluster)
  );

  const localJoinStrip = d.h(
    "div",
    "cc-local-join-strip hidden",
    d.h("div", "cc-local-join-copy", localJoinTitle, d.h("span", "cc-note", "Connect this tab with full cluster control using your unlocked browser vault.")),
    d.h("div", "cc-inline-actions cc-local-join-actions", localJoinSeg.el, btnJoinNode2)
  );

  const topJoinContainer = d.h("div", "cc-top-join-wrap", localResumeStrip, localJoinStrip);

  // Add Node / SAS Approval / Offline CSR Controls
  const addNodeControls = createAddNodeControls({
    doc, manager, getState, getDbInfo, inFlightActions,
    runExclusive, setNotice, requestRender, topStripEl: topJoinContainer,
  });

  // TAB 1: NODES PANE
  const shareMetaBadge = d.h("span", "cc-mono-pill", "");
  const shareUrlInput = d.readonlyUrlInput("Persistent Cluster Share URL");
  const linkShareOpen = d.h("a", "btn p2p-open-link", { text: "Open", target: "_blank", rel: "noopener noreferrer" });
  const shareQrBox = d.h("div", "p2p-qr-box cc-qr-box");
  const shareQrWrap = d.h("div", "cc-qr-drawer hidden", shareQrBox);
  const shareHonestNote = d.h("p", "cc-note", "Permanent URL derived from your cluster key. Save your key in the Keys tab to keep it after reloading.");

  const shareSection = d.panel("Share Link", {
    right: shareMetaBadge,
    children: [
      d.h(
        "div",
        "p2p-url-row cc-url-row",
        shareUrlInput,
        d.copyBtn("btn primary", "Copy", () => shareUrlInput.value, { fallbackInput: shareUrlInput, copiedLabel: "Copied" }),
        linkShareOpen,
        d.btn("btn", "QR", () => { showShareQr = !showShareQr; renderShareQr(getState()); })
      ),
      shareQrWrap,
      shareHonestNote,
    ],
  });

  const nodesCountPill = d.h("span", "cc-mono-pill", "0 online");
  const nodesFallbackText = d.h("span", "cc-fallback-text", "");
  const btnNodesSwitchFallback = d.btn("btn sm primary cc-fallback-switch-btn", "Switch live traffic to Blue", () => {
    const slot = btnNodesSwitchFallback.dataset.targetSlot === "green" ? "green" : "blue";
    void act("router-bg", async () => { await manager.setBlueGreen(slot); onSelectRouterTab?.("blue-green"); },
      `Switched live traffic to ${capitalizeWord(slot)}`, "Failed to update live traffic slot");
  });
  const nodesFallbackBanner = d.h("div", "cc-fallback-banner hidden", nodesFallbackText, btnNodesSwitchFallback);
  const nodesListEl = d.h("div", "cc-nodes-list");
  const pgCohostNote = d.h("p", "cc-note cc-pg-cohost-note hidden", `PostgreSQL ${DEFAULT_PG_MAJOR} is shared from this tab. Add a Database node anytime to separate Web and DB, then stage it in the Env panel.`);
  const nodesSection = d.panel("Nodes", { right: nodesCountPill, children: [nodesFallbackBanner, nodesListEl, pgCohostNote] });

  const nodesTabPane = d.h(
    "div", "cc-tab-pane hidden",
    addNodeControls.approvalSection, shareSection, nodesSection, addNodeControls.addNodeSection
  );

  function renderShareQr(state) {
    const url = state.activeCluster?.shareUrl || "";
    const visible = Boolean(showShareQr && url);
    show(shareQrWrap, visible);
    if (visible && lastRenderedShareUrl !== url) {
      renderQrInto(doc, shareQrBox, url, 168, "Persistent cluster share QR code");
      lastRenderedShareUrl = url;
    }
  }

  function renderDbHint({ state, liveDb, hasCluster, isController, activeTab, showEmpty }) {
    const liveMesh = state.mesh || null;
    const pgMajor = resolveDisplayPgMajor(
      liveDb?.pgMajor ?? liveMesh?.pg?.localPgMajor ?? liveMesh?.pg?.remote?.pgMajor ?? state?.dbHa?.pgMajor,
      DEFAULT_PG_MAJOR
    );
    const usingRemotePg = Boolean(liveDb?.remoteClusterPg || (liveMesh?.pg?.remote && liveMesh.pg.remote.active !== false));
    const hasPgProvider = Boolean(liveMesh?.pg?.providing || liveMesh?.pg?.providers?.length > 0);
    const isSqliteLocal = Boolean(liveDb && liveDb.engine !== "postgres" && !usingRemotePg);
    const showMemberHint = Boolean(hasCluster && !isController && activeTab === "nodes" && isSqliteLocal && !hasPgProvider);
    const showCtrlHint = Boolean(
      isSqliteLocal && liveDb.canUsePostgres && typeof onSwitchToPostgres === "function" &&
      (showEmpty || (hasCluster && isController && activeTab === "nodes"))
    );
    show(dbHintBar, showMemberHint || showCtrlHint);
    if (showMemberHint) {
      dbHintText.textContent = `Cluster is using SQLite. Switch to PostgreSQL ${pgMajor} on a tab with the cluster key to upgrade all nodes.`;
      show(btnSwitchPg, false);
    } else if (showCtrlHint) {
      dbHintText.textContent = `Using local SQLite (demo tasks sync via primary). Switch to PostgreSQL ${pgMajor} for full multi-node database sharing.`;
      show(btnSwitchPg, true);
      btnSwitchPg.disabled = Boolean(liveDb.busy);
      btnSwitchPg.textContent = liveDb.busy ? "Switching..." : `Switch to PG ${pgMajor}`;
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
    const hasDedicatedDb = displayNodes.some((n) => !n.offlineLocal && n.role === "db") || providersList.some((p) => p?.role === "db");
    const hostPgMajor = resolveDisplayPgMajor(mesh?.pg?.localPgMajor ?? state?.dbHa?.pgMajor, DEFAULT_PG_MAJOR);
    pgCohostNote.textContent = `PostgreSQL ${hostPgMajor} is shared from this tab. Add a Database node anytime to separate Web and DB, then stage it in the Env panel.`;
    show(pgCohostNote, Boolean(active.isController && mesh?.pg?.providing && !hasDedicatedDb));

    const badgesFor = (node) => resolveNodeBadges({
      node, active, mesh, dbHa: state.dbHa, slotEnvConfig, providersList,
      routingPolicy: state.routingPolicy, appliedEnvEpoch: state.appliedEnvEpoch,
    });
    const tagCodeState = state.tagCodeState || {};
    const tagReleaseStatus = state.tagReleaseStatus || {};
    const displayWebNodes = displayNodes.filter((n) => n?.nodeId && isWebRole(n.role));
    const selfNode = displayWebNodes.find((n) => n.nodeId === active.nodeId) || null;
    const selfTrafficSt = selfNode ? getNodeTrafficStatus(selfNode, state.routingPolicy, displayWebNodes) : null;
    const localSlot = selfNode
      ? getEffectiveNodeVariant(selfNode, state.routingPolicy)
      : active.variant === "green" || active.variant === "canary" ? active.variant : "blue";

    const showFallback = Boolean(active.isController && state.connectionState === "connected" && selfTrafficSt?.isFallback);
    show(nodesFallbackBanner, showFallback);
    if (showFallback) {
      const cfgSlot = pol.activeVariant === "green" ? "Green" : "Blue";
      const canSwitchBg = localSlot === "blue" || localSlot === "green";
      nodesFallbackText.textContent = pol.mode === "blue-green"
        ? `Active ${cfgSlot} pool has no online nodes. This tab (${capitalizeWord(localSlot)}) is serving fallback traffic.`
        : `Configured traffic target has no online nodes. This tab (${capitalizeWord(localSlot)}) is serving fallback traffic.`;
      show(btnNodesSwitchFallback, canSwitchBg);
      if (canSwitchBg) {
        btnNodesSwitchFallback.dataset.targetSlot = localSlot;
        btnNodesSwitchFallback.textContent = `Switch live traffic to ${capitalizeWord(localSlot)}`;
        btnNodesSwitchFallback.disabled = inFlightActions.has("router-bg");
      } else {
        delete btnNodesSwitchFallback.dataset.targetSlot;
        btnNodesSwitchFallback.disabled = true;
      }
    }

    const fp = JSON.stringify({
      selfId: active.nodeId, isCtrl: active.isController, conn: state.connectionState, draining: state.draining,
      activeVar: pol.activeVariant || "blue", mode: pol.mode || "blue-green", weights: pol.weights || null,
      pinnedNodeId: pol.pinnedNodeId || "", meshBeamReady: Boolean(mesh?.beamReady), meshErlNode: mesh?.erlNode || "",
      meshPgProviding: Boolean(mesh?.pg?.providing), meshPgMajor: mesh?.pg?.localPgMajor || 0,
      meshPgRemote: Boolean(mesh?.pg?.remote && mesh.pg.remote.active !== false), meshPgRemoteMajor: mesh?.pg?.remote?.pgMajor || 0,
      dbHaPgMajor: state.dbHa?.pgMajor || 0,
      slotEnvEpoch: slotEnvConfig?.epoch || 0,
      tagCodeState: stableTagCodeStateForFp(tagCodeState),
      tagReleaseStatus: stableTagReleaseStatusForFp(tagReleaseStatus),
      nodes: displayNodes.map((n) => {
        const b = badgesFor(n);
        const effSlot = getEffectiveNodeVariant(n, state.routingPolicy);
        const mp = mesh?.peers?.[n.nodeId];
        return [
          n.nodeId, n.label, n.role, effSlot, n.viewerCount || 0, n.expiresAt || n.certExpiresAt || 0,
          Boolean(n.draining), Boolean(n.offlineLocal), n.serveWeb !== false, mp?.pqcState || "",
          Boolean(mp?.beamLinked), b.isPgHost, b.isPgRemote, b.isNodeStale, b.hostDbName, b.remoteDbName,
          b.hostPgMajor || 0, b.remotePgMajor || 0,
          inFlightActions.has(`revoke:${n.nodeId}`), inFlightActions.has(`code-sync-retry:${effSlot}`),
        ];
      }),
    });
    if (fp === lastNodesListFp) {
      for (const item of activeNodeSyncPills) {
        const rel = tagReleaseStatus[item.slot];
        if (!rel) continue;
        const nextLabel = rel.label || rel.status || "";
        if (item.el.textContent !== nextLabel) item.el.textContent = nextLabel;
        const nextTip = formatCodeSyncTooltip(tagCodeState[item.slot], rel);
        if (item.el.title !== nextTip) item.el.title = nextTip;
      }
      return;
    }
    lastNodesListFp = fp;

    activeNodeSyncPills.length = 0;
    clearChildren(nodesListEl);
    const showGroups = new Set(displayNodes.map((n) => resolveNodeGroupMeta(n, state.routingPolicy).key)).size > 1;
    let lastGroupKey = "";

    for (const node of displayNodes) {
      if (showGroups) {
        const gMeta = resolveNodeGroupMeta(node, state.routingPolicy);
        if (gMeta.key !== lastGroupKey) {
          lastGroupKey = gMeta.key;
          nodesListEl.appendChild(d.h("div", `cc-node-group-head is-${gMeta.tone}`, gMeta.title));
        }
      }
      const role = node.role || "web";
      const effectiveSlot = getEffectiveNodeVariant(node, state.routingPolicy);
      nodesListEl.appendChild(createNodeCard({
        doc, node, active, mesh, nodeBadges: badgesFor(node), effectiveSlot,
        trafficSt: isWebRole(role) ? getNodeTrafficStatus(node, state.routingPolicy, displayWebNodes) : null,
        nodeCodeRelStatus: role !== "db" ? tagReleaseStatus[effectiveSlot] || null : null,
        nodeCodeState: role !== "db" ? tagCodeState[effectiveSlot] || null : null,
        inFlightActions, manager, runExclusive, setNotice,
        onSyncPill: (entry) => activeNodeSyncPills.push(entry),
      }));
    }
  }

  function renderActive(state, { isController, isVaultSaved, tainted }) {
    const active = state.activeCluster;
    const hasShareUrl = Boolean(active.shareUrl);
    show(shareSection, hasShareUrl);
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
      lockProbeClusterId = null;
      lockProbeLastMs = 0;
      otherTabHoldingCluster = null;
    }
    const isOffline = (state.connectionState || "offline") !== "connected";
    if (isOffline && isController && !active.isEphemeral && isVaultSaved) {
      probeOtherTabClusterLock(active.clusterId);
    } else {
      lockProbeClusterId = null;
      lockProbeLastMs = 0;
      otherTabHoldingCluster = null;
    }
    const baseCanLocalAction = Boolean(
      isController && !active.isEphemeral && isVaultSaved && isOffline && !tainted
    );
    const canResumeSolo = Boolean(baseCanLocalAction && otherTabHoldingCluster === false);
    const canJoinNode2 = Boolean(
      baseCanLocalAction && otherTabHoldingCluster !== false &&
      typeof manager.joinLocalClusterAsMember === "function"
    );
    show(localResumeStrip, canResumeSolo);
    if (canResumeSolo) {
      resumeStripTitle.textContent = `Resume "${active.name}"`;
      btnResumeCluster.disabled = inFlightActions.has("connect-toggle");
    }
    show(localJoinStrip, canJoinNode2);
    show(topJoinContainer, canResumeSolo || canJoinNode2);
    if (canJoinNode2) {
      const info = resolveLocalJoinInfo(state);
      const busy = inFlightActions.has("join-node-2");
      localJoinTitle.textContent = `Join "${active.name}" as ${info.nodeDisplay}`;
      btnJoinNode2.textContent = `Join as ${info.nodeDisplay}`;
      btnLocalPoolActive.textContent = `${capitalizeWord(info.activeSlot)} (Live)`;
      btnLocalPoolStandby.textContent = `${capitalizeWord(info.standbySlot)} (Standby)`;
      btnLocalPoolActive.dataset.slot = info.activeSlot;
      btnLocalPoolStandby.dataset.slot = info.standbySlot;
      localJoinSeg.setActive(info.selectedIntent);
      btnLocalPoolActive.disabled = busy;
      btnLocalPoolStandby.disabled = busy;
      btnJoinNode2.disabled = busy;
    }

    addNodeControls.renderAddNode(state, { isController });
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
    destroy() { activeNodeSyncPills.length = 0; addNodeControls.destroy(); },
  };
}
