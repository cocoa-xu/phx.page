// ============================================================================
// Browser-Tab MCP Host Controller and Unified Cluster-Console-Style Modal UI
// ============================================================================
// Lazy-loaded only when the user opens the MCP modal. Reuses the exact
// Cluster Console .cc-panel / .cc-mode-seg / .cc-node-card design system.
// Enforces ev.isTrusted on every approval, scope upgrade, and override click.

import { clearChildren, copyText } from "../cluster/ui_helpers.js";
import { createDom, show, renderQrInto } from "../cluster/console_onboarding.js";
import { createMcpToolExecutor } from "./mcp_tools.js";
import { createMcpDispatcher } from "./mcp_dispatcher.js";
import { createMcpRelayClient } from "./mcp_relay_client.js";
import { createAgentPresenceBus } from "./mcp_presence.js";
import {
  MCP_TTL_OPTIONS as TTL_OPTIONS,
  buildMcpConnectSnippet as buildSnippet,
  createAgentPresenceViewBridge,
  createClusterPresenceBroadcaster,
  createMcpTopbarIndicator,
  formatMcpClock as formatClock,
} from "./mcp_presence_ui.js";
import { createMcpScopeSection, createSwitchControl } from "./mcp_scope_cards.js";
import { createMcpHistoryPanel } from "./mcp_history_panel.js";

export function createBrowserMcpHost({
  ctx,
  modalEl,
  rootEl,
  topbarBtnEl = null,
  topbarDotEl = null,
  onClose = null,
}) {
  const doc = ctx.doc || document;
  const d = createDom(doc);
  const relayOrigin = ctx.stores?.runtimeEnv?.MCP_RELAY_URL || "";

  let selectedTtlKey = "1h", selectedSnippetKind = "claude", revealToken = false, shareReadingWithCluster = false;
  let noticeText = "", noticeIsErr = false, browserOnlyInvite = null;
  let lastRenderedInviteUrl = "", lastNotifiedApprovalId = "", prevRelayState = "stopped";
  let lastEventLoopLagMs = 0, lagTimer = null, armTickTimer = null, apprTickTimer = null;

  function startLagSampler() {
    if (lagTimer) return;
    let last = performance.now();
    lagTimer = setInterval(() => {
      const nowMs = performance.now();
      lastEventLoopLagMs = Math.max(0, nowMs - last - 500);
      last = nowMs;
    }, 500);
    lagTimer.unref?.();
  }

  function stopLagSampler() {
    if (lagTimer) { clearInterval(lagTimer); lagTimer = null; }
    lastEventLoopLagMs = 0;
  }

  function setNotice(msg, isErr = false) {
    noticeText = msg || "";
    noticeIsErr = Boolean(isErr);
    render();
  }

  function getTrustState() {
    const t = ctx.stores?.trustStore?.getState?.() || {};
    return {
      isSandboxOrigin: Boolean(ctx.stores?.runtimeEnv?.IS_DEDICATED_SANDBOX_ORIGIN),
      isSessionTainted: Boolean(t.sessionTaintedByUntrustedImport || t.sandboxStorageLocked || t.apiKeysLockedByUntrusted),
    };
  }

  function getClusterSnapshot() {
    const st = ctx.state.clusterManagerInstance?.getState?.(), ha = st?.dbHa || {};
    const dbSnap = ctx.stores?.dbStore?.getSnapshot?.() || {};
    return {
      clusterId: st?.activeCluster?.clusterId || "", policyEpoch: Number(st?.routingPolicy?.payload?.policyEpoch || 0),
      dbEpoch: Number(ha.dbEpoch || 0), charterEpoch: Number(ha.charterEpoch || 0),
      dbMode: String(ha.mode || "local_primary"), dbEngine: String(dbSnap.activeDbEngine || ha.engine || "sqlite"),
      dbName: String(ha.dbName || ""), primaryNodeId: String(ha.primaryNodeId || ""), bootGen: Number(ctx.state.bootGen || 0),
    };
  }

  let dispatcher = null;
  let relay = null;
  const presenceBus = createAgentPresenceBus();
  const presenceView = createAgentPresenceViewBridge({ ctx, bus: presenceBus });
  const topbarIndicator = createMcpTopbarIndicator({
    doc, btnEl: topbarBtnEl, dotEl: topbarDotEl,
    isModalOpen: () => Boolean(modalEl && !modalEl.classList.contains("hidden")),
  });
  const clusterBroadcaster = createClusterPresenceBroadcaster({
    ctx, presenceBus, getIncludeReading: () => shareReadingWithCluster,
  });
  const broadcastLocalAgentPresenceToCluster = () => clusterBroadcaster.schedule();
  const flushClusterPresenceNow = () => clusterBroadcaster.flushNow();
  const unsubscribePresenceBroadcast = presenceBus.subscribe(() => {
    clusterBroadcaster.schedule();
    if (dispatcher && relay) {
      topbarIndicator.update({ relayState: relay.getState(), dispatcherSnap: dispatcher.getSnapshot(), presenceSnap: presenceBus.getSnapshot() });
    }
  });
  const executor = createMcpToolExecutor({
    ctx,
    getInflightCount: () => dispatcher?.getInflightCount?.() || 0,
    getEventLoopLagMs: () => lastEventLoopLagMs,
    onShowInviteInBrowser: (inv) => { browserOnlyInvite = inv || null; render(); },
    onHistoryChange: () => { if (historyPanel) render(); },
  });

  dispatcher = createMcpDispatcher({
    executor,
    presence: presenceBus,
    getTrustState,
    getClusterSnapshot,
    onStateChange: () => {
      syncArmTimer();
      const curAppr = dispatcher.getSnapshot().currentApproval;
      if (curAppr && curAppr.id !== lastNotifiedApprovalId) {
        lastNotifiedApprovalId = curAppr.id;
        modalEl.classList.remove("hidden");
        ctx.stores?.modalManager?.noteOpened?.("mcp");
      } else if (!curAppr) lastNotifiedApprovalId = "";
      render();
    },
  });

  let wasRelayActive = false;
  relay = createMcpRelayClient({
    relayOrigin,
    dispatcher,
    win: ctx.win || (typeof window !== "undefined" ? window : null),
    onStateChange: (rs) => {
      if (rs.active) startLagSampler();
      else {
        stopLagSampler();
        browserOnlyInvite = null;
        revealToken = false;
        if (wasRelayActive) {
          shareReadingWithCluster = false;
          presenceBus.clearAll();
          executor.clearChangesetHistory?.();
          Promise.resolve(executor.disposeAllCdpSessions?.()).catch(() => {});
          const snap = dispatcher.getSnapshot();
          if (snap.requestedScopes.readUnsavedBuffers) {
            dispatcher.setPolicy({ scopes: { ...snap.requestedScopes, readUnsavedBuffers: false } });
          }
        }
      }
      wasRelayActive = Boolean(rs.active);
      if (rs.state === "active" && prevRelayState !== "active") { noticeText = "MCP session active"; noticeIsErr = false; }
      prevRelayState = rs.state;
      render();
    },
    onAuthWarning: (fails) => {
      setNotice(`Blocked ${fails} invalid Bearer token attempt(s) on this MCP session`, true);
    },
  });

  // Subscribe live to all 3 trustStore flags independently so any false->true taint immediately downgrades MCP
  function readTaintFlags(st) {
    return {
      tainted: Boolean(st?.sessionTaintedByUntrustedImport),
      storage: Boolean(st?.sandboxStorageLocked),
      keys: Boolean(st?.apiKeysLockedByUntrusted),
    };
  }
  let prevFlags = readTaintFlags(ctx.stores?.trustStore?.getState?.());
  const unsubscribeTrust = ctx.stores?.trustStore?.subscribe?.((st) => {
    const next = readTaintFlags(st);
    const newlyTainted =
      (next.tainted && !prevFlags.tainted) ||
      (next.storage && !prevFlags.storage) ||
      (next.keys && !prevFlags.keys);
    prevFlags = next;
    if (newlyTainted) {
      shareReadingWithCluster = false;
      flushClusterPresenceNow();
      dispatcher.handleTrustChanged();
      relay.notifyPolicyUpdate();
      setNotice("External code imported. MCP automatically downgraded to Inspect (read-only).", true);
    }
  });

  function syncArmTimer() {
    if (armTickTimer) { clearTimeout(armTickTimer); armTickTimer = null; }
    const appr = dispatcher.getSnapshot().currentApproval;
    if (!appr) {
      if (apprTickTimer) { clearInterval(apprTickTimer); apprTickTimer = null; }
      return;
    }
    const wait = appr.armedAt - Date.now();
    if (wait > 0) {
      armTickTimer = setTimeout(() => { armTickTimer = null; render(); }, wait + 20);
      armTickTimer.unref?.();
    }
    if (!apprTickTimer) {
      apprTickTimer = setInterval(() => render(), 1000);
      apprTickTimer.unref?.();
    }
  }

  async function enforceDevIsolation() {
    if (ctx.state.activeMount || ctx.state.activeMountInfo) {
      await ctx.actions.unmountLocalFolder?.({ refreshTree: true, throwOnError: true });
    }
    ctx.actions.detachLlmProxy?.();
  }

  function requireTrustedClick(ev) {
    if (!ev || ev.isTrusted !== true) {
      setNotice("Blocked non-user synthetic click on MCP security control", true);
      return false;
    }
    return true;
  }

  // ---- Modal Header (matches Cluster Console cc-header-bar + p2p-status-badge chrome) ----
  const statusDot = d.h("span", "p2p-status-dot", { attrs: { "aria-hidden": "true" } });
  const statusText = d.h("span", "", "Off");
  const statusPill = d.h("span", "p2p-status-badge state-off", statusDot, statusText);
  const btnRevokeTop = d.btn("btn sm ai-delete-btn hidden", "Revoke & Disconnect", (ev) => {
    if (!requireTrustedClick(ev)) return;
    relay.revoke();
    setNotice("MCP session revoked and disconnected");
  });
  const btnClose = d.btn("icon-btn sm ai-modal-close cc-close-btn", "×", () => onClose?.(), {
    title: "Close (Esc)",
    attrs: { "aria-label": "Close MCP modal" },
  });
  const relayHostLabel = (() => {
    try { return relayOrigin ? new URL(relayOrigin).hostname : "MCP"; } catch { return "MCP"; }
  })();
  const headerEl = d.h(
    "div", "cc-header-bar",
    d.h(
      "div", "cc-header-left",
      d.h("span", "cc-header-title", { id: "mcp-host-title", text: "Browser-Tab MCP" }),
      d.h("span", "cc-mono-pill", relayHostLabel)
    ),
    d.h("div", "cc-header-right", statusPill, btnRevokeTop, btnClose)
  );

  const noticeEl = d.h("div", "cc-notice hidden", { attrs: { role: "status" } });

  // ---- Pending Ops Approval Banner (FIFO, immutable snapshot, isTrusted click) ----
  const apprTitle = d.h("div", "cc-approval-title", "");
  const apprMeta = d.h("p", "cc-note", "");
  const btnApprApprove = d.btn("btn primary sm", "Approve", (ev) => {
    if (!requireTrustedClick(ev)) return;
    const cur = dispatcher.getSnapshot().currentApproval;
    if (cur) dispatcher.resolveApproval(cur.id, true);
  });
  const btnApprDeny = d.btn("btn sm ai-delete-btn", "Deny", (ev) => {
    if (!requireTrustedClick(ev)) return;
    const cur = dispatcher.getSnapshot().currentApproval;
    if (cur) dispatcher.resolveApproval(cur.id, false);
  });
  const apprCard = d.h(
    "div", "cc-approval-card hidden",
    d.h(
      "div", "cc-approval-top",
      d.h("div", "cc-approval-title-group", d.h("span", "cc-approval-badge", "MCP Ops Confirmation"), apprTitle, apprMeta)
    ),
    d.h("div", "cc-inline-actions", btnApprApprove, btnApprDeny)
  );

  // ---- Sandbox / Tainted Degrade Banner with Explicit User Override ----
  const trustTitle = d.h("strong", "mcp-trust-title", "");
  const trustDetail = d.h("p", "cc-note", "");
  const swOverrideDev = createSwitchControl(d, {
    scopeKey: "override_dev",
    mini: true,
    ariaLabel: "Unlock Dev for this MCP session",
    onChange: (ev) => {
      if (!requireTrustedClick(ev)) { swOverrideDev.input.checked = !swOverrideDev.input.checked; return; }
      const snap = dispatcher.getSnapshot();
      dispatcher.setPolicy({ nextOverrides: { ...snap.overrides, overrideDev: swOverrideDev.input.checked } });
      relay.notifyPolicyUpdate();
    },
  });
  const lblOverrideDev = d.h(
    "label",
    "mcp-trust-override-row",
    d.h("span", "mcp-trust-override-copy", "Unlock Dev (code & VM execution) for this session"),
    swOverrideDev.track
  );

  const swOverrideOps = createSwitchControl(d, {
    scopeKey: "override_ops",
    mini: true,
    ariaLabel: "Unlock Cluster and DB Ops for this MCP session",
    onChange: (ev) => {
      if (!requireTrustedClick(ev)) { swOverrideOps.input.checked = !swOverrideOps.input.checked; return; }
      const snap = dispatcher.getSnapshot();
      dispatcher.setPolicy({ nextOverrides: { ...snap.overrides, overrideOps: swOverrideOps.input.checked } });
      relay.notifyPolicyUpdate();
    },
  });
  const lblOverrideOps = d.h(
    "label",
    "mcp-trust-override-row hidden",
    d.h("span", "mcp-trust-override-copy", "Unlock Cluster & DB Ops (still requires confirmation)"),
    swOverrideOps.track
  );

  const trustBanner = d.h("div", "cc-taint-note mcp-trust-banner hidden", trustTitle, trustDetail, lblOverrideDev, lblOverrideOps);

  // ---- Panel 1: Access Scopes & Session Controls ----
  const scopeSection = createMcpScopeSection({
    doc,
    d,
    ttlOptions: TTL_OPTIONS,
    trustBanner,
    onReadUnsavedChange: (ev) => {
      const el = scopeSection.inputs.readUnsaved;
      if (!requireTrustedClick(ev)) { el.checked = !el.checked; return; }
      const snap = dispatcher.getSnapshot();
      dispatcher.setPolicy({ scopes: { ...snap.requestedScopes, readUnsavedBuffers: el.checked } });
    },
    onDevChange: async (ev) => {
      const el = scopeSection.inputs.dev;
      if (!requireTrustedClick(ev)) { el.checked = !el.checked; return; }
      const wantDev = el.checked;
      if (wantDev) {
        try {
          await enforceDevIsolation();
        } catch (err) {
          el.checked = false;
          setNotice(err?.message || "Could not unmount /mnt/local before enabling Dev scope", true);
          return;
        }
      }
      const snap = dispatcher.getSnapshot();
      dispatcher.setPolicy({ scopes: { ...snap.requestedScopes, dev: wantDev } });
      relay.notifyPolicyUpdate();
    },
    onOpsChange: (ev) => {
      const el = scopeSection.inputs.ops;
      if (!requireTrustedClick(ev)) { el.checked = !el.checked; return; }
      const snap = dispatcher.getSnapshot();
      dispatcher.setPolicy({ scopes: { ...snap.requestedScopes, ops: el.checked } });
      relay.notifyPolicyUpdate();
    },
    onOpsConfirmChange: (ev) => {
      const el = scopeSection.inputs.opsConfirm;
      if (!requireTrustedClick(ev)) { el.checked = !el.checked; return; }
      dispatcher.setPolicy({ nextRequireOpsConfirm: el.checked });
    },
    onShareReadingChange: (ev) => {
      const el = scopeSection.inputs.shareReading;
      if (!requireTrustedClick(ev)) { el.checked = !el.checked; return; }
      shareReadingWithCluster = el.checked;
      broadcastLocalAgentPresenceToCluster();
      render();
    },
    onSelectTtl: (key, ev) => {
      if (!requireTrustedClick(ev)) return;
      selectedTtlKey = key;
      render();
    },
    onStartSession: async (ev) => {
      if (!requireTrustedClick(ev)) return;
      revealToken = false;
      if (dispatcher.getSnapshot().effectiveScopes.dev) {
        try {
          await enforceDevIsolation();
        } catch (err) {
          setNotice(err?.message || "Could not unmount /mnt/local before starting Dev session", true);
          return;
        }
      }
      const ttlObj = TTL_OPTIONS.find((o) => o.key === selectedTtlKey) || TTL_OPTIONS[1];
      setNotice("Connecting to MCP relay...");
      void relay.start({ ttlMs: ttlObj.ms }).catch(
        (err) => setNotice(err?.message || "Failed to start MCP session", true)
      );
    },
  });
  const scopePanel = scopeSection.panel;

  // ---- Panel 2: Connect Local Agent (visible when active) ----
  const snippetSeg = d.segGroup("mp-seg mcp-client-seg", {
    ariaLabel: "MCP client config format",
    items: [
      { key: "claude", label: "Claude Code", onClick: () => { selectedSnippetKind = "claude"; render(); } },
      { key: "json", label: "Cursor JSON", onClick: () => { selectedSnippetKind = "json"; render(); } },
      { key: "codex", label: "Codex TOML", onClick: () => { selectedSnippetKind = "codex"; render(); } },
      { key: "raw", label: "Raw HTTP", onClick: () => { selectedSnippetKind = "raw"; render(); } },
    ],
  });
  const snippetPre = d.h("pre", "mcp-snippet-pre", "");
  const btnCopySnippet = d.btn("btn primary sm", "Copy Command", async (ev) => {
    if (!requireTrustedClick(ev)) return;
    const rs = relay.getState();
    if (!rs.ready) return;
    const text = buildSnippet(selectedSnippetKind, rs.endpointUrl, rs.bearerToken);
    if (text && (await copyText(text))) {
      btnCopySnippet.textContent = "Copied";
      setTimeout(() => { btnCopySnippet.textContent = "Copy Command"; }, 1800);
    }
  });
  const btnCopyToken = d.btn("btn sm", "Copy Bearer Token", async (ev) => {
    if (!requireTrustedClick(ev)) return;
    const rs = relay.getState();
    if (!rs.ready || !rs.bearerToken) return;
    if (await copyText(rs.bearerToken)) {
      btnCopyToken.textContent = "Copied";
      setTimeout(() => { btnCopyToken.textContent = "Copy Bearer Token"; }, 1800);
    }
  });
  const btnToggleReveal = d.btn("btn sm", "Show Token", (ev) => {
    if (!requireTrustedClick(ev) || !relay.getState().ready) return;
    revealToken = !revealToken;
    render();
  });
  const expiryPill = d.h("span", "cc-mono-pill", "");

  const connectPanel = d.panel("Connect Local Agent", {
    cls: "cc-panel hidden",
    right: expiryPill,
    children: [
      snippetSeg.el,
      snippetPre,
      d.h("div", "cc-inline-actions", btnCopySnippet, btnCopyToken, btnToggleReveal),
      d.h("p", "cc-note", "Session hashes live in Cloudflare memory until expiry or revoke. Tool payloads relay over TLS and are never stored."),
    ],
  });

  // ---- Browser-Only Node Invite Box (shown if MCP called cluster_create_node_invite) ----
  const inviteUrlInput = d.readonlyUrlInput("Browser-only node invite URL");
  const inviteQrBox = d.h("div", "cc-qr-box");
  const btnDismissInvite = d.btn("btn sm", "Dismiss", (ev) => {
    if (!requireTrustedClick(ev)) return;
    browserOnlyInvite = null;
    render();
  });
  const btnCopyInvite = d.btn("btn sm primary", "Copy Invite", async (ev) => {
    if (!requireTrustedClick(ev)) return;
    const url = browserOnlyInvite?.joinUrl || "";
    if (!url) return;
    if (await copyText(url)) {
      btnCopyInvite.textContent = "Copied";
      setTimeout(() => { btnCopyInvite.textContent = "Copy Invite"; }, 1800);
    }
  });
  const invitePanel = d.panel("Node Invite (Browser Tab Only)", {
    cls: "cc-panel hidden",
    right: d.h("span", "cc-mono-pill", "SAS approval required"),
    children: [
      d.h("p", "cc-note", "Created via MCP. The invite secret stays strictly inside this browser tab and was not returned over MCP."),
      d.h("div", "cc-form-row", inviteUrlInput, btnCopyInvite, btnDismissInvite),
      d.h("div", "cc-qr-drawer", inviteQrBox),
    ],
  });

  // ---- Panel 3: Bounded Recent Agent Changes & 1-Click Undo ----
  let historyPanel = null;
  historyPanel = createMcpHistoryPanel({
    d, formatClock, requireTrustedClick,
    onUndo: async (csId) => {
      const res = await executor.undoChangeset(csId);
      setNotice(
        res?.ok ? `Undid ${csId} (${(res.restoredFiles || []).join(", ")})` : (res?.error || `Undo failed for ${csId}`),
        !res?.ok
      );
    },
    onClear: () => { executor.clearChangesetHistory(); setNotice("Cleared undo snapshots from memory"); },
  });

  // ---- Panel 4: Live Audit Log ----
  const auditCountPill = d.h("span", "cc-mono-pill", "0 calls");
  const auditList = d.h("div", "mcp-audit-list");
  const auditPanel = d.panel("Live Activity Log", {
    right: auditCountPill,
    children: [auditList],
  });

  const bodyEl = d.h("div", "cc-body", noticeEl, apprCard, scopePanel, connectPanel, invitePanel, historyPanel.el, auditPanel);
  clearChildren(rootEl);
  rootEl.appendChild(headerEl);
  rootEl.appendChild(bodyEl);

  function render() {
    const rs = relay.getState();
    const ds = dispatcher.getSnapshot();
    const posture = ds.posture;

    // Header & topbar indicator
    const statusLabel = {
      stopped: "Off",
      connecting: "Connecting...",
      active: "Active",
      reconnecting: "Reconnecting...",
      error: "Error",
    }[rs.state] || "Off";
    statusText.textContent = ds.pendingApprovalCount > 0 ? `Approval (${ds.pendingApprovalCount})` : statusLabel;
    statusPill.className = `p2p-status-badge ${
      ds.pendingApprovalCount > 0 || rs.state === "connecting" || rs.state === "reconnecting"
        ? "state-wait"
        : rs.state === "active"
          ? "state-live"
          : rs.state === "error"
            ? "state-err"
            : "state-off"
    }`;
    show(btnRevokeTop, rs.active);
    topbarIndicator.update({
      relayState: rs,
      dispatcherSnap: ds,
      presenceSnap: presenceBus.getSnapshot(),
    });

    // Notice banner
    const activeNotice = rs.lastError || noticeText;
    noticeEl.textContent = activeNotice;
    noticeEl.className = `cc-notice ${rs.lastError || noticeIsErr ? "is-error" : "is-ok"}${activeNotice ? "" : " hidden"}`;

    // Pending Ops Approval
    const curAppr = ds.currentApproval;
    show(apprCard, Boolean(curAppr));
    if (curAppr) {
      const remSec = Math.max(0, Math.ceil((curAppr.expiresAt - Date.now()) / 1000));
      apprTitle.textContent = `Allow ${curAppr.toolName}?`;
      apprMeta.textContent = [curAppr.summary, curAppr.clusterId ? `cluster ${curAppr.clusterId}` : "", `${remSec}s left`].filter(Boolean).join(" | ");
      const armed = Date.now() >= curAppr.armedAt;
      btnApprApprove.disabled = !armed;
      btnApprApprove.textContent = armed ? "Approve" : "Wait...";
    }

    // Sandbox / Tainted posture banner
    show(trustBanner, posture.restricted);
    if (posture.restricted) {
      trustTitle.textContent = posture.title;
      trustDetail.textContent = posture.detail;
      swOverrideDev.input.checked = ds.overrides.overrideDev;
      show(lblOverrideDev, posture.allowDevOverride);
      swOverrideOps.input.checked = ds.overrides.overrideOps;
      show(lblOverrideOps, posture.allowOpsOverride);
    }

    // Scope cards, toggles, and session footer
    scopeSection.update({
      posture,
      effectiveScopes: ds.effectiveScopes,
      requireOpsConfirm: ds.requireOpsConfirm,
      shareReading: shareReadingWithCluster,
      selectedTtlKey,
      relayState: rs,
      relayOrigin,
    });

    // Connect panel appears ONLY after DO confirms host_registered (prevents early 404 init race)
    show(connectPanel, Boolean(rs.registered));
    if (rs.registered) {
      snippetSeg.setActive(selectedSnippetKind);
      const maskedToken = rs.bearerToken ? `phx_mcp_${rs.sessionId}.************` : "";
      snippetPre.textContent = buildSnippet(selectedSnippetKind, rs.endpointUrl, revealToken && rs.ready ? rs.bearerToken : maskedToken);
      btnToggleReveal.textContent = revealToken ? "Hide Token" : "Show Token";
      btnCopySnippet.disabled = !rs.ready;
      btnCopyToken.disabled = !rs.ready;
      btnToggleReveal.disabled = !rs.ready;
      expiryPill.textContent = rs.state === "reconnecting"
        ? "Reconnecting..."
        : rs.expiresAt
          ? `Expires ${formatClock(rs.expiresAt)}`
          : "Until tab closes";
    }

    // Clear stale browser-only invite and scrub DOM secrets whenever hidden
    if (browserOnlyInvite) {
      const mgrSt = ctx.state.clusterManagerInstance?.getState?.();
      const expired = browserOnlyInvite.expiresAt && Date.now() >= browserOnlyInvite.expiresAt;
      if (expired || mgrSt?.connectionState !== "connected") browserOnlyInvite = null;
    }
    const nextInviteUrl = browserOnlyInvite?.joinUrl || "";
    show(invitePanel, Boolean(nextInviteUrl));
    if (nextInviteUrl) {
      if (nextInviteUrl !== lastRenderedInviteUrl) {
        lastRenderedInviteUrl = nextInviteUrl;
        inviteUrlInput.value = nextInviteUrl;
        renderQrInto(doc, inviteQrBox, nextInviteUrl, 136, "Node enrollment QR code");
      }
    } else if (lastRenderedInviteUrl) {
      lastRenderedInviteUrl = "";
      inviteUrlInput.value = "";
      clearChildren(inviteQrBox);
    }

    // Bounded agent changeset history
    historyPanel.update(executor.getChangesetHistory());

    // Audit log
    auditCountPill.textContent = `${ds.auditLog.length} ${ds.auditLog.length === 1 ? "call" : "calls"}`;
    clearChildren(auditList);
    if (ds.auditLog.length === 0) {
      auditList.appendChild(d.h("p", "cc-note", "No MCP tool calls yet."));
    } else {
      for (const item of ds.auditLog.slice(0, 20)) {
        const badgeCls = item.status === "ok" ? "is-live" : (item.status === "denied" || item.status === "downgraded" ? "is-warn" : "is-err");
        auditList.appendChild(
          d.h(
            "div", "mcp-audit-row",
            d.h("span", "cc-mono-pill", formatClock(item.ts)),
            item.agent && d.h("span", "mcp-audit-agent", item.agent),
            d.h("span", "mcp-audit-tool", item.tool),
            item.summary && d.h("span", "mcp-audit-summary", item.summary),
            d.h("span", `cc-db-badge ${badgeCls}`, item.status),
            item.durationMs > 0 && d.h("span", "cc-muted", `${item.durationMs}ms`)
          )
        );
      }
    }
  }

  render();

  return {
    open() {
      topbarIndicator.hide();
      modalEl.classList.remove("hidden");
      render();
    },
    close() {
      revealToken = false;
      modalEl.classList.add("hidden");
    },
    revoke() {
      relay.revoke();
    },
    setAgentAlias: (agentId, alias) => presenceBus.setAgentAlias(agentId, alias),
    syncClusterPresence: () => flushClusterPresenceNow(),
    getState: () => ({ relay: relay.getState(), dispatcher: dispatcher.getSnapshot(), presence: presenceBus.getSnapshot(), follow: presenceView.getFollowState() }),
    destroy() {
      if (armTickTimer) clearTimeout(armTickTimer);
      if (apprTickTimer) clearInterval(apprTickTimer);
      stopLagSampler();
      unsubscribeTrust?.();
      unsubscribePresenceBroadcast?.();
      presenceBus.clearAll();
      clusterBroadcaster.destroy();
      presenceView.destroy();
      topbarIndicator.destroy();
      executor.clearChangesetHistory?.();
      Promise.resolve(executor.disposeAllCdpSessions?.()).catch(() => {});
      relay.destroy();
    },
  };
}
