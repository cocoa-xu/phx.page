// ============================================================================
// Cluster Console Database Tab (Local / Replicated HA / External BYODB)
// ============================================================================
// Renders database mode controls, version-locked PostgreSQL streaming HA
// primary/replica roster, zero-loss Move Primary and Promote controls,
// typed-confirm danger guards, collapsed Advanced settings, and External DB setup.

import { DEFAULT_PG_MAJOR, getCharterPgMajor } from "./core/db_charter.js";
import { clearChildren, makeSelectWidget, resolveDisplayPgMajor } from "./ui_helpers.js";
import { createDom, makeAct, show, createChevronSvg } from "./console_onboarding.js";

const FSM_BADGE_MAP = Object.freeze({
  PRIMARY_ACTIVE: { label: "Primary", cls: "is-live" },
  PRIMARY_BOOTING: { label: "Starting", cls: "is-warn" },
  PRIMARY_FENCED: { label: "Fenced", cls: "is-warn" },
  RECLAIMING: { label: "Reclaiming", cls: "is-warn" },
  SWITCHOVER_STOPPING: { label: "Moving", cls: "is-warn" },
  SWITCHOVER_HANDOFF: { label: "Handoff", cls: "is-warn" },
  PROMOTING_PG: { label: "Promoting", cls: "is-warn" },
  CLAIMING_PRIMARY: { label: "Claiming", cls: "is-warn" },
  REPLICA_STREAMING: { label: "Streaming", cls: "is-blue" },
  REPLICA_SEEDING: { label: "Seeding", cls: "is-warn" },
  REPLICA_REJOINING: { label: "Rejoining", cls: "is-warn" },
  REPLICA_REWINDING: { label: "Rewinding", cls: "is-warn" },
  REPLICA_RETARGETING: { label: "Retargeting", cls: "is-warn" },
  REPLICA_BACKOFF: { label: "Waiting", cls: "is-warn" },
  REPLICA_FAILED: { label: "Sync failed", cls: "is-err" },
  STATELESS_CLIENT: { label: "Stateless", cls: "" },
  EXTERNAL_ACTIVE: { label: "External", cls: "is-live" },
  EXTERNAL_CONNECTING: { label: "Connecting", cls: "is-warn" },
  IDLE: { label: "Connecting", cls: "" },
  ERROR_BACKOFF: { label: "Error", cls: "is-err" },
});

const FORCE_PROMOTE_REQUIRED_CODES = new Set([
  "lineage_behind",
  "lineage_mismatch",
  "not_in_sync_set",
]);

function describeFsmState(code) {
  return FSM_BADGE_MAP[code] || { label: "Standby", cls: "" };
}

function getLeaseRemainingSec(ha) {
  const exp = Number(ha?.lease?.leaseExpiresAt);
  if (!Number.isFinite(exp) || exp <= 0) return 0;
  const serverNow = Date.now() + (Number(ha.serverClockOffsetMs) || 0);
  const remMs = exp - serverNow;
  if (remMs <= 0) return 0;
  return Math.min(60, Math.ceil(remMs / 1000));
}

export function createDatabaseTab({
  doc,
  manager,
  getState,
  getDbInfo = null,
  onSwitchToPostgres = null,
  inFlightActions,
  runExclusive,
  setNotice,
  requestRender,
}) {
  const d = createDom(doc);
  const act = makeAct(runExclusive, setNotice);
  let selectedMode = null; // null (follow live mode) | "local_primary" | "replicated_ha" | "external"
  let selectedEnableEngine = "postgres";
  let showAdvanced = false;
  let forcePromoteOpen = false;
  let disableConfirmOpen = false;
  let lastRenderFp = "";
  let leaseTickTimer = null;

  function syncLeaseTick(active) {
    if (active && !leaseTickTimer) {
      leaseTickTimer = setInterval(() => requestRender(), 1000);
      leaseTickTimer.unref?.();
    } else if (!active && leaseTickTimer) {
      clearInterval(leaseTickTimer);
      leaseTickTimer = null;
    }
  }

  const dbHaApi = () => manager.dbHa || null;
  const resolveLocalPgMajor = (liveDb) =>
    resolveDisplayPgMajor(liveDb?.pgMajor ?? liveDb?.remoteClusterPg?.pgMajor, DEFAULT_PG_MAJOR);
  const resolveHaPgMajor = (ha, liveDb) => {
    const fromCharter = getCharterPgMajor(ha?.charter);
    if (fromCharter) return fromCharter;
    if (ha?.mode === "replicated_ha" && ha?.engine === "postgres") {
      return resolveDisplayPgMajor(ha?.pgMajor, 17);
    }
    return resolveLocalPgMajor(liveDb);
  };

  // 1. Mode Selector Panel (matches Traffic tab's exact cc-panel + cc-mode-seg chrome)
  const modeSeg = d.segGroup("mp-seg cc-mode-seg", {
    ariaLabel: "Database mode",
    items: [
      { key: "local_primary", label: "Local", data: { dbMode: "local_primary" }, onClick: () => { selectedMode = "local_primary"; requestRender(); } },
      { key: "replicated_ha", label: "Replicated HA", data: { dbMode: "replicated_ha" }, onClick: () => { selectedMode = "replicated_ha"; requestRender(); } },
      { key: "external", label: "External DB", data: { dbMode: "external" }, onClick: () => { selectedMode = "external"; requestRender(); } },
    ],
  });
  const modeLiveDots = new Map();
  for (const [k, btn] of modeSeg.buttons.entries()) {
    const dot = d.h("span", "cc-mode-live-dot hidden", { attrs: { "aria-hidden": "true" } });
    btn.appendChild(dot);
    modeLiveDots.set(k, dot);
  }
  const modeActivePill = d.h("span", "cc-mono-pill", "Local");
  const modeHint = d.h("p", "cc-note", "");
  const modeCard = d.panel("Database Mode", {
    right: modeActivePill,
    children: [modeSeg.el, modeHint],
  });

  // 2. Local Primary Panel
  const localEnginePill = d.h("span", "cc-mono-pill", `PostgreSQL ${DEFAULT_PG_MAJOR}`);
  const localDbPill = d.h("span", "cc-mono-pill", "demo_dev");
  const localSummaryText = d.h("p", "cc-note", "");
  const btnLocalSwitchPg = d.btn("btn", `Switch to PostgreSQL ${DEFAULT_PG_MAJOR}`, () => {
    if (typeof onSwitchToPostgres === "function") {
      const liveDb = typeof getDbInfo === "function" ? getDbInfo() : null;
      void onSwitchToPostgres(resolveLocalPgMajor(liveDb));
    }
  });
  const btnQuickEnableHa = d.btn("btn primary", "Set up Replicated HA", () => {
    selectedMode = "replicated_ha";
    requestRender();
  });
  const localPanel = d.panel("Local Primary", {
    cls: "cc-panel hidden",
    right: d.h("div", "cc-db-pills", localEnginePill, localDbPill),
    children: [localSummaryText, d.h("div", "cc-inline-actions", btnQuickEnableHa, btnLocalSwitchPg)],
  });

  // 3. Replicated HA Setup Panel (when mode !== replicated_ha)
  const enableEngineSeg = d.segGroup("mp-seg cc-pool-seg", {
    ariaLabel: "Replicated HA engine",
    items: [
      { key: "postgres", label: `PostgreSQL ${DEFAULT_PG_MAJOR} streaming`, data: { engine: "postgres" }, onClick: () => { selectedEnableEngine = "postgres"; requestRender(); } },
      { key: "sqlite", label: "SQLite snapshots", data: { engine: "sqlite" }, onClick: () => { selectedEnableEngine = "sqlite"; requestRender(); } },
    ],
  });
  const enableEngineNote = d.h("p", "cc-note", "");
  const btnEnableHa = d.btn("btn primary", "Enable Replicated HA", () => {
    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : null;
    const dbName = liveDb?.dbName || "example_task_board_dev";
    const pgMajor = selectedEnableEngine === "postgres" ? resolveLocalPgMajor(liveDb) : undefined;
    void act(
      "db-ha-enable",
      async () => {
        const api = dbHaApi();
        if (!api) throw new Error("Database HA controller is not initialized");
        await api.enableReplicatedHa({
          dbName,
          engine: selectedEnableEngine,
          ...(pgMajor !== undefined ? { pgMajor } : {}),
        });
        selectedMode = null;
      },
      "Replicated HA enabled",
      "Failed enabling Replicated HA"
    );
  });
  const haSetupPanel = d.panel("Enable Replicated HA", {
    cls: "cc-panel hidden",
    children: [enableEngineSeg.el, enableEngineNote, d.h("div", "cc-inline-actions", btnEnableHa)],
  });

  // 4. Active Replicated HA Dashboard
  const haEnginePill = d.h("span", "cc-mono-pill", `PostgreSQL ${DEFAULT_PG_MAJOR}`);
  const haDbNamePill = d.h("span", "cc-mono-pill", "");
  const haEpochPill = d.h("span", "cc-mono-pill", "Epoch 1");
  const haLeasePill = d.h("span", "cc-db-badge", "Healthy");
  const haVersionNote = d.h("p", "cc-note hidden", "");
  const haErrorBanner = d.h("div", "cc-db-alert hidden", "");
  const haRosterList = d.h("div", "cc-db-roster");

  const replicaToggleInput = d.input("", "checkbox");
  replicaToggleInput.addEventListener("change", () => {
    dbHaApi()?.setLocalReplicaEnabled?.(replicaToggleInput.checked);
    requestRender();
  });
  const replicaToggleLabel = d.h(
    "label", "cc-checkbox-label",
    replicaToggleInput,
    d.h("span", "", "Keep a local database replica in this tab (uncheck on phones to save memory)")
  );

  // Force promote inline typed confirmation
  const forcePromoteInput = d.input("ai-field-input", "text", "Type FORCE PROMOTE", {
    attrs: { "aria-label": "Confirm force promote" },
  });
  const btnConfirmForcePromote = d.btn("btn ai-delete-btn", "Force promote", () => {
    if (forcePromoteInput.value.trim() !== "FORCE PROMOTE") {
      setNotice("Type FORCE PROMOTE to confirm potential data loss", true);
      return;
    }
    forcePromoteOpen = false;
    forcePromoteInput.value = "";
    void act(
      "db-ha-force-promote",
      async () => { dbHaApi()?.promoteSelf({ forceDataLoss: true }); },
      "Forced promotion requested",
      "Force promote failed"
    );
  });
  const btnCancelForcePromote = d.btn("btn", "Cancel", () => {
    forcePromoteOpen = false;
    forcePromoteInput.value = "";
    requestRender();
  });
  const forcePromoteBox = d.h(
    "div", "cc-confirm-danger-box hidden",
    d.h("p", "cc-note", "Unreplicated transactions on the old primary may be lost. Type FORCE PROMOTE to continue."),
    d.h("div", "cc-form-row", forcePromoteInput, btnCancelForcePromote, btnConfirmForcePromote)
  );

  // Advanced disclosure (matches Keys tab sleek <details> styling)
  const advBody = d.h("div", "ai-advanced-body cc-backup-body");
  const advDetails = d.h(
    "details", "ai-advanced-protocol cc-panel cc-backup-details",
    d.h(
      "summary", "ai-advanced-summary cc-backup-summary",
      createChevronSvg(doc),
      d.h("span", "cc-panel-title", "Advanced durability and failover")
    ),
    advBody
  );

  const syncPolicyDropdown = makeSelectWidget({
    doc,
    value: "async",
    ariaLabel: "Durability policy",
    options: [
      { value: "async", label: "Async (fastest writes)" },
      { value: "sync", label: "Sync standby (zero data loss)" },
    ],
    onChange: (val) => {
      void act(
        "db-ha-sync",
        () => dbHaApi()?.updateSettings({ syncPolicy: val }),
        "Updated durability policy",
        "Failed updating durability policy"
      );
    },
  });
  const syncDegradeDropdown = makeSelectWidget({
    doc,
    value: "manual_warn",
    ariaLabel: "Sync fallback policy",
    options: [
      { value: "manual_warn", label: "Warn and wait for standby" },
      { value: "auto_degrade", label: "Auto-degrade to async after 10s" },
    ],
    onChange: (val) => {
      void act(
        "db-ha-degrade",
        () => dbHaApi()?.updateSettings({ syncDegradePolicy: val }),
        "Updated sync fallback policy",
        "Failed updating sync fallback"
      );
    },
  });
  const autoFailoverInput = d.input("", "checkbox");
  autoFailoverInput.addEventListener("change", () => {
    void act(
      "db-ha-autofailover",
      () => dbHaApi()?.updateSettings({ autoFailover: autoFailoverInput.checked }),
      "Updated auto-failover setting",
      "Failed updating auto-failover"
    );
  });

  const disableConfirmInput = d.input("ai-field-input", "text", "Type LOCAL", {
    attrs: { "aria-label": "Confirm switch back to local" },
  });
  const btnOpenDisable = d.btn("btn ai-delete-btn", "Switch back to Local", () => {
    disableConfirmOpen = true;
    requestRender();
  });
  const btnConfirmDisable = d.btn("btn ai-delete-btn", "Confirm switch", () => {
    if (disableConfirmInput.value.trim() !== "LOCAL") {
      setNotice("Type LOCAL to copy HA data back to the local database", true);
      return;
    }
    disableConfirmOpen = false;
    disableConfirmInput.value = "";
    void act(
      "db-ha-disable",
      async () => {
        await dbHaApi()?.disableHaToLocal();
        selectedMode = null;
      },
      "Switched back to Local Primary",
      "Failed switching back to Local"
    );
  });
  const btnCancelDisable = d.btn("btn", "Cancel", () => {
    disableConfirmOpen = false;
    disableConfirmInput.value = "";
    requestRender();
  });
  const disableConfirmRow = d.h(
    "div", "cc-confirm-danger-box hidden",
    d.h("p", "cc-note", "Copies the current HA primary back into this tab's local PostgreSQL database and stops replication. Type LOCAL to confirm."),
    d.h("div", "cc-form-row", disableConfirmInput, btnCancelDisable, btnConfirmDisable)
  );

  d.append(
    advBody,
    d.h("div", "cc-db-adv-grid",
      d.h("div", "cc-db-adv-field", d.h("span", "cc-muted", "Durability"), syncPolicyDropdown.el),
      d.h("div", "cc-db-adv-field", d.h("span", "cc-muted", "If sync standby stalls"), syncDegradeDropdown.el)
    ),
    d.h("label", "cc-checkbox-label", autoFailoverInput, d.h("span", "", "Automatically promote a healthy replica if the primary goes offline")),
    d.h("div", "cc-inline-actions", btnOpenDisable),
    disableConfirmRow
  );

  const haActivePanel = d.panel("Replicated Database", {
    cls: "cc-panel hidden",
    right: d.h("div", "cc-db-pills", haEnginePill, haDbNamePill, haEpochPill, haLeasePill),
    children: [haVersionNote, haErrorBanner, haRosterList, replicaToggleLabel, forcePromoteBox],
  });
  advDetails.classList.add("hidden");

  // 5. External DB (BYODB) Panel
  const extUrlInput = d.input("ai-field-input", "text", "wss://ep-example.us-east-2.aws.neon.tech/v2", { attrs: { "aria-label": "PostgreSQL WebSocket URL" } });
  const extUserInput = d.input("ai-field-input", "text", "neondb_owner", { attrs: { "aria-label": "Database username" } });
  const extDbInput = d.input("ai-field-input", "text", "neondb", { attrs: { "aria-label": "Database name" } });
  const extPassInput = d.input("ai-field-input", "password", "Password (cleared on close)", { attrs: { "aria-label": "Database password" } });
  const extStatusNote = d.h("p", "cc-note hidden", "");
  const btnConnectExternal = d.btn("btn primary", "Connect External DB", () => {
    void act(
      "db-ext-connect",
      async () => {
        const api = dbHaApi();
        if (!api?.configureExternalDb) throw new Error("External DB connector is not enabled yet");
        await api.configureExternalDb({
          wssUrl: extUrlInput.value.trim(),
          username: extUserInput.value.trim(),
          dbName: extDbInput.value.trim(),
          password: extPassInput.value,
        });
        selectedMode = null;
      },
      "Connected to External PostgreSQL",
      "External DB connection failed"
    );
  });
  const btnConfirmExternalHost = d.btn("btn primary hidden", "Confirm & Connect", () => {
    dbHaApi()?.confirmExternalHost?.();
    requestRender();
  });
  const externalPanel = d.panel("External PostgreSQL (BYODB)", {
    cls: "cc-panel hidden",
    right: d.h("span", "cc-mono-pill", "SCRAM-SHA-256 only"),
    children: [
      d.h("p", "cc-note", "Connect Neon Serverless or any PostgreSQL-over-WebSocket gateway. Credentials stay in browser RAM and never enter the guest VM. Rotate your cloud DB password if you revoke a node."),
      d.h("div", "cc-form-grid is-two", extUrlInput, extDbInput, extUserInput, extPassInput),
      extStatusNote,
      d.h("div", "cc-inline-actions", btnConnectExternal, btnConfirmExternalHost),
    ],
  });

  const pane = d.h("div", "cc-tab-pane cc-db-pane hidden", modeCard, localPanel, haSetupPanel, haActivePanel, advDetails, externalPanel);

  function renderRoster(st, ha, leaseRemainingSec = 0) {
    clearChildren(haRosterList);
    const liveNodes = Array.isArray(st.nodes) ? st.nodes : [];
    const primaryId = ha.primaryNodeId || "";
    const myId = ha.localNodeId || st.activeCluster?.nodeId || "";
    const rows = liveNodes.map((n) => {
      const isSelf = n.nodeId === myId;
      const peerStat = isSelf ? null : ha.peers?.[n.nodeId] || null;
      const peerEpochFresh = !peerStat?.dbEpoch || !ha.dbEpoch || peerStat.dbEpoch >= ha.dbEpoch;
      const fsmCode = isSelf
        ? ha.fsmState
        : (n.nodeId === primaryId
            ? (peerEpochFresh && peerStat?.fsmState && peerStat.fsmState !== "REPLICA_STREAMING" ? peerStat.fsmState : "PRIMARY_ACTIVE")
            : (peerEpochFresh && peerStat?.fsmState ? peerStat.fsmState : "IDLE"));
      return {
        nodeId: n.nodeId,
        label: n.label || n.nodeId.slice(0, 8),
        isSelf,
        isPrimary: n.nodeId === primaryId,
        fsmCode,
        diskMode: isSelf ? ha.diskMode : (peerStat?.diskMode || "ram"),
        lsn: isSelf ? ha.flushLsn : (peerStat?.replayLsn || ""),
        isSync: Array.isArray(ha.syncStandbySet) && ha.syncStandbySet.includes(n.nodeId),
      };
    });
    rows.sort((a, b) => {
      if (a.isPrimary !== b.isPrimary) return a.isPrimary ? -1 : 1;
      return a.label.localeCompare(b.label);
    });

    const primaryOnline = liveNodes.some((n) => n.nodeId === primaryId);
    const busy = Boolean(ha.busyOp || inFlightActions.size > 0);

    for (const row of rows) {
      const badge = describeFsmState(row.fsmCode);
      const actions = [];
      if (ha.isPrimary && !row.isPrimary && row.fsmCode === "REPLICA_STREAMING") {
        actions.push(
          d.btn("btn sm", "Move primary", () => {
            void act("db-ha-move", async () => { dbHaApi()?.movePrimary(row.nodeId); }, `Moving primary to ${row.label}`, "Move primary failed");
          }, { disabled: busy })
        );
      }
      const leaseExpiredOnClock = Boolean(
        ha.lease?.leaseExpiresAt && (Date.now() + (Number(ha.serverClockOffsetMs) || 0)) >= ha.lease.leaseExpiresAt
      );
      if (row.isSelf && !row.isPrimary && (!primaryOnline || leaseExpiredOnClock) && row.fsmCode !== "STATELESS_CLIENT") {
        if (!primaryOnline && leaseRemainingSec > 0) {
          actions.push(
            d.btn("btn sm", `Promote (${leaseRemainingSec}s)`, () => {}, {
              disabled: true,
              title: "Waiting for the previous primary lease to expire to prevent split-brain",
            })
          );
        } else {
          actions.push(
            d.btn("btn sm primary", "Promote", () => {
              void act("db-ha-promote", async () => { dbHaApi()?.promoteSelf({ forceDataLoss: false }); }, "Promoting this tab to primary", "Promote failed");
            }, { disabled: busy })
          );
        }
      }
      if (row.isSelf && row.fsmCode === "REPLICA_FAILED") {
        actions.push(
          d.btn("btn sm", "Retry sync", () => { dbHaApi()?.retryReplicaSeed?.(); }, { disabled: busy })
        );
      }

      haRosterList.appendChild(
        d.h(
          "div", `cc-node-card${row.isSelf ? " is-self" : ""}`,
          d.h(
            "div", "cc-db-node-main",
            d.h("span", "cc-node-label", row.label),
            row.isSelf && d.h("span", "cc-self-tag", "This tab"),
            d.h("span", `cc-db-badge ${badge.cls}`, badge.label),
            row.isSync && d.h("span", "cc-db-badge is-live", "Sync"),
            d.h("span", "cc-mono-pill", row.diskMode === "opfs" ? "OPFS" : "RAM")
          ),
          d.h("div", "cc-node-actions", ...actions)
        )
      );
    }
    if (rows.length === 0) {
      haRosterList.appendChild(d.h("p", "cc-note", "Connect this tab to view cluster database nodes."));
    }
  }

  function render(st, { isController } = {}) {
    const ha = st.dbHa || { mode: "local_primary", engine: "postgres", fsmState: "IDLE" };
    const liveDb = typeof getDbInfo === "function" ? getDbInfo() : null;
    const viewMode = selectedMode || ha.mode || "local_primary";
    const liveNodes = Array.isArray(st.nodes) ? st.nodes : [];
    const primaryOnline = Boolean(ha.primaryNodeId && liveNodes.some((n) => n.nodeId === ha.primaryNodeId));
    const waitingLeaseExpiry =
      viewMode === "replicated_ha" &&
      ha.mode === "replicated_ha" &&
      st.connectionState === "connected" &&
      !ha.isPrimary &&
      !primaryOnline &&
      ha.fsmState !== "STATELESS_CLIENT";
    const leaseRemainingSec = waitingLeaseExpiry ? getLeaseRemainingSec(ha) : 0;
    syncLeaseTick(leaseRemainingSec > 0);
    const localMajor = resolveLocalPgMajor(liveDb);
    const haMajor = resolveHaPgMajor(ha, liveDb);
    const fp = JSON.stringify([
      viewMode, selectedEnableEngine, ha.mode, ha.engine, ha.fsmState, ha.dbEpoch, ha.timeline,
      ha.leaseValid, ha.primaryNodeId, ha.syncPolicy, ha.syncEffective, ha.syncDegradePolicy,
      ha.autoFailover, ha.replicaEnabled, ha.busyOp, ha.lastError, showAdvanced, forcePromoteOpen,
      disableConfirmOpen, st.connectionState, liveDb?.engine, liveDb?.dbName, localMajor, haMajor,
      liveNodes.map((n) => [n.nodeId, n.label]), ha.peers, isController, leaseRemainingSec,
    ]);
    if (fp === lastRenderFp) return;
    lastRenderFp = fp;

    modeSeg.setActive(viewMode);
    const liveMode = ha.mode || "local_primary";
    for (const [k, dot] of modeLiveDots.entries()) show(dot, k === liveMode);
    modeActivePill.textContent = {
      local_primary: "Local",
      replicated_ha: "Replicated HA",
      external: "External DB",
    }[liveMode] || "Local";
    modeHint.textContent = {
      local_primary: "Single primary database on one tab. Best for solo local projects.",
      replicated_ha: "Live replication across tabs and devices with zero-loss Move Primary and crash Promote.",
      external: "Connect Neon Serverless or any PostgreSQL-over-WebSocket database across all tabs.",
    }[viewMode] || "";

    show(localPanel, viewMode === "local_primary");
    show(haSetupPanel, viewMode === "replicated_ha" && ha.mode !== "replicated_ha");
    show(haActivePanel, viewMode === "replicated_ha" && ha.mode === "replicated_ha");
    show(advDetails, viewMode === "replicated_ha" && ha.mode === "replicated_ha");
    show(externalPanel, viewMode === "external");

    // Local panel details
    const engLabel = liveDb?.engine === "postgres" ? `PostgreSQL ${localMajor}` : "SQLite";
    localEnginePill.textContent = engLabel;
    localDbPill.textContent = liveDb?.dbName || "demo_dev";
    btnLocalSwitchPg.textContent = `Switch to PostgreSQL ${localMajor}`;
    localSummaryText.textContent = liveDb?.engine === "postgres"
      ? `PostgreSQL ${localMajor} is active locally. Switch to Replicated HA to keep live standbys on other tabs and eliminate the single-tab bottleneck.`
      : `SQLite is active locally. Switch to PostgreSQL ${localMajor} for real-time streaming HA, or use SQLite snapshots for lightweight phones.`;
    show(btnLocalSwitchPg, liveDb?.engine !== "postgres" && typeof onSwitchToPostgres === "function");

    // HA setup details
    enableEngineSeg.buttons.get("postgres").textContent = `PostgreSQL ${localMajor} streaming`;
    enableEngineSeg.setActive(selectedEnableEngine);
    enableEngineNote.textContent = selectedEnableEngine === "postgres"
      ? `Runs an isolated per-cluster PostgreSQL ${localMajor} streaming instance with zero-loss Move Primary and automatic WAL rewind. All HA replicas share the charter's locked PostgreSQL ${localMajor} major version while your other local projects stay untouched.`
      : "Streams verified SQLite snapshots across tabs with atomic failover. Ideal for phones and low-memory tabs.";
    btnEnableHa.disabled = !isController || st.connectionState !== "connected" || Boolean(ha.busyOp);
    btnEnableHa.textContent = ha.busyOp === "enabling_ha" ? "Setting up HA..." : "Enable Replicated HA";

    // Active HA dashboard
    if (ha.mode === "replicated_ha") {
      const isPgHa = ha.engine !== "sqlite";
      haEnginePill.textContent = isPgHa ? `PostgreSQL ${haMajor}` : "SQLite HA";
      haDbNamePill.textContent = ha.dbName || "cluster_db";
      haEpochPill.textContent = `Epoch ${ha.dbEpoch || 1} TL ${ha.timeline || 1}`;
      haVersionNote.textContent = isPgHa
        ? `All HA replicas share the charter's locked PostgreSQL ${haMajor} major version.`
        : "";
      show(haVersionNote, isPgHa);
      const leaseHealthy = ha.isPrimary ? ha.leaseValid : Boolean(ha.primaryNodeId);
      haLeasePill.textContent = ha.busyOp ? "Working" : (leaseHealthy ? (ha.syncEffective === "sync" ? "Sync HA" : "Async HA") : "Fenced");
      haLeasePill.className = `cc-db-badge ${leaseHealthy ? "is-live" : "is-warn"}`;

      const errMsg = ha.lastError || "";
      haErrorBanner.textContent = errMsg;
      show(haErrorBanner, Boolean(errMsg));
      if (FORCE_PROMOTE_REQUIRED_CODES.has(ha.lastErrorCode || errMsg)) forcePromoteOpen = true;
      show(forcePromoteBox, forcePromoteOpen);

      replicaToggleInput.checked = Boolean(ha.replicaEnabled);
      replicaToggleInput.disabled = Boolean(ha.isPrimary);
      syncPolicyDropdown.setValue(ha.syncPolicy || "async");
      syncPolicyDropdown.setDisabled(!isController);
      syncDegradeDropdown.setValue(ha.syncDegradePolicy || "manual_warn");
      syncDegradeDropdown.setDisabled(!isController);
      autoFailoverInput.checked = Boolean(ha.autoFailover);
      autoFailoverInput.disabled = !isController;
      show(btnOpenDisable, Boolean(isController && ha.isPrimary && !disableConfirmOpen));
      show(disableConfirmRow, Boolean(isController && disableConfirmOpen));

      renderRoster(st, ha, leaseRemainingSec);
    }

    // External DB panel
    const ext = ha.external || null;
    const needsConfirm = Boolean(ha.mode === "external" && ext?.pendingHostConfirmation);
    const extStatusMsg = ha.mode === "external"
      ? (needsConfirm ? `Confirm connecting this tab to ${ext.wssUrl} (${ext.dbName}).` : `Active external database ${ha.dbName || ext?.dbName || ""}`)
      : "";
    extStatusNote.textContent = extStatusMsg;
    show(extStatusNote, Boolean(extStatusMsg));
    show(btnConfirmExternalHost, needsConfirm);
    btnConnectExternal.disabled = !isController || st.connectionState !== "connected" || Boolean(ha.busyOp);
  }

  return {
    pane,
    render,
    destroy() {
      syncLeaseTick(false);
      syncPolicyDropdown.destroy();
      syncDegradeDropdown.destroy();
    },
  };
}
