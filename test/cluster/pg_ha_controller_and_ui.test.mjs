import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import * as cryptoCore from "../../public/cluster_crypto.js";
import { createPgHaController } from "../../public/__phx/cluster/pg_ha_controller.js";
import { createSignalTransport } from "../../public/__phx/cluster/signal_transport.js";
import { createClusterConsole } from "../../public/cluster_console.js";
import { MESH_MSG_DB_REPL_SECRET } from "../../public/__phx/cluster/mesh_codec.js";
import { ROOT } from "../helpers/cluster_fixtures.mjs";

function decodeWrappedScript(raw) {
  const m = /printf '%s' '([A-Za-z0-9+/=]+)' \| base64 -d > "\$SCRIPT"/.exec(raw);
  if (!m) return raw;
  return `${raw}\n${Buffer.from(m[1], "base64").toString("utf8")}`;
}

function makeInteractiveDoc() {
  function makeEl(tag, ns = null) {
    const classes = new Set();
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    return {
      tagName: String(tag).toUpperCase(),
      namespaceURI: ns,
      children,
      dataset: {},
      style: {},
      value: "",
      checked: false,
      disabled: false,
      readOnly: false,
      href: "",
      title: "",
      id: "",
      textContent: "",
      get firstChild() { return children[0] || null; },
      get className() { return Array.from(classes).join(" "); },
      set className(val) {
        classes.clear();
        for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        add(...cs) { cs.forEach((c) => classes.add(c)); },
        remove(...cs) { cs.forEach((c) => classes.delete(c)); },
        toggle(c, force) {
          if (force === undefined) { if (classes.has(c)) classes.delete(c); else classes.add(c); }
          else if (force) classes.add(c);
          else classes.delete(c);
        },
        contains(c) { return classes.has(c); },
      },
      setAttribute(k, v) { attrs.set(k, String(v)); },
      getAttribute(k) { return attrs.get(k) ?? null; },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      removeEventListener(type, fn) {
        const list = listeners.get(type);
        if (!list) return;
        const i = list.indexOf(fn);
        if (i >= 0) list.splice(i, 1);
      },
      appendChild(ch) { children.push(ch); return ch; },
      removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
      focus() {},
      select() {},
      click() {
        if (this.disabled) return;
        for (const fn of listeners.get("click") || []) fn({ target: this, currentTarget: this, preventDefault() {}, stopPropagation() {} });
      },
      querySelectorAll() { return []; },
    };
  }
  return {
    createElement: (tag) => makeEl(tag, null),
    createElementNS: (ns, tag) => makeEl(tag, ns),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    body: makeEl("body"),
    addEventListener() {},
    removeEventListener() {},
  };
}

test("P2.1 pg_ha_controller enables PG17 HA, claims DO lease, distributes replSecret, moves primary, and disables cleanly", async () => {
  const root = cryptoCore.generateClusterRoot();
  const nA = cryptoCore.generateNodeIdentity();
  const nB = cryptoCore.generateNodeIdentity();
  const sentSignals = [];
  const sentMeshDb = [];
  const routes = [];
  let nowMs = 1_785_000_000_000;
  let monoMs = 1000;

  const mockVm = {
    vsock: { listen: () => ({ close() {} }) },
    async exec(_cmd, args) {
      const script = decodeWrappedScript(args[1] || "");
      if (script.includes("PHX_HA_PROBE_OK")) return { exitCode: 0, stdout: "PHX_HA_PROBE_OK shm=1\n" };
      if (script.includes("mountpoint -q /data")) return { exitCode: 0, stdout: "OPFS\n" };
      if (script.includes("ALTER DATABASE")) return { exitCode: 0, stdout: "PHX_HA_RENAMED\n" };
      if (script.includes("initdb")) return { exitCode: 0, stdout: '{"systemId":"7722555500555292858","timeline":1,"flushLsn":"0/1400000"}\n' };
      if (script.includes("pg_controldata")) return { exitCode: 0, stdout: '{"stopped":true,"state":"shut down","systemId":"7722555500555292858","timeline":1,"checkpointLsn":"0/1400200"}\n' };
      if (script.includes("PHX_HA_RESTORED_MAIN")) return { exitCode: 0, stdout: "PHX_HA_RESTORED_MAIN\n" };
      if (script.includes("llm-vsock-relay")) return { exitCode: 0, stdout: "" };
      if (script.includes("lineage_")) return { exitCode: 0, stdout: "null\n" };
      return { exitCode: 0, stdout: '{"running":true,"inRecovery":false,"systemId":"7722555500555292858","timeline":1,"lsn":"0/1400100","replicas":[]}\n' };
    },
  };

  let hookCfg = null;
  const mockMesh = {
    setDbHaHooks: (h) => { hookCfg = h; },
    getOnlinePqcPeers: () => [{ nodeId: nB.nodeId, role: "web" }],
    sendDbJson: (pid, msgType, obj) => { sentMeshDb.push({ pid, msgType, obj }); return true; },
    broadcastDbJson: () => 1,
    closeStreamsForPort: () => {},
    openOutboundHaStream: () => 1,
  };

  let frozeCutover = 0;
  const ctrl = createPgHaController({
    getVm: () => mockVm,
    getMesh: () => mockMesh,
    sendSignal: (msg) => sentSignals.push(msg),
    getActiveRecord: () => ({
      clusterId: root.clusterId,
      isController: true,
      rootKeypair: {
        rootPubKeyB64: root.rootPubKeyB64,
        rootSecretKeyB64: root.rootSecretKeyB64,
        rootPubHash: root.rootPubHash,
      },
      nodeIdentity: nA,
      nodeCert: { payload: { role: "control" } },
    }),
    getLiveNodes: () => [
      { nodeId: nA.nodeId, role: "control", label: "node-1" },
      { nodeId: nB.nodeId, role: "web", label: "node-2" },
    ],
    onRouteChange: (info) => routes.push(info),
    onFreezeBeforeCutover: async () => { frozeCutover += 1; },
    nowWall: () => nowMs,
    nowMono: () => monoMs,
  });

  ctrl.attachCluster({
    clusterId: root.clusterId,
    nodeId: nA.nodeId,
    role: "control",
    rootPubHash: root.rootPubHash,
  });

  await ctrl.enableReplicatedHa({ dbName: "example_task_board_dev", engine: "postgres" });
  assert.equal(frozeCutover, 1);
  assert.equal(hookCfg.disableLegacyPgTunnel, true, "Legacy pg_tunnel MUST be disabled in replicated_ha mode");

  const charterMsg = sentSignals.find((m) => m.type === "cluster-db-charter-update");
  const claimMsg = sentSignals.find((m) => m.type === "cluster-db-claim");
  assert.ok(charterMsg, "Must publish signed dbCharter");
  assert.ok(claimMsg, "Must send initial DO claim with send-anchored reqId");
  assert.equal(claimMsg.expectedEpoch, 0);

  // DO grants initial lease -> PRIMARY_ACTIVE -> opens local router + sends replSecret to peer B
  ctrl.handleSignalMessage({
    type: "cluster-db-claim-ok",
    reqId: claimMsg.reqId,
    lease: {
      dbEpoch: 1,
      charterEpoch: 1,
      primaryNodeId: nA.nodeId,
      systemId: "7722555500555292858",
      timeline: 1,
      flushLsn: "0/1400000",
      leaseTtlMs: 20_000,
    },
  });
  await new Promise((r) => setTimeout(r, 30));

  const snap = ctrl.getSnapshot();
  assert.equal(snap.mode, "replicated_ha");
  assert.equal(snap.fsmState, "PRIMARY_ACTIVE");
  assert.equal(snap.isPrimary, true);
  assert.equal(snap.leaseValid, true);
  assert.ok(sentMeshDb.some((x) => x.pid === nB.nodeId && x.msgType === MESH_MSG_DB_REPL_SECRET && x.obj.replSecret));
  assert.equal(routes.at(-1)?.port, 15432);

  // Move Primary -> clean stop -> sends DO handoff with exact shutdownCheckpointLsn
  ctrl.movePrimary(nB.nodeId);
  await new Promise((r) => setTimeout(r, 40));
  const handoffMsg = sentSignals.find((m) => m.type === "cluster-db-handoff");
  assert.ok(handoffMsg, "Move primary must emit DO handoff after clean PG shutdown");
  assert.equal(handoffMsg.targetNodeId, nB.nodeId);
  assert.equal(handoffMsg.shutdownCheckpointLsn, "0/1400200");

  ctrl.detachCluster();
  assert.equal(ctrl.getSnapshot().active, false);
});

test("P2.2 Cluster Console Database tab renders 4-tab layout, HA roster, Move Primary, Promote, and zero banned punctuation", async () => {
  const srcFiles = [
    "public/__phx/cluster/console_db_tab.js",
    "public/__phx/cluster/pg_ha_controller.js",
    "public/__phx/cluster/pg_ha_executor.js",
  ];
  for (const rel of srcFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(/[—–·：]/.test(src), false, `${rel} must contain zero banned punctuation`);
  }

  const doc = makeInteractiveDoc();
  const modalEl = doc.createElement("div");
  modalEl.className = "hidden";
  const rootEl = doc.createElement("div");

  let movedTarget = "";
  let promotedArgs = null;
  let state = {
    clusters: [{ clusterId: "abcdef234567abcdef234567ab", name: "Demo", isController: true, role: "control", nodeId: "aaaaaaaaaaaaaaaa" }],
    activeClusterId: "abcdef234567abcdef234567ab",
    activeCluster: { clusterId: "abcdef234567abcdef234567ab", name: "Demo", isController: true, role: "control", variant: "blue", nodeId: "aaaaaaaaaaaaaaaa" },
    connectionState: "connected",
    nodes: [
      { nodeId: "aaaaaaaaaaaaaaaa", label: "node-1", role: "control", variant: "blue" },
      { nodeId: "bbbbbbbbbbbbbbbb", label: "node-2", role: "web", variant: "blue" },
    ],
    dbHa: {
      active: true,
      mode: "replicated_ha",
      engine: "postgres",
      dbName: "example_task_board_dev",
      fsmState: "PRIMARY_ACTIVE",
      dbEpoch: 2,
      timeline: 1,
      primaryNodeId: "aaaaaaaaaaaaaaaa",
      localNodeId: "aaaaaaaaaaaaaaaa",
      isPrimary: true,
      leaseValid: true,
      syncPolicy: "async",
      syncEffective: "async",
      syncDegradePolicy: "manual_warn",
      syncStandbySet: [],
      autoFailover: false,
      replicaEnabled: true,
      diskMode: "opfs",
      peers: {
        bbbbbbbbbbbbbbbb: { fsmState: "REPLICA_STREAMING", diskMode: "ram", replayLsn: "0/1400100" },
      },
    },
    vaultStatus: { mode: "ram", locked: false, needsUnlock: false, hasEncryptedVault: false },
  };

  const mockManager = {
    getState: () => state,
    dbHa: {
      movePrimary: (id) => { movedTarget = id; },
      promoteSelf: (args) => { promotedArgs = args; },
      setLocalReplicaEnabled: () => {},
      retryReplicaSeed: () => {},
      enableReplicatedHa: async () => {},
      disableHaToLocal: async () => {},
      updateSettings: async () => {},
    },
  };

  const ui = createClusterConsole({ modalEl, rootEl, manager: mockManager, doc });
  ui.open();
  ui.switchTab("database");
  assert.equal(ui.getActiveTab(), "database");

  const collectButtons = (el, out = []) => {
    if (!el) return out;
    if (el.tagName === "BUTTON") out.push(el);
    for (const ch of el.children || []) collectButtons(ch, out);
    return out;
  };
  const moveBtn = collectButtons(rootEl).find((b) => b.textContent === "Move primary");
  assert.ok(moveBtn, "Database tab must show Move primary button on streaming replica");
  moveBtn.click();
  assert.equal(movedTarget, "bbbbbbbbbbbbbbbb");
  await new Promise((r) => setTimeout(r, 10));

  // Simulate primary offline on replica tab -> Promote button appears
  state = {
    ...state,
    nodes: [{ nodeId: "bbbbbbbbbbbbbbbb", label: "node-2", role: "web", variant: "blue" }],
    dbHa: {
      ...state.dbHa,
      fsmState: "REPLICA_STREAMING",
      localNodeId: "bbbbbbbbbbbbbbbb",
      isPrimary: false,
      leaseValid: false,
    },
  };
  ui.updateState(state);
  const promoteBtn = collectButtons(rootEl).find((b) => b.textContent === "Promote");
  assert.ok(promoteBtn, "Database tab must show Promote button when primary is offline");
  promoteBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(promotedArgs, { forceDataLoss: false });

  // While previous primary lease still has time left, show subtle disabled Promote (Ns) countdown
  promotedArgs = null;
  const futureExp = Date.now() + 12_400;
  state = {
    ...state,
    dbHa: {
      ...state.dbHa,
      serverClockOffsetMs: 0,
      lease: { dbEpoch: 2, primaryNodeId: "aaaaaaaaaaaaaaaa", leaseExpiresAt: futureExp },
    },
  };
  ui.updateState(state);
  const countdownBtn = collectButtons(rootEl).find((b) => /^Promote \(\d+s\)$/.test(b.textContent));
  assert.ok(countdownBtn, "Must show restrained Promote (Ns) countdown while crashed primary lease is active");
  assert.equal(countdownBtn.disabled, true);
  assert.match(countdownBtn.title, /prevent split-brain/i);
  countdownBtn.click();
  assert.equal(promotedArgs, null, "Disabled countdown button must not trigger promote");

  // Once DO broadcasts release (leaseExpiresAt <= serverNow), Promote activates immediately with 0s wait
  state = {
    ...state,
    dbHa: {
      ...state.dbHa,
      serverClockOffsetMs: 15_000,
      lease: { dbEpoch: 2, primaryNodeId: "aaaaaaaaaaaaaaaa", leaseExpiresAt: futureExp },
    },
  };
  ui.updateState(state);
  const readyPromoteBtn = collectButtons(rootEl).find((b) => b.textContent === "Promote");
  assert.ok(readyPromoteBtn, "Promote must activate immediately once server-aligned lease expires");
  assert.equal(readyPromoteBtn.disabled, false);

  // When primary is online and healthy, zero Promote or countdown button is shown
  state = {
    ...state,
    nodes: [
      { nodeId: "aaaaaaaaaaaaaaaa", label: "node-1", role: "control", variant: "blue" },
      { nodeId: "bbbbbbbbbbbbbbbb", label: "node-2", role: "web", variant: "blue" },
    ],
    dbHa: {
      ...state.dbHa,
      serverClockOffsetMs: 0,
      lease: { dbEpoch: 2, primaryNodeId: "aaaaaaaaaaaaaaaa", leaseExpiresAt: Date.now() + 15_000 },
    },
  };
  ui.updateState(state);
  assert.equal(
    collectButtons(rootEl).some((b) => /^Promote/.test(b.textContent)),
    false,
    "Healthy replica with online primary must show zero Promote clutter"
  );

  ui.destroy();
});

test("P2.3 pg_ha_controller unload_release synchronously fences router, emits idempotent cluster-db-release, and tracks serverNow clock offset", async () => {
  const root = cryptoCore.generateClusterRoot();
  const nA = cryptoCore.generateNodeIdentity();
  const sentSignals = [];
  let nowMs = 1_785_000_000_000;
  let monoMs = 1000;

  const mockVm = {
    vsock: { listen: () => ({ close() {} }) },
    async exec(_cmd, args) {
      const script = decodeWrappedScript(args[1] || "");
      if (script.includes("PHX_HA_PROBE_OK")) return { exitCode: 0, stdout: "PHX_HA_PROBE_OK shm=1\n" };
      if (script.includes("mountpoint -q /data")) return { exitCode: 0, stdout: "OPFS\n" };
      if (script.includes("ALTER DATABASE")) return { exitCode: 0, stdout: "PHX_HA_RENAMED\n" };
      if (script.includes("initdb")) return { exitCode: 0, stdout: '{"systemId":"7722555500555292858","timeline":1,"flushLsn":"0/1400000"}\n' };
      if (script.includes("llm-vsock-relay")) return { exitCode: 0, stdout: "" };
      if (script.includes("lineage_")) return { exitCode: 0, stdout: "null\n" };
      return { exitCode: 0, stdout: '{"running":true,"inRecovery":false,"systemId":"7722555500555292858","timeline":1,"lsn":"0/1400100","replicas":[]}\n' };
    },
  };

  const ctrl = createPgHaController({
    getVm: () => mockVm,
    getMesh: () => ({ setDbHaHooks: () => {}, getOnlinePqcPeers: () => [], sendDbJson: () => true, broadcastDbJson: () => 0, closeStreamsForPort: () => {} }),
    sendSignal: (msg) => sentSignals.push(msg),
    getActiveRecord: () => ({
      clusterId: root.clusterId,
      isController: true,
      rootKeypair: {
        rootPubKeyB64: root.rootPubKeyB64,
        rootSecretKeyB64: root.rootSecretKeyB64,
        rootPubHash: root.rootPubHash,
      },
      nodeIdentity: nA,
      nodeCert: { payload: { role: "control" } },
    }),
    getLiveNodes: () => [{ nodeId: nA.nodeId, role: "control", label: "node-1" }],
    nowWall: () => nowMs,
    nowMono: () => monoMs,
  });

  ctrl.handleSignalEvent({
    type: "ready",
    clusterId: root.clusterId,
    serverNow: nowMs + 4200,
    record: {
      clusterId: root.clusterId,
      nodeIdentity: nA,
      nodeCert: { payload: { role: "control", rootPubHash: root.rootPubHash } },
    },
  });
  assert.equal(ctrl.getSnapshot().serverClockOffsetMs, 4200);

  // No-op when not primary
  ctrl.handleSignalEvent({ type: "unload_release" });
  assert.equal(sentSignals.filter((m) => m.type === "cluster-db-release").length, 0);

  await ctrl.enableReplicatedHa({ dbName: "example_task_board_dev", engine: "postgres" });
  const claimMsg = sentSignals.find((m) => m.type === "cluster-db-claim");
  ctrl.handleSignalMessage({
    type: "cluster-db-claim-ok",
    reqId: claimMsg.reqId,
    serverNow: nowMs + 3500,
    lease: {
      dbEpoch: 4,
      charterEpoch: 1,
      primaryNodeId: nA.nodeId,
      systemId: "7722555500555292858",
      timeline: 1,
      flushLsn: "0/1400000",
      leaseTtlMs: 20_000,
      leaseExpiresAt: nowMs + 23_500,
    },
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(ctrl.getSnapshot().isPrimary, true);
  assert.equal(ctrl.getSnapshot().serverClockOffsetMs, 3500);
  assert.equal(ctrl.getRouter().getState().routeTarget, "local");

  // Clean unload_release fences local router synchronously and sends cluster-db-release once
  ctrl.handleSignalEvent({ type: "unload_release" });
  ctrl.handleSignalEvent({ type: "unload_release" });
  const releases = sentSignals.filter((m) => m.type === "cluster-db-release");
  assert.equal(releases.length, 1);
  assert.equal(releases[0].dbEpoch, 4);
  assert.equal(ctrl.getRouter().getState().routeTarget, "fenced");

  ctrl.detachCluster();
});

test("P2.4 signal_transport emits unload_release before cluster-node-stop on pagehide and before ws.close on Disconnect (skipped on keepError)", async () => {
  const root = cryptoCore.generateClusterRoot();
  const nodeIdObj = cryptoCore.generateNodeIdentity();
  const cert = cryptoCore.signNodeCertificate(
    cryptoCore.base64UrlToBytes(root.rootSecretKeyB64),
    cryptoCore.base64UrlToBytes(root.rootPubKeyB64),
    {
      clusterId: root.clusterId,
      nodeId: nodeIdObj.nodeId,
      nodePubKeyB64: nodeIdObj.nodePubKeyB64,
      role: "control",
      variant: "blue",
      label: "node-1",
      issuedAt: Date.now() - 1000,
      expiresAt: Date.now() + 86_400_000,
    }
  );
  const rec = {
    clusterId: root.clusterId,
    isController: true,
    nodeIdentity: nodeIdObj,
    nodeCert: cert,
    viewerKey: "abcd1234abcd1234",
    viewerKeyEpoch: 1,
    routingPolicy: null,
    revocationList: null,
  };

  async function runScenario(action) {
    const timeline = [];
    let lastWs = null;
    class MockWs {
      constructor() {
        this.readyState = 0;
        lastWs = this;
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.({});
          this.onmessage?.({ data: JSON.stringify({ type: "cluster-challenge", clusterId: root.clusterId, nonce: "a".repeat(32) }) });
        });
      }
      send(raw) {
        const msg = JSON.parse(raw);
        timeline.push(`send:${msg.type}`);
        if (msg.type === "cluster-node-auth") {
          queueMicrotask(() => {
            this.onmessage?.({
              data: JSON.stringify({
                type: "cluster-node-ready",
                clusterId: root.clusterId,
                nodeId: nodeIdObj.nodeId,
                serverNow: 1_785_000_000_000,
                nodes: [
                  { nodeId: nodeIdObj.nodeId, role: "control", serveWeb: true },
                  { nodeId: "bbbbbbbbbbbbbbbb", role: "web", serveWeb: true },
                ],
              }),
            });
          });
        }
      }
      close() {
        timeline.push("ws:close");
        this.readyState = 3;
      }
    }

    let transport = null;
    transport = createSignalTransport({
      vault: {
        getCluster: async () => rec,
        setActiveClusterId: async () => {},
        isEphemeralCluster: () => false,
      },
      WsCtor: MockWs,
      resolvedSignalUrl: () => "wss://signal.example/ws",
      currentTimeMs: () => Date.now(),
      pingIntervalMs: 0,
      connectTimeoutMs: 5000,
      nodeLock: {
        isHoldingLockFor: () => false,
        resolveAndAcquireNodeForConnect: async () => ({ acquired: true, record: rec }),
        releaseActiveNodeLock: () => {},
        hasHeldLock: () => false,
      },
      certRenewer: {
        resetSession: () => {},
        clearCertRenewTimer: () => {},
        clearPendingCertUpdate: () => {},
        ensureControllerCryptoState: async () => rec,
        recordServerConfirmedExpiresAt: () => {},
        scheduleControllerCertRenewal: () => {},
        hasActiveTimers: () => false,
      },
      adapters: {
        getLocalViewerCount: () => 0,
        hasCodeSyncEngine: () => false,
        stopRuntime: () => {},
        stopP2pHostWithByeSync: () => {},
        stopP2pHostWithBye: async () => {},
        bindLiveRuntimeOnReady: () => {},
        syncMeshTopology: () => {},
        syncLocalSlotToMesh: () => {},
        clearFallbackHostSnapshot: () => {},
        startP2pHostClusterMode: () => {},
      },
      policyCtrl: {
        applyIncomingPolicyIfNewer: async () => true,
        applyIncomingRevocationIfNewer: async () => true,
        applyIncomingViewerKeyPolicyIfNewer: async () => true,
        refreshKnownNodesFromTopology: async () => {},
      },
      onDbSignalEvent: (ev) => {
        if (ev.type === "ready") timeline.push(`db:ready:${ev.serverNow}`);
        if (ev.type === "unload_release") {
          timeline.push("db:unload_release");
          transport.sendClusterWs({ type: "cluster-db-release", dbEpoch: 7 });
        }
      },
      getActiveClusterId: () => root.clusterId,
      setActiveClusterId: () => {},
      getActiveNodeId: () => nodeIdObj.nodeId,
      setActiveNodeId: () => {},
      getApprovalMode: () => "open",
      setApprovalModeLocal: () => {},
      getCachedClusters: () => [rec],
      getActiveRecordCached: () => rec,
      refreshCacheFromStore: async () => {},
      formatClusterShareUrl: () => "https://example.test/c/x",
      getState: () => ({}),
      emitState: () => {},
      log: () => {},
    });

    await transport.connectCluster(root.clusterId, { serveWeb: true });
    assert.ok(lastWs, "MockWs must have connected");
    action(transport);
    return timeline;
  }

  // 1. pagehide sync teardown sends cluster-db-release strictly BEFORE cluster-node-stop and ws.close
  const syncTl = await runScenario((t) => t.stopSharing({ sync: true }));
  assert.ok(syncTl.includes("db:ready:1785000000000"), "ready event must forward serverNow");
  const relIdx = syncTl.indexOf("send:cluster-db-release");
  const stopIdx = syncTl.indexOf("send:cluster-node-stop");
  const closeIdx = syncTl.indexOf("ws:close");
  assert.ok(relIdx >= 0 && stopIdx > relIdx && closeIdx > stopIdx, `Expected release < stop < close, got ${JSON.stringify(syncTl)}`);

  // 2. Intentional Disconnect sends cluster-db-release strictly BEFORE ws.close
  const discTl = await runScenario((t) => t.disconnectCluster());
  const discRelIdx = discTl.indexOf("send:cluster-db-release");
  const discCloseIdx = discTl.indexOf("ws:close");
  assert.ok(discRelIdx >= 0 && discCloseIdx > discRelIdx, `Expected release < close on Disconnect, got ${JSON.stringify(discTl)}`);

  // 3. Error disconnect (keepError: true) does NOT send unload_release
  const errTl = await runScenario((t) => t.disconnectCluster({ keepError: true }));
  assert.equal(errTl.includes("send:cluster-db-release"), false, "keepError disconnect must not release lease");
});
