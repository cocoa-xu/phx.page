import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

import * as cryptoCore from "../../public/cluster_crypto.js";
import { createClusterStore } from "../../public/cluster_store.js";
import { createClusterManager } from "../../public/cluster_manager.js";
import { createClusterMesh } from "../../public/cluster_mesh.js";
import { createCodeSyncEngine } from "../../public/cluster_code_sync.js";
import { createClusterConsole } from "../../public/cluster_console.js";
import { sortNodesForDisplay } from "../../public/__phx/cluster/ui_helpers.js";
import { createClusterCodeSyncAdapter } from "../../public/__phx/ide/share/cluster_code_sync_adapter.js";
import { resolveBootPresetConfig } from "../../public/__phx/ide/vm/disk_specs.js";
import { createMockRtcEnvironment } from "../helpers/cluster_fixtures.mjs";

const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;

test("22.1 Real cluster_code_sync_adapter.readFileBytes executes POSIX sh guard without unbound $APP and blocks symlinks", async () => {
  const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "phx-sync-read-")));
  try {
    const binDir = path.join(tmpRoot, "bin");
    fs.mkdirSync(binDir, { recursive: true });
    // Portable GNU realpath -m shim for macOS host tests (Linux guest VM has coreutils realpath -m)
    const realpathShim = path.join(binDir, "realpath");
    fs.writeFileSync(
      realpathShim,
      `#!${process.execPath}\nconst fs = require("fs"), path = require("path");\nconst args = process.argv.slice(2).filter(a => a !== "-m" && a !== "--");\nconst p = args[0] || ".";\ntry { console.log(fs.realpathSync(p)); } catch { console.log(path.resolve(p)); }\n`,
      { mode: 0o755 }
    );
    const shEnv = { ...process.env, PATH: `${binDir}:${process.env.PATH || "/usr/bin:/bin"}` };

    const appDir = path.join(tmpRoot, "app");
    fs.mkdirSync(path.join(appDir, "lib/demo_web/live"), { recursive: true });
    const fileContent = "defmodule DemoWeb.HomeLive do\n  use DemoWeb, :live_view\nend\n";
    fs.writeFileSync(path.join(appDir, "lib/demo_web/live/home_live.ex"), fileContent, "utf8");
    fs.writeFileSync(path.join(tmpRoot, "secret.txt"), "top-secret", "utf8");
    fs.symlinkSync(path.join(tmpRoot, "secret.txt"), path.join(appDir, "lib/evil_link.ex"));

    const ctx = {
      stores: {
        fileBus: {
          codeSyncHashCache: new Map(),
          suppressedLocalWritePaths: new Set(),
          runWorkspaceExclusive: (_kind, fn) => fn(),
          beginRemoteCodeSync() {},
          endRemoteCodeSync() {},
          isApplyingRemoteCodeSync: () => false,
        },
        dbStore: { getLastDbInfo: () => null },
      },
      state: {
        vm: { active: true },
        bootGen: 1,
        vmFileOps: {
          async readFileBytes(relPath) {
            return new Uint8Array(fs.readFileSync(path.join(appDir, relPath)));
          },
        },
      },
      modules: { waitForOpfsWorkspaceReady: async () => {} },
      actions: {
        async execInVm(script) {
          // Rewrite /workspace/app -> tmpRoot/app and execute in real POSIX /bin/sh -eu
          const localScript = script.replaceAll("/workspace/app", appDir);
          const res = spawnSync("/bin/sh", ["-eu", "-c", localScript], { encoding: "utf8", env: shEnv });
          return {
            code: res.status ?? 1,
            stdout: res.stdout || "",
            stderr: res.stderr || "",
          };
        },
      },
      register() {},
      isPersistentOpfsActive: () => false,
    };

    const adapter = createClusterCodeSyncAdapter(ctx);
    const bytes = await adapter.readFileBytes("lib/demo_web/live/home_live.ex");
    assert.equal(new TextDecoder().decode(bytes), fileContent, "readFileBytes must succeed in real /bin/sh and return exact bytes");

    await assert.rejects(
      () => adapter.readFileBytes("lib/evil_link.ex"),
      /symlink|precheck/i,
      "readFileBytes must reject symlinked files inside /workspace/app"
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("22.2 sortNodesForDisplay orders by pool/role priority and natural numeric label (never random nodeId)", () => {
  const routingPolicy = {
    payload: {
      mode: "blue-green",
      activeVariant: "blue",
    },
  };
  const unsorted = [
    { nodeId: "aaa_id_first", label: "node-2", role: "web", variant: "blue", viewerCount: 1 },
    { nodeId: "bbb_id_second", label: "node-3", role: "web", variant: "green", viewerCount: 0 },
    { nodeId: "ccc_id_third", label: "db-1", role: "db", variant: "primary", viewerCount: 0 },
    { nodeId: "ddd_id_fourth", label: "node-10", role: "web", variant: "blue", viewerCount: 0 },
    { nodeId: "zzz_id_last", label: "node-1", role: "control", variant: "blue", viewerCount: 0 },
  ];
  const sorted = sortNodesForDisplay(unsorted, routingPolicy);
  assert.deepEqual(
    sorted.map((n) => n.label),
    ["node-1", "node-2", "node-10", "node-3", "db-1"],
    "Nodes must group by Live pool -> Standby pool -> DB and sort naturally by label"
  );

  // When Green becomes active, Green pool moves ahead of Blue standby
  const greenActive = { payload: { mode: "blue-green", activeVariant: "green" } };
  const sortedGreen = sortNodesForDisplay(unsorted, greenActive);
  assert.deepEqual(
    sortedGreen.map((n) => n.label),
    ["node-3", "node-1", "node-2", "node-10", "db-1"]
  );
});

test("22.3 Traffic Flow never displays Ready to switch when standby pool has code sync Error", () => {
  function makeMockDoc() {
    function makeEl(tag) {
      const classes = new Set();
      const attrs = new Map();
      const children = [];
      let text = "";
      const node = {
        tagName: String(tag).toUpperCase(),
        children,
        dataset: {},
        style: {},
        disabled: false,
        get className() { return Array.from(classes).join(" "); },
        set className(v) { classes.clear(); for (const c of String(v || "").split(/\s+/).filter(Boolean)) classes.add(c); },
        classList: {
          add: (...c) => c.forEach((x) => classes.add(x)),
          remove: (...c) => c.forEach((x) => classes.delete(x)),
          toggle: (c, f) => { const on = f !== undefined ? Boolean(f) : !classes.has(c); if (on) classes.add(c); else classes.delete(c); return on; },
          contains: (c) => classes.has(c),
        },
        get textContent() { return children.length ? children.map((c) => c.textContent).join("") : text; },
        set textContent(v) { children.length = 0; text = String(v ?? ""); },
        get firstChild() { return children[0] || null; },
        appendChild(c) { children.push(c); return c; },
        removeChild(c) { const i = children.indexOf(c); if (i >= 0) children.splice(i, 1); return c; },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener() {},
      };
      return node;
    }
    return { createElement: (t) => makeEl(t), activeElement: null };
  }
  function findAll(root, pred, out = []) {
    if (pred(root)) out.push(root);
    for (const c of root.children || []) findAll(c, pred, out);
    return out;
  }

  const doc = makeMockDoc();
  const modalEl = doc.createElement("div");
  const rootEl = doc.createElement("div");
  const baseState = {
    clusters: [{ clusterId: "a".repeat(26), name: "Demo", isController: true, role: "control", variant: "blue", label: "node-1", nodeId: "n1" }],
    activeClusterId: "a".repeat(26),
    activeCluster: { clusterId: "a".repeat(26), name: "Demo", isController: true, role: "control", variant: "blue", label: "node-1", nodeId: "n1" },
    connectionState: "connected",
    nodes: [
      { nodeId: "n1", label: "node-1", role: "control", variant: "blue", viewerCount: 0 },
      { nodeId: "n2", label: "node-2", role: "web", variant: "green", viewerCount: 0 },
    ],
    routingPolicy: { payload: { policyEpoch: 2, mode: "blue-green", activeVariant: "green", weights: { blue: 0, green: 100 } } },
    tagCodeState: { blue: { codeEpoch: 1, codeHash: "1".repeat(64) }, green: { codeEpoch: 2, codeHash: "2".repeat(64) } },
    tagReleaseStatus: {
      green: { status: "Live" },
      blue: { status: "Error", reason: "NOT_HELD" },
    },
    pendingEnrollments: [],
  };
  const fakeMgr = {
    getState: () => baseState,
    retryTagCodeSync: () => {},
    syncTagFrom: async () => {},
  };
  const ui = createClusterConsole({ modalEl, rootEl, manager: fakeMgr, doc });
  ui.open();
  ui.switchTab("traffic");

  const bluePool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset?.tag === "blue")[0];
  assert.ok(bluePool, "Blue standby pool card must render");
  assert.equal(bluePool.classList.contains("is-ready"), false, "Standby pool with sync Error must NOT carry is-ready class");
  assert.equal(bluePool.textContent.includes("Ready to switch"), false, "Standby pool with sync Error must NOT claim Ready to switch");
  assert.ok(bluePool.textContent.includes("Sync error"), "Standby pool with sync Error must display Sync error");
  ui.destroy();
});

test("22.4 Decentralized P2P Guest Access sync, Guest Knocking broadcast/remote Admit, and SAS broadcast survive control tab closing", async () => {
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const nowMs = Date.now();

  function makeNode(label, role, variant) {
    const id = cryptoCore.generateNodeIdentity(nowMs);
    const cert = cryptoCore.signNodeCertificate(rootSec, rootPub, {
      clusterId: root.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(id.nodePubKeyB64),
      label,
      role,
      variant,
      allowedPorts: [4000, 5432],
      issuedAt: nowMs,
      notBefore: nowMs - 60_000,
      expiresAt: nowMs + 86_400_000,
      revocationEpoch: 1,
    });
    return { id, cert, role, variant, label };
  }

  const n1 = makeNode("node-1", "control", "blue");
  const n2 = makeNode("node-2", "web", "blue");
  const n3 = makeNode("node-3", "web", "green");
  const allNodes = [n1, n2, n3];

  const meshes = new Map();
  const events = { n1: { mode: [], guest: [], enroll: [] }, n2: { mode: [], guest: [], enroll: [] }, n3: { mode: [], guest: [], enroll: [] } };
  const byKey = new Map([
    [n1.id.nodeId, events.n1],
    [n2.id.nodeId, events.n2],
    [n3.id.nodeId, events.n3],
  ]);

  // Wire full-mesh in-memory WebRTC signaling router between n1, n2, n3
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  function makeMeshFor(node) {
    const ev = byKey.get(node.id.nodeId);
    const m = createClusterMesh({
      RTCPeerConnectionImpl: MockRTCPeerConnection,
      deferBeamBootstrap: true,
      sendNodeSignal: (targetId, payload) => {
        queueMicrotask(() => {
          meshes.get(targetId)?.handleNodeSignal(node.id.nodeId, payload);
        });
      },
      onRemoteApprovalMode: (mode) => ev.mode.push(mode),
      onRemoteGuestDecision: (d) => ev.guest.push(d),
      onRemoteEnrollDecision: (d) => ev.enroll.push(d),
    });
    meshes.set(node.id.nodeId, m);
    return m;
  }

  const m1 = makeMeshFor(n1);
  const m2 = makeMeshFor(n2);
  const m3 = makeMeshFor(n3);

  m1.start({
    clusterId: root.clusterId, nodeId: n1.id.nodeId, role: n1.role,
    nodeCert: n1.cert, nodeSecretKeyB64: n1.id.nodeSecretKeyB64, rootPubHash: root.rootPubHash,
    initialApprovalMode: "open", initialApprovalEpoch: 1,
  });
  m2.start({
    clusterId: root.clusterId, nodeId: n2.id.nodeId, role: n2.role,
    nodeCert: n2.cert, nodeSecretKeyB64: n2.id.nodeSecretKeyB64, rootPubHash: root.rootPubHash,
    initialApprovalMode: "approval", initialApprovalEpoch: 0,
  });
  m3.start({
    clusterId: root.clusterId, nodeId: n3.id.nodeId, role: n3.role,
    nodeCert: n3.cert, nodeSecretKeyB64: n3.id.nodeSecretKeyB64, rootPubHash: root.rootPubHash,
    initialApprovalMode: "approval", initialApprovalEpoch: 0,
  });

  const topo = allNodes.map((n) => ({ nodeId: n.id.nodeId, role: n.role, variant: n.variant, label: n.label }));
  m1.syncTopology(topo);
  m2.syncTopology(topo);
  m3.syncTopology(topo);

  async function waitFor(pred, label, timeoutMs = 2000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      if (pred()) return;
      await new Promise((r) => setTimeout(r, 15));
    }
    throw new Error(`Timed out waiting for: ${label}`);
  }

  // Wait for full 3-node PQC mesh ready (each node has 2 PQC peers)
  await waitFor(
    () =>
      m1.getStatus().pqcConnectedCount === 2 &&
      m2.getStatus().pqcConnectedCount === 2 &&
      m3.getStatus().pqcConnectedCount === 2,
    "3-node PQC mesh ready"
  );

  // 1. n2 & n3 automatically inherit n1's initial "open" Guest Access mode on handshake!
  await waitFor(
    () =>
      m2.getPeerOpsSnapshot().approvalMode === "open" &&
      m3.getPeerOpsSnapshot().approvalMode === "open",
    "members inherit open mode"
  );

  // 2. Guest knocks on n3 -> broadcast to n1 & n2 -> n2 admits guest over PQC mesh!
  m3.publishLocalGuestRoster({
    pendingPeers: [{ peerId: "p_guest_xkw1", shortId: "XKWWTB", requestedAt: nowMs }],
    activePeers: [],
  });
  await waitFor(
    () =>
      (m1.getPeerOpsSnapshot().remoteRosters[n3.id.nodeId]?.pendingPeers?.length || 0) === 1 &&
      (m2.getPeerOpsSnapshot().remoteRosters[n3.id.nodeId]?.pendingPeers?.length || 0) === 1,
    "guest knock broadcast to all peers"
  );
  assert.equal(m2.sendGuestDecision(n3.id.nodeId, "p_guest_xkw1", "admit"), true);
  await waitFor(
    () => events.n3.guest.some((g) => g.peerId === "p_guest_xkw1" && g.action === "admit"),
    "n3 receives remote admit decision from n2"
  );

  // 3. n1 has pending SAS approval -> broadcast to n2 & n3 -> n2 triggers approve over PQC mesh!
  m1.publishLocalEnrollApprovals([
    {
      enrollId: "enr_test_123456",
      clusterId: root.clusterId,
      sasCode: "6UA-XTK",
      nodeId: n3.id.nodeId,
      requestedRole: "web",
      requestedVariant: "green",
      requestedLabel: "node-4",
      expiresAt: nowMs + 60_000,
      receivedAt: nowMs,
    },
  ]);
  await waitFor(
    () =>
      m2.getPeerOpsSnapshot().remoteEnrollApprovals.some((a) => a.enrollId === "enr_test_123456" && a.sasCode === "6UA-XTK") &&
      m3.getPeerOpsSnapshot().remoteEnrollApprovals.some((a) => a.enrollId === "enr_test_123456" && a.sasCode === "6UA-XTK"),
    "SAS approval card broadcast to all tabs"
  );
  assert.equal(m2.sendEnrollDecision(n1.id.nodeId, "enr_test_123456", "approve"), true);
  await waitFor(
    () => events.n1.enroll.some((e) => e.enrollId === "enr_test_123456" && e.action === "approve"),
    "n1 receives remote SAS approve decision from n2"
  );

  // 4. ZERO SPOF: Close n1 (control tab) completely -> n2 toggles Guest Access to "approval" -> n3 syncs!
  m1.stop();
  await waitFor(
    () => m2.getPeerOpsSnapshot().remoteEnrollApprovals.length === 0,
    "n1 remote approvals cleaned up on disconnect"
  );
  m2.publishApprovalMode("approval");
  await waitFor(
    () => m3.getPeerOpsSnapshot().approvalMode === "approval",
    "n3 syncs approval mode from n2 with n1 offline (zero SPOF)"
  );

  m2.stop();
  m3.stop();
});

test("22.5 Multi-master same-browser tab via joinLocalClusterAsMember(role control) survives tab 1 closing", async () => {
  let sharedBlob = null;
  const makeDriver = () => ({
    async readPrimaryBlob() { return sharedBlob ? structuredClone(sharedBlob) : null; },
    async writePrimaryBlob(b) { sharedBlob = structuredClone(b); },
    async deletePrimaryBlob() { sharedBlob = null; },
    async close() {},
  });

  const store1 = createClusterStore({ blobDriver: makeDriver() });
  const store2 = createClusterStore({ blobDriver: makeDriver() });
  await store1.unlockEncryptedVault("multi-master-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });

  const mgr1 = createClusterManager({ store: store1 });
  await mgr1.init();
  const c1 = await mgr1.createCluster({ name: "Peer Cluster" });

  await store2.unlockEncryptedVault("multi-master-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const mgr2 = createClusterManager({ store: store2 });
  await mgr2.init();

  const tab2 = await mgr2.joinLocalClusterAsMember(c1.clusterId, { role: "control", autoConnect: false });
  assert.notEqual(tab2.nodeId, c1.nodeIdentity.nodeId);
  assert.equal(tab2.role, "control");
  assert.equal(tab2.cert.payload.role, "control");

  // Destroy tab 1 completely -> tab 2 can still sign & publish Blue/Green routing policy!
  mgr1.destroy();
  const rec2 = await store2.getCluster(c1.clusterId, { nodeId: tab2.nodeId });
  assert.equal(rec2.isController, true, "Same-browser control tab must hold full controller capability");

  // Select cluster on mgr2 pinned to tab2 and switch Blue -> Green
  store2.setTabNodePin(c1.clusterId, tab2.nodeId);
  await mgr2.selectCluster(c1.clusterId);
  const pol = await mgr2.setBlueGreen("green");
  assert.equal(pol.payload.activeVariant, "green");
  assert.equal(pol.payload.policyEpoch, 2);
  mgr2.destroy();
});

test("22.6 Static check: zero banned punctuation in peer_ops_sync.js and share.html update banner", () => {
  for (const rel of [
    "public/__phx/cluster/peer_ops_sync.js",
    "public/__phx/cluster/ui_helpers.js",
    "public/__phx/cluster/console_traffic_tab.js",
    "public/__phx/cluster/console_traffic_flow.js",
    "public/share.html",
  ]) {
    const src = fs.readFileSync(path.resolve(rel), "utf8");
    assert.equal(BANNED_PUNCT_RE.test(src), false, `${rel} must contain zero banned punctuation`);
  }
  const shareHtml = fs.readFileSync(path.resolve("public/share.html"), "utf8");
  const bannerMatch = shareHtml.match(/<div id="update-banner"[\s\S]*?<\/div>/);
  assert.ok(bannerMatch, "share.html must include #update-banner");
  assert.ok(bannerMatch[0].includes("New version available"));
  assert.ok(bannerMatch[0].includes("Refresh"));
  assert.equal(/blue|green|node|pool/i.test(bannerMatch[0]), false, "Viewer update banner must not expose internal pool/node jargon");
});

test("22.7 Multi-master control joiner waits for peer ANNOUNCE when topologyPeerCount > 0 instead of minting rival codeEpoch=1", async () => {
  const vm2 = {
    async scanManifest() {
      const hash = "b".repeat(64);
      return {
        entries: [{ path: "config/dev.exs", size: 10, sha256: hash }],
        codeHash: hash,
      };
    },
  };
  const eng = createCodeSyncEngine({
    clusterId: "a".repeat(26),
    selfNodeId: "zzzzzzzzzzzzzzzz", // lexically higher than node-1!
    selfRole: "control",
    selfVariant: "blue",
    isController: true,
    localTag: "blue",
    joinSettleMs: 5000,
    vm: vm2,
    transport: {
      sendFrame: async () => true,
      broadcastFrame: async () => [],
      getPeers: () => [],
      getTopologyPeerCount: () => 1,
    },
  });
  await eng.start();
  const snap = eng.getSnapshot();
  assert.equal(snap.tagCodeState.blue, undefined, "Multi-master joiner with online topology peers must NOT self-seed genesis codeEpoch=1");
  eng.destroy();
});

test("22.8 Multi-master control node without local PG attaches to another control node hosting PG 17", async () => {
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const nowMs = Date.now();
  const makeCtrl = (label) => {
    const id = cryptoCore.generateNodeIdentity(nowMs);
    const cert = cryptoCore.signNodeCertificate(rootSec, rootPub, {
      clusterId: root.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(id.nodePubKeyB64),
      label,
      role: "control",
      variant: "blue",
      allowedPorts: [4000, 5432],
      issuedAt: nowMs,
      notBefore: nowMs - 60_000,
      expiresAt: nowMs + 86_400_000,
      revocationEpoch: 1,
    });
    return { id, cert, label };
  };
  const c1 = makeCtrl("node-1");
  const c2 = makeCtrl("node-2");
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const meshes = new Map();
  let c2RemotePg = null;
  let c1RemotePg = null;

  const m1 = createClusterMesh({
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    deferBeamBootstrap: true,
    sendNodeSignal: (targetId, payload) => queueMicrotask(() => meshes.get(targetId)?.handleNodeSignal(c1.id.nodeId, payload)),
    onClusterPgChange: (info) => { c1RemotePg = info; },
  });
  const m2 = createClusterMesh({
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    deferBeamBootstrap: true,
    sendNodeSignal: (targetId, payload) => queueMicrotask(() => meshes.get(targetId)?.handleNodeSignal(c2.id.nodeId, payload)),
    onClusterPgChange: (info) => { c2RemotePg = info; },
  });
  meshes.set(c1.id.nodeId, m1);
  meshes.set(c2.id.nodeId, m2);

  m1.start({ clusterId: root.clusterId, nodeId: c1.id.nodeId, role: "control", nodeCert: c1.cert, nodeSecretKeyB64: c1.id.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  m2.start({ clusterId: root.clusterId, nodeId: c2.id.nodeId, role: "control", nodeCert: c2.cert, nodeSecretKeyB64: c2.id.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  m1.setLocalPgProvider({ active: true, dbName: "demo_dev" });

  const topo = [
    { nodeId: c1.id.nodeId, role: "control", variant: "blue", label: "node-1" },
    { nodeId: c2.id.nodeId, role: "control", variant: "blue", label: "node-2" },
  ];
  m1.syncTopology(topo);
  m2.syncTopology(topo);

  const deadline = Date.now() + 2000;
  while (Date.now() < deadline && !c2RemotePg) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.ok(c2RemotePg && c2RemotePg.active && c2RemotePg.providerNodeId === c1.id.nodeId, "Second control tab without local PG must attach to node-1 shared PG 17");
  assert.equal(c1RemotePg, null, "Hosting control tab must remain on its own local PG 17");
  m1.stop();
  m2.stop();
});

test("22.9 Non-vault web node relays Switch Blue/Green and Sync Tag commands over encrypted PQC mesh to online control peer", async () => {
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const nowMs = Date.now();
  const makeNode = (label, role, variant) => {
    const id = cryptoCore.generateNodeIdentity(nowMs);
    const cert = cryptoCore.signNodeCertificate(rootSec, rootPub, {
      clusterId: root.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(id.nodePubKeyB64),
      label,
      role,
      variant,
      allowedPorts: role === "db" ? [] : [4000, 5432],
      issuedAt: nowMs,
      notBefore: nowMs - 60_000,
      expiresAt: nowMs + 86_400_000,
      revocationEpoch: 1,
    });
    return { id, cert, role, variant, label };
  };
  const nCtrl = makeNode("node-1", "control", "blue");
  const nWeb = makeNode("node-3", "web", "green");
  const nDb = makeNode("db-1", "db", "primary");

  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const meshes = new Map();
  const executed = [];

  const mk = (node, extra = {}) => {
    const m = createClusterMesh({
      RTCPeerConnectionImpl: MockRTCPeerConnection,
      deferBeamBootstrap: true,
      sendNodeSignal: (targetId, payload) =>
        queueMicrotask(() => meshes.get(targetId)?.handleNodeSignal(node.id.nodeId, payload)),
      ...extra,
    });
    meshes.set(node.id.nodeId, m);
    m.start({
      clusterId: root.clusterId,
      nodeId: node.id.nodeId,
      role: node.role,
      nodeCert: node.cert,
      nodeSecretKeyB64: node.id.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    return m;
  };

  const mCtrl = mk(nCtrl, {
    onRemoteAdminCmd: async ({ fromNodeId, cmd, args }) => {
      executed.push({ fromNodeId, cmd, args });
      if (cmd === "syncTagFrom" && args.targetTag === "bad") throw new Error("Cannot rebase live tag");
    },
  });
  const mWeb = mk(nWeb);
  const mDb = mk(nDb);

  const topo = [nCtrl, nWeb, nDb].map((n) => ({ nodeId: n.id.nodeId, role: n.role, variant: n.variant, label: n.label }));
  mCtrl.syncTopology(topo);
  mWeb.syncTopology(topo);
  mDb.syncTopology(topo);

  const deadline = Date.now() + 2000;
  while (Date.now() < deadline && !mWeb.hasOnlineControlPeer()) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(mWeb.hasOnlineControlPeer(), true, "Web peer must detect online control peer over PQC mesh");

  const ack1 = await mWeb.sendAdminCmd("setBlueGreen", { variant: "green" });
  assert.equal(ack1.ok, true);
  assert.equal(executed.length, 1);
  assert.equal(executed[0].cmd, "setBlueGreen");
  assert.equal(executed[0].args.variant, "green");

  await assert.rejects(
    () => mWeb.sendAdminCmd("syncTagFrom", { targetTag: "bad", sourceTag: "green" }),
    /Cannot rebase live tag/
  );
  await assert.rejects(() => mDb.sendAdminCmd("setBlueGreen", { variant: "blue" }), /Connect to the cluster/);

  // Once control peer disconnects, hasOnlineControlPeer drops to false and command fails cleanly
  mCtrl.stop();
  const d2 = Date.now() + 2000;
  while (Date.now() < d2 && mWeb.hasOnlineControlPeer()) {
    await new Promise((r) => setTimeout(r, 15));
  }
  assert.equal(mWeb.hasOnlineControlPeer(), false);
  await assert.rejects(() => mWeb.sendAdminCmd("setBlueGreen", { variant: "blue" }), /cluster key is online/i);

  mWeb.stop();
  mDb.stop();
});

test("22.10 Enrollment db=pg hint round-trips cleanly and resolveBootPresetConfig preboots PG 17 for joiners/tab-2 while blocking sandboxes", () => {
  const root = cryptoCore.generateClusterRoot();
  const { enrollId, enrollSecret } = cryptoCore.generateEnrollmentSecret();
  const url = cryptoCore.buildEnrollmentUrl("https://staging.phx.page", {
    enrollId,
    enrollSecret,
    clusterId: root.clusterId,
    rootPubHash: root.rootPubHash,
    role: "web",
    variant: "green",
    label: "node-3",
    db: "pg",
  });
  assert.ok(url.includes("db=pg"), "Enrollment URL must include db=pg when cluster uses PG 17");
  const parsed = cryptoCore.parseEnrollmentLocation(url);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.db, "pg");

  const fakeManifest = {
    postgres: { url: "https://images.example/pg17.erofs", sha256: "1".repeat(64) },
    presets: {
      "4c-1g": {
        cpus: 4,
        memoryMiB: 1024,
        shm: true,
        url: "https://images.example/sqlite.kwsnap",
        postgres: { url: "https://images.example/pg.kwsnap", rawSha256: "2".repeat(64) },
      },
    },
  };

  // Fresh Incognito / 2nd device joiner (owns fresh OPFS, lastDbPref null, db=pg) preboots PG 17 snapshot -> zero compile!
  const incognitoJoinerPlan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest: fakeManifest,
    crossOriginIsolated: true,
    usePersistentOpfsDisk: true,
    effectiveForceTemporary: false,
    sandboxStorageLocked: false,
    lastDbPref: null,
    clusterJoinPrefersPg: true,
  });
  assert.equal(incognitoJoinerPlan.usePgPreboot, true, "Fresh Incognito / 2nd device PG joiner must preboot PG 17 snapshot");

  // Joiner with db=pg (no OPFS disk) preboots PG 17 snapshot -> zero compile!
  const joinerPlan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest: fakeManifest,
    crossOriginIsolated: true,
    usePersistentOpfsDisk: false,
    effectiveForceTemporary: false,
    sandboxStorageLocked: false,
    lastDbPref: null,
    clusterJoinPrefersPg: true,
  });
  assert.equal(joinerPlan.usePgPreboot, true, "PG cluster joiner must boot from precompiled PG 17 snapshot");

  // Same-browser tab 2 (no OPFS lock, lastDbPref === postgres) preboots PG 17 snapshot -> zero compile!
  const tab2Plan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest: fakeManifest,
    crossOriginIsolated: true,
    usePersistentOpfsDisk: false,
    effectiveForceTemporary: false,
    sandboxStorageLocked: false,
    lastDbPref: "postgres",
    clusterJoinPrefersPg: false,
  });
  assert.equal(tab2Plan.usePgPreboot, true, "Same-browser tab 2 with PG pref must boot from precompiled PG 17 snapshot");

  // Sandboxed / untrusted-import temporary boot MUST NEVER enable usePgPreboot
  const sandboxPlan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest: fakeManifest,
    crossOriginIsolated: true,
    usePersistentOpfsDisk: false,
    effectiveForceTemporary: true,
    sandboxStorageLocked: true,
    lastDbPref: "postgres",
    clusterJoinPrefersPg: true,
  });
  assert.equal(sandboxPlan.usePgPreboot, false, "Sandboxed / forced-temporary boot must strictly forbid PG preboot");
});

test("22.11 syncClusterPgWithCurrentState never advertises ephemeral secondary tab PG while advertising OPFS primary PG", async () => {
  const { createClusterPgEnvSync } = await import(
    "../../public/__phx/ide/share/cluster_pg_env_sync.js"
  );
  const makeSyncHarness = ({ opfsMountedInVm, opfsHeldByOtherTab, joinPrefersPgPreboot = false, providers = [] }) => {
    const advertised = [];
    const ctx = {
      state: {
        bootGen: 1,
        vm: {},
        opfsWorkspaceInitDone: true,
        joinPrefersPgPreboot,
        workspaceDbInstance: null,
        clusterManagerInstance: {
          notifyCodeSyncVmReady: () => {},
          setLocalPgProvider: (info) => advertised.push(info),
          getState: () => st,
        },
      },
      stores: {
        dbStore: {
          getLastDbInfo: () => ({
            engine: "postgres",
            postgresRunning: true,
            dbName: "demo_dev",
            remoteClusterPg: null,
          }),
        },
        storageStore: {
          getState: () => ({ opfsMountedInVm, opfsHeldByOtherTab }),
        },
        fileBus: { runWorkspaceExclusive: (_tag, fn) => fn() },
      },
      actions: {},
      modules: {},
    };
    const st = {
      connectionState: "connected",
      activeCluster: { clusterId: "c1", nodeId: "n1", role: "control", variant: "blue" },
      nodes: [{ nodeId: "n1" }, { nodeId: "n2" }],
      mesh: { localSlot: "blue", pg: { providing: false, remote: null, providers } },
    };
    const ctrl = createClusterPgEnvSync(ctx);
    ctrl.syncClusterPgWithCurrentState(st);
    return advertised;
  };

  assert.equal(
    makeSyncHarness({ opfsMountedInVm: false, opfsHeldByOtherTab: true }).length,
    0,
    "Same-browser secondary tab holding no OPFS must NOT advertise ephemeral local PG"
  );
  assert.equal(
    makeSyncHarness({ opfsMountedInVm: false, opfsHeldByOtherTab: false, joinPrefersPgPreboot: true }).length,
    0,
    "PG joiner tab must NOT advertise ephemeral local PG"
  );
  assert.equal(
    makeSyncHarness({ opfsMountedInVm: true, opfsHeldByOtherTab: false, providers: [{ nodeId: "n0", isSelf: false }] }).length,
    0,
    "Node must NOT advertise duplicate local PG when a remote PG provider is already active"
  );
  const primaryAdv = makeSyncHarness({ opfsMountedInVm: true, opfsHeldByOtherTab: false });
  assert.equal(primaryAdv.length, 1, "OPFS primary control node MUST advertise its real PostgreSQL 17");
  assert.deepEqual(primaryAdv[0], { active: true, dbName: "demo_dev" });
});

test("22.12 Smart code-sync post-apply skips redundant mix deps.get and restarts for satisfied deps, config/test.exs, and fallback-only dev.exs", async () => {
  const { classifyPostApply, resolveSmartPostApplyPlan } = await import(
    "../../public/cluster_code_sync.js"
  );

  // config/test.exs alone never restarts dev Phoenix
  assert.deepEqual(classifyPostApply(["config/test.exs"]), {
    migrate: false,
    tier: "none",
    fetchDeps: false,
  });

  // mix.lock alone with depsStatus === ok -> zero fetchDeps, zero restart!
  assert.deepEqual(resolveSmartPostApplyPlan(["mix.lock"], { depsStatus: "ok" }), {
    migrate: false,
    tier: "none",
    fetchDeps: false,
  });

  // mix.lock + lib/home_live.ex with depsStatus === ok -> hot recompile only, zero restart!
  assert.deepEqual(
    resolveSmartPostApplyPlan(["mix.lock", "lib/demo_web/live/home_live.ex"], { depsStatus: "ok" }),
    { migrate: false, tier: "recompile", fetchDeps: false }
  );

  // deps-only mix.exs diff + mix.lock with depsStatus === ok -> zero fetchDeps, zero restart!
  const prevMix = `defmodule Demo.MixProject do\n  def project, do: [app: :demo]\n  defp deps do\n    [{:phoenix, "~> 1.8"}]\n  end\nend\n`;
  const nextMix = `defmodule Demo.MixProject do\n  def project, do: [app: :demo]\n  defp deps do\n    [{:phoenix, "~> 1.8"}, {:postgrex, "~> 0.23.0"}]\n  end\nend\n`;
  assert.deepEqual(
    resolveSmartPostApplyPlan(["mix.exs", "mix.lock"], {
      depsStatus: "ok",
      prevMixExs: prevMix,
      nextMixExs: nextMix,
    }),
    { migrate: false, tier: "none", fetchDeps: false }
  );

  // Truly missing dep (depsStatus === needs_fetch) MUST still fetch deps & restart!
  assert.deepEqual(
    resolveSmartPostApplyPlan(["mix.exs", "mix.lock"], {
      depsStatus: "needs_fetch",
      prevMixExs: prevMix,
      nextMixExs: nextMix,
    }),
    { migrate: false, tier: "restart", fetchDeps: true }
  );

  // Fallback-only config/dev.exs diff when DATABASE_URL is used -> zero restart!
  const devA = `config :demo, Demo.Repo,\n  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/example_task_board_dev"\n`;
  const devB = `config :demo, Demo.Repo,\n  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/my_custom_proj_dev"\n`;
  assert.deepEqual(
    resolveSmartPostApplyPlan(["config/dev.exs", "config/test.exs"], {
      depsStatus: "ok",
      prevDevExs: devA,
      nextDevExs: devB,
    }),
    { migrate: false, tier: "none", fetchDeps: false }
  );

  // Real config/dev.exs change (e.g. pool_size) MUST still restart!
  const devC = devB + "  pool_size: 10\n";
  assert.deepEqual(
    resolveSmartPostApplyPlan(["config/dev.exs"], {
      depsStatus: "ok",
      prevDevExs: devA,
      nextDevExs: devC,
    }),
    { migrate: false, tier: "restart", fetchDeps: false }
  );
});

test("22.13 attachRemoteClusterPostgres fast path hot-rebinds Demo.Repo to :15432 with ZERO Phoenix restart and falls back cleanly on error", async () => {
  const { createClusterPgBridge } = await import(
    "../../public/__phx/ide/workspace/cluster_pg_bridge.js"
  );
  let restartCalls = 0;
  let stopPgCalls = 0;
  const hotRebindCalls = [];
  const makeCtx = (hotOk) => ({
    state: {
      remoteClusterPg: null,
      clusterCustomEnv: {},
      clusterEffectiveSlot: "blue",
      manualPostgresMode: false,
      activeProject: { slug: "task-board", dbEngine: "postgres", dbDeleted: false },
    },
    assertNotDisposed: () => {},
    isControllerDisposed: () => false,
    inspectProjectRepoInternal: async () => ({ adapter: "postgres" }),
    writePhxEnvFile: async () => {},
    resumeDemoRepoPg: async (dbName, opts) => {
      hotRebindCalls.push({ dbName, opts });
      return { ok: hotOk };
    },
    stopPostgresInternal: async () => {
      stopPgCalls += 1;
    },
    restartPhoenixInternal: async () => {
      restartCalls += 1;
      return { ok: true };
    },
    inspectDatabaseInternal: async () => ({ engine: "postgres", remoteClusterPg: true }),
  });

  // Hot-rebind succeeds -> 0 Phoenix restarts!
  const b1 = createClusterPgBridge(makeCtx(true));
  const r1 = await b1._attachRemoteClusterPostgresInternal({
    host: "127.0.0.1",
    port: 15432,
    dbName: "demo_dev",
    providerNodeId: "node-1",
    slot: "green",
  });
  assert.equal(r1.ok, true);
  assert.equal(r1.hotRebound, true);
  assert.equal(restartCalls, 0, "Hot-rebind path MUST NOT restart Phoenix!");
  assert.equal(stopPgCalls, 1, "Unused local temporary PG must be stopped");
  assert.equal(hotRebindCalls[0].opts.port, 15432);
  assert.equal(hotRebindCalls[0].opts.runMigrations, false);
  assert.equal(hotRebindCalls[0].opts.slot, "green");

  // Hot-rebind fails (e.g. custom repo) -> automatic fallback to Phoenix restart!
  const b2 = createClusterPgBridge(makeCtx(false));
  const r2 = await b2._attachRemoteClusterPostgresInternal({
    host: "127.0.0.1",
    port: 15432,
    dbName: "demo_dev",
    providerNodeId: "node-1",
    slot: "green",
  });
  assert.equal(r2.ok, true);
  assert.equal(r2.hotRebound, false);
  assert.equal(restartCalls, 1, "Fallback path must restart Phoenix cleanly");

  // Slot-only change with empty custom env MUST NOT restart Phoenix!
  let slotBeamCalls = 0;
  const ctxSlot = makeCtx(true);
  ctxSlot.state.clusterEffectiveSlot = "";
  ctxSlot.setClusterSlotInBeam = async () => {
    slotBeamCalls += 1;
    return { ok: true };
  };
  const b3 = createClusterPgBridge(ctxSlot);
  const slotOnlyRes = await b3._setClusterCustomEnvInternal({}, { slot: "blue", restartIfChanged: true });
  assert.equal(slotOnlyRes.changed, true);
  assert.equal(slotOnlyRes.restart, null, "Slot-only update with unchanged custom env must NOT restart Phoenix");
  assert.equal(slotBeamCalls, 1, "Slot-only update should sync PHX_CLUSTER_SLOT in BEAM");
  const realEnvRes = await b3._setClusterCustomEnvInternal(
    { FEATURE_FLAG: "on" },
    { slot: "blue", restartIfChanged: true }
  );
  assert.equal(realEnvRes.changed, true);
  assert.equal(restartCalls, 2, "Real custom env change must still restart Phoenix");
});
