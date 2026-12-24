import test from "node:test";
import assert from "node:assert/strict";

import * as Y from "../../public/vendor/yjs.min.mjs";
import { computeContentRevision } from "../../public/__phx/mcp/mcp_diff.js";
import { createAgentPresenceBus } from "../../public/__phx/mcp/mcp_presence.js";
import { createMcpToolExecutor } from "../../public/__phx/mcp/mcp_tools.js";
import { createMcpDispatcher } from "../../public/__phx/mcp/mcp_dispatcher.js";
import {
  selectPoolWriteCoordinator,
  createWriteLeaseSyncController,
} from "../../public/__phx/cluster/write_lease_sync.js";
import { MESH_MSG_WRITE_LEASE_REQ, MESH_MSG_WRITE_LEASE_ACK } from "../../public/__phx/cluster/mesh_codec.js";
import { createCrdtBufferSync, MESH_MSG_TAG_CODE_CRDT, decodeCrdtFrame } from "../../public/__phx/cluster/crdt_buffer_sync.js";
import { applyTextToYText } from "../../public/__phx/ide/editor/cm6_yjs_binding.js";
import { assertNoCrossNodeAdvance, createMcpClusterWriteGuard } from "../../public/__phx/mcp/mcp_cluster_write_guard.js";

function extractWrappedJson(contentBlockText) {
  const m = String(contentBlockText || "").match(
    /^<untrusted_data_[0-9a-f]+[^>]*>\n([\s\S]*)\n<\/untrusted_data_[0-9a-f]+>$/
  );
  assert.ok(m, "Response must be wrapped in untrusted_data nonce envelope");
  return JSON.parse(m[1]);
}

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text ?? ""));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

test("M5.1 selectPoolWriteCoordinator deterministically picks same-pool leader and ignores db/other-pool nodes", () => {
  assert.equal(selectPoolWriteCoordinator({ connectionState: "disconnected" }).needed, false);

  // Lone node in blue (green + db peers must not force coordination)
  const lone = selectPoolWriteCoordinator({
    connectionState: "connected",
    activeCluster: { nodeId: "nodeblueaaaaaaaa", role: "control", variant: "blue", label: "node-1" },
    nodes: [
      { nodeId: "nodeblueaaaaaaaa", role: "control", variant: "blue", label: "node-1", online: true },
      { nodeId: "nodegreenaaaaaaa", role: "web", variant: "green", label: "node-g", online: true },
      { nodeId: "nodedbaaaaaaaaaa", role: "db", variant: "blue", label: "db-1", online: true },
    ],
  });
  assert.equal(lone.needed, false);

  // Two blue nodes (control + web): both agree control is coordinator regardless of array order
  const roster = [
    { nodeId: "nodewebbaaaaaaaa", role: "web", variant: "blue", label: "node-2", online: true },
    { nodeId: "nodectrlaaaaaaaa", role: "control", variant: "blue", label: "node-1", online: true },
  ];
  const fromCtrl = selectPoolWriteCoordinator({
    connectionState: "connected",
    activeCluster: { nodeId: "nodectrlaaaaaaaa", role: "control", variant: "blue", label: "node-1" },
    nodes: roster,
  });
  const fromWeb = selectPoolWriteCoordinator({
    connectionState: "connected",
    activeCluster: { nodeId: "nodewebbaaaaaaaa", role: "web", variant: "blue", label: "node-2" },
    nodes: roster.slice().reverse(),
  });
  assert.equal(fromCtrl.needed, true);
  assert.equal(fromCtrl.coordinatorNodeId, "nodectrlaaaaaaaa");
  assert.equal(fromCtrl.isSelfCoordinator, true);
  assert.equal(fromWeb.needed, true);
  assert.equal(fromWeb.coordinatorNodeId, "nodectrlaaaaaaaa");
  assert.equal(fromWeb.isSelfCoordinator, false);
});

test("M5.2 PQC write lease serializes same-path contention, allows parallel distinct paths, blocks db/forged release, and frees on disconnect", async () => {
  const nodes = new Map();
  function wireNode(nodeId, role = "web") {
    const peers = new Map();
    const ctrl = createWriteLeaseSyncController({
      getState: () => ({ active: true, myRole: role, myNodeId: nodeId }),
      getPeer: (pid) => peers.get(pid) || null,
      sendMeshControlFrame: (peer, msgType, _a, _b, payload) => {
        const target = nodes.get(peer.nodeId);
        if (!target) return;
        const senderPeer = target.peers.get(nodeId);
        if (senderPeer) {
          queueMicrotask(() => target.ctrl.handleFrame(senderPeer, msgType, payload));
        }
      },
    });
    const entry = { nodeId, role, peers, ctrl };
    nodes.set(nodeId, entry);
    return entry;
  }
  function connect(a, b) {
    a.peers.set(b.nodeId, { nodeId: b.nodeId, closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: b.role } } });
    b.peers.set(a.nodeId, { nodeId: a.nodeId, closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: a.role } } });
  }

  const n1 = wireNode("nodectrlaaaaaaaa", "control");
  const n2 = wireNode("nodewebbaaaaaaaa", "web");
  const nDb = wireNode("nodedbaaaaaaaaaa", "db");
  connect(n1, n2);
  connect(n1, nDb);

  // Parallel acquire on DIFFERENT paths succeeds immediately without blocking
  const lA = await n1.ctrl.acquireWriteLease({ coordinatorNodeId: n1.nodeId, tag: "blue", paths: ["lib/a.ex"] });
  const lB = await n2.ctrl.acquireWriteLease({ coordinatorNodeId: n1.nodeId, tag: "blue", paths: ["lib/b.ex"] });
  assert.ok(lA.leaseId && lB.leaseId);

  // Contended acquire on SAME path queues n2 until n1 releases (and forged release by n2 is ignored!)
  let n2Granted = false;
  const n2Wait = n2.ctrl.acquireWriteLease({ coordinatorNodeId: n1.nodeId, tag: "blue", paths: ["lib/a.ex"] }).then((res) => {
    n2Granted = true;
    return res;
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(n2Granted, false, "n2 must wait while n1 holds lease on lib/a.ex");

  // Forged release by n2 for n1's leaseId MUST NOT unlock lib/a.ex
  n2.ctrl.releaseWriteLease({ coordinatorNodeId: n1.nodeId, tag: "blue", leaseId: lA.leaseId, paths: ["lib/a.ex"] });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(n2Granted, false, "Non-holder release must be ignored");

  // Legitimate release by n1 passes committed revision metadata directly to n2
  const sha1 = await sha256Hex("new_content");
  n1.ctrl.releaseWriteLease({
    coordinatorNodeId: n1.nodeId, tag: "blue", leaseId: lA.leaseId, paths: ["lib/a.ex"],
    committedByPath: { "lib/a.ex": { sha256: sha1, revision: "rev_1111222233334444" } },
    authorLabel: "node-1",
  });
  const lA2 = await n2Wait;
  assert.equal(n2Granted, true);
  assert.equal(lA2.latestByPath["lib/a.ex"].sha256, sha1);
  assert.equal(lA2.latestByPath["lib/a.ex"].authorLabel, "node-1");

  // Disconnecting n2 immediately frees lA2 so n1 can acquire without waiting for TTL!
  const n1Reacquire = n1.ctrl.acquireWriteLease({ coordinatorNodeId: n1.nodeId, tag: "blue", paths: ["lib/a.ex"] });
  n1.ctrl.onPeerDisconnected(n2.nodeId);
  const lA3 = await n1Reacquire;
  assert.ok(lA3.leaseId);

  // DB peer acquire is ignored (no ACK)
  let dbAck = false;
  nDb.ctrl.handleFrame = () => { dbAck = true; };
  n1.ctrl.handleFrame(n1.peers.get(nDb.nodeId), MESH_MSG_WRITE_LEASE_REQ, new TextEncoder().encode(JSON.stringify({
    reqId: "req_db_1", action: "acquire", tag: "blue", paths: ["lib/c.ex"],
  })));
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(dbAck, false, "DB peers must never acquire write leases");

  n1.ctrl.resetOnStop();
  n2.ctrl.resetOnStop();
  nDb.ctrl.resetOnStop();
});

test("M5.3 Two-node concurrent vm_apply_patch on same file prevents silent overwrite (winner commits, loser gets Revision conflict, retry merges cleanly)", async () => {
  const initialLines = Array.from({ length: 30 }, (_, i) => `line_${i + 1} = ${i + 1}`).join("\n") + "\n";
  const initialSha = await sha256Hex(initialLines);
  const rev0 = await computeContentRevision(initialLines);

  const meshNodes = new Map();
  function makeClusterNode({ nodeId, role, label, otherNodeId, otherRole, otherLabel }) {
    const files = new Map([["lib/demo/tasks.ex", initialLines]]);
    const manifestShas = new Map([["lib/demo/tasks.ex", initialSha]]);
    let codeEpoch = 1;
    let applyingRemote = false;
    const peers = new Map();
    const leaseCtrl = createWriteLeaseSyncController({
      getState: () => ({ active: true, myRole: role, myNodeId: nodeId }),
      getPeer: (pid) => peers.get(pid) || null,
      sendMeshControlFrame: (peer, msgType, _a, _b, payload) => {
        const target = meshNodes.get(peer.nodeId);
        if (!target) return;
        const senderPeer = target.peers.get(nodeId);
        if (senderPeer) {
          setTimeout(() => target.leaseCtrl.handleFrame(senderPeer, msgType, payload), 5);
        }
      },
    });

    const clusterState = {
      connectionState: "connected",
      activeCluster: { nodeId, role, variant: "blue", label },
      routingPolicy: null,
      nodes: [
        { nodeId, role, variant: "blue", label, online: true },
        { nodeId: otherNodeId, role: otherRole, variant: "blue", label: otherLabel, online: true },
      ],
    };

    const codeSyncEngine = {
      getLocalManifest: () => Array.from(manifestShas.entries()).map(([p, sha256]) => ({ path: p, size: (files.get(p) || "").length, sha256 })),
      getLocalCodeHash: () => manifestShas.get("lib/demo/tasks.ex") || "",
      isApplyingRemoteCodeSync: () => applyingRemote,
      getFsmState: () => ({ phase: "converged" }),
      getSnapshot: () => ({ localTag: "blue", localSyncState: applyingRemote ? "syncing" : "idle", tagCodeState: { blue: { codeEpoch } } }),
    };

    // Simulate async TAG_CODE_DELTA propagation to peer over WebRTC (~25ms)
    async function flushLocalCodeSync() {
      const content = files.get("lib/demo/tasks.ex");
      const sha = await sha256Hex(content);
      manifestShas.set("lib/demo/tasks.ex", sha);
      codeEpoch += 1;
      const peerNode = meshNodes.get(otherNodeId);
      if (peerNode) {
        const myEp = codeEpoch;
        setTimeout(() => peerNode.receiveRemoteDelta("lib/demo/tasks.ex", content, sha, myEp), 25);
      }
      return { codeEpoch };
    }

    const clusterManager = {
      getState: () => clusterState,
      getCodeSyncEngine: () => codeSyncEngine,
      flushLocalCodeSync,
      acquirePoolWriteLease: async ({ paths, waitTimeoutMs, signal }) => {
        const info = selectPoolWriteCoordinator(clusterState);
        if (!info.needed) return { coordinated: false, ...info };
        const lease = await leaseCtrl.acquireWriteLease({ coordinatorNodeId: info.coordinatorNodeId, tag: info.tag, paths, waitTimeoutMs, signal });
        return { coordinated: true, ...info, ...lease };
      },
      releasePoolWriteLease: (lease, commitInfo) =>
        lease?.coordinated && lease.leaseId ? leaseCtrl.releaseWriteLease({ ...lease, ...commitInfo }) : false,
    };

    let mutexChain = Promise.resolve();
    const mockCtx = {
      doc: { visibilityState: "visible" },
      win: { fetch: async () => ({ status: 200, type: "basic", text: async () => "OK" }) },
      stores: {
        fileBus: {
          runWorkspaceExclusive: (_k, fn) => {
            const next = mutexChain.then(fn, fn);
            mutexChain = next.catch(() => {});
            return next;
          },
          evictCodeSyncCacheAndNotify: () => {},
        },
      },
      state: {
        vm: {
          exec: async (_sh, args) => {
            const cmd = String(args?.[1] || "");
            const m = cmd.match(/set -- '(\/workspace\/app\/[^']+)'/);
            const rel = m ? m[1].slice("/workspace/app/".length) : "";
            if (cmd.includes("echo EXISTS || echo MISSING")) return { exitCode: 0, stdout: files.has(rel) ? "EXISTS\n" : "MISSING\n", stderr: "" };
            if (cmd.includes("head -c")) return files.has(rel) ? { exitCode: 0, stdout: files.get(rel), stderr: "" } : { exitCode: 2, stdout: "", stderr: "missing" };
            return { exitCode: 0, stdout: "", stderr: "" };
          },
        },
        phoenixServerState: "ready",
        workbenchInstance: {
          getDirtyOpenPaths: () => [],
          syncExternalFile: () => "not_open",
          getActiveCrdtDocKey: () => null,
        },
        vmFileOps: {
          listFiles: async () => Array.from(files.keys()),
          writeFile: async (rel, content) => { files.set(rel, content); return { ok: true }; },
        },
        clusterManagerInstance: clusterManager,
      },
      actions: {},
    };

    const presence = createAgentPresenceBus();
    const executor = createMcpToolExecutor({ ctx: mockCtx });
    const dispatcher = createMcpDispatcher({
      executor, presence,
      getTrustState: () => ({ isSandboxOrigin: false, sessionTaintedByUntrustedImport: false, sandboxStorageLocked: false, apiKeysLockedByUntrusted: false }),
      getClusterSnapshot: () => ({ connected: true }),
    });
    dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });

    const nodeObj = {
      nodeId, role, files, manifestShas, peers, leaseCtrl, presence, dispatcher,
      receiveRemoteDelta(rel, content, sha, remoteEpoch) {
        applyingRemote = true;
        setTimeout(() => {
          if (remoteEpoch >= codeEpoch) {
            files.set(rel, content);
            manifestShas.set(rel, sha);
            codeEpoch = remoteEpoch;
          }
          applyingRemote = false;
        }, 10);
      },
    };
    meshNodes.set(nodeId, nodeObj);
    return nodeObj;
  }

  const node1 = makeClusterNode({ nodeId: "nodectrlaaaaaaaa", role: "control", label: "node-1", otherNodeId: "nodewebbaaaaaaaa", otherRole: "web", otherLabel: "node-2" });
  const node2 = makeClusterNode({ nodeId: "nodewebbaaaaaaaa", role: "web", label: "node-2", otherNodeId: "nodectrlaaaaaaaa", otherRole: "control", otherLabel: "node-1" });
  node1.peers.set(node2.nodeId, { nodeId: node2.nodeId, closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: "web" } } });
  node2.peers.set(node1.nodeId, { nodeId: node1.nodeId, closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: "control" } } });

  await node1.dispatcher.dispatchPayload({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "Codex" } } }, { mcpSessionId: "n1_c1" });
  await node2.dispatcher.dispatchPayload({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "Codex" } } }, { mcpSessionId: "n2_c1" });

  // Concurrent cross-node patches on line 3 vs line 25 from exact same rev0!
  const [res1, res2] = await Promise.all([
    node1.dispatcher.dispatchPayload({
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "vm_apply_patch", arguments: { path: "lib/demo/tasks.ex", expected_revision: rev0, edits: [{ old_text: "line_3 = 3", new_text: "line_3 = 3 # alpha" }] } },
    }, { mcpSessionId: "n1_c1" }),
    node2.dispatcher.dispatchPayload({
      jsonrpc: "2.0", id: 2, method: "tools/call",
      params: { name: "vm_apply_patch", arguments: { path: "lib/demo/tasks.ex", expected_revision: rev0, edits: [{ old_text: "line_25 = 25", new_text: "line_25 = 25 # beta" }] } },
    }, { mcpSessionId: "n2_c1" }),
  ]);

  // Exactly ONE succeeds and the OTHER gets an explicit Revision conflict (NEVER both ok with silent overwrite!)
  const ok1 = !res1.result.isError;
  const ok2 = !res2.result.isError;
  assert.notEqual(ok1, ok2, "Exactly one concurrent cross-node edit must win and the other must receive conflict");
  const winnerRes = ok1 ? res1 : res2;
  const loserRes = ok1 ? res2 : res1;
  assert.match(loserRes.result.content[0].text, /Revision conflict/);
  const winnerData = extractWrappedJson(winnerRes.result.content[0].text);
  assert.equal(winnerData.ok, true);

  // Wait briefly for replication to settle and verify BOTH nodes hold winner's commit
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(node1.files.get("lib/demo/tasks.ex"), node2.files.get("lib/demo/tasks.ex"));
  const expectedMarker = ok1 ? "# alpha" : "# beta";
  assert.match(node1.files.get("lib/demo/tasks.ex"), new RegExp(expectedMarker));

  // Now the losing node re-reads the converged revision and applies its edit cleanly -> BOTH changes preserved on BOTH disks!
  const loserNode = ok1 ? node2 : node1;
  const loserSid = ok1 ? "n2_c1" : "n1_c1";
  const loserEdit = ok1
    ? { old_text: "line_25 = 25", new_text: "line_25 = 25 # beta" }
    : { old_text: "line_3 = 3", new_text: "line_3 = 3 # alpha" };
  const retryRes = await loserNode.dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: { name: "vm_apply_patch", arguments: { path: "lib/demo/tasks.ex", expected_revision: winnerData.revision, edits: [loserEdit] } },
  }, { mcpSessionId: loserSid });
  assert.equal(retryRes.result.isError, undefined);
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(node1.files.get("lib/demo/tasks.ex"), node2.files.get("lib/demo/tasks.ex"));
  assert.match(node1.files.get("lib/demo/tasks.ex"), /# alpha/);
  assert.match(node1.files.get("lib/demo/tasks.ex"), /# beta/);

  node1.leaseCtrl.resetOnStop();
  node2.leaseCtrl.resetOnStop();
  node1.presence.clearAll();
  node2.presence.clearAll();
});

test("M5.4 Live Yjs CRDT in-place MCP updates converge cleanly without docKey churn, and per-path pathLamport guard blocks stale buf_probe/buf_reconcile time-travel", async () => {
  // 1. applyTextToYText syncs minimal prefix/suffix diffs across two live Y.Docs cleanly across consecutive MCP edits
  const doc1 = new Y.Doc();
  const doc2 = new Y.Doc();
  doc1.on("update", (u, origin) => { if (origin !== "remote") Y.applyUpdate(doc2, u, "remote"); });
  doc2.on("update", (u, origin) => { if (origin !== "remote") Y.applyUpdate(doc1, u, "remote"); });
  const t1 = doc1.getText("content");
  const t2 = doc2.getText("content");

  const v0 = "defmodule DemoWeb.HomeLive do\n  use DemoWeb, :live_view\n\n  def render(assigns) do\n    assigns\n  end\nend\n";
  t1.insert(0, v0);
  assert.equal(t2.toString(), v0);

  const v1 = v0.replace("use DemoWeb, :live_view\n", "use DemoWeb, :live_view\n  # edit_one\n");
  applyTextToYText(t1, v1);
  assert.equal(t1.toString(), v1);
  assert.equal(t2.toString(), v1);

  const v2 = v1.replace("  def render(assigns) do\n", "  # edit_two\n  def render(assigns) do\n");
  applyTextToYText(t1, v2);
  assert.equal(t1.toString(), v2);
  assert.equal(t2.toString(), v2, "Both edits must appear in both Yjs editors without losing edit_one");

  // 1b. UTF-16 surrogate-pair safety (emoji diff must never split a high/low surrogate pair)
  const emojiBefore = "prefix 😀😀 suffix\n";
  const emojiAfter = "prefix 😀🚀 suffix\n";
  applyTextToYText(t1, emojiBefore);
  applyTextToYText(t1, emojiAfter);
  assert.equal(t1.toString(), emojiAfter);
  assert.equal(t2.toString(), emojiAfter);

  // 2. Per-path pathLamport guard prevents a lagging peer (lamport 1) from dragging an advanced peer (lamport 3) backward via buf_probe or buf_reconcile
  let lamportA = 3;
  let lamportB = 1;
  const inboxA = [];
  let syncA = null;
  let syncB = null;
  const peersFor = (otherId) => [{ nodeId: otherId, role: "web", effectiveTag: "blue", caps: ["crdt2"] }];
  syncA = createCrdtBufferSync({
    selfNodeId: "nodeaaaaaaaaaaaa", selfRole: "web", probeWaitMs: 30, reconcileIntervalMs: 0,
    getPeers: () => peersFor("nodebbbbbbbbbbbb"),
    getVerifiedRebaseEpoch: () => 0,
    getPathLamport: () => lamportA,
    sendFrame: (_pid, msgType, payload) => { syncB.handleIncomingFrame("nodeaaaaaaaaaaaa", msgType, payload); return true; },
  });
  syncB = createCrdtBufferSync({
    selfNodeId: "nodebbbbbbbbbbbb", selfRole: "web", probeWaitMs: 30, reconcileIntervalMs: 0,
    getPeers: () => peersFor("nodeaaaaaaaaaaaa"),
    getVerifiedRebaseEpoch: () => 0,
    getPathLamport: () => lamportB,
    sendFrame: (_pid, msgType, payload) => { inboxA.push(payload); syncA.handleIncomingFrame("nodebbbbbbbbbbbb", msgType, payload); return true; },
  });

  // Lagging peer B holds OLD disk v0 at lamport 1
  const openB = await syncB.openBuffer({ path: "lib/demo_web/live/home_live.ex", tag: "blue", rebaseEpoch: 0, rawBytes: v0 });
  assert.equal(openB.ok, true);

  // Advanced peer A opens converged v2 at lamport 3 -> probes B, MUST ignore B's stale lamport-1 reply
  const openA = await syncA.openBuffer({ path: "lib/demo_web/live/home_live.ex", tag: "blue", rebaseEpoch: 0, rawBytes: v2 });
  assert.equal(openA.ok, true);
  assert.equal(openA.buffer.phase, "live");
  assert.equal(openA.buffer.getText(), v2, "Peer A at lamport 3 must NOT hydrate stale v0 from lagging peer B at lamport 1");
  assert.equal(openA.buffer.isDirty(), false);

  // Even when lagging peer B runs reconcile tick, peer A at lamport 3 MUST NOT rebind backward to B's docKey
  syncB.runReconcileTick();
  assert.equal(syncA.getOpenBuffer("lib/demo_web/live/home_live.ex").getText(), v2);
  assert.equal(syncA.getOpenBuffer("lib/demo_web/live/home_live.ex").isDirty(), false);

  syncA.destroy();
  syncB.destroy();
  doc1.destroy();
  doc2.destroy();
});

test("M5.5 Write lease coordinator enforces same-tag ACL, coordinator role check, lease renewal, cancel + orphan ACK auto-release, and anti-starvation FIFO", async () => {
  let fakeNow = 100_000;
  const nodes = new Map();
  const droppedAcks = [];
  let interceptLateAckFor = null;

  function wireNode(nodeId, { role = "web", tag = "blue", isSelfCoordinator = false, peerTags = {} } = {}) {
    const peers = new Map();
    const ctrl = createWriteLeaseSyncController({
      now: () => fakeNow,
      getState: () => ({ active: true, myRole: role, myNodeId: nodeId }),
      getPeer: (pid) => peers.get(pid) || null,
      getCoordinatorContext: (_reqTag, peerId) => ({
        localTag: tag,
        peerTag: peerTags[peerId] || "",
        isSelfCoordinator,
        maxLamportCap: 1000,
      }),
      sendMeshControlFrame: (peer, msgType, _a, _b, payload) => {
        const target = nodes.get(peer.nodeId);
        if (!target) return;
        const senderPeer = target.peers.get(nodeId);
        if (!senderPeer) return;
        if (interceptLateAckFor && peer.nodeId === interceptLateAckFor && msgType === MESH_MSG_WRITE_LEASE_ACK) {
          droppedAcks.push({ target, senderPeer, msgType, payload });
          return;
        }
        queueMicrotask(() => target.ctrl.handleFrame(senderPeer, msgType, payload));
      },
    });
    const entry = { nodeId, role, tag, peers, ctrl };
    nodes.set(nodeId, entry);
    return entry;
  }
  function connect(a, b) {
    a.peers.set(b.nodeId, { nodeId: b.nodeId, closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: b.role } } });
    b.peers.set(a.nodeId, { nodeId: a.nodeId, closed: false, channel: {}, pqcState: "pqc_ready", session: { peerCert: { role: a.role } } });
  }

  const nCoord = wireNode("nodectrlaaaaaaaa", {
    role: "control", tag: "blue", isSelfCoordinator: true,
    peerTags: { nodewebbaaaaaaaa: "blue", nodewebcaaaaaaaa: "blue", nodegreenaaaaaaa: "green" },
  });
  const n2 = wireNode("nodewebbaaaaaaaa", { role: "web", tag: "blue", isSelfCoordinator: false, peerTags: { nodectrlaaaaaaaa: "blue" } });
  const n3 = wireNode("nodewebcaaaaaaaa", { role: "web", tag: "blue", isSelfCoordinator: false, peerTags: { nodectrlaaaaaaaa: "blue" } });
  const nGreen = wireNode("nodegreenaaaaaaa", { role: "web", tag: "green", isSelfCoordinator: false, peerTags: { nodectrlaaaaaaaa: "blue" } });
  connect(nCoord, n2);
  connect(nCoord, n3);
  connect(nCoord, nGreen);

  // 1. Cross-tag peer (green) is rejected when requesting blue lease
  await assert.rejects(
    () => nGreen.ctrl.acquireWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", paths: ["lib/a.ex"] }),
    /Cross-pool write lease denied/i
  );

  // 2. Non-coordinator node rejects direct acquire requests
  await assert.rejects(
    () => nCoord.ctrl.acquireWriteLease({ coordinatorNodeId: n2.nodeId, tag: "blue", paths: ["lib/a.ex"] }),
    /Not the active pool write coordinator/i
  );

  // 3. Renew extends TTL for genuine holder and rejects wrong leaseId
  const l1 = await n2.ctrl.acquireWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", paths: ["lib/a.ex"] });
  const origExp = l1.expiresAtMs;
  fakeNow += 10_000;
  const renewed = await n2.ctrl.renewWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", leaseId: l1.leaseId, paths: ["lib/a.ex"] });
  assert.equal(renewed.ok, true);
  assert.ok(renewed.expiresAtMs > origExp, "Renew must advance expiresAtMs");
  const badRenew = await n3.ctrl.renewWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", leaseId: l1.leaseId, paths: ["lib/a.ex"] });
  assert.equal(badRenew.ok, false, "Non-holder renew must fail");

  // 4. Anti-starvation FIFO: n3 queues for [lib/a.ex, lib/b.ex] while n2 holds lib/a.ex;
  //    nCoord requesting lib/b.ex MUST wait behind n3 so n3 is never starved!
  let n3Done = false;
  let coordDone = false;
  const n3Wait = n3.ctrl.acquireWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", paths: ["lib/a.ex", "lib/b.ex"] }).then((r) => { n3Done = true; return r; });
  await new Promise((r) => setTimeout(r, 20));
  const coordWait = nCoord.ctrl.acquireWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", paths: ["lib/b.ex"] }).then((r) => { coordDone = true; return r; });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(n3Done, false);
  assert.equal(coordDone, false, "Later overlapping waiter on lib/b.ex must NOT cut ahead of earlier [lib/a.ex, lib/b.ex] waiter");

  // Release n2 -> n3 gets [lib/a.ex, lib/b.ex] FIRST, coord still waits
  n2.ctrl.releaseWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", leaseId: l1.leaseId, paths: ["lib/a.ex"] });
  const l3 = await n3Wait;
  assert.equal(n3Done, true);
  assert.equal(coordDone, false);
  n3.ctrl.releaseWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", leaseId: l3.leaseId, paths: ["lib/a.ex", "lib/b.ex"] });
  const lCoord = await coordWait;
  assert.equal(coordDone, true);
  nCoord.ctrl.releaseWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", leaseId: lCoord.leaseId, paths: ["lib/b.ex"] });

  // 5. Cancel + orphan late-ACK auto-release: client aborts while coordinator ACK is in flight;
  //    when the late ACK lands, client auto-releases the orphan lease so subsequent acquires succeed immediately!
  interceptLateAckFor = n2.nodeId;
  const ac = new AbortController();
  const orphanPromise = n2.ctrl.acquireWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", paths: ["lib/orphan.ex"], signal: ac.signal });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(droppedAcks.length, 1, "Coordinator must have granted and emitted ACK before client aborts");
  ac.abort();
  await assert.rejects(() => orphanPromise, /Cancelled by MCP client/);
  interceptLateAckFor = null;
  // Deliver the late ACK now -> client must immediately emit release back to coordinator
  const delayed = droppedAcks.shift();
  delayed.target.ctrl.handleFrame(delayed.senderPeer, delayed.msgType, delayed.payload);
  await new Promise((r) => setTimeout(r, 25));
  const afterOrphan = await n3.ctrl.acquireWriteLease({ coordinatorNodeId: nCoord.nodeId, tag: "blue", paths: ["lib/orphan.ex"] });
  assert.ok(afterOrphan.leaseId, "Orphaned late ACK must auto-release on coordinator so other peers are never blocked");

  for (const n of nodes.values()) n.ctrl.resetOnStop();
});

test("M5.6 rollback_on_compile_error leaves live Yjs CRDT buffer untouched/clean and marks rolled-back new files deleted for cluster flush", async () => {
  const orig = "defmodule Demo.Tasks do\n  def ok, do: :ok\nend\n";
  const files = new Map([["lib/demo/tasks.ex", orig]]);
  const rev0 = await computeContentRevision(orig);
  const yDoc = new Y.Doc();
  const yText = yDoc.getText("content");
  yText.insert(0, orig);
  let yUpdateEvents = 0;
  yDoc.on("update", () => { yUpdateEvents += 1; });

  let flushedEntries = null;
  let compileShouldFail = true;
  let mutexChain = Promise.resolve();
  const mockCtx = {
    doc: { visibilityState: "visible" },
    win: {
      fetch: async () => ({
        status: compileShouldFail ? 500 : 200,
        type: "basic",
        text: async () => (compileShouldFail ? "** (CompileError) lib/demo/tasks.ex:2: syntax error" : "OK"),
      }),
    },
    stores: {
      fileBus: {
        runWorkspaceExclusive: (_k, fn) => {
          const next = mutexChain.then(fn, fn);
          mutexChain = next.catch(() => {});
          return next;
        },
        evictCodeSyncCacheAndNotify: () => {},
        evictCodeSyncHashCache: () => {},
      },
    },
    state: {
      vm: {
        exec: async (_sh, args) => {
          const cmd = String(args?.[1] || "");
          const m = cmd.match(/set -- '(\/workspace\/app\/[^']+)'/);
          const rel = m ? m[1].slice("/workspace/app/".length) : "";
          if (cmd.includes("echo EXISTS || echo MISSING")) return { exitCode: 0, stdout: files.has(rel) ? "EXISTS\n" : "MISSING\n", stderr: "" };
          if (cmd.includes("head -c")) return files.has(rel) ? { exitCode: 0, stdout: files.get(rel), stderr: "" } : { exitCode: 2, stdout: "", stderr: "missing" };
          if (cmd.includes("rm -f")) { files.delete(rel); return { exitCode: 0, stdout: "", stderr: "" }; }
          return { exitCode: 0, stdout: "", stderr: "" };
        },
      },
      phoenixServerState: "ready",
      workbenchInstance: {
        getDirtyOpenPaths: () => (yText.toString() !== orig ? ["lib/demo/tasks.ex"] : []),
        syncExternalFile: (rel, content) => {
          if (rel === "lib/demo/tasks.ex") applyTextToYText(yText, content);
          return "crdt_updated";
        },
        getActiveCrdtDocKey: (rel) => (rel === "lib/demo/tasks.ex" ? "dk_tasks" : null),
      },
      vmFileOps: {
        listFiles: async () => Array.from(files.keys()),
        writeFile: async (rel, content) => { files.set(rel, content); return { ok: true }; },
        deletePath: async (rel) => { files.delete(rel); return { ok: true }; },
      },
      clusterManagerInstance: {
        getState: () => ({ connectionState: "disconnected" }),
        flushLocalCodeSync: async () => { flushedEntries = new Map(files); return {}; },
      },
    },
    actions: {},
  };

  const presence = createAgentPresenceBus();
  const executor = createMcpToolExecutor({ ctx: mockCtx });
  const dispatcher = createMcpDispatcher({
    executor, presence,
    getTrustState: () => ({ isSandboxOrigin: false, sessionTaintedByUntrustedImport: false, sandboxStorageLocked: false, apiKeysLockedByUntrusted: false }),
    getClusterSnapshot: () => ({ connected: false }),
  });
  dispatcher.setPolicy({ scopes: { inspect: true, dev: true, ops: false } });
  await dispatcher.dispatchPayload({ jsonrpc: "2.0", id: 1, method: "initialize", params: { clientInfo: { name: "Codex" } } }, { mcpSessionId: "s_rb" });

  // Multi-file changeset modifying existing CRDT-open file + creating a brand new file, failing compile with rollback_on_compile_error: true
  const res = await dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 2, method: "tools/call",
    params: {
      name: "vm_apply_changeset",
      arguments: {
        rollback_on_compile_error: true,
        files: [
          { path: "lib/demo/tasks.ex", expected_revision: rev0, edits: [{ old_text: "def ok, do: :ok", new_text: "def ok, do: ???" }] },
          { path: "lib/demo/new_helper.ex", content: "defmodule Demo.NewHelper do\nend\n" },
        ],
      },
    },
  }, { mcpSessionId: "s_rb" });
  const payload = extractWrappedJson(res.result.content[0].text);
  assert.equal(payload.compiled, false);
  assert.equal(payload.rolled_back, true, "Rollback must succeed without tripping on uncommitted CRDT buffer dirty state");
  assert.equal(files.get("lib/demo/tasks.ex"), orig);
  assert.equal(files.has("lib/demo/new_helper.ex"), false, "Newly created file must be deleted on rollback");
  assert.equal(yText.toString(), orig, "Live CRDT buffer must remain completely untouched on rolled-back compile error");
  assert.equal(yUpdateEvents, 0, "Zero y_update broadcasts of broken rolled-back code");

  // Follow-up valid edit succeeds cleanly and updates the live CRDT buffer in place!
  compileShouldFail = false;
  const okRes = await dispatcher.dispatchPayload({
    jsonrpc: "2.0", id: 3, method: "tools/call",
    params: {
      name: "vm_apply_patch",
      arguments: { path: "lib/demo/tasks.ex", expected_revision: rev0, edits: [{ old_text: "def ok, do: :ok", new_text: "def ok, do: :fixed" }] },
    },
  }, { mcpSessionId: "s_rb" });
  assert.equal(okRes.result.isError, undefined);
  assert.match(yText.toString(), /:fixed/);
  assert.ok(yUpdateEvents >= 1);
  assert.equal(flushedEntries, null); // disconnected cluster does not flush

  yDoc.destroy();
  presence.clearAll();
});

test("M5.7 Per-path barrier ignores unrelated file commits, TAG_CODE_DELTA-before-y_update triggers immediate sv_req, and human Cmd+S avoids false-positive Revision conflict", async () => {
  // 1. Per-path barrier isolation: unrelated lib/b.ex advancing tag codeEpoch MUST NOT bypass barrier for lib/a.ex!
  const shaA0 = await sha256Hex("a_v0");
  const shaA1 = await sha256Hex("a_v1");
  const shaB1 = await sha256Hex("b_v1");
  let manifestA = shaA0;
  let lamportA = 4;
  let barrierCompleted = false;

  const mockMgr = {
    getState: () => ({ connectionState: "connected", activeCluster: { nodeId: "nodewebbaaaaaaaa", label: "node-2" } }),
    getMeshStatus: () => ({ active: true }),
    getCodeSyncEngine: () => ({
      isApplyingRemoteCodeSync: () => false,
      getFsmState: () => ({ phase: "converged", dirtyDiskPending: false }),
      getLocalManifest: () => [
        { path: "lib/a.ex", size: 4, sha256: manifestA },
        { path: "lib/b.ex", size: 4, sha256: shaB1 },
      ],
      getLocalCodeHash: () => "hash_unrelated_b_commit",
      getPathRegisterEntry: (p) => (p === "lib/a.ex" ? { lamport: lamportA, nodeId: "nodectrlaaaaaaaa" } : { lamport: 99, nodeId: "nodewebbaaaaaaaa" }),
    }),
    acquirePoolWriteLease: async () => ({
      coordinated: true, leaseId: "wl_test", tag: "blue", coordinatorNodeId: "nodectrlaaaaaaaa",
      expiresAtMs: Date.now() + 35_000, ttlMs: 35_000, selfLabel: "node-2",
      latestByPath: {
        "lib/a.ex": { deleted: false, sha256: shaA1, pathLamport: 5, codeHash: "hash_a1", authorNodeId: "nodectrlaaaaaaaa", authorLabel: "node-1" },
      },
    }),
    releasePoolWriteLease: () => true,
  };

  const guard = createMcpClusterWriteGuard({ ctx: { state: { clusterManagerInstance: mockMgr } } });
  const guardPromise = guard.withWriteGuard({
    paths: ["lib/a.ex"],
    runLocalCommit: async () => {
      barrierCompleted = true;
      return { result: { ok: true }, clusterFlushEntries: [] };
    },
  });
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(barrierCompleted, false, "Unrelated lib/b.ex at lamport 99 must NOT bypass waitForSyncBarrier for lib/a.ex");

  // Deliver lib/a.ex v1 -> barrier completes immediately!
  manifestA = shaA1;
  lamportA = 5;
  const guardOut = await guardPromise;
  assert.equal(barrierCompleted, true);
  assert.equal(guardOut.ok, true);

  // 2. TAG_CODE_DELTA-before-y_update: checkpointSave with same docKey + dirty buffer + peerId immediately sends sv_req!
  const sentToA = [];
  const syncB = createCrdtBufferSync({
    selfNodeId: "nodebbbbbbbbbbbb", selfRole: "web", probeWaitMs: 0, reconcileIntervalMs: 0,
    getPeers: () => [{ nodeId: "nodeaaaaaaaaaaaa", role: "web", effectiveTag: "blue", caps: ["crdt2"] }],
    getVerifiedRebaseEpoch: () => 0,
    getPathLamport: () => 5,
    sendFrame: (_pid, _msgType, payload) => {
      const dec = decodeCrdtFrame(payload);
      if (dec.ok) sentToA.push(dec.header.kind);
      return true;
    },
  });
  const opened = await syncB.openBuffer({ path: "lib/a.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "v0\n", skipProbe: true });
  sentToA.length = 0; // clear initial open sv_req
  const cp = syncB.checkpointSave("lib/a.ex", {
    docKey: opened.docKey,
    committedNormalizedSha: await sha256Hex("v1\n"),
    peerId: "nodeaaaaaaaaaaaa",
  });
  assert.equal(cp.status, "checkpointed");
  assert.equal(cp.dirty, true);
  assert.ok(sentToA.includes("sv_req"), "checkpointSave with same docKey and unarrived y_update must immediately send sv_req to committer peer");
  syncB.destroy();

  // 3. Human Cmd+S save after peer MCP edit must NOT cause false-positive Revision conflict when expected_revision is omitted!
  const peerSha = await sha256Hex("peer_v1\n");
  const humanSha = await sha256Hex("human_v2\n");
  await assert.doesNotReject(
    () => assertNoCrossNodeAdvance("lib/a.ex", undefined, "human_v2\n", true, {
      coordinated: true,
      preLeaseShas: new Map([["lib/a.ex", humanSha]]),
      latestByPath: { "lib/a.ex": { sha256: peerSha, authorLabel: "node-1" } },
    }),
    "Human Cmd+S save matching preLeaseSha must not false-conflict against older coordinator latestByPath"
  );
  // Genuine concurrent advance during lease acquisition (curSha !== preLeaseSha) MUST still reject!
  const peerV3Sha = await sha256Hex("peer_v3\n");
  await assert.rejects(
    () => assertNoCrossNodeAdvance("lib/a.ex", undefined, "peer_v3\n", true, {
      coordinated: true,
      preLeaseShas: new Map([["lib/a.ex", humanSha]]),
      latestByPath: { "lib/a.ex": { sha256: peerV3Sha, authorLabel: "node-1" } },
    }),
    /Revision conflict/
  );
});
