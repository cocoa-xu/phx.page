import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as cryptoCore from "../../public/cluster_crypto.js";
import * as workerVerify from "../../infra/signal-worker/src/cluster_verify.js";
import { createClusterStore, CLUSTER_VAULT_BLOB_FORMAT, sanitizeVerifiedRebaseCmds } from "../../public/cluster_store.js";
import {
  createClusterManager,
  computeClusterViewerKnockToken,
  computeClusterViewerKnockHash,
  computeEnrollKnockToken,
  computeEnrollKnockHash,
  normalizeAbWeights,
  renderClusterQrSvg,
  MANUAL_CSR_FORMAT,
  MANUAL_CERT_BUNDLE_FORMAT,
} from "../../public/cluster_manager.js";
import { createP2pHost } from "../../public/p2p_host.js";
import {
  MSG as P2P_MSG,
  encodeJsonFrames as encodeP2pJsonFrames,
  decodeFrame as decodeP2pFrame,
  decodeJsonPayload as decodeP2pJsonPayload,
  computeAuthProof as computeP2pAuthProof,
} from "../../public/p2p_protocol.js";
import { createClusterConsole, createClusterJoinDialog, getNodeTrafficStatus } from "../../public/cluster_console.js";
import {
  ERLANG_DIST_PORT,
  POSTGRES_MESH_PORT,
  PG_TUNNEL_LOCAL_PORT,
  MAX_SLOT_ENV_VARS,
  MAX_SLOT_ENV_VAL_LEN,
  MESH_MSG_OPEN,
  MESH_MSG_DATA,
  MESH_MSG_PG_ANNOUNCE,
  MESH_MSG_SLOT_ENV,
  MESH_MSG_NODE_ENV_STATE,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
  MESH_MSG_TAG_CODE_REBASE_CMD,
  TAG_CODE_PORT,
  encodeMeshFrame,
  decodeMeshFrame,
  isMeshPortAllowedForPeer,
  isValidClusterPgDbName,
  RESERVED_RUNTIME_ENV_PREFIXES as MESH_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as MESH_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedMeshEnvKey,
  sanitizeClusterSlotEnv,
  sanitizeSlotEnvConfig,
  erlNodeFullName,
  createClusterMesh,
} from "../../public/cluster_mesh.js";
import * as codeSync from "../../public/cluster_code_sync.js";
import { encodeChunkedFrames, decodeFrame, ChunkReassembler } from "../../public/p2p_protocol.js";
import {
  createEnvPanel,
  maskDatabaseUrl,
  maskEnvValue,
  RESERVED_ENV_KEYS,
  RESERVED_RUNTIME_ENV_PREFIXES as PANEL_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as PANEL_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedPanelEnvKey,
} from "../../public/env_panel.js";
import {
  RESERVED_RUNTIME_ENV_PREFIXES as WDB_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as WDB_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedWdbEnvKey,
} from "../../public/workspace_db.js";
import {
  sanitizeClusterNodeLabel,
  resolveClusterRouteDisplay,
  createP2pViewerClient,
} from "../../public/share_viewer.js";
import {
  ROOT,
  NOW,
  clusterRoot,
  rootPubBytes,
  rootSecBytes,
  controlNode,
  controlPubBytes,
  controlSecBytes,
  webNodeBlue,
  webBluePubBytes,
  webBlueSecBytes,
  webNodeGreen,
  webGreenPubBytes,
  otherRoot,
  otherRootPubBytes,
  otherRootSecBytes,
  controlCert,
  webBlueCert,
  revListV2,
  revListV3,
  policyBlueGreen,
  policyAbWeighted,
  createMockDomDoc,
  createMockRtcEnvironment,
  createMockEnrollSignaling,
  createSimulatedCodeSyncCluster,
  waitUntil,
} from "../helpers/cluster_fixtures.mjs";

test("15.1 Cluster signaling auth, traffic router mutations, monotonic revocation, key rotation, and P2pHost cluster adapter", async () => {
  const receivedFrames = [];
  let activeServerWs = null;
  const challengeNonce = cryptoCore.bytesToBase64Url(cryptoCore.randomBytes(24));

  class MockClusterWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      activeServerWs = this;
      const u = new URL(url);
      this.clusterId = u.searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.clusterId, nonce: challengeNonce });
      });
    }
    _recv(obj) {
      queueMicrotask(() => {
        if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(obj) });
      });
    }
    send(raw) {
      const msg = JSON.parse(String(raw));
      receivedFrames.push(msg);
      if (msg.type === "cluster-node-auth") {
        // Verify ML-DSA-87 cert + challenge signature using workerVerify!
        const certRes = workerVerify.verifyNodeCertificate(msg.cert, {
          expectedClusterId: this.clusterId,
          now: Date.now(),
        });
        assert.equal(certRes.ok, true, `Cluster auth cert failed (${certRes.error || ""})`);
        const sigRes = workerVerify.verifyChallenge(msg.challengeSigB64, certRes.nodePubKey, {
          purpose: "signal-node-auth",
          clusterId: this.clusterId,
          nodeId: certRes.payload.nodeId,
          nonce: challengeNonce,
          ts: msg.ts,
          now: Date.now(),
        });
        assert.equal(sigRes.ok, true, `Cluster challenge sig failed (${sigRes.error || ""})`);
        this._recv({
          type: "cluster-node-ready",
          clusterId: this.clusterId,
          nodeId: certRes.payload.nodeId,
          iceServers: [{ urls: "stun:stun.cloudflare.com:3478" }],
          routingPolicy: msg.routingPolicy,
          revocationEpoch: 1,
          nodes: [
            {
              nodeId: certRes.payload.nodeId,
              label: certRes.payload.label,
              role: certRes.payload.role,
              variant: certRes.payload.variant,
              viewerCount: 0,
              expiresAt: certRes.payload.expiresAt,
            },
          ],
        });
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const store = createClusterStore({ memoryOnly: true });
  let createdP2pHost = null;

  const mgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    shareOrigin: "https://live-staging.phx.page",
    WebSocketImpl: MockClusterWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    createP2pHost: (opts) => {
      createdP2pHost = createP2pHost({
        ...opts,
        RTCPeerConnectionImpl: MockRTCPeerConnection,
      });
      return createdP2pHost;
    },
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Router Test", variant: "blue", label: "web-blue" });

  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  assert.equal(mgr.getState().connectionState, "connected");
  assert.ok(createdP2pHost !== null);
  assert.equal(createdP2pHost.getState().state, "live");

  const authFrame = receivedFrames.find((f) => f.type === "cluster-node-auth");
  assert.equal(authFrame.serveWeb, true);
  assert.equal(authFrame.viewerKnockHash, computeClusterViewerKnockHash(rec.clusterId, rec.viewerKey));
  assert.match(computeClusterViewerKnockToken(rec.clusterId, rec.viewerKey), cryptoCore.SHA512_HEX_RE);
  assert.match(computeEnrollKnockToken("secret-enroll-token-123456"), cryptoCore.SHA512_HEX_RE);
  assert.match(computeEnrollKnockHash("secret-enroll-token-123456"), cryptoCore.SHA512_HEX_RE);

  // Routed viewer peer-joined -> P2pHost emits WebRTC offer via Cluster WS { type: "signal", target: peerId, payload }
  activeServerWs._recv({
    type: "peer-joined",
    peerId: "v_cluster_guest_1",
    clusterId: rec.clusterId,
    variant: "blue",
    requestedVariant: null,
  });
  await new Promise((r) => setTimeout(r, 20));
  const offerFrame = receivedFrames.find(
    (f) => f.type === "signal" && f.target === "v_cluster_guest_1" && f.payload?.type === "offer"
  );
  assert.ok(offerFrame, "P2pHost cluster transport must send WebRTC offer with target=peerId");

  // Traffic Router state transitions
  const p2 = await mgr.setBlueGreen("green");
  assert.equal(p2.payload.policyEpoch, 2);
  assert.equal(p2.payload.mode, "blue-green");
  assert.equal(p2.payload.activeVariant, "green");
  assert.deepEqual(p2.payload.weights, { blue: 0, green: 100 });
  assert.equal(workerVerify.verifyRoutingPolicy(p2, { expectedClusterId: rec.clusterId, currentEpoch: 1, requireStrictlyNewer: true }).ok, true);

  assert.deepEqual(normalizeAbWeights({ blue: 3, green: 1 }), { blue: 75, green: 25 });
  const p3 = await mgr.setAbWeights({ blue: 70, green: 20, canary: 10 });
  assert.equal(p3.payload.policyEpoch, 3);
  assert.equal(p3.payload.mode, "ab-weighted");
  assert.deepEqual(p3.payload.weights, { blue: 70, green: 20, canary: 10 });

  const peerWebNode = cryptoCore.generateNodeIdentity();
  const p4 = await mgr.setManualPin(peerWebNode.nodeId);
  assert.equal(p4.payload.policyEpoch, 4);
  assert.equal(p4.payload.mode, "manual-pin");
  assert.equal(p4.payload.pinnedNodeId, peerWebNode.nodeId);

  const p5 = await mgr.setSticky(false);
  assert.equal(p5.payload.policyEpoch, 5);
  assert.equal(p5.payload.sticky, false);

  assert.equal(mgr.triggerRerouteViewers(), true);
  assert.ok(receivedFrames.some((f) => f.type === "cluster-reroute-viewers"));

  assert.equal(mgr.toggleDrain(true), true);
  assert.ok(receivedFrames.some((f) => f.type === "cluster-node-state" && f.draining === true));

  // Monotonic node revocation + self-revocation guard (no cluster-wide cert wipe)
  await assert.rejects(() => mgr.revokeNode(rec.nodeIdentity.nodeId), /Cannot revoke/i);
  const rev2 = await mgr.revokeNode(peerWebNode.nodeId);
  assert.equal(rev2.payload.epoch, 2);
  assert.ok(rev2.payload.revokedNodeIds.includes(peerWebNode.nodeId));
  assert.equal((await store.getCluster(rec.clusterId)).nodeCert.payload.revocationEpoch, 1);
  assert.equal(workerVerify.verifyRevocationList(rev2, { expectedClusterId: rec.clusterId, currentEpoch: 1, requireStrictlyNewer: true }).ok, true);
  assert.ok(receivedFrames.some((f) => f.type === "cluster-revocation-update" && f.revocationList.payload.epoch === 2));

  // Rotate viewer key pushes signed viewerKeyPolicy knock update and updates live P2pHost
  const rot = await mgr.rotateViewerKey();
  assert.notEqual(rot.viewerKey, rec.viewerKey);
  assert.equal(rot.keyEpoch, 2);
  assert.equal(
    cryptoCore.verifyViewerKeyPolicy(rot.viewerKeyPolicy, {
      expectedClusterId: rec.clusterId,
      currentEpoch: 1,
      requireStrictlyNewer: true,
    }).ok,
    true
  );
  assert.ok(
    receivedFrames.some(
      (f) =>
        f.type === "cluster-viewer-knock-update" &&
        f.viewerKnockHash === rot.viewerKnockHash &&
        f.viewerKeyPolicy?.payload?.keyEpoch === 2
    )
  );

  mgr.destroy();
});

test("17.5 Unsigned epoch ignored, early peer-joined, clock skew, cancel connect, routing capacity & non-sticky", async () => {
  // signViewerKeyPolicy / verifyViewerKeyPolicy + rollback rejection
  const vkHash1 = computeClusterViewerKnockHash(clusterRoot.clusterId, clusterRoot.viewerKey);
  const vkHash2 = computeClusterViewerKnockHash(clusterRoot.clusterId, cryptoCore.bytesToBase64Url(cryptoCore.randomBytes(32)));
  const vkPol1 = cryptoCore.signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
    clusterId: clusterRoot.clusterId,
    keyEpoch: 1,
    viewerKnockHash: vkHash1,
    updatedAt: NOW,
  });
  const vkPol2 = cryptoCore.signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
    clusterId: clusterRoot.clusterId,
    keyEpoch: 2,
    viewerKnockHash: vkHash2,
    updatedAt: NOW + 1000,
  });
  assert.equal(
    cryptoCore.verifyViewerKeyPolicy(vkPol2, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 1,
      requireStrictlyNewer: true,
    }).ok,
    true
  );
  assert.equal(
    cryptoCore.verifyViewerKeyPolicy(vkPol1, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 2,
    }).ok,
    false
  );
  const tamperedVk = structuredClone(vkPol2);
  tamperedVk.payload.viewerKnockHash = vkHash1;
  assert.equal(cryptoCore.verifyViewerKeyPolicy(tamperedVk, { expectedClusterId: clusterRoot.clusterId }).ok, false);

  // Default 5-min clock skew tolerance on notBefore, zero grace on expiresAt
  const futureCert = cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, {
    nodePubKeyBytes: webBluePubBytes,
    label: "skew-web",
    role: "web",
    variant: "blue",
    issuedAt: NOW,
    notBefore: NOW + 60_000, // 60s ahead of local clock
    expiresAt: NOW + 3_600_000,
  });
  assert.equal(
    cryptoCore.verifyNodeCertificate(futureCert, { expectedClusterId: clusterRoot.clusterId, now: NOW }).ok,
    true,
    "Default 5-min maxNotBeforeSkewMs must accept 60s clock skew"
  );
  assert.equal(
    cryptoCore.verifyNodeCertificate(futureCert, { expectedClusterId: clusterRoot.clusterId, now: futureCert.payload.expiresAt + 1 }).ok,
    false,
    "Expiry must still have zero grace period"
  );

  // selectRouteTarget skips saturated nodes (>= maxViewersPerNode) and honors sticky: false
  const fullBlue = { nodeId: "aaaaaaaaaaaaaaaa", role: "web", variant: "blue", viewerCount: 10 };
  const availGreen = { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "green", viewerCount: 2 };
  const pickedAvail = cryptoCore.selectRouteTarget(policyBlueGreen, [fullBlue, availGreen], {
    viewerSeedHex: "cap-seed",
    maxViewersPerNode: 10,
  });
  assert.equal(pickedAvail.nodeId, availGreen.nodeId, "Saturated blue node (>=10 viewers) must be skipped");
  assert.equal(
    cryptoCore.selectRouteTarget(policyBlueGreen, [fullBlue], { viewerSeedHex: "cap-seed", maxViewersPerNode: 10 }),
    null
  );

  const nonStickyPolicy = {
    clusterId: clusterRoot.clusterId,
    mode: "ab-weighted",
    activeVariant: "blue",
    weights: { blue: 50, green: 50 },
    sticky: false,
    pinnedNodeId: null,
  };
  const bNode = { nodeId: "aaaaaaaaaaaaaaaa", role: "web", variant: "blue", viewerCount: 0 };
  const gNode = { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "green", viewerCount: 0 };
  const pickRandBlue = cryptoCore.selectRouteTarget(nonStickyPolicy, [bNode, gNode], {
    viewerSeedHex: "same-seed",
    randomFn: () => 0.1,
  });
  const pickRandGreen = cryptoCore.selectRouteTarget(nonStickyPolicy, [bNode, gNode], {
    viewerSeedHex: "same-seed",
    randomFn: () => 0.9,
  });
  assert.equal(pickRandBlue.variant, "blue");
  assert.equal(pickRandGreen.variant, "green");

  // Unsigned revocationEpoch ignored, early peer-joined handled synchronously, cancel connectCluster rejects
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  let wsRef = null;
  const sentSignals = [];
  class EarlyPeerWs {
    constructor(url) {
      wsRef = this;
      this.readyState = 0;
      this.cid = new URL(url).searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "abcdefghijklmnop111111" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      sentSignals.push(m);
      if (m.type === "cluster-node-auth") {
        // Deliver cluster-node-ready AND immediate peer-joined back-to-back in consecutive microtasks!
        this._recv({
          type: "cluster-node-ready",
          clusterId: this.cid,
          nodeId: m.cert.payload.nodeId,
          iceServers: [],
          revocationEpoch: Number.MAX_SAFE_INTEGER, // unsigned hostile spoof MUST be ignored!
          nodes: [],
        });
        this._recv({
          type: "peer-joined",
          peerId: "v_early_guest",
          clusterId: this.cid,
          variant: "blue",
        });
      }
    }
    close() { this.readyState = 3; this.onclose?.({}); }
  }

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: EarlyPeerWs,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    createP2pHost: (opts) => createP2pHost({ ...opts, RTCPeerConnectionImpl: MockRTCPeerConnection }),
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Skew & Early", variant: "blue", label: "web-blue" });
  // createCluster backdates notBefore by 5 min
  assert.ok(rec.nodeCert.payload.issuedAt - rec.nodeCert.payload.notBefore >= 4 * 60 * 1000);

  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  await new Promise((r) => setTimeout(r, 25));

  // MEDIUM-2: unsigned MAX_SAFE_INTEGER revocationEpoch was completely ignored
  assert.equal(mgr.getState().revocationEpoch, 1);

  // Early peer-joined immediately produced a WebRTC offer
  assert.ok(
    sentSignals.some((f) => f.type === "signal" && f.target === "v_early_guest" && f.payload?.type === "offer"),
    "P2pHost must start synchronously before awaits so early peer-joined is never dropped"
  );

  // Signed revocationList advances epoch monotonically
  const signedRev = cryptoCore.signRevocationList(
    cryptoCore.base64UrlToBytes(rec.rootKeypair.rootSecretKeyB64),
    cryptoCore.base64UrlToBytes(rec.rootKeypair.rootPubKeyB64),
    { clusterId: rec.clusterId, epoch: 2, revokedNodeIds: ["dddddddddddddddd"], updatedAt: Date.now() }
  );
  wsRef._recv({
    type: "cluster-topology",
    clusterId: rec.clusterId,
    nodes: [],
    revocationEpoch: 999_999,
    revocationList: signedRev,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(mgr.getState().revocationEpoch, 2);
  assert.ok(mgr.getState().revokedNodeIds.includes("dddddddddddddddd"));

  // Release mgr lock before testing hangMgr on the same nodeId
  mgr.disconnectCluster();

  // Cancelling an in-flight connectCluster rejects immediately both synchronously and mid-socket (never hangs)
  class HangingWs {
    constructor() { this.readyState = 0; }
    send() {}
    close() { this.readyState = 3; }
  }
  const hangMgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: HangingWs,
  });
  await hangMgr.init();
  const syncCancelPromise = hangMgr.connectCluster(rec.clusterId, { serveWeb: false });
  hangMgr.disconnectCluster();
  await assert.rejects(() => syncCancelPromise, /cancelled/i);

  const midSocketCancelPromise = hangMgr.connectCluster(rec.clusterId, { serveWeb: false });
  await new Promise((r) => setTimeout(r, 15));
  hangMgr.disconnectCluster();
  await assert.rejects(() => midSocketCancelPromise, /cancelled/i);

  mgr.destroy();
  hangMgr.destroy();
});

test("17.7 Delta Sign-Off: stale member disconnects live peers and keeps held viewerKeyEpoch on rotation + cross-tab encrypted vault merge preserves roots", async () => {
  const {
    generateClusterRoot,
    generateNodeIdentity,
    signNodeCertificate,
    signViewerKeyPolicy,
    base64UrlToBytes,
    bytesToBase64Url,
    randomBytes,
  } = cryptoCore;
  // Part A: Two tabs sharing an encrypted vault blob driver do NOT overwrite each other's cluster roots
  let sharedBlob = null;
  const sharedDriver = {
    async readPrimaryBlob() {
      return sharedBlob ? JSON.parse(JSON.stringify(sharedBlob)) : null;
    },
    async writePrimaryBlob(b) {
      sharedBlob = JSON.parse(JSON.stringify(b));
    },
    async deletePrimaryBlob() {
      sharedBlob = null;
    },
    async close() {},
  };
  const tabAStore = createClusterStore({ blobDriver: sharedDriver });
  const tabBStore = createClusterStore({ blobDriver: sharedDriver });
  const pass = "cross-tab-vault-pass-2026";

  await tabAStore.unlockEncryptedVault(pass);
  await tabBStore.unlockEncryptedVault(pass);

  const rootA = generateClusterRoot();
  const nodeA = generateNodeIdentity();
  const certA = signNodeCertificate(base64UrlToBytes(rootA.rootSecretKeyB64), base64UrlToBytes(rootA.rootPubKeyB64), {
    clusterId: rootA.clusterId,
    nodePubKeyBytes: base64UrlToBytes(nodeA.nodePubKeyB64),
    label: "web-blue",
    role: "control",
    variant: "blue",
    allowedPorts: [4000],
    issuedAt: Date.now(),
    notBefore: Date.now() - 60_000,
    expiresAt: Date.now() + 86_400_000,
    revocationEpoch: 1,
  });
  await tabAStore.saveCluster({
    clusterId: rootA.clusterId,
    name: "Cluster A",
    isController: true,
    rootKeypair: {
      rootPubKeyB64: rootA.rootPubKeyB64,
      rootSecretKeyB64: rootA.rootSecretKeyB64,
      rootPubHash: rootA.rootPubHash,
    },
    viewerKey: rootA.viewerKey,
    viewerKeyEpoch: 1,
    nodeIdentity: nodeA,
    nodeCert: certA,
  });

  // Tab B (unlocked earlier, does NOT yet know about Cluster A in its RAM) saves Cluster B!
  const rootB = generateClusterRoot();
  const nodeB = generateNodeIdentity();
  const certB = signNodeCertificate(base64UrlToBytes(rootB.rootSecretKeyB64), base64UrlToBytes(rootB.rootPubKeyB64), {
    clusterId: rootB.clusterId,
    nodePubKeyBytes: base64UrlToBytes(nodeB.nodePubKeyB64),
    label: "web-green",
    role: "control",
    variant: "green",
    allowedPorts: [4000],
    issuedAt: Date.now(),
    notBefore: Date.now() - 60_000,
    expiresAt: Date.now() + 86_400_000,
    revocationEpoch: 1,
  });
  await tabBStore.saveCluster({
    clusterId: rootB.clusterId,
    name: "Cluster B",
    isController: true,
    rootKeypair: {
      rootPubKeyB64: rootB.rootPubKeyB64,
      rootSecretKeyB64: rootB.rootSecretKeyB64,
      rootPubHash: rootB.rootPubHash,
    },
    viewerKey: rootB.viewerKey,
    viewerKeyEpoch: 1,
    nodeIdentity: nodeB,
    nodeCert: certB,
  });

  // Unlock fresh Tab C from shared encrypted blob -> BOTH Cluster A and Cluster B root keypairs must survive!
  const tabCStore = createClusterStore({ blobDriver: sharedDriver });
  await tabCStore.unlockEncryptedVault(pass);
  const restoredA = await tabCStore.getCluster(rootA.clusterId);
  const restoredB = await tabCStore.getCluster(rootB.clusterId);
  assert.equal(restoredA?.rootKeypair?.rootSecretKeyB64, rootA.rootSecretKeyB64, "Tab B write must NOT drop Tab A root key");
  assert.equal(restoredB?.rootKeypair?.rootSecretKeyB64, rootB.rootSecretKeyB64, "Tab B root key must be persisted");

  // Part B: Member web node receiving rotated epoch-2 viewerKeyPolicy disconnects live peers and keeps held viewerKeyEpoch=1
  const memberNode = generateNodeIdentity();
  const memberCert = signNodeCertificate(base64UrlToBytes(rootA.rootSecretKeyB64), base64UrlToBytes(rootA.rootPubKeyB64), {
    clusterId: rootA.clusterId,
    nodePubKeyBytes: base64UrlToBytes(memberNode.nodePubKeyB64),
    label: "web-green",
    role: "web",
    variant: "green",
    allowedPorts: [4000],
    issuedAt: Date.now(),
    notBefore: Date.now() - 60_000,
    expiresAt: Date.now() + 86_400_000,
    revocationEpoch: 1,
  });
  const vkPol1 = signViewerKeyPolicy(base64UrlToBytes(rootA.rootSecretKeyB64), base64UrlToBytes(rootA.rootPubKeyB64), {
    clusterId: rootA.clusterId,
    keyEpoch: 1,
    viewerKnockHash: computeClusterViewerKnockHash(rootA.clusterId, rootA.viewerKey),
    updatedAt: Date.now(),
  });
  const rotatedKey = bytesToBase64Url(randomBytes(32));
  const vkPol2 = signViewerKeyPolicy(base64UrlToBytes(rootA.rootSecretKeyB64), base64UrlToBytes(rootA.rootPubKeyB64), {
    clusterId: rootA.clusterId,
    keyEpoch: 2,
    viewerKnockHash: computeClusterViewerKnockHash(rootA.clusterId, rotatedKey),
    updatedAt: Date.now() + 1000,
  });

  const memberStore = createClusterStore({ memoryOnly: true });
  await memberStore.saveCluster({
    clusterId: rootA.clusterId,
    name: "Cluster A",
    isController: false,
    rootKeypair: null,
    viewerKey: rootA.viewerKey,
    viewerKeyEpoch: 1,
    viewerKeyPolicy: vkPol1,
    nodeIdentity: memberNode,
    nodeCert: memberCert,
  });

  const sentFrames = [];
  let wsInst = null;
  class MemberMockWs {
    constructor() {
      this.readyState = 1;
      wsInst = this;
      queueMicrotask(() => {
        this.onopen?.({});
        this.onmessage?.({ data: JSON.stringify({ type: "cluster-challenge", clusterId: rootA.clusterId, nonce: "b".repeat(64) }) });
      });
    }
    send(raw) {
      const msg = JSON.parse(raw);
      sentFrames.push(msg);
      if (msg.type === "cluster-node-auth") {
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: "cluster-node-ready",
              clusterId: rootA.clusterId,
              nodeId: memberNode.nodeId,
              iceServers: [],
              nodes: [],
              viewerKeyPolicy: vkPol1,
            }),
          });
        });
      }
    }
    close() {
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  let disconnectAllCalls = 0;
  const memberMgr = createClusterManager({
    store: memberStore,
    signalUrl: "wss://signal.example.test/__signal",
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MemberMockWs,
    createP2pHost: () => ({
      startClusterNodeMode() {},
      handleClusterPeerJoined() {},
      handleClusterPeerLeft() {},
      handleClusterSignal() {},
      updateIceServers() {},
      updateClusterSecret() {},
      disconnectAllPeers() { disconnectAllCalls += 1; },
      stop() {},
    }),
  });
  await memberMgr.init();
  await memberMgr.connectCluster(rootA.clusterId, { serveWeb: true });

  // Simulate Controller rotating viewer key -> topology frame carries epoch-2 viewerKeyPolicy
  wsInst.onmessage({
    data: JSON.stringify({
      type: "cluster-topology",
      clusterId: rootA.clusterId,
      nodes: [],
      viewerKeyPolicy: vkPol2,
    }),
  });
  await new Promise((r) => setTimeout(r, 30));

  assert.equal(disconnectAllCalls, 1, "Member web node MUST disconnect all live WebRTC viewers on viewerKey rotation");
  const updatedMemberRec = await memberStore.getCluster(rootA.clusterId);
  assert.equal(updatedMemberRec.viewerKeyEpoch, 1, "Member web node MUST keep held viewerKeyEpoch=1, NOT falsely claim epoch=2");
  assert.equal(updatedMemberRec.viewerKeyPolicy.payload.keyEpoch, 2, "Member stores newer viewerKeyPolicy for audit/display");
  const pauseFrame = sentFrames.find((f) => f.type === "cluster-node-state" && f.serveWeb === false);
  assert.ok(pauseFrame, "Member web node must report serveWeb:false to signaling when its viewerKey becomes stale");
  assert.equal(pauseFrame.viewerKeyEpoch, 1, "Member web node must report held viewerKeyEpoch=1, not 2");
  memberMgr.destroy();
});

test("18.1 Dynamic nodeSlots cross-verification parity, assignNodeSlot preservation, and auto Blue/Green Standby invites", async () => {
  const {
    generateClusterRoot,
    generateNodeIdentity,
    base64UrlToBytes,
    signRoutingPolicy,
    verifyRoutingPolicy,
    getEffectiveNodeVariant,
    selectRouteTarget,
  } = cryptoCore;

  // Part A: Crypto & Worker cross-verification parity for nodeSlots
  const root = generateClusterRoot();
  const rootSec = base64UrlToBytes(root.rootSecretKeyB64);
  const rootPub = base64UrlToBytes(root.rootPubKeyB64);
  const n1 = generateNodeIdentity();
  const n2 = generateNodeIdentity();

  // Empty nodeSlots omitted for backwards compatibility
  const plainPol = signRoutingPolicy(rootSec, rootPub, {
    clusterId: root.clusterId,
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    weights: { blue: 100, green: 0 },
    nodeSlots: {},
  });
  assert.equal(Object.prototype.hasOwnProperty.call(plainPol.payload, "nodeSlots"), false, "Empty nodeSlots must be omitted");
  assert.equal(verifyRoutingPolicy(plainPol, { expectedClusterId: root.clusterId }).ok, true);
  assert.equal(workerVerify.verifyRoutingPolicy(plainPol, { expectedClusterId: root.clusterId }).ok, true);

  // Valid nodeSlots verified identically by browser & signal-worker
  const slotPol = signRoutingPolicy(rootSec, rootPub, {
    clusterId: root.clusterId,
    policyEpoch: 2,
    mode: "blue-green",
    activeVariant: "green",
    weights: { blue: 0, green: 100 },
    nodeSlots: { [n1.nodeId]: "green", [n2.nodeId]: "canary" },
  });
  assert.equal(verifyRoutingPolicy(slotPol, { expectedClusterId: root.clusterId }).ok, true);
  assert.equal(workerVerify.verifyRoutingPolicy(slotPol, { expectedClusterId: root.clusterId }).ok, true);

  // Effective slot overrides static cert variant in BOTH browser & worker selectRouteTarget
  const webNodes = [
    { nodeId: n1.nodeId, role: "web", variant: "blue", healthy: true, viewerCount: 0 },
    { nodeId: n2.nodeId, role: "web", variant: "green", healthy: true, viewerCount: 0 },
  ];
  assert.equal(getEffectiveNodeVariant(webNodes[0], slotPol), "green");
  assert.equal(workerVerify.getEffectiveNodeVariant(webNodes[0], slotPol), "green");
  assert.equal(getEffectiveNodeVariant(webNodes[1], slotPol), "canary");
  assert.equal(workerVerify.getEffectiveNodeVariant(webNodes[1], slotPol), "canary");

  const browserPick = selectRouteTarget(slotPol, webNodes, { viewerSeedHex: "abcd" });
  const workerPick = workerVerify.selectRouteTarget(slotPol, webNodes, { viewerSeedHex: "abcd" });
  assert.equal(browserPick?.nodeId, n1.nodeId, "Browser router must route green traffic to node dynamically assigned to green");
  assert.equal(workerPick?.nodeId, n1.nodeId, "Worker router must route green traffic to node dynamically assigned to green");

  // Reject invalid nodeSlots (bad slot value, bad nodeId, >32 entries)
  assert.throws(() =>
    signRoutingPolicy(rootSec, rootPub, {
      clusterId: root.clusterId,
      policyEpoch: 3,
      nodeSlots: { [n1.nodeId]: "primary" },
    })
  );
  const forgedSlotsPol = {
    ...slotPol,
    payload: { ...slotPol.payload, nodeSlots: { "bad-id": "blue" } },
  };
  assert.equal(verifyRoutingPolicy(forgedSlotsPol, { expectedClusterId: root.clusterId }).ok, false);
  assert.equal(workerVerify.verifyRoutingPolicy(forgedSlotsPol, { expectedClusterId: root.clusterId }).ok, false);

  const tooManySlots = {};
  for (let i = 0; i < 33; i++) {
    tooManySlots[generateNodeIdentity().nodeId] = "blue";
  }
  assert.throws(() =>
    signRoutingPolicy(rootSec, rootPub, {
      clusterId: root.clusterId,
      policyEpoch: 4,
      nodeSlots: tooManySlots,
    })
  );

  // Part B: Cluster Manager createCluster defaults, assignNodeSlot preservation, and auto Standby invites
  const sentEnrollPayloads = [];
  class EnrollReadyWs {
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      queueMicrotask(() => this.onopen?.({}));
    }
    send(raw) {
      const msg = JSON.parse(raw);
      sentEnrollPayloads.push(msg);
      if (msg.type === "enroll-open") {
        const u = new URL(this.url);
        queueMicrotask(() => {
          this.onmessage?.({
            data: JSON.stringify({
              type: "enroll-ready",
              enrollId: u.searchParams.get("enroll"),
              expiresAt: Date.now() + 300_000,
              iceServers: [],
            }),
          });
        });
      }
    }
    close() {
      this.readyState = 3;
    }
  }

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: EnrollReadyWs,
  });
  await mgr.init();

  const rec = await mgr.createCluster({ name: "Dynamic Slots" });
  assert.equal(rec.nodeCert.payload.label, "node-1", "createCluster must default label to node-1");
  assert.equal(rec.nodeCert.payload.variant, "blue", "createCluster must default variant to blue");

  // Invite web node without specifying variant or label -> auto-stages in Standby (green) + node-2
  const invWeb1 = await mgr.startEnrollmentInvite({ role: "web" });
  const parsedInvWeb1 = cryptoCore.parseEnrollmentLocation(new URL(invWeb1.joinUrl));
  assert.equal(parsedInvWeb1.variant, "green", "Auto standby for active blue cluster must be green");
  assert.equal(parsedInvWeb1.label, "node-2", "Auto label for 2nd web node must be node-2");
  const openMsg1 = sentEnrollPayloads.find((p) => p.type === "enroll-open");
  assert.equal(
    workerVerify.verifyEnrollOpenProof(
      { rootPubKeyB64: openMsg1.rootPubKeyB64, enrollOpenSigB64: openMsg1.enrollOpenSigB64 },
      {
        expectedEnrollId: invWeb1.enrollId,
        expectedEnrollKnockHash: openMsg1.enrollKnockHash,
        expectedClusterId: rec.clusterId,
      }
    ).ok,
    true,
    "cluster_manager enroll-open must include verifiable ML-DSA-87 root proof"
  );
  mgr.cancelEnrollmentInvite(invWeb1.enrollId);

  // Invite worker and db -> auto primary + worker-1 / db-1
  const invWorker = await mgr.startEnrollmentInvite({ role: "worker" });
  const parsedInvWorker = cryptoCore.parseEnrollmentLocation(new URL(invWorker.joinUrl));
  assert.equal(parsedInvWorker.variant, "primary");
  assert.equal(parsedInvWorker.label, "worker-1");
  mgr.cancelEnrollmentInvite(invWorker.enrollId);

  const invDb = await mgr.startEnrollmentInvite({ role: "db" });
  const parsedInvDb = cryptoCore.parseEnrollmentLocation(new URL(invDb.joinUrl));
  assert.equal(parsedInvDb.variant, "primary");
  assert.equal(parsedInvDb.label, "db-1");
  mgr.cancelEnrollmentInvite(invDb.enrollId);

  // Move node-1 dynamically from blue to green via assignNodeSlot
  const slotRes = await mgr.assignNodeSlot(rec.nodeIdentity.nodeId, "green");
  assert.equal(slotRes.payload.nodeSlots[rec.nodeIdentity.nodeId], "green");
  assert.equal(workerVerify.verifyRoutingPolicy(slotRes, { expectedClusterId: rec.clusterId }).ok, true);

  // Preserve nodeSlots across setBlueGreen, setAbWeights, setManualPin, and setSticky
  const bgRes = await mgr.setBlueGreen("green");
  assert.equal(bgRes.payload.nodeSlots[rec.nodeIdentity.nodeId], "green", "setBlueGreen must preserve nodeSlots");
  const abRes = await mgr.setAbWeights({ blue: 60, green: 40 });
  assert.equal(abRes.payload.nodeSlots[rec.nodeIdentity.nodeId], "green", "setAbWeights must preserve nodeSlots");
  const pinRes = await mgr.setManualPin(rec.nodeIdentity.nodeId);
  assert.equal(pinRes.payload.nodeSlots[rec.nodeIdentity.nodeId], "green", "setManualPin must preserve nodeSlots");
  const stickyRes = await mgr.setSticky(false);
  assert.equal(stickyRes.payload.nodeSlots[rec.nodeIdentity.nodeId], "green", "setSticky must preserve nodeSlots");

  // With activeVariant = green and node-1 now in green via nodeSlots -> next web invite auto-stages in Standby (blue)
  await mgr.setBlueGreen("green");
  const invWeb2 = await mgr.startEnrollmentInvite({ role: "web" });
  const parsedInvWeb2 = cryptoCore.parseEnrollmentLocation(new URL(invWeb2.joinUrl));
  assert.equal(parsedInvWeb2.variant, "blue", "Auto standby for active green cluster occupied by node-1 must be blue");
  mgr.cancelEnrollmentInvite(invWeb2.enrollId);

  mgr.destroy();
});

test("21.5 Single-owner approvalMode across reconnect, deferBeamBootstrap, 1-node Stop (0 Phoenix restarts), and 2+ node Stop serving from this tab", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const sentFrames = [];
  const byeCalls = [];
  const slotEnvEvents = [];
  const beamEvalCalls = [];
  let currentWs = null;
  let hostRef = null;
  let topologyNodes = [];

  class Stage2MockWs {
    constructor(url) {
      currentWs = this;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "stage2nonce1234567890" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      sentFrames.push(m);
      if (m.type === "cluster-node-auth") {
        this._recv({
          type: "cluster-node-ready",
          clusterId: this.cid,
          nodeId: m.cert.payload.nodeId,
          iceServers: [],
          nodes: topologyNodes.length > 0
            ? topologyNodes
            : [{ nodeId: m.cert.payload.nodeId, role: "control", variant: "blue", serveWeb: m.serveWeb !== false, draining: false }],
        });
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: Stage2MockWs,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    approvalMode: "approval",
    deferBeamBootstrap: true,
    reconnectDelaysMs: [15],
    onSlotEnvChange: (ev) => slotEnvEvents.push(ev),
    createClusterMesh: (opts) =>
      createClusterMesh({
        ...opts,
        RTCPeerConnectionImpl: MockRTCPeerConnection,
        evalElixir: async (code) => {
          beamEvalCalls.push(code);
          return "ok";
        },
      }),
    createP2pHost: (opts) => {
      const h = createP2pHost({ ...opts, RTCPeerConnectionImpl: MockRTCPeerConnection });
      const origStopWithBye = h.stopWithBye.bind(h);
      h.stopWithBye = async (reason, byeOpts) => {
        byeCalls.push({ reason, byeOpts });
        return await origStopWithBye(reason, byeOpts);
      };
      hostRef = h;
      return h;
    },
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Single Tab Live", ephemeral: true });
  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  await new Promise((r) => setTimeout(r, 25));

  // Verify deferBeamBootstrap skipped eager BEAM bootstrap AND VM reboot with 0 peers stays at 0 BEAM RPCs
  mgr.notifyGuestBeamRestarted();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(beamEvalCalls.length, 0, "1-node deferBeamBootstrap must execute zero BEAM RPCs");

  // Verify single-owner approvalMode persists across signaling drop + reconnect!
  assert.equal(mgr.getState().approvalMode, "approval");
  assert.equal(mgr.getState().shareState, "live");
  currentWs._recv({ type: "peer-joined", peerId: "p_guest_1", clusterId: rec.clusterId });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(mgr.getPendingPeers().length, 1);
  assert.equal(mgr.getPendingPeers()[0].peerId, "p_guest_1");

  // Drop WS -> reconnects -> startClusterNodeMode rebind MUST preserve "approval" (NOT revert to "open")!
  currentWs.close();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(mgr.getState().connectionState, "connected");
  assert.equal(mgr.getState().approvalMode, "approval", "approvalMode must persist across reconnect");
  assert.equal(hostRef.getState().approvalMode, "approval");

  // Deny pending guest cleanly
  assert.equal(mgr.denyPeer("p_guest_1", "declined"), true);
  assert.equal(mgr.getPendingPeers().length, 0);
  assert.ok(
    sentFrames.some((f) => f.type === "signal" && f.target === "p_guest_1" && f.payload?.type === "approval-denied" && f.payload?.reason === "declined")
  );

  // 1-node Stop -> Live -> Stop triggers cluster-node-stop, MSG.BYE host-stopped, and ZERO slotEnvChange / Phoenix restarts
  const stop1 = await mgr.stopSharing();
  assert.equal(stop1.mode, "disconnected");
  assert.ok(sentFrames.some((f) => f.type === "cluster-node-stop"), "1-node stopSharing must send cluster-node-stop");
  assert.equal(byeCalls.at(-1)?.reason, "host-stopped");
  assert.equal(slotEnvEvents.length, 0, "1-node Stop must emit ZERO slotEnvChange events");

  // Repeat Live -> Stop cycle to verify restoreSlotEnvConfig also triggers 0 slotEnvChange events
  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  await new Promise((r) => setTimeout(r, 20));
  await mgr.stopSharing();
  assert.equal(slotEnvEvents.length, 0, "Stop -> Live -> Stop cycle must emit ZERO slotEnvChange events");

  // 2+ node Stop serving from this tab preserves clusterWs & clusterMesh and sends reroute BYE!
  const node2Id = cryptoCore.generateNodeIdentity().nodeId;
  topologyNodes = [
    { nodeId: rec.nodeIdentity.nodeId, role: "control", variant: "blue", serveWeb: true, draining: false },
    { nodeId: node2Id, role: "web", variant: "green", serveWeb: true, draining: false },
  ];
  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  await new Promise((r) => setTimeout(r, 25));
  currentWs._recv({ type: "peer-joined", peerId: "p_guest_2", clusterId: rec.clusterId });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(mgr.getPendingPeers().length, 1);

  const stop2 = await mgr.stopSharing();
  assert.equal(stop2.mode, "serving_stopped");
  assert.equal(stop2.remainingWebNodes, 1);
  assert.equal(mgr.getState().connectionState, "connected", "2+ node Stop serving must keep clusterWs connected");
  assert.equal(mgr.getState().serveWeb, false);
  assert.equal(mgr.getState().mesh?.active, true, "2+ node Stop serving must keep clusterMesh alive");
  assert.equal(byeCalls.at(-1)?.reason, "reroute", "2+ node Stop serving with other web node must send reroute BYE");
  assert.equal(byeCalls.at(-1)?.byeOpts?.denyPendingReason, "reroute");
  assert.ok(
    sentFrames.some((f) => f.type === "cluster-node-state" && f.serveWeb === false && f.draining === false)
  );

  // Re-enabling web serving in-place resumes serving without tearing down mesh
  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  assert.equal(mgr.getState().serveWeb, true);
  assert.equal(mgr.getState().connectionState, "connected");
  assert.equal(mgr.getState().mesh?.active, true);

  mgr.destroy();
});

test("21.6 resumeSignaling preserves active viewers and Web Lock on signaling exhaustion and auto-releases when last viewer leaves", async () => {
  const heldLocks = new Set();
  const mockLocks = {
    request(name, opts, cb) {
      if (opts?.ifAvailable && heldLocks.has(name)) return Promise.resolve(cb(null));
      heldLocks.add(name);
      return Promise.resolve(cb({ name })).finally(() => heldLocks.delete(name));
    },
  };

  let failConnect = false;
  let lastWs = null;
  class ResumeMockWs {
    constructor(url) {
      lastWs = this;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        if (failConnect) {
          this.readyState = 3;
          this.onerror?.({});
          this.onclose?.({});
          return;
        }
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "resumenonce1234567890" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        this._recv({ type: "cluster-node-ready", clusterId: this.cid, nodeId: m.cert.payload.nodeId, iceServers: [], nodes: [] });
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  let stopCalls = 0;
  let rebindCalls = 0;
  let hostOnStateChange = null;
  let fakeViewerCount = 0;
  const fakeP2pHost = {
    setVm() {},
    startClusterNodeMode() {
      rebindCalls += 1;
      hostOnStateChange?.({ viewerCount: fakeViewerCount, activePeers: fakeViewerCount > 0 ? [{ peerId: "v1", shortId: "V1", connectedAt: 1 }] : [], pendingPeers: [] });
    },
    stop() {
      stopCalls += 1;
      fakeViewerCount = 0;
    },
    stopWithBye() {
      stopCalls += 1;
      fakeViewerCount = 0;
      return Promise.resolve();
    },
    setApprovalMode() {},
    handleClusterPeerJoined() {},
    handleClusterPeerLeft() {},
    handleClusterSignal() {},
  };

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: ResumeMockWs,
    locksImpl: mockLocks,
    reconnectDelaysMs: [10],
    createP2pHost: (opts) => {
      hostOnStateChange = opts.onStateChange;
      return fakeP2pHost;
    },
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Survive Blip", ephemeral: true });
  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  assert.equal(heldLocks.size, 1);

  // Simulate 1 active live viewer connected
  fakeViewerCount = 1;
  hostOnStateChange({ viewerCount: 1, activePeers: [{ peerId: "v1", shortId: "V1", connectedAt: 1 }], pendingPeers: [] });
  assert.equal(mgr.getState().localViewerCount, 1);
  assert.equal(mgr.getActivePeers().length, 1);

  // Signaling drops and retries exhaust while viewer is connected -> MUST keep Web Lock & p2pHost alive!
  failConnect = true;
  const stopsBeforeDrop = stopCalls;
  lastWs.close();
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(mgr.getState().connectionState, "error");
  assert.equal(mgr.getState().signalingOffline, true);
  assert.equal(mgr.getState().shareState, "live");
  assert.equal(stopCalls, stopsBeforeDrop, "Exhausted signaling retries with live viewers MUST NOT call p2pHost.stop()");
  assert.equal(heldLocks.size, 1, "Node Web Lock must remain held while localViewerCount > 0");

  // resumeSignaling(cid) reconnects WS cleanly WITHOUT calling disconnectCluster() or p2pHost.stop()
  failConnect = false;
  const rebindsBefore = rebindCalls;
  await mgr.resumeSignaling(rec.clusterId);
  assert.equal(mgr.getState().connectionState, "connected");
  assert.equal(mgr.getState().signalingOffline, false);
  assert.equal(stopCalls, stopsBeforeDrop, "resumeSignaling must NOT call p2pHost.stop()");
  assert.ok(rebindCalls > rebindsBefore);
  assert.equal(heldLocks.size, 1);

  // Drop again until signalingOffline, then last viewer disconnects -> Web Lock MUST auto-release!
  failConnect = true;
  lastWs.close();
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(mgr.getState().signalingOffline, true);
  assert.equal(heldLocks.size, 1);

  fakeViewerCount = 0;
  hostOnStateChange({ viewerCount: 0, activePeers: [], pendingPeers: [] });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(heldLocks.size, 0, "Retained Web Lock must auto-release when last viewer leaves");
  assert.equal(mgr.getState().signalingOffline, false);
  assert.equal(mgr.getState().shareState, "error");

  mgr.destroy();
});

test("21.7 Atomic ifAvailable lock probing, zero locks.query, pinTab false, and unknown topology peer knownNodes refresh", async () => {
  const mgrFiles = [
    "public/cluster_manager.js",
    ...fs.readdirSync(path.join(ROOT, "public/__phx/cluster"))
      .filter((n) => /^(?:node_lock|cert_renewer|signal_transport|policy_controller|enrollment_|manual_csr|manager_)/.test(n) && n.endsWith(".js"))
      .map((n) => `public/__phx/cluster/${n}`),
  ];
  const mgrSrc = mgrFiles.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n");
  assert.equal(/\blocks\.query\b/.test(mgrSrc), false, "cluster manager modules must never call navigator.locks.query()");

  let sharedBlob = null;
  const makeDriver = () => ({
    async readPrimaryBlob() { return sharedBlob ? structuredClone(sharedBlob) : null; },
    async writePrimaryBlob(b) { sharedBlob = structuredClone(b); },
    async deletePrimaryBlob() { sharedBlob = null; },
    async close() {},
  });
  const makeSession = () => {
    const m = new Map();
    return {
      getItem: (k) => (m.has(k) ? m.get(k) : null),
      setItem: (k, v) => m.set(k, String(v)),
      removeItem: (k) => m.delete(k),
    };
  };

  const heldLocks = new Set();
  const lockCalls = [];
  const mockLocks = {
    request(name, opts, cb) {
      lockCalls.push({ name, ifAvailable: Boolean(opts?.ifAvailable) });
      if (opts?.ifAvailable && heldLocks.has(name)) return Promise.resolve(cb(null));
      heldLocks.add(name);
      return Promise.resolve(cb({ name })).finally(() => heldLocks.delete(name));
    },
  };

  let wsInstances = [];
  class TopoMockWs {
    constructor(url) {
      wsInstances.push(this);
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "topononce123456789012" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        this.nodeId = m.cert.payload.nodeId;
        this._recv({ type: "cluster-node-ready", clusterId: this.cid, nodeId: this.nodeId, iceServers: [], nodes: [] });
      }
    }
    close() { this.readyState = 3; this.onclose?.({}); }
  }

  const tab1Session = makeSession();
  const tab2Session = makeSession();
  const tab1Store = createClusterStore({ blobDriver: makeDriver(), tabPinStorage: tab1Session });
  const tab2Store = createClusterStore({ blobDriver: makeDriver(), tabPinStorage: tab2Session });
  await tab1Store.unlockEncryptedVault("lock-probe-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });

  const tab1Mgr = createClusterManager({
    store: tab1Store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: TopoMockWs,
    locksImpl: mockLocks,
  });
  await tab1Mgr.init();
  const ctrlRec = await tab1Mgr.createCluster({ name: "Multi Node Lock Test" });
  await tab1Mgr.connectCluster(ctrlRec.clusterId, { serveWeb: false });

  // Tab 2 unlocks same vault and creates a second local member node (30d cert) without overwriting Tab 1's pin
  await tab2Store.unlockEncryptedVault("lock-probe-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const tab2Mgr = createClusterManager({
    store: tab2Store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: TopoMockWs,
    locksImpl: mockLocks,
  });
  await tab2Mgr.init();
  const joined = await tab2Mgr.joinLocalClusterAsMember(ctrlRec.clusterId, { role: "web", autoConnect: false });
  assert.notEqual(joined.nodeId, ctrlRec.nodeIdentity.nodeId);
  assert.equal(tab2Store.getTabNodePin(ctrlRec.clusterId), null, "Must not pin session before winning node Web Lock");

  // Fresh Tab 2 connects without specifying nodeId, probes node-1 (busy), then atomically acquires node-2 and pins post-lock!
  await tab2Mgr.connectCluster(ctrlRec.clusterId, { serveWeb: false });
  assert.equal(tab2Store.getTabNodePin(ctrlRec.clusterId), joined.nodeId, "Tab 2 must pin acquired nodeId after winning lock");
  assert.equal(tab1Store.getTabNodePin(ctrlRec.clusterId), ctrlRec.nodeIdentity.nodeId, "Tab 1 pin must remain untouched");
  assert.ok(lockCalls.every((c) => c.ifAvailable === true), "All lock acquisitions must use atomic ifAvailable true");

  // updateCluster with pinTab false must NOT alter tab pin
  await tab1Store.updateCluster(
    ctrlRec.clusterId,
    (cur) => ({ ...cur, name: "Multi Node Renamed" }),
    { nodeId: joined.nodeId, pinTab: false }
  );
  assert.equal(tab1Store.getTabNodePin(ctrlRec.clusterId), ctrlRec.nodeIdentity.nodeId, "updateCluster pinTab false must preserve tab pin");

  // Unknown topology peer announced to Tab 1 refreshes knownNodes cleanly
  const mysteryNodeId = cryptoCore.generateNodeIdentity().nodeId;
  wsInstances[0]._recv({
    type: "cluster-topology",
    clusterId: ctrlRec.clusterId,
    nodes: [
      { nodeId: ctrlRec.nodeIdentity.nodeId, label: "node-1", role: "control", variant: "blue", serveWeb: false },
      { nodeId: mysteryNodeId, label: "remote-green", role: "web", variant: "green", serveWeb: true },
    ],
  });
  await new Promise((r) => setTimeout(r, 30));
  const refreshedKnown = tab1Mgr.getState().activeCluster?.knownNodes || {};
  assert.equal(refreshedKnown[mysteryNodeId]?.label, "remote-green", "Unknown topology peer must be refreshed into knownNodes");

  tab1Mgr.destroy();
  tab2Mgr.destroy();
});

test("21.8 7d/1d controller cert proactive renewal, mesh updateLocalCert, legacy > 7d re-sign, and 30d member cert local re-sign", async () => {
  let fakeNow = Date.now();
  const SEVEN_DAYS = 7 * 24 * 60 * 60 * 1000;
  const THIRTY_DAYS = 30 * 24 * 60 * 60 * 1000;

  let sharedBlob = null;
  const makeDriver = () => ({
    async readPrimaryBlob() { return sharedBlob ? structuredClone(sharedBlob) : null; },
    async writePrimaryBlob(b) { sharedBlob = structuredClone(b); },
    async deletePrimaryBlob() { sharedBlob = null; },
    async close() {},
  });

  const authCertsSeen = [];
  const meshCertUpdates = [];
  let meshStopCalls = 0;

  class CertMockWs {
    constructor(url) {
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "certnonce123456789012" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        authCertsSeen.push(m.cert);
        this._recv({ type: "cluster-node-ready", clusterId: this.cid, nodeId: m.cert.payload.nodeId, iceServers: [], nodes: [] });
      }
    }
    close() { this.readyState = 3; this.onclose?.({}); }
  }

  // Part A checks default 7d controller cert and legacy 365d re-sign down to 7d
  const storeA = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await storeA.unlockEncryptedVault("cert-ttl-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const mgrA = createClusterManager({
    store: storeA,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: CertMockWs,
    now: () => fakeNow,
  });
  await mgrA.init();
  const c1 = await mgrA.createCluster({ name: "Cert TTL Test" });
  assert.equal(c1.nodeCert.payload.expiresAt - c1.nodeCert.payload.issuedAt, SEVEN_DAYS, "New controller cert TTL must be 7d");

  // Plant a legacy 365d cert on c1 -> connect must re-sign ONCE down to 7d
  const legacy365Cert = cryptoCore.signNodeCertificate(
    cryptoCore.base64UrlToBytes(c1.rootKeypair.rootSecretKeyB64),
    cryptoCore.base64UrlToBytes(c1.rootKeypair.rootPubKeyB64),
    {
      clusterId: c1.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(c1.nodeIdentity.nodePubKeyB64),
      label: "node-1",
      role: "control",
      variant: "blue",
      meshIp: "10.42.0.1",
      allowedPorts: [4000, 5432],
      issuedAt: fakeNow,
      notBefore: fakeNow - 60_000,
      expiresAt: fakeNow + 365 * 24 * 60 * 60 * 1000,
      revocationEpoch: 1,
    }
  );
  await storeA.updateCluster(c1.clusterId, (cur) => ({ ...cur, nodeCert: legacy365Cert }));
  fakeNow += 5000;
  await mgrA.connectCluster(c1.clusterId, { serveWeb: false });
  const afterLegacy = await storeA.getCluster(c1.clusterId);
  assert.equal(
    afterLegacy.nodeCert.payload.expiresAt - afterLegacy.nodeCert.payload.issuedAt,
    SEVEN_DAYS,
    "Legacy > 7d controller cert must be re-signed down to 7d"
  );
  const issuedAfterLegacy = afterLegacy.nodeCert.payload.issuedAt;
  mgrA.disconnectCluster();

  // Subsequent connect must NOT needlessly re-sign the 7d cert
  fakeNow += 10_000;
  await mgrA.connectCluster(c1.clusterId, { serveWeb: false });
  assert.equal((await storeA.getCluster(c1.clusterId)).nodeCert.payload.issuedAt, issuedAfterLegacy);
  mgrA.disconnectCluster();

  // Part B checks same-browser 30d member cert local re-sign when expiring and local vault holds root
  const joined = await mgrA.joinLocalClusterAsMember(c1.clusterId, { role: "web", autoConnect: false });
  assert.equal(joined.cert.payload.expiresAt - joined.cert.payload.issuedAt, THIRTY_DAYS, "Member cert TTL must be 30d");
  fakeNow += 29.5 * 24 * 60 * 60 * 1000; // Inside 24h renew window
  await mgrA.connectCluster(c1.clusterId, { serveWeb: false, nodeId: joined.nodeId });
  const renewedMember = await storeA.getCluster(c1.clusterId, { nodeId: joined.nodeId });
  assert.ok(renewedMember.nodeCert.payload.expiresAt > joined.cert.payload.expiresAt, "Expiring member cert must locally re-sign when vault holds root");
  assert.equal(renewedMember.nodeCert.payload.expiresAt - renewedMember.nodeCert.payload.issuedAt, THIRTY_DAYS);
  mgrA.destroy();

  // Part C checks proactive controller cert renewal timer refreshing mesh cert via updateLocalCert without tearing down peers
  let realNowOffset = 0;
  const liveClock = () => Date.now() + realNowOffset;
  const storeB = createClusterStore({ memoryOnly: true, now: liveClock });
  const mgrB = createClusterManager({
    store: storeB,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: CertMockWs,
    controlCertTtlMs: 250,
    controlCertRenewWindowMs: 120,
    now: liveClock,
    createClusterMesh: () => ({
      _active: false,
      _cid: null,
      _nid: null,
      start(opts) { this._active = true; this._cid = opts.clusterId; this._nid = opts.nodeId; },
      stop() { meshStopCalls += 1; this._active = false; },
      isActiveFor(cid, nid) { return this._active && this._cid === cid && this._nid === nid; },
      syncTopology() {},
      updateLocalCert(cert) { meshCertUpdates.push(cert); return true; },
      setLocalEffectiveSlot() {},
      getStatus() { return { active: this._active, clusterId: this._cid, peers: {}, pg: { providing: false, remote: null, providers: [] }, slotEnvConfig: { epoch: 0, slots: { blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 }, green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 }, canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 } } } }; },
    }),
  });
  await mgrB.init();
  const cPro = await mgrB.createCluster({ name: "Proactive Renew" });
  const origExp = cPro.nodeCert.payload.expiresAt;
  const stopsBeforeRenew = meshStopCalls;
  await mgrB.connectCluster(cPro.clusterId, { serveWeb: false });

  // Wait for proactive timer (~130ms) to fire, renew cert, update mesh cert, and re-authenticate signaling
  const renewedOk = await waitUntil(() => meshCertUpdates.length >= 1, 2000, 10);
  assert.equal(renewedOk, true, "Proactive cert renewal timer must call clusterMesh.updateLocalCert");
  assert.ok(meshCertUpdates[0].payload.expiresAt > origExp, "Proactively renewed cert must advance expiresAt");
  assert.equal(meshStopCalls, stopsBeforeRenew, "Proactive renewal must NOT tear down clusterMesh");
  mgrB.destroy();

  // Part D checks direct cluster_mesh.updateLocalCert rejects wrong node/cluster and monotonic downgrade, accepts newer cert
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const rootM = cryptoCore.generateClusterRoot();
  const nodeM = cryptoCore.generateNodeIdentity();
  const certOld = cryptoCore.signNodeCertificate(
    cryptoCore.base64UrlToBytes(rootM.rootSecretKeyB64),
    cryptoCore.base64UrlToBytes(rootM.rootPubKeyB64),
    {
      clusterId: rootM.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(nodeM.nodePubKeyB64),
      label: "node-1",
      role: "control",
      variant: "blue",
      allowedPorts: [4000],
      issuedAt: Date.now() - 10_000,
      notBefore: Date.now() - 20_000,
      expiresAt: Date.now() + 60_000,
      revocationEpoch: 1,
    }
  );
  const certNew = cryptoCore.signNodeCertificate(
    cryptoCore.base64UrlToBytes(rootM.rootSecretKeyB64),
    cryptoCore.base64UrlToBytes(rootM.rootPubKeyB64),
    {
      clusterId: rootM.clusterId,
      nodePubKeyBytes: cryptoCore.base64UrlToBytes(nodeM.nodePubKeyB64),
      label: "node-1",
      role: "control",
      variant: "blue",
      allowedPorts: [4000],
      issuedAt: Date.now(),
      notBefore: Date.now() - 10_000,
      expiresAt: Date.now() + 120_000,
      revocationEpoch: 1,
    }
  );
  const meshDirect = createClusterMesh({
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    deferBeamBootstrap: true,
    evalElixir: async () => "ok",
  });
  meshDirect.start({
    clusterId: rootM.clusterId,
    nodeId: nodeM.nodeId,
    role: "control",
    nodeCert: certOld,
    nodeSecretKeyB64: nodeM.nodeSecretKeyB64,
    rootPubHash: rootM.rootPubHash,
  });
  assert.equal(meshDirect.updateLocalCert(certNew), true, "updateLocalCert must accept newer valid cert");
  assert.equal(meshDirect.updateLocalCert(certOld), false, "updateLocalCert must reject older issuedAt cert");
  assert.equal(meshDirect.updateLocalCert(c1.nodeCert), false, "updateLocalCert must reject mismatched clusterId/nodeId");
  meshDirect.stop();
});

test("21.11 Audit remediation manager and console invariants (stale pin rejection, lock cancel, in-band cert refresh, certRenewTimer cleanup and backoff, resumeSignaling guard, getNodeTrafficStatus and canary banner)", async () => {
  // 1. Stale sessionStorage pin rejected without taking another tab's lock, plus lock-to-record match assertion
  const heldLocks = new Set();
  const mockLocks = {
    request(name, opts, cb) {
      if (opts?.ifAvailable && heldLocks.has(name)) return Promise.resolve(cb(null));
      heldLocks.add(name);
      return Promise.resolve(cb({ name })).finally(() => heldLocks.delete(name));
    },
  };
  const wsSent = [];
  const wsCreated = [];
  class AuditMockWs {
    constructor(url) {
      wsCreated.push(this);
      this.url = url;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        if (this.readyState === 3) return;
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "auditnonce1234567890" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      wsSent.push({ ws: this, msg: m });
      if (m.type === "cluster-node-auth") {
        this._recv({
          type: "cluster-node-ready",
          clusterId: this.cid,
          nodeId: m.cert.payload.nodeId,
          iceServers: [],
          nodes: [{ nodeId: m.cert.payload.nodeId, role: "control", variant: "blue", serveWeb: m.serveWeb !== false, draining: false }],
        });
      } else if (m.type === "cluster-node-cert-update") {
        this._recv({
          type: "cluster-node-cert-updated",
          expiresAt: m.nodeCert?.payload?.expiresAt || 0,
        });
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  const pinStorage = (() => {
    const m = new Map();
    return {
      getItem: (k) => (m.has(k) ? m.get(k) : null),
      setItem: (k, v) => m.set(k, String(v)),
      removeItem: (k) => m.delete(k),
    };
  })();

  const store = createClusterStore({ memoryOnly: true, tabPinStorage: pinStorage });
  const mgr = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: AuditMockWs,
    locksImpl: mockLocks,
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Pin Validation", ephemeral: true });
  // Plant a stale non-existent nodeId pin in sessionStorage
  const bogusNodeId = cryptoCore.generateNodeIdentity().nodeId;
  store.setTabNodePin(rec.clusterId, bogusNodeId);

  // Hold the legitimate node-1 lock as if Tab 1 is connected -> Tab 2 must clear stale pin, try node-1, and fail cleanly
  const node1LockName = `phx_cluster_node_${rec.clusterId}_${rec.nodeIdentity.nodeId}`;
  heldLocks.add(node1LockName);
  await assert.rejects(
    () => mgr.connectCluster(rec.clusterId, { serveWeb: true }),
    /already connected in another tab/i
  );
  assert.equal(store.getTabNodePin(rec.clusterId), null, "Stale sessionStorage pin must be cleared when absent from store");
  heldLocks.delete(node1LockName);

  // Now connect cleanly -> ephemeral true sent on cluster-node-auth
  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  const authMsg = wsSent.find((e) => e.msg.type === "cluster-node-auth")?.msg;
  assert.equal(authMsg?.ephemeral, true, "Ephemeral cluster must pass ephemeral true on cluster-node-auth");
  mgr.disconnectCluster();

  // Lock-to-record match assertion throws and releases lock if store returns mismatched nodeId
  const mismatchedStore = {
    ...store,
    listClusterNodes: async () => [rec],
    getCluster: async () => ({
      ...rec,
      nodeIdentity: { ...rec.nodeIdentity, nodeId: bogusNodeId },
    }),
  };
  const mgrMismatch = createClusterManager({
    store: mismatchedStore,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: AuditMockWs,
    locksImpl: mockLocks,
  });
  await assert.rejects(
    () => mgrMismatch.connectCluster(rec.clusterId, { serveWeb: true }),
    /Cluster node lock mismatch/i
  );
  assert.equal(heldLocks.size, 0, "Mismatched record must release acquired node Web Lock immediately");
  mgrMismatch.destroy();

  // 2. Cancelled acquireFirstAvailableNodeLock releases lock immediately without touching heldNodeLock
  let allowLockResolve;
  let cancelledFlag = false;
  const asyncLocks = {
    request(name, opts, cb) {
      return new Promise((resolve) => {
        allowLockResolve = () => {
          heldLocks.add(name);
          Promise.resolve(cb({ name })).finally(() => {
            heldLocks.delete(name);
            resolve();
          });
        };
      });
    },
  };
  const mgrCancel = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: AuditMockWs,
    locksImpl: asyncLocks,
  });
  const lockPromise = mgrCancel.acquireFirstAvailableNodeLock(
    rec.clusterId,
    [rec.nodeIdentity.nodeId],
    { isCancelled: () => cancelledFlag }
  );
  cancelledFlag = true;
  allowLockResolve();
  const cancelRes = await lockPromise;
  assert.equal(cancelRes.acquired, false);
  assert.equal(cancelRes.cancelled, true);
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(heldLocks.size, 0, "Cancelled lock acquisition must release lock handle immediately");
  mgrCancel.destroy();

  // 3. In-band cluster-node-cert-update renews cert over open WS without closing socket + retry backoff on transient error
  wsSent.length = 0;
  wsCreated.length = 0;
  let failUpdateOnce = false;
  const origUpdateCluster = store.updateCluster;
  const flakyStore = {
    ...store,
    updateCluster: async (cid, fn, opts) => {
      if (failUpdateOnce) {
        failUpdateOnce = false;
        throw new Error("Transient cert persist error");
      }
      return await origUpdateCluster(cid, fn, opts);
    },
  };
  const mgrCert = createClusterManager({
    store: flakyStore,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: AuditMockWs,
    locksImpl: mockLocks,
    controlCertTtlMs: 380,
    controlCertRenewWindowMs: 180,
    certRenewRetryDelayMs: 60,
  });
  await mgrCert.init();
  const cCert = await mgrCert.createCluster({ name: "InBand Cert", ephemeral: true });
  await mgrCert.connectCluster(cCert.clusterId, { serveWeb: false });
  failUpdateOnce = true;
  const wsCountAfterConnect = wsCreated.length;
  const gotCertUpdate = await waitUntil(
    () => wsSent.some((e) => e.msg.type === "cluster-node-cert-update"),
    2500,
    15
  );
  assert.equal(failUpdateOnce, false, "Transient cert persist failure must have been exercised on renewal");
  assert.equal(gotCertUpdate, true, "Cert renewal must retry after transient error and send in-band cluster-node-cert-update");
  assert.equal(wsCreated.length, wsCountAfterConnect, "In-band cert renewal must NOT open a replacement WebSocket");
  mgrCert.destroy();

  // 3b. certRenewTimer is cleared on BOTH reconnect-exhausted teardown (0 viewers) AND last-viewer-leaves teardown
  let postTeardownRenewCalls = 0;
  let countRenewUpdates = false;
  const spyCertStore = {
    ...store,
    updateCluster: async (cid, fn, opts) => {
      if (countRenewUpdates) postTeardownRenewCalls += 1;
      return await origUpdateCluster(cid, fn, opts);
    },
  };
  let dropCertWs = null;
  class DropCertMockWs {
    constructor(url) {
      dropCertWs = this;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        if (this.readyState === 3) return;
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "dropcertnonce123456" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        this._recv({ type: "cluster-node-ready", clusterId: this.cid, nodeId: m.cert.payload.nodeId, iceServers: [], nodes: [] });
      }
    }
    close() { if (this.readyState === 3) return; this.readyState = 3; this.onclose?.({}); }
  }
  let dropHostCb = null;
  const mgrDropTimer = createClusterManager({
    store: spyCertStore,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: DropCertMockWs,
    locksImpl: mockLocks,
    reconnectDelaysMs: [],
    controlCertTtlMs: 180,
    controlCertRenewWindowMs: 100,
    createP2pHost: (opts) => {
      dropHostCb = opts.onStateChange;
      return {
        setVm() {},
        startClusterNodeMode() {},
        stop() {},
        stopWithBye: async () => {},
        stopWithByeSync() {},
        setApprovalMode() {},
        handleClusterPeerJoined() {},
        handleClusterPeerLeft() {},
        handleClusterSignal() {},
      };
    },
  });
  await mgrDropTimer.init();
  const cDrop0 = await mgrDropTimer.createCluster({ name: "Timer Teardown Zero", ephemeral: true });
  await mgrDropTimer.connectCluster(cDrop0.clusterId, { serveWeb: true });
  // Exhaust reconnect with 0 viewers -> certRenewTimer must be cleared immediately
  countRenewUpdates = true;
  dropCertWs.close();
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(postTeardownRenewCalls, 0, "certRenewTimer must be cleared on reconnect-exhausted 0-viewer teardown");

  // Reconnect with 1 viewer -> drop signaling -> last viewer leaves -> certRenewTimer must be cleared
  countRenewUpdates = false;
  const cDrop1 = await mgrDropTimer.createCluster({ name: "Timer Teardown Last Viewer", ephemeral: true });
  await mgrDropTimer.connectCluster(cDrop1.clusterId, { serveWeb: true });
  dropHostCb({ viewerCount: 1, activePeers: [{ peerId: "v1", shortId: "V1", connectedAt: 1 }], pendingPeers: [] });
  dropCertWs.close();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(mgrDropTimer.getState().signalingOffline, true);
  countRenewUpdates = true;
  dropHostCb({ viewerCount: 0, activePeers: [], pendingPeers: [] });
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(postTeardownRenewCalls, 0, "certRenewTimer must be cleared when last viewer leaves after signaling exhaustion");
  mgrDropTimer.destroy();

  // 4. resumeSignaling coalesces concurrent calls while connecting (only 1 socket opened)
  let resumeWsOpens = 0;
  let resumeHold = true;
  let lastResumeWs = null;
  class SlowResumeWs {
    constructor(url) {
      resumeWsOpens += 1;
      lastResumeWs = this;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      if (!resumeHold) {
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.({});
          this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "resumenonce123456789" });
        });
      }
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        this._recv({ type: "cluster-node-ready", clusterId: this.cid, nodeId: m.cert.payload.nodeId, iceServers: [], nodes: [] });
      }
    }
    close() { if (this.readyState === 3) return; this.readyState = 3; this.onclose?.({}); }
  }
  let resumeHostCb = null;
  const mgrResume = createClusterManager({
    store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: SlowResumeWs,
    locksImpl: mockLocks,
    reconnectDelaysMs: [],
    createP2pHost: (opts) => {
      resumeHostCb = opts.onStateChange;
      return {
        setVm() {},
        startClusterNodeMode() {},
        stop() {},
        stopWithBye: async () => {},
        stopWithByeSync() {},
        setApprovalMode() {},
        handleClusterPeerJoined() {},
        handleClusterPeerLeft() {},
        handleClusterSignal() {},
      };
    },
  });
  await mgrResume.init();
  const cRes = await mgrResume.createCluster({ name: "Resume Guard", ephemeral: true });
  resumeHold = false;
  await mgrResume.connectCluster(cRes.clusterId, { serveWeb: true });
  resumeHostCb({ viewerCount: 1, activePeers: [{ peerId: "v1", shortId: "V1", connectedAt: 1 }], pendingPeers: [] });
  // Drop signaling with 0 retries -> signalingOffline true
  resumeHold = true;
  lastResumeWs.close();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(mgrResume.getState().signalingOffline, true);

  const opensBefore = resumeWsOpens;
  const p1 = mgrResume.resumeSignaling(cRes.clusterId);
  const p2 = mgrResume.resumeSignaling(cRes.clusterId);
  assert.equal(resumeWsOpens, opensBefore + 1, "Concurrent resumeSignaling calls must coalesce onto a single socket");
  // Now finish handshake on that single socket
  lastResumeWs.readyState = 1;
  lastResumeWs.onopen?.({});
  lastResumeWs._recv({ type: "cluster-challenge", clusterId: cRes.clusterId, nonce: "resumenonce123456789" });
  const [r1, r2] = await Promise.all([p1, p2]);
  assert.equal(r1.connectionState, "connected");
  assert.equal(r2.connectionState, "connected");
  // Test synchronous stopSharing({ sync true }) for pagehide
  mgrResume.stopSharing({ sync: true });
  assert.equal(mgrResume.getState().connectionState, "offline");
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(heldLocks.size, 0, "Synchronous pagehide stopSharing must immediately release node Web Lock");
  mgrResume.destroy();

  // 5. getNodeTrafficStatus handles offlineLocal & serveWeb false, and canary fallback hides Blue/Green switch button
  const offlineNode = { nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", offlineLocal: true };
  assert.deepEqual(getNodeTrafficStatus(offlineNode, { payload: { mode: "blue-green", activeVariant: "blue" } }, [offlineNode]), {
    state: "standby",
    label: "Offline",
    percent: 0,
    isFallback: false,
  });
  const notServingNode = { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", serveWeb: false };
  assert.deepEqual(getNodeTrafficStatus(notServingNode, { payload: { mode: "blue-green", activeVariant: "blue" } }, [notServingNode]), {
    state: "standby",
    label: "Not serving",
    percent: 0,
    isFallback: false,
  });

  // Canary fallback banner renders honest text and hides the Blue/Green switch button
  function makeMiniDoc() {
    function mk(tag, ns = null) {
      const classes = new Set();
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
        placeholder: "",
        autocomplete: "",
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
        setAttribute() {},
        getAttribute() { return null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
        focus() {},
        select() {},
        click() { for (const fn of listeners.get("click") || []) fn({ target: this, stopPropagation() {} }); },
      };
    }
    return { activeElement: null, createElement: (t) => mk(t), createElementNS: (ns, t) => mk(t, ns) };
  }
  function findNodes(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) findNodes(ch, pred, out);
    return out;
  }
  const canaryDoc = makeMiniDoc();
  const canaryModal = canaryDoc.createElement("div");
  canaryModal.classList.add("hidden");
  const canaryRoot = canaryDoc.createElement("div");
  const canaryCtrl = { nodeId: "cccccccccccccccc", label: "canary-1", role: "control", variant: "canary", viewerCount: 0 };
  const canarySt = {
    clusters: [{ clusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa", name: "Canary App", isController: true, isEphemeral: false, role: "control", variant: "canary", nodeId: canaryCtrl.nodeId, label: "canary-1", shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890", knownNodes: {} }],
    activeClusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
    activeCluster: { clusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa", name: "Canary App", isController: true, isEphemeral: false, role: "control", variant: "canary", nodeId: canaryCtrl.nodeId, label: "canary-1", shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890", knownNodes: {} },
    connectionState: "connected",
    approvalMode: "open",
    nodes: [canaryCtrl],
    routingPolicy: { payload: { mode: "blue-green", activeVariant: "blue", weights: { blue: 100, green: 0 } } },
    pendingEnrollments: [],
    activeInvite: null,
    mesh: null,
    vaultStatus: { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false, vaultProbeState: "known" },
  };
  const canaryUi = createClusterConsole({
    modalEl: canaryModal,
    rootEl: canaryRoot,
    manager: { getState: () => canarySt },
    doc: canaryDoc,
  });
  canaryUi.open();
  const fbBanner = findNodes(canaryRoot, (n) => n.classList?.contains("cc-fallback-banner"))[0];
  const fbText = findNodes(canaryRoot, (n) => n.classList?.contains("cc-fallback-text"))[0];
  const fbSwitchBtn = findNodes(canaryRoot, (n) => n.classList?.contains("cc-fallback-switch-btn"))[0];
  assert.equal(fbBanner.classList.contains("hidden"), false, "Canary fallback banner must be visible");
  assert.ok(fbText.textContent.includes("Canary"), "Canary fallback banner must display honest Canary label");
  assert.equal(fbSwitchBtn.classList.contains("hidden"), true, "Canary fallback banner must hide Blue/Green switch button");
  canaryUi.destroy();
  mgr.destroy();
});

test("21.12 Rapid stopSharing/stopWithBye race guards, cert-update ack tracking, unhealthy manual-pin status, and initial-connect resumeSignaling flush", async () => {
  const DTLS_FP =
    "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
  const FAKE_SDP = `v=0\r\na=fingerprint:sha-256 ${DTLS_FP}\r\n`;

  class DrainMockDc {
    constructor(label) {
      this.label = label;
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this.sent = [];
      this.closed = false;
      this.listeners = new Map();
    }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, new Set());
      this.listeners.get(ev).add(fn);
    }
    removeEventListener(ev, fn) {
      this.listeners.get(ev)?.delete(fn);
    }
    emit(ev) {
      for (const fn of Array.from(this.listeners.get(ev) || [])) fn();
    }
    send(bytes) {
      this.sent.push(bytes);
    }
    close() {
      if (this.closed) return;
      this.closed = true;
      this.readyState = "closed";
      this.onclose?.();
    }
  }

  const racePcs = [];
  class DrainMockPc {
    constructor() {
      this.localDescription = null;
      this.remoteDescription = null;
      this.channels = new Map();
      this.closed = false;
      racePcs.push(this);
    }
    createDataChannel(label) {
      const dc = new DrainMockDc(label);
      this.channels.set(label, dc);
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: FAKE_SDP };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
    }
    async addIceCandidate() {}
    close() {
      this.closed = true;
    }
  }

  async function authClusterPeer(hostInst, clusterId, viewerKey, peerId) {
    const beforeLen = racePcs.length;
    hostInst.handleClusterPeerJoined(peerId);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(racePcs.length, beforeLen + 1);
    const pc = racePcs.at(-1);
    hostInst.handleClusterSignal(peerId, { type: "answer", sdp: FAKE_SDP });
    await new Promise((r) => setTimeout(r, 10));
    const ctrlDc = pc.channels.get("ctrl");
    ctrlDc.readyState = "open";
    ctrlDc.onopen?.();
    await new Promise((r) => setTimeout(r, 10));
    const chal = decodeP2pJsonPayload(decodeP2pFrame(ctrlDc.sent.at(-1)).payload);
    const viewerNonce = "c".repeat(64);
    const proof = await computeP2pAuthProof(viewerKey, {
      roomId: clusterId,
      hostNonce: chal.hostNonce,
      viewerNonce,
      hostDtlsFp: DTLS_FP,
      viewerDtlsFp: DTLS_FP,
      role: "viewer",
    });
    for (const f of encodeP2pJsonFrames(P2P_MSG.AUTH_RESPONSE, 0, {
      type: "auth-response",
      viewerNonce,
      proof,
    })) {
      ctrlDc.onmessage({ data: f });
    }
    await new Promise((r) => setTimeout(r, 15));
    return { pc, ctrlDc };
  }

  const heldLocks = new Set();
  const mockLocks = {
    request(name, opts, cb) {
      if (opts?.ifAvailable && heldLocks.has(name)) return Promise.resolve(cb(null));
      heldLocks.add(name);
      return Promise.resolve(cb({ name })).finally(() => heldLocks.delete(name));
    },
  };

  let topologyMode = "2node";
  const peerNodeId = cryptoCore.generateNodeIdentity().nodeId;
  class RaceMockWs {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        if (this.readyState === 3) return;
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "racenonce1234567890" });
      });
    }
    _recv(o) {
      queueMicrotask(() => {
        if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) });
      });
    }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        const selfNode = {
          nodeId: m.cert.payload.nodeId,
          role: "control",
          variant: "blue",
          serveWeb: m.serveWeb !== false,
          draining: false,
        };
        const nodes =
          topologyMode === "2node"
            ? [selfNode, { nodeId: peerNodeId, role: "web", variant: "green", serveWeb: true, draining: false }]
            : [selfNode];
        this._recv({
          type: "cluster-node-ready",
          clusterId: this.cid,
          nodeId: m.cert.payload.nodeId,
          iceServers: [],
          nodes,
        });
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  // 1. 2-node rapid stopSharing -> connectCluster within 250ms BYE drain preserves new p2pHost and peers
  let hostRef = null;
  const storeRace = createClusterStore({ memoryOnly: true });
  const mgrRace = createClusterManager({
    store: storeRace,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: RaceMockWs,
    locksImpl: mockLocks,
    approvalMode: "open",
    createP2pHost: (opts) => {
      hostRef = createP2pHost({ ...opts, RTCPeerConnectionImpl: DrainMockPc });
      return hostRef;
    },
  });
  await mgrRace.init();
  const cRace = await mgrRace.createCluster({ name: "Rapid Toggle", ephemeral: true });
  await mgrRace.connectCluster(cRace.clusterId, { serveWeb: true });
  const oldPeer2 = await authClusterPeer(hostRef, cRace.clusterId, cRace.viewerKey, "v_old_2node");
  assert.equal(mgrRace.getState().localViewerCount, 1);

  // Hold backpressure on old peer so stopWithBye stays inside the 250ms drain window
  oldPeer2.ctrlDc.bufferedAmount = 4096;
  const stop2P = mgrRace.stopSharing();
  await new Promise((r) => setTimeout(r, 20));
  await mgrRace.connectCluster(cRace.clusterId, { serveWeb: true });
  const newPeer2 = await authClusterPeer(hostRef, cRace.clusterId, cRace.viewerKey, "v_new_2node");
  assert.equal(mgrRace.getState().localViewerCount, 1);

  // Wait for the stale stopSharing drain to finish and assert new session stays live untouched
  await stop2P;
  assert.equal(hostRef.getState().state, "live", "Stale stopWithBye drain must NOT stop newly restarted p2pHost");
  assert.equal(mgrRace.getState().serveWeb, true, "Rapid restart must remain serving web traffic");
  assert.equal(mgrRace.getState().localViewerCount, 1, "Stale stopSharing must NOT clobber new localViewerCount");
  assert.equal(
    mgrRace.getActivePeers().some((p) => p.peerId === "v_new_2node"),
    true,
    "New viewer admitted during drain window must remain active"
  );
  assert.equal(newPeer2.pc.closed, false, "New viewer peer connection must stay open");
  mgrRace.disconnectCluster();

  // 2. 1-node rapid stopSharing -> connectCluster within 250ms BYE drain never cancels new connection
  topologyMode = "1node";
  await mgrRace.connectCluster(cRace.clusterId, { serveWeb: true });
  const oldPeer1 = await authClusterPeer(hostRef, cRace.clusterId, cRace.viewerKey, "v_old_1node");
  assert.equal(mgrRace.getState().localViewerCount, 1);

  oldPeer1.ctrlDc.bufferedAmount = 4096;
  const stop1P = mgrRace.stopSharing();
  await new Promise((r) => setTimeout(r, 20));
  await mgrRace.connectCluster(cRace.clusterId, { serveWeb: true });
  await stop1P;
  assert.equal(mgrRace.getState().connectionState, "connected", "Stale 1-node stopSharing must NOT disconnect new connection");
  assert.equal(mgrRace.getState().shareState, "live", "New 1-node p2pHost must stay live after stale drain");
  assert.equal(hostRef.getState().state, "live");
  assert.equal(heldLocks.size, 1, "New 1-node connection must retain its Web Lock");
  mgrRace.destroy();

  // 3. Opus L-a cert-update ack tracking retries on rejection, reconnects on timeout, and clears on teardown
  const certSent = [];
  let certWsCount = 0;
  let certMode = "reject_once";
  let certRejectsLeft = 1;
  class CertAckMockWs {
    constructor(url) {
      certWsCount += 1;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        if (this.readyState === 3) return;
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "certacknonce123456" });
      });
    }
    _recv(o) {
      queueMicrotask(() => {
        if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) });
      });
    }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        this._recv({
          type: "cluster-node-ready",
          clusterId: this.cid,
          nodeId: m.cert.payload.nodeId,
          iceServers: [],
          nodes: [{ nodeId: m.cert.payload.nodeId, role: "control", variant: "blue", serveWeb: false, draining: false }],
        });
      } else if (m.type === "cluster-node-cert-update") {
        certSent.push(m);
        if (certMode === "reject_once") {
          if (certRejectsLeft > 0) {
            certRejectsLeft -= 1;
            this._recv({ type: "error", code: "cert_update_rejected", message: "transient reject" });
          } else {
            this._recv({
              type: "cluster-node-cert-updated",
              expiresAt: m.nodeCert?.payload?.expiresAt || 0,
            });
          }
        }
        // In "silent" mode, withhold ack to test ack timeout fallback and teardown timer cleanup
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  const storeCert = createClusterStore({ memoryOnly: true });
  const mgrCertAck = createClusterManager({
    store: storeCert,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: CertAckMockWs,
    locksImpl: mockLocks,
    controlCertTtlMs: 260,
    controlCertRenewWindowMs: 140,
    certRenewRetryDelayMs: 50,
    certUpdateAckTimeoutMs: 90,
  });
  await mgrCertAck.init();
  const cAck = await mgrCertAck.createCluster({ name: "Cert Ack Retry", ephemeral: true });
  await mgrCertAck.connectCluster(cAck.clusterId, { serveWeb: false });
  const gotRetry = await waitUntil(() => certSent.length >= 2, 2000, 15);
  assert.equal(gotRetry, true, "Rejected cluster-node-cert-update must retry after backoff instead of confirming");
  mgrCertAck.disconnectCluster();

  // Silent ack timeout falls back to socket reconnect
  certSent.length = 0;
  certWsCount = 0;
  certMode = "silent";
  const cTimeout = await mgrCertAck.createCluster({ name: "Cert Ack Timeout", ephemeral: true });
  await mgrCertAck.connectCluster(cTimeout.clusterId, { serveWeb: false });
  const wsAfterInitial = certWsCount;
  const gotFallbackReconnect = await waitUntil(() => certWsCount > wsAfterInitial, 2000, 15);
  assert.equal(gotFallbackReconnect, true, "Unacked cluster-node-cert-update must trigger fallback reconnect after timeout");
  // Disconnect immediately while another ack may be pending and verify zero post-teardown socket opens
  mgrCertAck.disconnectCluster();
  const wsAfterDisconnect = certWsCount;
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(certWsCount, wsAfterDisconnect, "certUpdateAckTimer must be cleared on teardown");
  mgrCertAck.destroy();

  // 4. Opus L-b getNodeTrafficStatus returns Unhealthy for unhealthy manual-pin node and fallback for healthy sibling
  const pinnedBad = { nodeId: "dddddddddddddddd", role: "web", variant: "blue", serveWeb: true, healthy: false };
  const siblingOk = { nodeId: "eeeeeeeeeeeeeeee", role: "web", variant: "green", serveWeb: true, healthy: true };
  const pinPol = { payload: { mode: "manual-pin", pinnedNodeId: pinnedBad.nodeId } };
  assert.deepEqual(getNodeTrafficStatus(pinnedBad, pinPol, [pinnedBad, siblingOk]), {
    state: "standby",
    label: "Unhealthy",
    percent: 0,
    isFallback: false,
  });
  assert.deepEqual(getNodeTrafficStatus(siblingOk, pinPol, [pinnedBad, siblingOk]), {
    state: "fallback",
    label: "Accepting traffic (fallback)",
    percent: 100,
    isFallback: true,
  });

  // 5. RT Delta-L2 resumeSignaling waiters flush cleanly on initial-connect timeout and early close
  let failMode = "timeout";
  class FailInitWs {
    constructor() {
      this.readyState = 0;
      if (failMode === "early_close") {
        setTimeout(() => {
          this.readyState = 3;
          this.onclose?.({});
        }, 25);
      }
    }
    send() {}
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }
  const storeFail = createClusterStore({ memoryOnly: true });
  const mgrFail = createClusterManager({
    store: storeFail,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: FailInitWs,
    locksImpl: mockLocks,
    connectTimeoutMs: 60,
  });
  await mgrFail.init();
  const cFail = await mgrFail.createCluster({ name: "Resume Flush", ephemeral: true });

  // Timeout path
  failMode = "timeout";
  const initTimeoutP = mgrFail.connectCluster(cFail.clusterId, { serveWeb: false });
  await waitUntil(() => mgrFail.getState().connectionState === "connecting", 500, 5);
  const waiterTimeoutP = mgrFail.resumeSignaling(cFail.clusterId);
  await assert.rejects(() => initTimeoutP, /Timed out connecting to cluster signaling/i);
  await assert.rejects(() => waiterTimeoutP, /Timed out connecting to cluster signaling/i);

  // Early-close path
  failMode = "early_close";
  const initCloseP = mgrFail.connectCluster(cFail.clusterId, { serveWeb: false });
  await waitUntil(() => mgrFail.getState().connectionState === "connecting", 500, 5);
  const waiterCloseP = mgrFail.resumeSignaling(cFail.clusterId);
  await assert.rejects(() => initCloseP, /closed before node authenticated/i);
  await assert.rejects(() => waiterCloseP, /closed before node authenticated/i);
  mgrFail.destroy();
});
