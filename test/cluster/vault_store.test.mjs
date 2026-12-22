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

test("12.1 cluster_store.js supports multi-cluster CRUD, active selection, and encrypted backup restore", async () => {
  const storeA = createClusterStore({ memoryOnly: true });
  assert.equal(storeA.backend, "memory");

  const mgrA = createClusterManager({
    store: storeA,
    signalUrl: "ws://localhost:8080/__signal",
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
  });
  await mgrA.init();

  const c1 = await mgrA.createCluster({ name: "Alpha Prod", variant: "blue", label: "alpha-blue" });
  const c2 = await mgrA.createCluster({ name: "Beta Stage", variant: "green", label: "beta-green" });

  const listed = await storeA.listClusters();
  assert.equal(listed.length, 2);
  assert.equal(await storeA.getActiveClusterId(), c2.clusterId);
  assert.equal((await storeA.getCluster(c1.clusterId)).name, "Alpha Prod");
  assert.equal((await storeA.getCluster(c2.clusterId)).isController, true);

  // Backup single cluster and verify zero secret plaintext leakage
  const singleBlob = await storeA.exportClusterBackup(c1.clusterId, "vault-pass-1234", {
    scryptParams: { N: 1024, r: 8, p: 1 },
  });
  assert.equal(singleBlob.includes(c1.rootKeypair.rootSecretKeyB64), false);
  assert.equal(singleBlob.includes(c1.nodeIdentity.nodeSecretKeyB64), false);
  assert.equal(singleBlob.includes(c1.viewerKey), false);

  // Wrong passphrase fails closed
  const storeB = createClusterStore({ memoryOnly: true });
  await assert.rejects(() => storeB.importClusterBackup(singleBlob, "wrong-pass"), /decryption failed/i);

  // Correct passphrase restores single cluster
  const resSingle = await storeB.importClusterBackup(singleBlob, "vault-pass-1234");
  assert.equal(resSingle.count, 1);
  assert.deepEqual(resSingle.imported, [c1.clusterId]);
  assert.equal((await storeB.listClusters()).length, 1);

  // Export all clusters and restore into fresh vault
  const allBlob = await storeA.exportClusterBackup("all", "vault-pass-all", {
    scryptParams: { N: 1024, r: 8, p: 1 },
  });
  const storeC = createClusterStore({ memoryOnly: true });
  const resAll = await storeC.importClusterBackup(allBlob, "vault-pass-all");
  assert.equal(resAll.count, 2);
  assert.equal((await storeC.listClusters()).length, 2);

  // Monotonic revocation & policy protection on stale backup restore
  const victim = cryptoCore.generateNodeIdentity();
  await mgrA.revokeNode(victim.nodeId, { clusterId: c1.clusterId });
  await mgrA.setBlueGreen("green", { clusterId: c1.clusterId });
  const beforeRestore = await storeA.getCluster(c1.clusterId);
  assert.equal(beforeRestore.revocationList.payload.epoch, 2);
  assert.equal(beforeRestore.routingPolicy.payload.policyEpoch, 2);
  assert.ok(beforeRestore.revocationList.payload.revokedNodeIds.includes(victim.nodeId));

  // Re-importing older epoch-1 backup MUST NOT downgrade epoch-2 revocation list or policy
  await storeA.importClusterBackup(singleBlob, "vault-pass-1234");
  const afterRestore = await storeA.getCluster(c1.clusterId);
  assert.equal(afterRestore.revocationList.payload.epoch, 2);
  assert.ok(afterRestore.revocationList.payload.revokedNodeIds.includes(victim.nodeId));
  assert.equal(afterRestore.routingPolicy.payload.policyEpoch, 2);
  assert.equal(afterRestore.routingPolicy.payload.activeVariant, "green");

  // Delete cluster updates activeClusterId cleanly
  await storeA.deleteCluster(c2.clusterId);
  assert.equal((await storeA.listClusters()).length, 1);
  assert.equal(await storeA.getActiveClusterId(), c1.clusterId);
  mgrA.destroy();
});

test("17.1 RAM-only default, encrypted-only IDB blob, lock wipe, and transient error recovery", async () => {
  let rawStoredBlob = null;
  let failNextWrite = false;
  const mockBlobDriver = {
    async readPrimaryBlob() {
      return rawStoredBlob ? structuredClone(rawStoredBlob) : null;
    },
    async writePrimaryBlob(blob) {
      if (failNextWrite) {
        failNextWrite = false;
        throw new Error("Transient IDB quota error");
      }
      rawStoredBlob = structuredClone(blob);
    },
    async deletePrimaryBlob() {
      rawStoredBlob = null;
    },
    async close() {},
  };

  const store = createClusterStore({ blobDriver: mockBlobDriver, tabPinStorage: null });
  const mgr = createClusterManager({ store });
  await mgr.init();

  // Default RAM-only mode MUST write ZERO bytes to IndexedDB
  const rec = await mgr.createCluster({ name: "RAM First", variant: "blue", label: "web-blue" });
  assert.equal(store.getVaultStatus().mode, "ram");
  assert.equal(rawStoredBlob, null, "RAM-only default must NEVER persist plaintext keys to IDB");

  // Opt-in encrypted vault stores ONLY AES-256-GCM ciphertext (zero plaintext keys!)
  await mgr.unlockEncryptedVault("my-strong-vault-pass", { scryptParams: { N: 1024, r: 8, p: 1 } });
  assert.equal(store.getVaultStatus().mode, "encrypted_idb");
  assert.equal(store.getVaultStatus().locked, false);
  assert.ok(rawStoredBlob !== null);
  assert.equal(rawStoredBlob.format, CLUSTER_VAULT_BLOB_FORMAT);
  const blobText = JSON.stringify(rawStoredBlob);
  assert.equal(blobText.includes(rec.rootKeypair.rootSecretKeyB64), false, "Root secret key leaked in IDB blob");
  assert.equal(blobText.includes(rec.nodeIdentity.nodeSecretKeyB64), false, "Node secret key leaked in IDB blob");
  assert.equal(blobText.includes(rec.viewerKey), false, "viewerKey leaked in IDB blob");

  // Transient persistence error surfaces cleanly without dropping RAM data
  failNextWrite = true;
  await assert.rejects(() => mgr.setBlueGreen("green"), /Transient IDB/i);
  assert.equal(store.getVaultStatus().mode, "encrypted_idb", "Store must NOT permanently downgrade on transient error");
  assert.equal((await store.getCluster(rec.clusterId)).routingPolicy.payload.activeVariant, "green");
  // Next write succeeds cleanly
  await mgr.setBlueGreen("blue");
  assert.equal(store.getVaultStatus().lastPersistenceError, null);

  // Locking vault wipes all RAM secrets immediately
  await mgr.lockEncryptedVault();
  assert.equal(store.getVaultStatus().locked, true);
  assert.equal((await store.listClusters()).length, 0);
  assert.equal(await store.getCluster(rec.clusterId), null);

  // Wrong passphrase fails closed; correct passphrase restores full cluster state
  await assert.rejects(() => mgr.unlockEncryptedVault("wrong-pass"), /passphrase|corrupted/i);
  await mgr.unlockEncryptedVault("my-strong-vault-pass");
  assert.equal(store.getVaultStatus().locked, false);
  const restored = await store.getCluster(rec.clusterId);
  assert.equal(restored.clusterId, rec.clusterId);
  assert.equal(restored.isController, true);
  assert.equal(restored.rootKeypair.rootSecretKeyB64, rec.rootKeypair.rootSecretKeyB64);

  mgr.destroy();
});

test("17.2 Multi-tab composite storage, atomic updateCluster, Web Lock contention, and node_replaced", async () => {
  // Two tabs sharing the SAME encrypted vault blob with independent sessionStorage pins!
  let sharedBlob = null;
  const makeDriver = () => ({
    async readPrimaryBlob() { return sharedBlob ? structuredClone(sharedBlob) : null; },
    async writePrimaryBlob(b) { sharedBlob = structuredClone(b); },
    async deletePrimaryBlob() { sharedBlob = null; },
    async close() {},
  });
  const makeSessionStore = () => {
    const m = new Map();
    return {
      getItem: (k) => (m.has(k) ? m.get(k) : null),
      setItem: (k, v) => m.set(k, String(v)),
      removeItem: (k) => m.delete(k),
    };
  };

  const tab1Store = createClusterStore({ blobDriver: makeDriver(), tabPinStorage: makeSessionStore() });
  const tab2Store = createClusterStore({ blobDriver: makeDriver(), tabPinStorage: makeSessionStore() });
  await tab1Store.unlockEncryptedVault("shared-pass", { scryptParams: { N: 1024, r: 8, p: 1 } });

  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { MockEnrollWebSocket } = createMockEnrollSignaling();

  let pendingReq = null;
  let resolveReq;
  const reqPromise = new Promise((r) => { resolveReq = r; });

  const tab1Mgr = createClusterManager({
    store: tab1Store,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    onEnrollmentApprovalRequest: (r) => { pendingReq = r; resolveReq(r); },
  });
  await tab1Mgr.init();
  const ctrlRec = await tab1Mgr.createCluster({ name: "Shared Browser Cluster", variant: "blue", label: "ctrl-blue" });

  // Tab 2 unlocks the SAME encrypted vault and enrolls as a green web node
  await tab2Store.unlockEncryptedVault("shared-pass", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const tab2Mgr = createClusterManager({
    store: tab2Store,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await tab2Mgr.init();

  const inv = await tab1Mgr.startEnrollmentInvite({ role: "web", variant: "green", label: "tab2-green" });
  const joinPromise = tab2Mgr.joinViaEnrollmentUrl(inv.joinUrl, { autoConnect: false });
  await reqPromise;
  assert.ok(pendingReq);
  const approved = await tab1Mgr.approvePendingEnrollment(inv.enrollId);
  assert.equal(approved.acked, true, "Controller must receive joiner enroll_ack before burning");
  const joined = await joinPromise;

  // Verify Tab 2 saved its own nodeId WITHOUT overwriting Tab 1's rootKeypair or Tab 1's nodeIdentity!
  assert.notEqual(joined.nodeId, ctrlRec.nodeIdentity.nodeId);
  const tab2View = await tab2Store.getCluster(ctrlRec.clusterId);
  assert.equal(tab2View.isController, false);
  assert.equal(tab2View.rootKeypair, null);
  assert.equal(tab2View.nodeIdentity.nodeId, joined.nodeId);

  // Re-unlock Tab 1 from shared encrypted blob: Tab 1's rootKeypair AND nodeIdentity are 100% preserved!
  await tab1Store.unlockEncryptedVault("shared-pass", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const tab1View = await tab1Store.getCluster(ctrlRec.clusterId);
  assert.equal(tab1View.isController, true);
  assert.equal(tab1View.nodeIdentity.nodeId, ctrlRec.nodeIdentity.nodeId);
  assert.equal(tab1View.rootKeypair.rootSecretKeyB64, ctrlRec.rootKeypair.rootSecretKeyB64);
  const allNodesInVault = await tab1Store.listClusterNodes(ctrlRec.clusterId);
  assert.equal(allNodesInVault.length, 2);

  // Concurrent updateCluster mutations serialize cleanly without lost epochs
  await Promise.all([
    tab1Mgr.setBlueGreen("green"),
    tab1Mgr.setBlueGreen("blue"),
    tab1Mgr.setSticky(false),
  ]);
  const afterConcurrent = await tab1Store.getCluster(ctrlRec.clusterId);
  assert.equal(afterConcurrent.routingPolicy.payload.policyEpoch, 4);

  // Web Lock contention blocks second tab for same nodeId, and node_replaced stops reconnects
  const heldLocks = new Set();
  const mockLocks = {
    request(name, opts, cb) {
      if (opts?.ifAvailable && heldLocks.has(name)) {
        return Promise.resolve(cb(null));
      }
      heldLocks.add(name);
      return Promise.resolve(cb({ name })).finally(() => heldLocks.delete(name));
    },
  };

  let wsOpens = 0;
  let lastWs = null;
  class ReplaceMockWs {
    constructor(url) {
      wsOpens++;
      lastWs = this;
      this.readyState = 0;
      const u = new URL(url);
      this.cid = u.searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this._recv({ type: "cluster-challenge", clusterId: this.cid, nonce: "abcdefghijklmnop123456" });
      });
    }
    _recv(o) { queueMicrotask(() => { if (this.readyState === 1) this.onmessage?.({ data: JSON.stringify(o) }); }); }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        this._recv({ type: "cluster-node-ready", clusterId: this.cid, nodeId: m.cert.payload.nodeId, iceServers: [], nodes: [] });
      }
    }
    close() { this.readyState = 3; this.onclose?.({}); }
  }

  const lockMgrA = createClusterManager({
    store: tab1Store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: ReplaceMockWs,
    locksImpl: mockLocks,
    reconnectDelaysMs: [10, 10],
  });
  await lockMgrA.init();
  await lockMgrA.connectCluster(ctrlRec.clusterId, { serveWeb: false });

  // Second manager attempting to connect the exact same nodeId fails cleanly via Web Lock
  const lockMgrB = createClusterManager({
    store: tab1Store,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: ReplaceMockWs,
    locksImpl: mockLocks,
  });
  await lockMgrB.init();
  await assert.rejects(
    () => lockMgrB.connectCluster(ctrlRec.clusterId, { serveWeb: false }),
    /already connected in another tab/i
  );

  // Server sends node_replaced -> disconnects permanently without reconnect ping-pong loop
  const opensBeforeReplace = wsOpens;
  lastWs._recv({ type: "error", code: "node_replaced", message: "Replaced by newer connection" });
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(lockMgrA.getState().connectionState, "error");
  assert.equal(wsOpens, opensBeforeReplace, "node_replaced must NOT trigger reconnect loop");

  tab1Mgr.destroy();
  tab2Mgr.destroy();
  lockMgrA.destroy();
  lockMgrB.destroy();
});

test("21.1 Closure-only ephemeralClusterIds isolation and promoteClusterToPermanent with boundProjectSlug", async () => {
  let storedBlob = null;
  let writeCount = 0;
  const driver = {
    async readPrimaryBlob() { return storedBlob ? structuredClone(storedBlob) : null; },
    async writePrimaryBlob(b) { writeCount += 1; storedBlob = structuredClone(b); },
    async deletePrimaryBlob() { storedBlob = null; },
    async close() {},
  };

  const store = createClusterStore({ blobDriver: driver, tabPinStorage: null });
  await store.unlockEncryptedVault("vault-master-pass-1234", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const writesAfterUnlock = writeCount;

  const mgr = createClusterManager({ store });
  await mgr.init();

  // Create permanent cluster first so we can verify ephemeral creation never overrides activeClusterId in IDB
  const perm = await mgr.createCluster({ name: "Permanent App", variant: "blue", label: "node-1" });
  const writesAfterPerm = writeCount;
  assert.ok(writesAfterPerm > writesAfterUnlock, "Permanent cluster must flush to encrypted IDB");
  assert.equal(store.isEphemeralCluster(perm.clusterId), false);
  assert.equal(await store.getActiveClusterId(), perm.clusterId);

  // Create ephemeral cluster (zero IDB writes, not a field on record, never replaces persisted activeClusterId)
  const ephem = await mgr.createCluster({ name: "Live Preview", variant: "blue", label: "node-1", ephemeral: true });
  assert.equal(writeCount, writesAfterPerm, "Ephemeral create must trigger zero IDB writes");
  assert.equal(store.isEphemeralCluster(ephem.clusterId), true);
  assert.equal(mgr.isEphemeralCluster(ephem.clusterId), true);
  assert.equal(Object.prototype.hasOwnProperty.call(ephem, "ephemeral"), false, "ephemeral must be closure-only, never a record field");
  assert.equal(mgr.getState().isEphemeral, true);
  assert.equal(mgr.getState().isPinnedPermanent, false);
  assert.equal(await store.getActiveClusterId(), perm.clusterId, "Persisted activeClusterId must stay on permanent cluster");

  // Explicit setActiveClusterId and updateCluster on ephemeral cluster must skip IDB flush
  await store.setActiveClusterId(ephem.clusterId);
  await store.updateCluster(ephem.clusterId, (cur) => ({ ...cur, name: "Still Temp" }));
  assert.equal(writeCount, writesAfterPerm, "Mutations and setActiveClusterId on ephemeral cluster must skip IDB flush");

  // Single export of ephemeral cluster is rejected; "all" export omits ephemeral cluster
  await assert.rejects(
    () => store.exportClusterBackup(ephem.clusterId, "backup-passphrase-1234", { scryptParams: { N: 1024, r: 8, p: 1 } }),
    /Temporary clusters cannot be exported/i
  );
  const allBlob = await store.exportClusterBackup("all", "backup-passphrase-1234", {
    scryptParams: { N: 1024, r: 8, p: 1 },
  });
  const decAll = cryptoCore.decryptClusterBackup(allBlob, "backup-passphrase-1234");
  assert.equal(decAll.clusters.length, 1);
  assert.equal(decAll.clusters[0].clusterId, perm.clusterId);

  // Deleting an ephemeral cluster creates zero tombstones and zero IDB writes
  const ephemToDelete = await mgr.createCluster({ name: "Temp Drop", ephemeral: true });
  await store.deleteCluster(ephemToDelete.clusterId);
  assert.equal(writeCount, writesAfterPerm, "Deleting ephemeral cluster must skip IDB flush and tombstones");

  // Re-unlock in fresh store before promotion confirms ephemeral cluster was never written to IDB
  const verifyStoreBefore = createClusterStore({ blobDriver: driver, tabPinStorage: null });
  await verifyStoreBefore.unlockEncryptedVault("vault-master-pass-1234");
  assert.equal(await verifyStoreBefore.getCluster(ephem.clusterId), null);
  assert.ok(await verifyStoreBefore.getCluster(perm.clusterId));

  // Invalid boundProjectSlug rejected cleanly
  await assert.rejects(
    () => mgr.promoteClusterToPermanent(ephem.clusterId, { name: "Bad", boundProjectSlug: "INVALID SLUG!" }),
    /Invalid boundProjectSlug/i
  );

  // Promote ephemeral cluster in-place keeping identical clusterId & shareUrl, setting name and boundProjectSlug
  const urlBeforePromote = mgr.getClusterShareUrl(ephem.clusterId);
  const promoted = await mgr.promoteClusterToPermanent(ephem.clusterId, {
    name: "Saved Task Board",
    boundProjectSlug: "example_task_board",
  });
  assert.equal(promoted.clusterId, ephem.clusterId);
  assert.equal(promoted.name, "Saved Task Board");
  assert.equal(promoted.boundProjectSlug, "example_task_board");
  assert.equal(mgr.getClusterShareUrl(ephem.clusterId), urlBeforePromote);
  assert.equal(store.isEphemeralCluster(ephem.clusterId), false);
  assert.equal(mgr.getState().isEphemeral, false);
  assert.equal(mgr.getState().isPinnedPermanent, true);
  assert.ok(writeCount > writesAfterPerm, "Promoting cluster must flush to encrypted IDB");

  // Fresh store unlock restores promoted cluster with boundProjectSlug intact
  const verifyStoreAfter = createClusterStore({ blobDriver: driver, tabPinStorage: null });
  await verifyStoreAfter.unlockEncryptedVault("vault-master-pass-1234");
  const restored = await verifyStoreAfter.getCluster(ephem.clusterId);
  assert.equal(restored?.name, "Saved Task Board");
  assert.equal(restored?.boundProjectSlug, "example_task_board");
  assert.equal(restored?.viewerKey, ephem.viewerKey);

  mgr.destroy();
});

test("21.2 needsUnlock after fresh load, resetEncryptedVault, >= 10 char new passphrase vs >= 4 char legacy decrypt, and recovery key", async () => {
  let storedBlob = null;
  const driver = {
    async readPrimaryBlob() { return storedBlob ? structuredClone(storedBlob) : null; },
    async writePrimaryBlob(b) { storedBlob = structuredClone(b); },
    async deletePrimaryBlob() { storedBlob = null; },
    async close() {},
  };

  // Recovery key helper generates >= 10 char 128-bit grouped base32 key
  const recKey = cryptoCore.generateRecoveryKey();
  assert.match(recKey, /^[a-z2-7]{5}-[a-z2-7]{5}-[a-z2-7]{5}-[a-z2-7]{5}-[a-z2-7]{6}$/);
  assert.ok(recKey.length >= 26);

  // New vault creation, resetEncryptedVault, and encryptClusterBackup enforce >= 10 char floor
  const storeA = createClusterStore({ blobDriver: driver, tabPinStorage: null });
  await assert.rejects(
    () => storeA.unlockEncryptedVault("short9999", { scryptParams: { N: 1024, r: 8, p: 1 } }),
    /at least 10 characters/i
  );
  await assert.rejects(
    () => storeA.resetEncryptedVault("short9999", { scryptParams: { N: 1024, r: 8, p: 1 } }),
    /at least 10 characters/i
  );
  assert.throws(
    () => cryptoCore.encryptClusterBackup({ ok: true }, "short9999", { scryptParams: { N: 1024, r: 8, p: 1 } }),
    /at least 10 characters/i
  );

  // Legacy >= 4 char encrypted backup still decrypts cleanly
  const legacyBackup = cryptoCore.encryptClusterBackup(
    { legacy: true },
    "ab12",
    { scryptParams: { N: 1024, r: 8, p: 1 }, minPassphraseLength: 4 }
  );
  assert.deepEqual(cryptoCore.decryptClusterBackup(legacyBackup, "ab12"), { legacy: true });

  // Create vault with recovery key and save a cluster
  await storeA.unlockEncryptedVault(recKey, { scryptParams: { N: 1024, r: 8, p: 1 } });
  const mgrA = createClusterManager({ store: storeA });
  await mgrA.init();
  const cOld = await mgrA.createCluster({ name: "Old Cluster" });
  assert.equal(storeA.getVaultStatus().needsUnlock, false);

  // Simulate page reload (F5) where fresh store has locked === false, mode === "ram", hasEncryptedVault === true, needsUnlock === true
  const reloadedStore = createClusterStore({ blobDriver: driver, tabPinStorage: null });
  const reloadedMgr = createClusterManager({ store: reloadedStore });
  await reloadedMgr.init();
  const stAfterReload = reloadedMgr.getVaultStatus();
  assert.equal(stAfterReload.locked, false);
  assert.equal(stAfterReload.mode, "ram");
  assert.equal(stAfterReload.hasEncryptedVault, true);
  assert.equal(stAfterReload.needsUnlock, true, "needsUnlock must be true after reload when encrypted blob exists");

  // Ephemeral cluster stays alive in RAM even when user chooses resetEncryptedVault to replace forgotten vault
  const ephemLive = await reloadedMgr.createCluster({ name: "Temp Active", ephemeral: true });
  const resetSt = await reloadedMgr.resetEncryptedVault("brand-new-pass-2026", {
    scryptParams: { N: 1024, r: 8, p: 1 },
  });
  assert.equal(resetSt.mode, "encrypted_idb");
  assert.equal(resetSt.locked, false);
  assert.equal(resetSt.needsUnlock, false);
  assert.equal(await reloadedStore.getCluster(cOld.clusterId), null, "Old vault cluster must be cleared after reset");
  assert.ok(await reloadedStore.getCluster(ephemLive.clusterId), "Live ephemeral cluster must remain in RAM after reset");

  // Verify old passphrase fails and new passphrase unlocks cleanly
  const verifyNew = createClusterStore({ blobDriver: driver, tabPinStorage: null });
  await assert.rejects(() => verifyNew.unlockEncryptedVault(recKey), /passphrase|corrupted/i);
  await verifyNew.unlockEncryptedVault("brand-new-pass-2026");
  assert.equal((await verifyNew.listClusters()).length, 0);

  mgrA.destroy();
  reloadedMgr.destroy();
});

test("21.3 Fail-closed persistIfEncryptedEnabled on salt mismatch, concurrent creation lock, and cross-device importClusterBackup", async () => {
  let sharedBlob = null;
  let lockChain = Promise.resolve();
  const serializedLocks = {
    request(_name, fn) {
      const next = lockChain.then(() => fn());
      lockChain = next.catch(() => {});
      return next;
    },
  };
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

  // Concurrent first-time vault creation under cross-tab lock never clobbers
  const raceTab1 = createClusterStore({ blobDriver: makeDriver(), locksImpl: serializedLocks });
  const raceTab2 = createClusterStore({ blobDriver: makeDriver(), locksImpl: serializedLocks });
  const r1Mgr = createClusterManager({ store: raceTab1 });
  const r2Mgr = createClusterManager({ store: raceTab2 });
  await r1Mgr.init();
  await r2Mgr.init();
  const c1 = await r1Mgr.createCluster({ name: "Race A" });
  const c2 = await r2Mgr.createCluster({ name: "Race B" });
  await Promise.all([
    raceTab1.unlockEncryptedVault("concurrent-vault-pass", { scryptParams: { N: 1024, r: 8, p: 1 } }),
    raceTab2.unlockEncryptedVault("concurrent-vault-pass", { scryptParams: { N: 1024, r: 8, p: 1 } }),
  ]);
  const verifyRace = createClusterStore({ blobDriver: makeDriver() });
  await verifyRace.unlockEncryptedVault("concurrent-vault-pass");
  assert.ok(await verifyRace.getCluster(c1.clusterId), "Tab 1 cluster must survive concurrent vault creation");
  assert.ok(await verifyRace.getCluster(c2.clusterId), "Tab 2 cluster must survive concurrent vault creation");

  // Tab 1 resets vault (fresh salt/pass); stale Tab 2 must FAIL CLOSED and NEVER overwrite Tab 1's new vault!
  await raceTab1.resetEncryptedVault("tab1-replaced-pass-99", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const cNew = await r1Mgr.createCluster({ name: "Tab 1 Fresh" });
  const blobSnapshotAfterReset = structuredClone(sharedBlob);

  await assert.rejects(
    () => raceTab2.updateCluster(c2.clusterId, (cur) => ({ ...cur, name: "Stale Clobber" })),
    /Vault changed in another tab/i
  );
  const tab2Status = raceTab2.getVaultStatus();
  assert.equal(tab2Status.locked, true);
  assert.equal(tab2Status.needsUnlock, true);
  assert.equal(tab2Status.vaultChangedInAnotherTab, true);
  assert.deepEqual(sharedBlob, blobSnapshotAfterReset, "Stale tab DEK MUST NOT overwrite replaced encrypted blob");

  // Locked vault rejects importClusterBackup
  const backupBlob = await raceTab1.exportClusterBackup(cNew.clusterId, "export-passphrase-123", {
    scryptParams: { N: 1024, r: 8, p: 1 },
  });
  await assert.rejects(
    () => raceTab2.importClusterBackup(backupBlob, "export-passphrase-123"),
    /Unlock the encrypted vault before importing/i
  );

  // RAM mode with requireEncryptedVault rejects cleanly
  const ramStore = createClusterStore({ memoryOnly: true });
  await assert.rejects(
    () => ramStore.importClusterBackup(backupBlob, "export-passphrase-123", { requireEncryptedVault: true }),
    /Create or unlock an encrypted vault/i
  );

  // Cross-device import into fresh unlocked vault leaves tab unpinned and mints fresh local nodeId + 7d controller cert
  let deviceBBlob = null;
  const deviceBSession = makeSession();
  const deviceBStore = createClusterStore({
    blobDriver: {
      async readPrimaryBlob() { return deviceBBlob ? structuredClone(deviceBBlob) : null; },
      async writePrimaryBlob(b) { deviceBBlob = structuredClone(b); },
      async deletePrimaryBlob() { deviceBBlob = null; },
      async close() {},
    },
    tabPinStorage: deviceBSession,
  });
  await deviceBStore.unlockEncryptedVault("device-b-vault-pass", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const impRes = await deviceBStore.importClusterBackup(backupBlob, "export-passphrase-123", {
    requireEncryptedVault: true,
  });
  assert.equal(impRes.count, 1);
  assert.equal(impRes.persisted, true);
  assert.equal(deviceBStore.getTabNodePin(cNew.clusterId), null, "importClusterBackup must default to pinTab false");
  const importedView = await deviceBStore.getCluster(cNew.clusterId);
  assert.ok(importedView);
  assert.notEqual(
    importedView.nodeIdentity.nodeId,
    cNew.nodeIdentity.nodeId,
    "Cross-device controller import must mint a fresh local nodeId"
  );
  assert.equal(impRes.mintedNodeIds[cNew.clusterId], importedView.nodeIdentity.nodeId);
  const certCheck = cryptoCore.verifyNodeCertificate(importedView.nodeCert, {
    expectedClusterId: cNew.clusterId,
    expectedRootPubHash: cNew.rootKeypair.rootPubHash,
    now: Date.now(),
  });
  assert.equal(certCheck.ok, true, "Freshly minted cross-device controller cert must verify");

  r1Mgr.destroy();
  r2Mgr.destroy();
});

test("21.4 Bounded timestamped tombstones (256 cap, 30d TTL) and stale record comparison in upsertValidatedRecordInMemory", async () => {
  let fakeNow = Date.now();
  let sharedBlob = null;
  const makeDriver = () => ({
    async readPrimaryBlob() { return sharedBlob ? structuredClone(sharedBlob) : null; },
    async writePrimaryBlob(b) { sharedBlob = structuredClone(b); },
    async deletePrimaryBlob() { sharedBlob = null; },
    async close() {},
  });

  const tabA = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  const tabB = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await tabA.unlockEncryptedVault("tombstone-pass-1234", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const mgrA = createClusterManager({ store: tabA, now: () => fakeNow });
  await mgrA.init();
  const cX = await mgrA.createCluster({ name: "Will Delete" });
  const cY = await mgrA.createCluster({ name: "Keep Alive" });

  // Tab B unlocks while cX exists
  await tabB.unlockEncryptedVault("tombstone-pass-1234", { scryptParams: { N: 1024, r: 8, p: 1 } });
  assert.ok(await tabB.getCluster(cX.clusterId));

  // Tab A deletes cX at T + 5000 -> tombstone written to shared encrypted blob
  fakeNow += 5000;
  await tabA.deleteCluster(cX.clusterId);
  assert.equal(await tabA.getCluster(cX.clusterId), null);

  // Tab B mutates cY -> read-merge-write applies remote tombstone and evicts stale cX instead of resurrecting it
  fakeNow += 1000;
  await tabB.updateCluster(cY.clusterId, (cur) => ({ ...cur, name: "Keep Alive v2" }));
  assert.equal(await tabB.getCluster(cX.clusterId), null, "Remote tombstone must evict stale deleted cluster in Tab B");

  // Unlocking in Tab C confirms cX stays deleted
  const tabC = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await tabC.unlockEncryptedVault("tombstone-pass-1234");
  assert.equal(await tabC.getCluster(cX.clusterId), null, "Tombstoned cluster must NOT resurrect on reload");

  // Inspect decrypted vault blob directly to verify exact 256 cap and 30d TTL expiry
  const { scrypt: pqcScrypt, gcm: pqcGcm } = await import("../../public/vendor/pqc_core.min.mjs");
  const decryptStoredBlob = (blobObj, pass) => {
    const enc = new TextEncoder();
    const dec = new TextDecoder("utf-8", { fatal: true });
    const salt = cryptoCore.base64UrlToBytes(blobObj.kdf.saltB64);
    const nonce = cryptoCore.base64UrlToBytes(blobObj.aead.nonceB64);
    const ct = cryptoCore.base64UrlToBytes(blobObj.ciphertextB64);
    const key = pqcScrypt(enc.encode(pass), salt, {
      N: blobObj.kdf.N,
      r: blobObj.kdf.r,
      p: blobObj.kdf.p,
      dkLen: 32,
    });
    const header = { format: blobObj.format, kdf: blobObj.kdf, aead: blobObj.aead };
    const aad = cryptoCore.concatBytes(
      enc.encode("phx.cluster.vault-blob/1\0"),
      enc.encode(cryptoCore.jcsStringify(header))
    );
    return JSON.parse(dec.decode(pqcGcm(key, nonce, aad).decrypt(ct)));
  };

  // Cap at 256 tombstones & expire after 30-day TTL
  const baseNode = cryptoCore.generateNodeIdentity(fakeNow);
  const b32 = "abcdefghijklmnopqrstuvwxyz234567";
  const makeUniqueCid = (idx) => {
    let n = idx;
    let suffix = "";
    for (let k = 0; k < 6; k++) {
      suffix = b32[n & 31] + suffix;
      n >>>= 5;
    }
    return `aaaaaaaaaaaaaaaaaaaa${suffix}`;
  };
  const oldestCid = makeUniqueCid(0);
  for (let i = 0; i < 270; i++) {
    fakeNow += 10;
    await tabA.deleteCluster(makeUniqueCid(i), { nodeId: baseNode.nodeId, deleteAllNodes: false });
  }
  const decCapped = decryptStoredBlob(sharedBlob, "tombstone-pass-1234");
  assert.equal(decCapped.deleted.length, 256, "Persisted tombstones must be capped at 256 entries");
  assert.equal(
    decCapped.deleted.some((t) => t.clusterId === oldestCid),
    false,
    "Oldest tombstones must be evicted first when exceeding 256 cap"
  );

  // Advance clock 31 days -> expired tombstones prune to 0 on next persist
  fakeNow += 31 * 24 * 60 * 60 * 1000;
  await tabA.updateCluster(cY.clusterId, (cur) => ({ ...cur, name: "After TTL" }));
  const decAfterTtl = decryptStoredBlob(sharedBlob, "tombstone-pass-1234");
  assert.equal(decAfterTtl.deleted.length, 0, "Tombstones older than 30 days must expire cleanly");

  const tabE = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await tabE.unlockEncryptedVault("tombstone-pass-1234");
  assert.equal((await tabE.getCluster(cY.clusterId))?.name, "After TTL");
  mgrA.destroy();
});

test("21.10 Audit remediation store invariants (atomic promote rollback, stale-tab tombstone durability, Date.now-free merge, vaultChangedInAnotherTab RAM clear, vaultProbeState, single-node import knownNodes)", async () => {
  let fakeNow = 1_780_000_000_000;
  let sharedBlob = null;
  let failNextWrite = false;
  let failNextRead = false;
  const makeDriver = () => ({
    async readPrimaryBlob() {
      if (failNextRead) throw new Error("Transient IDB read failure");
      return sharedBlob ? structuredClone(sharedBlob) : null;
    },
    async writePrimaryBlob(b) {
      if (failNextWrite) throw new Error("Simulated IDB quota error");
      sharedBlob = structuredClone(b);
    },
    async deletePrimaryBlob() { sharedBlob = null; },
    async close() {},
  });

  // 1. vaultProbeState stays "unknown" on transient IDB read error and sets "known" when blob exists
  const probeStore = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  assert.equal(probeStore.getVaultStatus().vaultProbeState, "unknown");
  failNextRead = true;
  await probeStore.hasEncryptedVault();
  assert.equal(probeStore.getVaultStatus().vaultProbeState, "unknown", "Transient IDB read failure must keep vaultProbeState unknown");
  assert.equal(probeStore.getVaultStatus().hasEncryptedVault, false);
  failNextRead = false;
  await probeStore.hasEncryptedVault();
  assert.equal(probeStore.getVaultStatus().vaultProbeState, "known", "Successful IDB read must set vaultProbeState known");

  // 2. promoteClusterToPermanent fails closed when vault is locked and rolls back atomically on persist failure
  const tab1 = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await tab1.unlockEncryptedVault("audit-vault-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const mgr1 = createClusterManager({ store: tab1, now: () => fakeNow });
  await mgr1.init();

  const ephemRec = await mgr1.createCluster({ name: "Temp Rollback", ephemeral: true });
  failNextWrite = true;
  await assert.rejects(
    () => mgr1.promoteClusterToPermanent(ephemRec.clusterId, { name: "Should Rollback", boundProjectSlug: "demo_app" }),
    /Simulated IDB quota error/
  );
  failNextWrite = false;
  assert.equal(tab1.isEphemeralCluster(ephemRec.clusterId), true, "Failed promote must roll back ephemeralClusterIds");
  assert.equal((await tab1.getCluster(ephemRec.clusterId))?.name, "Temp Rollback", "Failed promote must roll back cluster name");
  assert.equal((await tab1.getCluster(ephemRec.clusterId))?.boundProjectSlug, null, "Failed promote must roll back boundProjectSlug");
  assert.equal(await tab1.getActiveClusterId(), null, "Failed promote must roll back activeClusterId");

  // Locked store rejects promoteClusterToPermanent fail-closed
  const lockedStore = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  const lockedMgr = createClusterManager({ store: lockedStore, now: () => fakeNow });
  await lockedMgr.init();
  assert.equal(lockedStore.getVaultStatus().needsUnlock, true);
  const ephemLocked = await lockedMgr.createCluster({ name: "Temp While Locked", ephemeral: true });
  await assert.rejects(
    () => lockedStore.promoteClusterToPermanent(ephemLocked.clusterId, { name: "Blocked" }),
    /Unlock the encrypted vault before promoting/i
  );
  assert.equal(lockedStore.isEphemeralCluster(ephemLocked.clusterId), true);

  // Concurrent vault creation detecting existing blob sets knownHasEncryptedBlob true and vaultProbeState known even if passphrase mismatches
  const concStore = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  assert.equal(concStore.getVaultStatus().vaultProbeState, "unknown");
  await assert.rejects(
    () => concStore.unlockEncryptedVault("different-passphrase-123", { scryptParams: { N: 1024, r: 8, p: 1 } }),
    /passphrase|corrupted/i
  );
  assert.equal(concStore.getVaultStatus().hasEncryptedVault, true);
  assert.equal(concStore.getVaultStatus().vaultProbeState, "known");

  // importClusterBackup probes IDB when vaultProbeState is unknown and rejects locked vault
  const permForExport = await mgr1.createCluster({ name: "Exportable App", boundProjectSlug: "export_app" });
  const backupBlob = await tab1.exportClusterBackup(permForExport.clusterId, "backup-secret-1234", {
    scryptParams: { N: 1024, r: 8, p: 1 },
  });
  const unprobedStore = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  assert.equal(unprobedStore.getVaultStatus().vaultProbeState, "unknown");
  await assert.rejects(
    () => unprobedStore.importClusterBackup(backupBlob, "backup-secret-1234"),
    /Unlock the encrypted vault before importing/i
  );
  assert.equal(unprobedStore.getVaultStatus().vaultProbeState, "known");

  // 3. Cross-device single-node importClusterBackup with mintFreshNodeId prunes replaced self entry so knownNodes stays size 1
  let deviceBBlob = null;
  const deviceBStore = createClusterStore({
    blobDriver: {
      async readPrimaryBlob() { return deviceBBlob ? structuredClone(deviceBBlob) : null; },
      async writePrimaryBlob(b) { deviceBBlob = structuredClone(b); },
      async deletePrimaryBlob() { deviceBBlob = null; },
      async close() {},
    },
    now: () => fakeNow,
  });
  await deviceBStore.unlockEncryptedVault("device-b-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const impSingle = await deviceBStore.importClusterBackup(backupBlob, "backup-secret-1234", {
    requireEncryptedVault: true,
    mintFreshNodeId: true,
  });
  const importedSingle = await deviceBStore.getCluster(permForExport.clusterId);
  assert.equal(
    Object.keys(importedSingle.knownNodes || {}).length,
    1,
    "Single-node cross-device import must prune replaced local nodeId from knownNodes"
  );
  assert.ok(importedSingle.knownNodes[impSingle.mintedNodeIds[permForExport.clusterId]]);

  // 4. Stale tab updateCluster CANNOT resurrect a cluster deleted in Tab 1 (Opus-H1) and merges NEVER stamp Date.now()
  fakeNow = 1_780_000_100_000;
  const tab2 = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await tab2.unlockEncryptedVault("audit-vault-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  const tab2Before = await tab2.getCluster(permForExport.clusterId);
  assert.ok(tab2Before);
  assert.ok(
    tab2Before.updatedAt <= fakeNow,
    "Monotonic merge during unlock must NEVER stamp real Date.now() ahead of fake clock"
  );

  // Also test explicit boundProjectSlug null clear propagating across tabs
  const slugClearCluster = await mgr1.createCluster({ name: "Slug Test", boundProjectSlug: "proj_alpha" });
  await tab2.updateCluster(permForExport.clusterId, (cur) => ({ ...cur, name: "Sync Tab2" }));
  assert.equal((await tab2.getCluster(slugClearCluster.clusterId))?.boundProjectSlug, "proj_alpha");
  fakeNow += 1000;
  await tab1.updateCluster(slugClearCluster.clusterId, (cur) => ({ ...cur, boundProjectSlug: null }));
  fakeNow += 1000;
  await tab2.updateCluster(permForExport.clusterId, (cur) => ({ ...cur, name: "Sync Tab2 Again" }));
  assert.equal(
    (await tab2.getCluster(slugClearCluster.clusterId))?.boundProjectSlug,
    null,
    "Explicit boundProjectSlug null clear must propagate across tabs"
  );

  // Tab 1 deletes permForExport at T+5000, then stale Tab 2 calls updateCluster on permForExport at T+10000
  fakeNow += 5000;
  await tab1.deleteCluster(permForExport.clusterId);
  assert.equal(await tab1.getCluster(permForExport.clusterId), null);

  fakeNow += 5000;
  const staleRes = await tab2.updateCluster(permForExport.clusterId, (cur) => ({
    ...cur,
    name: "Background Mesh Write From Stale Tab",
  }));
  assert.equal(staleRes, null, "Stale tab updateCluster must evict remotely tombstoned cluster");
  assert.equal(await tab2.getCluster(permForExport.clusterId), null);

  const tabVerify = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await tabVerify.unlockEncryptedVault("audit-vault-pass-2026");
  assert.equal(
    await tabVerify.getCluster(permForExport.clusterId),
    null,
    "Stale tab updateCluster must NEVER resurrect a deleted cluster in IDB"
  );

  // Explicit re-import of the deleted cluster backup DOES supersede the tombstone cleanly
  fakeNow += 1000;
  await tabVerify.importClusterBackup(backupBlob, "backup-secret-1234", {
    requireEncryptedVault: true,
    mintFreshNodeId: false,
  });
  assert.ok(await tabVerify.getCluster(permForExport.clusterId), "Explicit importClusterBackup must supersede prior tombstone");

  // 5. Re-unlocking after vaultChangedInAnotherTab clears stale non-ephemeral RAM clusters
  const keepInOldTab = await mgr1.createCluster({ name: "Old Vault Secret" });
  const staleTab = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await staleTab.unlockEncryptedVault("audit-vault-pass-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  assert.ok(await staleTab.getCluster(keepInOldTab.clusterId));

  // Tab 1 replaces the vault with a brand-new passphrase
  await tab1.resetEncryptedVault("brand-new-vault-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  await assert.rejects(
    () => staleTab.updateCluster(keepInOldTab.clusterId, (cur) => ({ ...cur, name: "Trigger Mismatch" })),
    /Vault changed in another tab/i
  );
  assert.equal(staleTab.getVaultStatus().vaultChangedInAnotherTab, true);

  // Stale tab re-unlocks with the new passphrase -> old clusters MUST NOT resurrect into the new vault!
  await staleTab.unlockEncryptedVault("brand-new-vault-2026", { scryptParams: { N: 1024, r: 8, p: 1 } });
  assert.equal(
    await staleTab.getCluster(keepInOldTab.clusterId),
    null,
    "Re-unlock after vaultChangedInAnotherTab must wipe stale non-ephemeral RAM"
  );
  const freshCheck = createClusterStore({ blobDriver: makeDriver(), now: () => fakeNow });
  await freshCheck.unlockEncryptedVault("brand-new-vault-2026");
  assert.equal((await freshCheck.listClusters()).length, 0, "Newly reset vault must stay empty after stale tab re-unlocks");

  mgr1.destroy();
  lockedMgr.destroy();
});
