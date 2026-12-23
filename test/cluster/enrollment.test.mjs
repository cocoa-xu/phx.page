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

test("13.1 Full online enrollment PQC handshake requires explicit SAS approval, delivers verified cert, and burns single-use invite", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { MockEnrollWebSocket, getBurnCount } = createMockEnrollSignaling();
  const mockDoc = createMockDomDoc();

  const ctrlStore = createClusterStore({ memoryOnly: true });
  const joinStore = createClusterStore({ memoryOnly: true });

  let approvalRequest = null;
  let resolveApprovalSeen;
  const approvalSeenPromise = new Promise((r) => {
    resolveApprovalSeen = r;
  });

  const ctrlMgr = createClusterManager({
    store: ctrlStore,
    signalUrl: "wss://signal.example.test/__signal",
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    doc: mockDoc,
    onEnrollmentApprovalRequest: (req) => {
      approvalRequest = req;
      resolveApprovalSeen(req);
    },
  });
  await ctrlMgr.init();
  const created = await ctrlMgr.createCluster({ name: "Live Mesh", variant: "blue", label: "web-blue" });

  // Verify persistent cluster share URL QR code uses renderQrSvg (< 271 bytes)
  const shareUrl = ctrlMgr.getClusterShareUrl(created.clusterId);
  const shareQr = renderClusterQrSvg(shareUrl, { doc: mockDoc });
  assert.equal(shareQr.tagName, "svg");
  assert.equal(shareQr.children.length, 2);

  const invite = await ctrlMgr.startEnrollmentInvite({
    role: "web",
    variant: "green",
    label: "web-green-1",
    ttlMs: 120_000,
  });
  assert.match(invite.enrollId, cryptoCore.ENROLL_ID_RE);
  assert.ok(invite.joinUrl.includes(`join=${invite.enrollId}`));
  // Long enrollment URL QR renders cleanly via ISO/IEC 18004 extended fallback
  assert.equal(invite.qrSvg.tagName, "svg");
  assert.equal(invite.qrSvg.children.length, 2);

  let joinerSas = null;
  const joinStatuses = [];
  const joinMgr = createClusterManager({
    store: joinStore,
    signalUrl: "wss://signal.example.test/__signal",
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await joinMgr.init();

  let joinSettled = false;
  const joinPromise = joinMgr
    .joinViaEnrollmentUrl(invite.joinUrl, {
      autoConnect: false,
      onSasReady: (sas) => {
        joinerSas = sas;
      },
      onStatus: (s) => joinStatuses.push(s.stage),
    })
    .then((res) => {
      joinSettled = true;
      return res;
    });

  // Wait until Control Plane receives CSR and pauses for mandatory SAS approval
  const req = await approvalSeenPromise;
  assert.ok(req !== null);
  assert.ok(joinerSas !== null);
  assert.equal(req.sasCode, joinerSas, "Controller and Joiner SAS codes must match identically");
  assert.match(req.sasCode, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}$/);
  assert.equal(req.requestedRole, "web");
  assert.equal(req.requestedVariant, "green");
  assert.equal(req.requestedLabel, "web-green-1");

  // Mandatory secondary confirmation: Joiner MUST still be blocked before explicit Approve!
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(joinSettled, false, "Control plane must NEVER auto-sign silently");
  assert.equal((await joinStore.listClusters()).length, 0);

  // Explicit Approve signs cert, sends over AEAD channel, and burns invite
  const approved = await ctrlMgr.approvePendingEnrollment(invite.enrollId);
  assert.equal(approved.sasCode, joinerSas);
  assert.equal(getBurnCount(), 1);

  const joined = await joinPromise;
  assert.equal(joined.clusterId, created.clusterId);
  assert.equal(joined.nodeId, req.nodeId);
  assert.equal(joined.sasCode, joinerSas);
  assert.equal(joined.cert.payload.role, "web");
  assert.equal(joined.cert.payload.variant, "green");
  assert.equal(joined.cert.payload.label, "web-green-1");

  // Saved cleanly in Joiner's vault with rootKeypair strictly null
  const savedMember = await joinStore.getCluster(created.clusterId);
  assert.equal(savedMember.isController, false);
  assert.equal(savedMember.rootKeypair, null);
  assert.equal(savedMember.viewerKey, created.viewerKey);
  assert.equal(savedMember.nodeIdentity.nodeId, joined.nodeId);

  // Re-using burned invite MUST fail
  const replayMgr = createClusterManager({
    store: createClusterStore({ memoryOnly: true }),
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await assert.rejects(
    () => replayMgr.joinViaEnrollmentUrl(invite.joinUrl, { autoConnect: false }),
    /burned|not found/i
  );

  // Explicit Reject flow rejects Joiner cleanly without saving credentials
  let rejectReq = null;
  let resolveRejectReq;
  const rejectReqPromise = new Promise((r) => {
    resolveRejectReq = r;
  });
  const ctrlMgr2 = createClusterManager({
    store: ctrlStore,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    onEnrollmentApprovalRequest: (r) => {
      rejectReq = r;
      resolveRejectReq(r);
    },
  });
  await ctrlMgr2.init();
  const inv2 = await ctrlMgr2.startEnrollmentInvite({ role: "worker", variant: "canary", label: "worker-x" });
  const rejectedStore = createClusterStore({ memoryOnly: true });
  const rejectedMgr = createClusterManager({
    store: rejectedStore,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  const rejJoinPromise = rejectedMgr.joinViaEnrollmentUrl(inv2.joinUrl, { autoConnect: false });
  await rejectReqPromise;
  assert.ok(rejectReq);
  await ctrlMgr2.rejectPendingEnrollment(inv2.enrollId);
  await assert.rejects(() => rejJoinPromise, /rejected/i);
  assert.equal((await rejectedStore.listClusters()).length, 0);

  ctrlMgr.destroy();
  ctrlMgr2.destroy();
  joinMgr.destroy();
  replayMgr.destroy();
  rejectedMgr.destroy();
});

test("14.1 Offline manual CSR, Sign, Import round-trip keeps private key local and rejects mismatched key", async () => {
  const ctrlStore = createClusterStore({ memoryOnly: true });
  const joinStore = createClusterStore({ memoryOnly: true });
  const otherStore = createClusterStore({ memoryOnly: true });

  const ctrlMgr = createClusterManager({ store: ctrlStore });
  const joinMgr = createClusterManager({ store: joinStore });
  const otherMgr = createClusterManager({ store: otherStore });
  await Promise.all([ctrlMgr.init(), joinMgr.init(), otherMgr.init()]);

  const cluster = await ctrlMgr.createCluster({ name: "Airgap Mesh", variant: "blue", label: "ctrl-blue" });

  // Step 1: Joiner generates CSR (public key only)
  const { csrJson, csr, nodeId } = await joinMgr.generateManualCsr({
    role: "web",
    variant: "canary",
    label: "offline-canary",
  });
  assert.equal(csr.format, MANUAL_CSR_FORMAT);
  assert.equal(csrJson.includes("nodeSecretKeyB64"), false, "CSR must never contain private key");
  const pending = await joinStore.getPendingCsr(nodeId);
  assert.ok(pending && pending.nodeIdentity.nodeSecretKeyB64.length > 100);

  // Step 2: Controller signs CSR offline
  const { certBundleJson, bundle } = await ctrlMgr.signManualCsr(cluster.clusterId, csrJson, { validDays: 14 });
  assert.equal(bundle.format, MANUAL_CERT_BUNDLE_FORMAT);
  assert.equal(bundle.cert.payload.nodeId, nodeId);
  assert.equal(bundle.cert.payload.variant, "canary");

  // Step 3: Unrelated tab without pending private key MUST reject cert bundle
  await assert.rejects(
    () => otherMgr.importManualCert(certBundleJson, { autoConnect: false }),
    /No matching local pending node key/i
  );

  // Step 4: Original Joiner imports cert cleanly and cleans up pending CSR
  const imported = await joinMgr.importManualCert(certBundleJson, { autoConnect: false });
  assert.equal(imported.clusterId, cluster.clusterId);
  assert.equal(imported.nodeId, nodeId);
  assert.equal(await joinStore.getPendingCsr(nodeId), null);
  const memberRec = await joinStore.getCluster(cluster.clusterId);
  assert.equal(memberRec.isController, false);
  assert.equal(memberRec.rootKeypair, null);
  assert.equal(memberRec.nodeCert.payload.label, "offline-canary");

  ctrlMgr.destroy();
  joinMgr.destroy();
  otherMgr.destroy();
});

test("17.3 HIGH-1 and HIGH-2 Least privilege for db/worker nodes, TOCTOU double-CSR rejection, and role escalation blocks", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { MockEnrollWebSocket } = createMockEnrollSignaling();

  const ctrlStore = createClusterStore({ memoryOnly: true });
  const dbStore = createClusterStore({ memoryOnly: true });
  let seenReq = null;
  let resolveSeen;
  let seenPromise = new Promise((r) => { resolveSeen = r; });

  const ctrlMgr = createClusterManager({
    store: ctrlStore,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    onEnrollmentApprovalRequest: (r) => { seenReq = r; resolveSeen(r); },
  });
  await ctrlMgr.init();
  const cluster = await ctrlMgr.createCluster({ name: "Least Priv", variant: "blue", label: "ctrl-blue" });

  // HIGH-1: Enrolling a db node MUST NOT grant viewerKey and connectCluster MUST send serveWeb: false
  const dbInv = await ctrlMgr.startEnrollmentInvite({ role: "db", variant: "primary", label: "pg-primary" });
  const dbMgr = createClusterManager({
    store: dbStore,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await dbMgr.init();
  const dbJoinP = dbMgr.joinViaEnrollmentUrl(dbInv.joinUrl, { autoConnect: false });
  await seenPromise;
  await ctrlMgr.approvePendingEnrollment(dbInv.enrollId);
  await dbJoinP;

  const savedDb = await dbStore.getCluster(cluster.clusterId);
  assert.equal(savedDb.nodeCert.payload.role, "db");
  assert.equal(savedDb.viewerKey, null, "db node must NEVER receive viewerKey");
  assert.equal(savedDb.viewerKeyPolicy, null, "db node must NEVER receive viewerKeyPolicy");

  let dbAuthFrame = null;
  class InspectDbWs {
    constructor(url) {
      this.readyState = 0;
      this.cid = new URL(url).searchParams.get("cluster");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
        this.onmessage?.({ data: JSON.stringify({ type: "cluster-challenge", clusterId: this.cid, nonce: "abcdefghijklmnop987654" }) });
      });
    }
    send(raw) {
      const m = JSON.parse(String(raw));
      if (m.type === "cluster-node-auth") {
        dbAuthFrame = m;
        this.onmessage?.({ data: JSON.stringify({ type: "cluster-node-ready", clusterId: this.cid, nodeId: m.cert.payload.nodeId, iceServers: [], nodes: [] }) });
      }
    }
    close() { this.readyState = 3; }
  }
  const dbConnMgr = createClusterManager({
    store: dbStore,
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: InspectDbWs,
  });
  await dbConnMgr.init();
  await dbConnMgr.connectCluster(cluster.clusterId, { serveWeb: true });
  assert.equal(dbAuthFrame.serveWeb, false, "db node must ALWAYS send serveWeb: false even if caller passes true");
  dbConnMgr.destroy();

  // HIGH-2: Malicious joiner tampering URL role=control on a role=web invite MUST be rejected
  const webInv = await ctrlMgr.startEnrollmentInvite({ role: "web", variant: "green", label: "web-green" });
  const escalatedUrl = webInv.joinUrl.replace("role=web", "role=control");
  const evilMgr = createClusterManager({
    store: createClusterStore({ memoryOnly: true }),
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await assert.rejects(() => evilMgr.joinViaEnrollmentUrl(escalatedUrl, { autoConnect: false }));
  assert.equal(ctrlMgr.getState().pendingEnrollments.length, 0, "Escalated join must cancel invite without queuing approval");

  // HIGH-2: Offline signManualCsr rejects untrusted role=control CSR without explicit controller override
  const offlineStore = createClusterStore({ memoryOnly: true });
  const offlineMgr = createClusterManager({ store: offlineStore });
  const { csrJson: evilControlCsr } = await offlineMgr.generateManualCsr({
    role: "control",
    variant: "blue",
    label: "evil-ctrl",
  });
  await assert.rejects(
    () => ctrlMgr.signManualCsr(cluster.clusterId, evilControlCsr),
    /Cannot sign control role/i
  );
  // Explicit controller override to worker succeeds and withholds viewerKey
  const { bundle: workerBundle } = await ctrlMgr.signManualCsr(cluster.clusterId, evilControlCsr, {
    role: "worker",
    variant: "canary",
  });
  assert.equal(workerBundle.cert.payload.role, "worker");
  assert.equal(workerBundle.viewerKey, null, "Offline worker bundle must NEVER include viewerKey");

  // HIGH-2: TOCTOU second enroll_csr over AEAD channel while awaiting_approval MUST reject & cancel invite
  const toctouInv = await ctrlMgr.startEnrollmentInvite({ role: "web", variant: "green", label: "toctou-web" });
  seenReq = null;
  seenPromise = new Promise((r) => { resolveSeen = r; });
  // Craft a custom rogue joiner over MockEnrollWebSocket + MockRTCPeerConnection sending 2 CSRs
  const parsedToctou = cryptoCore.parseEnrollmentLocation(toctouInv.joinUrl);
  const rogueNode = cryptoCore.generateNodeIdentity();
  const rogueInitiator = new cryptoCore.PqcHandshakeInitiator({
    mode: "enroll",
    clusterId: parsedToctou.clusterId,
    nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(rogueNode.nodeSecretKeyB64),
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(rogueNode.nodePubKeyB64),
    pskBytes: new TextEncoder().encode(parsedToctou.enrollSecret),
    expectedRootPubHash: parsedToctou.rootPubHash,
    requestedRole: "web",
    requestedVariant: "green",
    requestedLabel: "toctou-web",
  });
  const p2pProto = await import("../../public/p2p_protocol.js");
  await new Promise((resolve) => {
    const rws = new MockEnrollWebSocket(
      `wss://signal.example.test/__signal?enroll=${parsedToctou.enrollId}&role=joiner&clusterId=${parsedToctou.clusterId}`
    );
    let rpc = null;
    let rSession = null;
    let sid = 1;
    const sendF = (dc, type, bytes) => {
      for (const f of p2pProto.encodeChunkedFrames(type, sid++, bytes)) dc.send(f);
    };
    rws.onopen = () =>
      rws.send(
        JSON.stringify({
          type: "enroll-join",
          enrollKnockToken: computeEnrollKnockToken(parsedToctou.enrollSecret),
          clusterId: parsedToctou.clusterId,
        })
      );
    rws.onmessage = async (ev) => {
      const m = JSON.parse(ev.data);
      if (m.type === "enroll-joined") {
        rpc = new MockRTCPeerConnection();
        rpc.ondatachannel = (e) => {
          const dc = e.channel;
          const reasmMap = new Map();
          dc.onmessage = async (mev) => {
            const fr = p2pProto.decodeFrame(mev.data);
            let r = reasmMap.get(fr.streamId);
            if (!r) { r = new p2pProto.ChunkReassembler(256 * 1024); reasmMap.set(fr.streamId, r); }
            const full = r.push(fr.payload, fr.fin);
            if (!full) return;
            const msg = JSON.parse(new TextDecoder().decode(full));
            if (msg.t === "pqc_hello_ack") {
              const out = rogueInitiator.handleHelloAck(msg);
              rSession = out.session;
              sendF(dc, 0x20, new TextEncoder().encode(JSON.stringify(out.message)));
              // Send first valid CSR
              sendF(dc, 0x21, rSession.channel.encryptJson({
                t: "enroll_csr",
                nodePubKeyB64: rogueNode.nodePubKeyB64,
                nodeId: rogueNode.nodeId,
                requestedRole: "web",
                requestedVariant: "green",
                requestedLabel: "toctou-web",
              }));
              await seenPromise;
              // Send SECOND CSR (TOCTOU swap attempt) while controller is awaiting_approval
              sendF(dc, 0x21, rSession.channel.encryptJson({
                t: "enroll_csr",
                nodePubKeyB64: rogueNode.nodePubKeyB64,
                nodeId: rogueNode.nodeId,
                requestedRole: "control",
                requestedVariant: "blue",
                requestedLabel: "swapped-admin",
              }));
              setTimeout(() => { rws.close(); rpc.close(); resolve(); }, 30);
            }
          };
          dc.onopen = () => sendF(dc, 0x20, new TextEncoder().encode(JSON.stringify(rogueInitiator.createHello())));
          if (dc.readyState === "open") dc.onopen();
        };
      } else if (m.type === "signal" && m.payload?.type === "offer") {
        await rpc.setRemoteDescription(m.payload);
        const ans = await rpc.createAnswer();
        await rpc.setLocalDescription(ans);
        rws.send(JSON.stringify({ type: "signal", payload: { type: "answer", sdp: ans.sdp } }));
      }
    };
  });
  assert.equal(ctrlMgr.getState().pendingEnrollments.length, 0, "TOCTOU second CSR must immediately cancel invite and clear pending approval");

  ctrlMgr.destroy();
  dbMgr.destroy();
  evilMgr.destroy();
  offlineMgr.destroy();
});

test("17.4 enroll-peer-left resets controller invite for retrying joiner and post-ready WS close cleans up dead invite", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { MockEnrollWebSocket, getRoom } = createMockEnrollSignaling();

  const ctrlStore = createClusterStore({ memoryOnly: true });
  let resolveReq;
  const reqPromise = new Promise((r) => { resolveReq = r; });

  const ctrlMgr = createClusterManager({
    store: ctrlStore,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    onEnrollmentApprovalRequest: (r) => resolveReq(r),
  });
  await ctrlMgr.init();
  await ctrlMgr.createCluster({ name: "Retry Mesh", variant: "blue", label: "ctrl-blue" });

  const inv = await ctrlMgr.startEnrollmentInvite({ role: "web", variant: "green", label: "retry-green" });
  const room = getRoom(inv.enrollId);

  // Simulate first joiner joining and dropping (enroll-peer-left)
  room.controllerWs._recv({ type: "enroll-peer-joined", enrollId: inv.enrollId });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(ctrlMgr.getState().activeInvite?.status, "handshaking");

  room.controllerWs._recv({ type: "enroll-peer-left", enrollId: inv.enrollId });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(ctrlMgr.getState().activeInvite?.status, "open", "enroll-peer-left must reset invite back to open");

  // Retrying joiner now succeeds cleanly on the same invite!
  const retryMgr = createClusterManager({
    store: createClusterStore({ memoryOnly: true }),
    signalUrl: "wss://signal.example.test/__signal",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  const joinP = retryMgr.joinViaEnrollmentUrl(inv.joinUrl, { autoConnect: false });
  await reqPromise;
  await ctrlMgr.approvePendingEnrollment(inv.enrollId);
  const res = await joinP;
  assert.equal(res.cert.payload.label, "retry-green");

  // Post-ready signaling WS close cleans up dead open invite cleanly
  const inv2 = await ctrlMgr.startEnrollmentInvite({ role: "web", variant: "blue", label: "dead-ws" });
  assert.ok(ctrlMgr.getState().activeInvite !== null);
  getRoom(inv2.enrollId).controllerWs.close();
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(ctrlMgr.getState().activeInvite, null, "Dead signaling WS must clear open invite from UI state");

  ctrlMgr.destroy();
  retryMgr.destroy();
});

test("15.7 Decentralized full-peer enrollment (role: control) survives Tab 1 close so node-2 adds node-3 and switches traffic independently", async () => {
  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  const { MockEnrollWebSocket } = createMockEnrollSignaling();
  const store1 = createClusterStore({ memoryOnly: true });
  const store2 = createClusterStore({ memoryOnly: true });
  const store3 = createClusterStore({ memoryOnly: true });

  let resolveReq1;
  const req1P = new Promise((r) => { resolveReq1 = r; });
  const node1 = createClusterManager({
    store: store1,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    onEnrollmentApprovalRequest: (req) => resolveReq1(req),
  });
  await node1.init();
  const created = await node1.createCluster({ name: "Flat Peer Cluster", ephemeral: true });

  // node-1 invites node-2 as a full equal peer (role: "control")
  const inv12 = await node1.startEnrollmentInvite({ role: "control", variant: "blue", label: "node-2" });
  const node2 = createClusterManager({
    store: store2,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await node2.init();

  let sas2 = "";
  const join2P = node2.joinViaEnrollmentUrl(inv12.joinUrl, {
    autoConnect: false,
    onSasReady: (code) => { sas2 = code; },
  });
  const req1 = await req1P;
  assert.equal(req1.sasCode, sas2);
  assert.equal(req1.requestedRole, "control");
  await node1.approvePendingEnrollment(inv12.enrollId);
  const res2 = await join2P;
  assert.equal(res2.cert.payload.role, "control");

  // Verify node-2 received verified rootKeypair, isController=true, preserved ephemeral=true, and marked joinedAsLocalMember
  const rec2 = await store2.getCluster(created.clusterId);
  assert.equal(rec2.isController, true, "Enrolled full peer must have isController=true");
  assert.equal(rec2.rootKeypair?.rootPubKeyB64, created.rootKeypair.rootPubKeyB64);
  assert.equal(node2.isEphemeralCluster(created.clusterId), true, "Ephemeral flag must propagate to enrolled peers");
  assert.equal(node2.getState().joinedAsLocalMember, true, "Enrolled peer must initially defer local PG hosting");

  // Completely destroy Tab 1 (node-1)! No original tab left alive!
  node1.destroy();

  // node-2 independently switches Blue -> Green AND invites + approves node-3!
  const nextPol = await node2.setBlueGreen("green");
  assert.equal(nextPol.payload.activeVariant, "green", "node-2 must independently sign RoutingPolicy after node-1 closes");

  let resolveReq2;
  const req2P = new Promise((r) => { resolveReq2 = r; });
  const node2b = createClusterManager({
    store: store2,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    onEnrollmentApprovalRequest: (req) => resolveReq2(req),
  });
  await node2b.init();
  const inv23 = await node2b.startEnrollmentInvite({ role: "control", variant: "green", label: "node-3" });
  const node3 = createClusterManager({
    store: store3,
    signalUrl: "wss://signal.example.test/__signal",
    ideOrigin: "https://staging.phx.page",
    WebSocketImpl: MockEnrollWebSocket,
    RTCPeerConnectionImpl: MockRTCPeerConnection,
  });
  await node3.init();
  const join3P = node3.joinViaEnrollmentUrl(inv23.joinUrl, { autoConnect: false });
  await req2P;
  await node2b.approvePendingEnrollment(inv23.enrollId);
  const res3 = await join3P;
  assert.equal(res3.cert.payload.role, "control");
  assert.equal(res3.cert.payload.variant, "green");
  const rec3 = await store3.getCluster(created.clusterId);
  assert.equal(rec3.isController, true, "node-3 enrolled by node-2 must also be a full equal peer");
  assert.equal(rec3.rootKeypair?.rootPubKeyB64, created.rootKeypair.rootPubKeyB64);

  node2.destroy();
  node2b.destroy();
  node3.destroy();
});
