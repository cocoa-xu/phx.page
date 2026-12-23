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

test("19.1 Phase 2 cluster_mesh.js static security audit, cookie derivation, frame codec, and least-privilege port allowlist", () => {
  const meshSrc = fs.readFileSync(path.join(ROOT, "public/cluster_mesh.js"), "utf8");
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(meshSrc), false);
  assert.equal(/node:crypto|node:fs/.test(meshSrc), false);
  assert.equal(/[—–·：]/.test(meshSrc), false, "cluster_mesh.js must contain zero banned punctuation");

  // Frame codec round-trip
  const payload = new Uint8Array([1, 2, 3, 4, 255]);
  const enc = encodeMeshFrame(MESH_MSG_DATA, 42, ERLANG_DIST_PORT, payload);
  const dec = decodeMeshFrame(enc);
  assert.equal(dec.msgType, MESH_MSG_DATA);
  assert.equal(dec.streamId, 42);
  assert.equal(dec.port, ERLANG_DIST_PORT);
  assert.deepEqual(Array.from(dec.payload), [1, 2, 3, 4, 255]);

  // Least-privilege port allowlist: ONLY 9100 for BEAM roles, 5432 ONLY for db role with cert allowedPorts
  const webPeerCert = { role: "web", allowedPorts: [4369, 9100, 5432] };
  const dbPeerCert = { role: "db", allowedPorts: [5432] };
  assert.equal(isMeshPortAllowedForPeer("control", webPeerCert, ERLANG_DIST_PORT), true);
  assert.equal(isMeshPortAllowedForPeer("web", webPeerCert, ERLANG_DIST_PORT), true);
  assert.equal(isMeshPortAllowedForPeer("db", webPeerCert, ERLANG_DIST_PORT), false);
  assert.equal(isMeshPortAllowedForPeer("web", dbPeerCert, ERLANG_DIST_PORT), false);
  assert.equal(isMeshPortAllowedForPeer("db", webPeerCert, POSTGRES_MESH_PORT), true);
  assert.equal(isMeshPortAllowedForPeer("web", webPeerCert, POSTGRES_MESH_PORT), false);
  for (const forbidden of [4000, 4007, 4098, 4099, 22, 80, 443, 4369]) {
    assert.equal(
      isMeshPortAllowedForPeer("control", { role: "control", allowedPorts: [forbidden] }, forbidden),
      false,
      `Dev/host port ${forbidden} MUST be hard-blocked on mesh`
    );
  }

  // Per-pair Erlang cookie derivation: deterministic across initiator & responder, unique across sessions
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const n1 = cryptoCore.generateNodeIdentity();
  const n2 = cryptoCore.generateNodeIdentity();
  const c1 = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: n1.nodeId,
    nodePubKeyB64: n1.nodePubKeyB64,
    role: "control",
    variant: "blue",
    label: "node-1",
    meshIp: "10.42.0.1",
  });
  const c2 = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: n2.nodeId,
    nodePubKeyB64: n2.nodePubKeyB64,
    role: "web",
    variant: "blue",
    label: "node-2",
    meshIp: "10.42.0.2",
  });
  const { initiator, responder } = cryptoCore.createPqcHandshakePair(
    {
      clusterId: root.clusterId,
      nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(n1.nodeSecretKeyB64),
      cert: c1,
      mode: "peer",
      expectedRootPubHash: root.rootPubHash,
    },
    {
      clusterId: root.clusterId,
      nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(n2.nodeSecretKeyB64),
      cert: c2,
      mode: "peer",
      expectedRootPubHash: root.rootPubHash,
    }
  );
  const m1 = initiator.createHello();
  const m2 = responder.handleHello(m1);
  const { message: m3, session: sI } = initiator.handleHelloAck(m2);
  const sR = responder.handleFinish(m3);
  const cookieI = cryptoCore.derivePairErlangCookie(sI);
  const cookieR = cryptoCore.derivePairErlangCookie(sR);
  assert.match(cookieI, /^c_[0-9a-f]{64}$/);
  assert.equal(cookieI, cookieR, "Initiator and responder must derive identical per-pair Erlang cookie");
  sI.channel.destroy();
  sR.channel.destroy();
});

test("19.2 Phase 2 PQC node-to-node mesh handshake, AEAD TCP tunneling on 9100, BEAM link, and revocation teardown", async () => {
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  let nA = cryptoCore.generateNodeIdentity();
  let nB = cryptoCore.generateNodeIdentity();
  if (nA.nodeId > nB.nodeId) [nA, nB] = [nB, nA];

  const certA = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: nA.nodeId,
    nodePubKeyB64: nA.nodePubKeyB64,
    role: "control",
    variant: "blue",
    label: "node-1",
    meshIp: "10.42.0.1",
  });
  const certB = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: nB.nodeId,
    nodePubKeyB64: nB.nodePubKeyB64,
    role: "web",
    variant: "blue",
    label: "node-2",
    meshIp: "10.42.0.2",
  });

  // In-memory WebRTC PeerConnection pair for deterministic mesh testing
  const pcRegistry = new Map();
  class MockDc {
    constructor(label) {
      this.label = label;
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.binaryType = "arraybuffer";
      this.peer = null;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
    }
    send(data) {
      if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
      const copy = data instanceof Uint8Array ? data.slice() : new Uint8Array(data).slice();
      queueMicrotask(() => {
        this.peer?.onmessage?.({ data: copy.buffer });
      });
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      const p = this.peer;
      this.peer = null;
      this.onclose?.();
      if (p && p.readyState !== "closed") {
        p.readyState = "closed";
        p.peer = null;
        p.onclose?.();
      }
    }
  }
  let nextPcId = 1;
  class MockPc {
    constructor() {
      this._id = `pc_${nextPcId++}`;
      this.connectionState = "new";
      this.onicecandidate = null;
      this.onconnectionstatechange = null;
      this.ondatachannel = null;
      this._dc = null;
      pcRegistry.set(this._id, this);
    }
    createDataChannel(label) {
      this._dc = new MockDc(label);
      return this._dc;
    }
    async createOffer() { return { type: "offer", sdp: `offer:${this._id}` }; }
    async createAnswer() { return { type: "answer", sdp: `answer:${this._id}` }; }
    async setLocalDescription() {}
    async setRemoteDescription(desc) {
      if (desc.type === "offer") {
        const offerId = desc.sdp.slice("offer:".length);
        const initPc = pcRegistry.get(offerId);
        if (initPc && initPc._dc) {
          const respDc = new MockDc(initPc._dc.label);
          initPc._dc.peer = respDc;
          respDc.peer = initPc._dc;
          this._dc = respDc;
          queueMicrotask(() => {
            this.ondatachannel?.({ channel: respDc });
            initPc._dc.readyState = "open";
            respDc.readyState = "open";
            initPc._dc.onopen?.();
            respDc.onopen?.();
          });
        }
      }
    }
    async addIceCandidate() {}
    close() {
      this.connectionState = "closed";
      this._dc?.close();
    }
  }

  // Mock guest VM streams to verify raw TCP bytes tunnel bidirectionally through PQC AEAD!
  function makePipePair() {
    let ctrlA;
    let ctrlB;
    const readA = new ReadableStream({ start(c) { ctrlA = c; } });
    const readB = new ReadableStream({ start(c) { ctrlB = c; } });
    const connA = {
      readable: readA,
      writable: new WritableStream({ write(chunk) { ctrlB.enqueue(chunk); }, close() { try { ctrlB.close(); } catch {} } }),
      close() { try { ctrlA.close(); } catch {} try { ctrlB.close(); } catch {} },
    };
    const connB = {
      readable: readB,
      writable: new WritableStream({ write(chunk) { ctrlA.enqueue(chunk); }, close() { try { ctrlA.close(); } catch {} } }),
      close() { try { ctrlA.close(); } catch {} try { ctrlB.close(); } catch {} },
    };
    return [connA, connB];
  }

  const vsockListenersA = new Map();
  const receivedAtVmB = [];
  const vmA = {
    vsock: {
      listen(port, cb) {
        vsockListenersA.set(port, cb);
        return { close() { vsockListenersA.delete(port); } };
      },
    },
    async exec() { return { exitCode: 0, stdout: "", stderr: "" }; },
    async connect() { throw new Error("not used on A"); },
  };
  const vmB = {
    vsock: { listen() { return { close() {} }; } },
    async exec() { return { exitCode: 0, stdout: "", stderr: "" }; },
    async connect(port) {
      assert.equal(port, ERLANG_DIST_PORT, "Inbound tunnel must target Erlang Dist port 9100");
      const [hostSide, guestSide] = makePipePair();
      // Echo back Erlang dist bytes prefixed with "ECHO:"
      (async () => {
        const r = guestSide.readable.getReader();
        const w = guestSide.writable.getWriter();
        while (true) {
          const { value, done } = await r.read();
          if (done) break;
          receivedAtVmB.push(new TextDecoder().decode(value));
          await w.write(new TextEncoder().encode(`ECHO:${new TextDecoder().decode(value)}`));
        }
      })().catch(() => {});
      return hostSide;
    },
  };

  const evalLogA = [];
  const evalLogB = [];
  let meshA;
  let meshB;

  meshA = createClusterMesh({
    getVm: () => vmA,
    RTCPeerConnectionImpl: MockPc,
    evalElixir: async (code) => {
      evalLogA.push(code);
      if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nA.nodeId)}`;
      if (code.includes("prepare_peer")) return `MESH_PREPARED:n_${nB.nodeId}`;
      if (code.includes("connect_peer")) return `MESH_LINKED:n_${nB.nodeId}`;
      return "OK";
    },
    sendNodeSignal: (target, payload) => {
      if (target === nB.nodeId) void meshB.handleNodeSignal(nA.nodeId, payload);
    },
  });
  meshB = createClusterMesh({
    getVm: () => vmB,
    RTCPeerConnectionImpl: MockPc,
    evalElixir: async (code) => {
      evalLogB.push(code);
      if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nB.nodeId)}`;
      if (code.includes("prepare_peer")) return `MESH_PREPARED:n_${nA.nodeId}`;
      if (code.includes("status()")) return `MESH_STATUS:true:${erlNodeFullName(nB.nodeId)}:${erlNodeFullName(nA.nodeId)}`;
      return "OK";
    },
    sendNodeSignal: (target, payload) => {
      if (target === nA.nodeId) void meshA.handleNodeSignal(nB.nodeId, payload);
    },
  });

  meshA.start({
    clusterId: root.clusterId,
    nodeId: nA.nodeId,
    role: "control",
    nodeCert: certA,
    nodeSecretKeyB64: nA.nodeSecretKeyB64,
    rootPubHash: root.rootPubHash,
  });
  meshB.start({
    clusterId: root.clusterId,
    nodeId: nB.nodeId,
    role: "web",
    nodeCert: certB,
    nodeSecretKeyB64: nB.nodeSecretKeyB64,
    rootPubHash: root.rootPubHash,
  });

  const topo = [{ nodeId: nA.nodeId }, { nodeId: nB.nodeId }];
  meshA.syncTopology(topo);
  meshB.syncTopology(topo);

  // Wait for PQC mutual auth + BEAM_READY + connect_peer
  const t0 = Date.now();
  while (Date.now() - t0 < 5000) {
    if (meshA.getStatus().beamLinkedCount === 1 && meshB.getStatus().pqcConnectedCount === 1) break;
    await new Promise((r) => setTimeout(r, 25));
  }
  assert.equal(meshA.getStatus().beamLinkedCount, 1, "Node A must reach beam_linked after PQC handshake");
  assert.ok(evalLogA.some((c) => c.includes(`prepare_peer("n_${nB.nodeId}"`)), "Node A must prepare peer in VirtualEpmd");
  assert.ok(evalLogB.some((c) => c.includes(`prepare_peer("n_${nA.nodeId}"`)), "Node B must prepare peer in VirtualEpmd");
  assert.ok(evalLogA.some((c) => c.includes(`connect_peer("n_${nB.nodeId}")`)), "Initiator Node A must dial Node.connect");

  // Verify raw Erlang dist TCP stream tunnels end-to-end over PQC AEAD from VM A vsock -> VM B connect(9100)!
  const relayPortA = meshA.getStatus().peers[nB.nodeId].relayPort;
  assert.ok(relayPortA >= 19101 && relayPortA <= 19132);
  const vsockCb = vsockListenersA.get(relayPortA);
  assert.ok(typeof vsockCb === "function");
  const [guestClientA, hostSideA] = makePipePair();
  vsockCb(hostSideA);
  const gw = guestClientA.writable.getWriter();
  const gr = guestClientA.readable.getReader();
  await gw.write(new TextEncoder().encode("ERL_DIST_HELLO"));
  const { value: echoed } = await gr.read();
  assert.equal(new TextDecoder().decode(echoed), "ECHO:ERL_DIST_HELLO");
  assert.deepEqual(receivedAtVmB, ["ERL_DIST_HELLO"]);

  // Verify forged revocation list is rejected and does NOT tear down live link (BLOCKER-1)
  const forgedRev = {
    payload: {
      v: 1,
      clusterId: root.clusterId,
      rootPubKeyB64: root.rootPubKeyB64,
      epoch: 999,
      updatedAt: Date.now(),
      revokedNodeIds: [nB.nodeId],
    },
    sigB64: "AAAA",
  };
  assert.equal(meshA.updateRevocations(forgedRev), false, "Forged revocation list must be rejected");
  assert.equal(meshA.getStatus().beamLinkedCount, 1, "Live link must survive forged revocation list");

  // Verify forged replacement offer is ignored while authenticated DC is open (HIGH-4)
  await meshB.handleNodeSignal(nA.nodeId, { type: "offer", sdp: "forged:bad-sdp" });
  assert.equal(meshB.getStatus().pqcConnectedCount, 1, "Live authenticated link must survive forged offer");

  // Verify legitimate signed revocation tears down mesh link & calls disconnect_peer
  const revList = cryptoCore.signRevocationList(rootSec, rootPub, {
    clusterId: root.clusterId,
    epoch: 1,
    revokedNodeIds: [nB.nodeId],
  });
  assert.equal(meshA.updateRevocations(revList), true);
  assert.equal(meshA.getStatus().beamLinkedCount, 0);
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(evalLogA.some((c) => c.includes(`disconnect_peer("n_${nB.nodeId}")`)));

  meshA.stop();
  meshB.stop();
});

test("19.3 Phase 2 Security Hardening: Root Pinning (Responder & Fail-Closed), Cumulative Revocation Epoch Survival, and Cert Expiry Teardown", async () => {
  const { createClusterMesh, erlNodeFullName } = await import("../../public/cluster_mesh.js");

  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const wrongRoot = cryptoCore.generateClusterRoot();

  let nA = cryptoCore.generateNodeIdentity();
  let nB = cryptoCore.generateNodeIdentity();
  const nC = cryptoCore.generateNodeIdentity();
  if (nA.nodeId > nB.nodeId) [nA, nB] = [nB, nA];

  const baseNow = Date.now();
  const certA = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: nA.nodeId,
    nodePubKeyB64: nA.nodePubKeyB64,
    role: "control",
    variant: "blue",
    label: "ctrl",
    meshIp: "10.42.0.1",
    revocationEpoch: 1,
    now: baseNow,
    ttlMs: 120_000,
  });
  const certB = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: nB.nodeId,
    nodePubKeyB64: nB.nodePubKeyB64,
    role: "web",
    variant: "blue",
    label: "web",
    meshIp: "10.42.0.2",
    revocationEpoch: 1,
    now: baseNow,
    ttlMs: 120_000,
  });

  // BLOCKER-3: Responder strictly enforces expectedRootPubHash
  const initHs = new cryptoCore.PqcHandshakeInitiator({
    clusterId: root.clusterId,
    nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(nA.nodeSecretKeyB64),
    cert: certA,
    mode: "peer",
    expectedRootPubHash: root.rootPubHash,
    now: () => baseNow,
  });
  const respBadPin = new cryptoCore.PqcHandshakeResponder({
    clusterId: root.clusterId,
    nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(nB.nodeSecretKeyB64),
    cert: certB,
    mode: "peer",
    expectedRootPubHash: wrongRoot.rootPubHash,
    now: () => baseNow,
  });
  assert.throws(
    () => respBadPin.handleHello(initHs.createHello()),
    /hash mismatch/i,
    "PqcHandshakeResponder must enforce expectedRootPubHash"
  );

  // BLOCKER-3: mesh.start fails closed without a valid 128-hex rootPubHash
  const failMesh = createClusterMesh({ evalElixir: async () => "OK" });
  assert.throws(
    () =>
      failMesh.start({
        clusterId: root.clusterId,
        nodeId: nA.nodeId,
        role: "control",
        nodeCert: certA,
        nodeSecretKeyB64: nA.nodeSecretKeyB64,
        rootPubHash: "",
      }),
    /expectedRootPubHash/i
  );

  // BLOCKER-2 + MEDIUM-1: Revoking Node C (epoch 2) must NOT block healthy Nodes A & B (cert epoch 1),
  // and advancing clock past cert expiry must tear down active link!
  const revC = cryptoCore.signRevocationList(rootSec, rootPub, {
    clusterId: root.clusterId,
    epoch: 2,
    revokedNodeIds: [nC.nodeId],
    updatedAt: baseNow,
  });

  const pcReg = new Map();
  let seq = 1;
  class Dc {
    constructor(l) { this.label = l; this.readyState = "connecting"; this.bufferedAmount = 0; }
    send(d) {
      if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
      const c = d instanceof Uint8Array ? d.slice() : new Uint8Array(d).slice();
      setImmediate(() => this.peer?.onmessage?.({ data: c.buffer }));
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      const p = this.peer; this.peer = null; this.onclose?.();
      if (p && p.readyState !== "closed") { p.readyState = "closed"; p.peer = null; p.onclose?.(); }
    }
  }
  class Pc {
    constructor() { this._id = `pc_${seq++}`; this.connectionState = "new"; pcReg.set(this._id, this); }
    createDataChannel(l) { this._dc = new Dc(l); return this._dc; }
    async createOffer() { return { type: "offer", sdp: `o:${this._id}` }; }
    async createAnswer() { return { type: "answer", sdp: `a:${this._id}` }; }
    async setLocalDescription() {}
    async setRemoteDescription(d) {
      if (d.type === "offer") {
        const init = pcReg.get(d.sdp.slice(2));
        const rdc = new Dc(init._dc.label);
        init._dc.peer = rdc; rdc.peer = init._dc; this._dc = rdc;
        setImmediate(() => {
          this.ondatachannel?.({ channel: rdc });
          init._dc.readyState = "open"; rdc.readyState = "open";
          init._dc.onopen?.(); rdc.onopen?.();
        });
      }
    }
    async addIceCandidate() {}
    close() { this.connectionState = "closed"; this._dc?.close(); }
  }

  let fakeNow = baseNow;
  let mA; let mB;
  mA = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => fakeNow,
    evalElixir: async (c) => {
      if (c.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nA.nodeId)}`;
      if (c.includes("connect_peer")) return `MESH_LINKED:n_${nB.nodeId}`;
      return `MESH_PREPARED:n_${nB.nodeId}`;
    },
    sendNodeSignal: (t, p) => { if (t === nB.nodeId) void mB.handleNodeSignal(nA.nodeId, p); },
  });
  mB = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => fakeNow,
    evalElixir: async (c) => {
      if (c.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nB.nodeId)}`;
      if (c.includes("status()")) return `MESH_STATUS:true:${erlNodeFullName(nB.nodeId)}:${erlNodeFullName(nA.nodeId)}`;
      return `MESH_PREPARED:n_${nA.nodeId}`;
    },
    sendNodeSignal: (t, p) => { if (t === nA.nodeId) void mA.handleNodeSignal(nB.nodeId, p); },
  });

  mA.start({
    clusterId: root.clusterId,
    nodeId: nA.nodeId,
    role: "control",
    nodeCert: certA,
    nodeSecretKeyB64: nA.nodeSecretKeyB64,
    rootPubHash: root.rootPubHash,
    revocationList: revC,
  });
  mB.start({
    clusterId: root.clusterId,
    nodeId: nB.nodeId,
    role: "web",
    nodeCert: certB,
    nodeSecretKeyB64: nB.nodeSecretKeyB64,
    rootPubHash: root.rootPubHash,
    revocationList: revC,
  });
  mA.syncTopology([{ nodeId: nA.nodeId }, { nodeId: nB.nodeId }]);
  mB.syncTopology([{ nodeId: nA.nodeId }, { nodeId: nB.nodeId }]);

  const t0 = Date.now();
  while (Date.now() - t0 < 4000) {
    if (mA.getStatus().beamLinkedCount === 1 && mB.getStatus().pqcConnectedCount === 1) break;
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(mA.getStatus().beamLinkedCount, 1, "Healthy Nodes A & B must link even after Node C was revoked at epoch 2");
  assert.equal(mA.isActiveFor(root.clusterId, nA.nodeId), true);

  // MEDIUM-1: Advancing clock past cert expiry must tear down link on next AEAD activity
  fakeNow = baseNow + 300_000;
  await mB.rebootstrapGuestBeam(); // sends MESH_MSG_BEAM_READY AEAD frame to mA
  const t1 = Date.now();
  while (Date.now() - t1 < 2000) {
    if (mA.getStatus().pqcConnectedCount === 0) break;
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(mA.getStatus().pqcConnectedCount, 0, "Expired peer certificate must be torn down on active link");

  mA.stop();
  mB.stop();
});

test("19.4 SQLite Demo.Tasks cluster RPC bootstrap + restrained PostgreSQL 17 recommendation strip", async () => {
  const { buildGuestMeshBootstrapElixir } = await import("../../public/cluster_mesh.js");
  const bootCtrl = buildGuestMeshBootstrapElixir("aaaaaaaaaaaaaaaa", "control");
  assert.ok(bootCtrl.includes("Demo.Tasks"), "Bootstrap must hot-upgrade stock Demo.Tasks");
  assert.ok(bootCtrl.includes(":phx_cluster_primary"), "Bootstrap must track primary node");
  assert.ok(bootCtrl.includes(`["n_aaaaaaaaaaaaaaaa", "control"]`), "Bootstrap must pass validated role");

  const consoleFiles = [
    "public/cluster_console.js",
    ...fs.readdirSync(path.join(ROOT, "public/__phx/cluster"))
      .filter((n) => /^(?:ui_helpers|console_|join_dialog)/.test(n) && n.endsWith(".js"))
      .map((n) => `public/__phx/cluster/${n}`),
  ];
  const consoleSrc = consoleFiles.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n");
  assert.equal(/[—–·：]/.test(consoleSrc), false, "cluster console modules must keep zero banned punctuation");
  assert.ok(consoleSrc.includes("Switch to PG 17"), "Restrained PG 17 switch CTA must exist");
  assert.ok(consoleSrc.includes("cc-db-hint"), "SQLite -> PG 17 hint bar must exist");
});

test("19.5 Phase 3 Shared PostgreSQL 17 ACLs, slot env sanitization, spoof resistance, Blue/Green routing, and stream revocation", async () => {
  // 1. Least-privilege isMeshPortAllowedForPeer with localPgShared true/false
  const webCertWithPg = { role: "web", allowedPorts: [4000, 5432] };
  const webCertNoPg = { role: "web", allowedPorts: [4000] };
  const workerCertWithPg = { role: "worker", allowedPorts: [5432] };
  const ctrlCertWithPg = { role: "control", allowedPorts: [4000, 5432] };
  const dbCert = { role: "db", allowedPorts: [5432] };

  assert.equal(isMeshPortAllowedForPeer("control", webCertWithPg, 5432, { localPgShared: false }), false);
  assert.equal(isMeshPortAllowedForPeer("control", webCertWithPg, 5432, { localPgShared: true }), true);
  assert.equal(isMeshPortAllowedForPeer("control", workerCertWithPg, 5432, { localPgShared: true }), true);
  assert.equal(isMeshPortAllowedForPeer("control", webCertNoPg, 5432, { localPgShared: true }), false);
  assert.equal(isMeshPortAllowedForPeer("control", dbCert, 5432, { localPgShared: true }), false);

  assert.equal(isMeshPortAllowedForPeer("db", webCertWithPg, 5432, { localPgShared: false }), false);
  assert.equal(isMeshPortAllowedForPeer("db", webCertWithPg, 5432, { localPgShared: true }), true);
  assert.equal(isMeshPortAllowedForPeer("db", ctrlCertWithPg, 5432, { localPgShared: true }), true);
  assert.equal(isMeshPortAllowedForPeer("db", workerCertWithPg, 5432, { localPgShared: false }), false);
  assert.equal(isMeshPortAllowedForPeer("db", workerCertWithPg, 5432, { localPgShared: true }), true);
  assert.equal(isMeshPortAllowedForPeer("db", webCertWithPg, 5432), true);
  assert.equal(isMeshPortAllowedForPeer("db", webCertNoPg, 5432, { localPgShared: true }), false);
  assert.equal(isMeshPortAllowedForPeer("db", webCertWithPg, 9100, { localPgShared: true }), false);

  assert.equal(isMeshPortAllowedForPeer("web", ctrlCertWithPg, 5432, { localPgShared: true }), false);
  assert.equal(isMeshPortAllowedForPeer("worker", webCertWithPg, 5432, { localPgShared: true }), false);

  for (const localRole of ["control", "db", "web", "worker"]) {
    for (const devPort of [4000, 4007, 4098, 4099]) {
      const greedyCert = { role: "control", allowedPorts: [4000, 4007, 4098, 4099, 5432] };
      assert.equal(
        isMeshPortAllowedForPeer(localRole, greedyCert, devPort, { localPgShared: true }),
        false,
        `Dev port ${devPort} must always be blocked for localRole=${localRole}`
      );
    }
  }

  // 2. sanitizeClusterSlotEnv & sanitizeSlotEnvConfig
  const sanitizedEnv = sanitizeClusterSlotEnv({
    PATH: "/tmp/evil",
    LD_PRELOAD: "/tmp/evil.so",
    DATABASE_URL: "postgres://evil/db",
    ERL_FLAGS: "-eval evil",
    PHX_SECRET_KEY_BASE: "0".repeat(64),
    PGPASSWORD: "hack",
    NODE_OPTIONS: "--inspect",
    lowercase_bad: "nope",
    "BAD-KEY": "nope",
    CTRL_CHAR: "ok\nexport EVIL=1",
    NULL_CHAR: "a\x00b",
    TOO_LONG: "x".repeat(MAX_SLOT_ENV_VAL_LEN + 1),
    NON_STR: 12345,
    APP_RELEASE: "green-v2",
    FEATURE_FLAG: "enabled",
    MAX_LEN_OK: "y".repeat(MAX_SLOT_ENV_VAL_LEN),
  });
  assert.deepEqual(sanitizedEnv, {
    APP_RELEASE: "green-v2",
    FEATURE_FLAG: "enabled",
    MAX_LEN_OK: "y".repeat(MAX_SLOT_ENV_VAL_LEN),
  });

  // Enforce MAX_SLOT_ENV_VARS cap
  const manyEnv = {};
  for (let i = 0; i < MAX_SLOT_ENV_VARS + 5; i++) {
    manyEnv[`SAFE_VAR_${i}`] = `v${i}`;
  }
  assert.equal(Object.keys(sanitizeClusterSlotEnv(manyEnv)).length, MAX_SLOT_ENV_VARS);

  const validNodeId = cryptoCore.generateNodeIdentity().nodeId;
  const sanitizedCfg = sanitizeSlotEnvConfig({
    epoch: 7,
    slots: {
      blue: { pgProviderNodeId: "not-a-valid-node-id!", env: { PATH: "/bad", APP_RELEASE: "blue-v1" } },
      green: { pgProviderNodeId: validNodeId, env: { DATABASE_URL: "evil", FEATURE_FLAG: "beta" } },
      evil: { pgProviderNodeId: validNodeId, env: { APP_RELEASE: "ignored" } },
    },
  });
  assert.equal(sanitizedCfg.epoch, 7);
  assert.equal(sanitizedCfg.slots.blue.pgProviderNodeId, "");
  assert.deepEqual(sanitizedCfg.slots.blue.env, { APP_RELEASE: "blue-v1" });
  assert.equal(sanitizedCfg.slots.green.pgProviderNodeId, validNodeId);
  assert.deepEqual(sanitizedCfg.slots.green.env, { FEATURE_FLAG: "beta" });
  assert.equal(sanitizedCfg.slots.evil, undefined);

  // 3. Full 4-node PQC mesh PG17 routing, wire-level spoof rejection, slot overrides, and stream teardown
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);

  const ids = [
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
  ].sort((a, b) => (a.nodeId < b.nodeId ? -1 : 1));
  const [nCtrl, nWebBlue, nWebGreen, nDb] = ids;

  const mkCert = (id, role, variant, allowedPorts) =>
    cryptoCore.signNodeCertificate(rootSec, rootPub, {
      clusterId: root.clusterId,
      nodeId: id.nodeId,
      nodePubKeyB64: id.nodePubKeyB64,
      role,
      variant,
      label: `${role}-${variant}`,
      meshIp: "10.42.0.10",
      allowedPorts,
    });

  const certCtrl = mkCert(nCtrl, "control", "blue", [4000, 5432]);
  const certBlue = mkCert(nWebBlue, "web", "blue", [4000, 5432]);
  const certGreen = mkCert(nWebGreen, "web", "green", [4000, 5432]);
  const certDb = mkCert(nDb, "db", "blue", []);

  const pcReg = new Map();
  let seq = 1;
  class Dc {
    constructor(label) {
      this.label = label;
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.binaryType = "arraybuffer";
      this.peer = null;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
    }
    send(d) {
      if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
      const copy = d instanceof Uint8Array ? d.slice() : new Uint8Array(d).slice();
      setImmediate(() => this.peer?.onmessage?.({ data: copy.buffer }));
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      const p = this.peer;
      this.peer = null;
      this.onclose?.();
      if (p && p.readyState !== "closed") {
        p.readyState = "closed";
        p.peer = null;
        p.onclose?.();
      }
    }
  }
  class Pc {
    constructor() {
      this._id = `pg_pc_${seq++}`;
      this.connectionState = "new";
      pcReg.set(this._id, this);
    }
    createDataChannel(label) {
      this._dc = new Dc(label);
      return this._dc;
    }
    async createOffer() { return { type: "offer", sdp: `o:${this._id}` }; }
    async createAnswer() { return { type: "answer", sdp: `a:${this._id}` }; }
    async setLocalDescription() {}
    async setRemoteDescription(desc) {
      if (desc.type === "offer") {
        const init = pcReg.get(desc.sdp.slice(2));
        const rdc = new Dc(init._dc.label);
        init._dc.peer = rdc;
        rdc.peer = init._dc;
        this._dc = rdc;
        setImmediate(() => {
          this.ondatachannel?.({ channel: rdc });
          init._dc.readyState = "open";
          rdc.readyState = "open";
          init._dc.onopen?.();
          rdc.onopen?.();
        });
      }
    }
    async addIceCandidate() {}
    close() {
      this.connectionState = "closed";
      this._dc?.close();
    }
  }

  function makePipePair() {
    let ctrlA;
    let ctrlB;
    const readA = new ReadableStream({ start(c) { ctrlA = c; } });
    const readB = new ReadableStream({ start(c) { ctrlB = c; } });
    const connA = {
      readable: readA,
      writable: new WritableStream({ write(c) { ctrlB.enqueue(c); }, close() { try { ctrlB.close(); } catch {} } }),
      close() { try { ctrlA.close(); } catch {} try { ctrlB.close(); } catch {} },
    };
    const connB = {
      readable: readB,
      writable: new WritableStream({ write(c) { ctrlA.enqueue(c); }, close() { try { ctrlA.close(); } catch {} } }),
      close() { try { ctrlA.close(); } catch {} try { ctrlB.close(); } catch {} },
    };
    return [connA, connB];
  }

  function makeMockVm(tag) {
    const listeners = new Map();
    return {
      listeners,
      vsock: {
        listen(port, cb) {
          listeners.set(port, cb);
          return { close() { listeners.delete(port); } };
        },
      },
      async exec() { return { exitCode: 0, stdout: "", stderr: "" }; },
      async connect(port) {
        assert.equal(port, POSTGRES_MESH_PORT, `${tag} inbound PG tunnel must target port 5432`);
        const [hostSide, guestSide] = makePipePair();
        (async () => {
          const r = guestSide.readable.getReader();
          const w = guestSide.writable.getWriter();
          while (true) {
            const { value, done } = await r.read();
            if (done) break;
            const txt = new TextDecoder().decode(value);
            await w.write(new TextEncoder().encode(`${tag}:${txt}`));
          }
        })().catch(() => {});
        return hostSide;
      },
    };
  }

  const vmCtrl = makeMockVm("PG_CTRL");
  const vmBlue = makeMockVm("PG_BLUE");
  const vmGreen = makeMockVm("PG_GREEN");
  const vmDb = makeMockVm("PG_DB");

  const pgEventsBlue = [];
  const pgEventsGreen = [];
  const slotEnvEventsGreen = [];
  const meshes = new Map();

  const mkMesh = (id, role, cert, vmObj, { onPg = null, onEnv = null } = {}) => {
    const m = createClusterMesh({
      getVm: () => vmObj,
      RTCPeerConnectionImpl: Pc,
      evalElixir: async (code) => {
        if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(id.nodeId)}`;
        if (code.includes("prepare_peer")) return "MESH_PREPARED:peer";
        if (code.includes("connect_peer")) return "MESH_LINKED:peer";
        return "OK";
      },
      sendNodeSignal: (target, payload) => {
        const dst = meshes.get(target);
        if (dst) void dst.handleNodeSignal(id.nodeId, payload);
      },
      onClusterPgChange: onPg,
      onSlotEnvChange: onEnv,
    });
    meshes.set(id.nodeId, m);
    m.start({
      clusterId: root.clusterId,
      nodeId: id.nodeId,
      role,
      nodeCert: cert,
      nodeSecretKeyB64: id.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    return m;
  };

  const mCtrl = mkMesh(nCtrl, "control", certCtrl, vmCtrl);
  const mBlue = mkMesh(nWebBlue, "web", certBlue, vmBlue, {
    onPg: (info) => pgEventsBlue.push(info),
  });
  const mGreen = mkMesh(nWebGreen, "web", certGreen, vmGreen, {
    onPg: (info) => pgEventsGreen.push(info),
    onEnv: (cfg) => slotEnvEventsGreen.push(cfg),
  });
  const mDb = mkMesh(nDb, "db", certDb, vmDb);

  mBlue.setLocalEffectiveSlot("blue");
  mGreen.setLocalEffectiveSlot("green");

  const topo = [
    { nodeId: nCtrl.nodeId },
    { nodeId: nWebBlue.nodeId },
    { nodeId: nWebGreen.nodeId },
    { nodeId: nDb.nodeId },
  ];
  for (const m of meshes.values()) m.syncTopology(topo);

  const waitUntil = async (pred, timeoutMs = 4000, msg = "timeout") => {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      if (pred()) return;
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error(msg);
  };

  await waitUntil(
    () =>
      mCtrl.getStatus().pqcConnectedCount === 3 &&
      mBlue.getStatus().pqcConnectedCount === 3 &&
      mGreen.getStatus().pqcConnectedCount === 3 &&
      mDb.getStatus().pqcConnectedCount === 3,
    5000,
    "All 4 mesh nodes must establish PQC channels"
  );

  // Web node cannot announce PG or distribute slot env config via API
  assert.equal(mBlue.setLocalPgProvider({ active: true, dbName: "spoof_db" }), false);
  assert.equal(
    mBlue.setSlotEnvConfig({ slots: { green: { pgProviderNodeId: nBlueIdSafe(nWebBlue), env: { APP_RELEASE: "evil" } } } }),
    false
  );
  function nBlueIdSafe(n) { return n.nodeId; }

  // Wire-level spoof test: a rogue web node sends raw encrypted MESH_MSG_PG_ANNOUNCE & MESH_MSG_SLOT_ENV to mGreen
  {
    const nRogue = cryptoCore.generateNodeIdentity();
    const rogueCert = mkCert(nRogue, "web", "blue", [4000, 5432]);
    let rogueCh = null;
    const roguePc = new Pc();
    let rogueDc = null;
    let rogueHs = null;
    const targetIsInitiator = nWebGreen.nodeId < nRogue.nodeId;
    const rogueMeshTarget = mGreen;
    const rogueEventsBefore = pgEventsGreen.length;
    const envEventsBefore = slotEnvEventsGreen.length;

    // Directly test with a dedicated victim mesh so we control peer handshake cleanly
    let victimPgCount = 0;
    let victimEnvCount = 0;
    let rogueSendSig = null;
    const nVictim = cryptoCore.generateNodeIdentity();
    const victimCert = mkCert(nVictim, "web", "green", [4000, 5432]);
    let initNode = nRogue;
    let initCert = rogueCert;
    let respNode = nVictim;
    let respCert = victimCert;
    const rogueIsInit = nRogue.nodeId < nVictim.nodeId;
    const victimMesh = createClusterMesh({
      getVm: () => makeMockVm("PG_VICTIM"),
      RTCPeerConnectionImpl: Pc,
      evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nVictim.nodeId)}`,
      sendNodeSignal: async (_target, payload) => {
        if (payload.type === "offer") {
          await roguePc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
          const ans = await roguePc.createAnswer();
          await roguePc.setLocalDescription(ans);
          await victimMesh.handleNodeSignal(nRogue.nodeId, { type: "answer", sdp: ans.sdp });
        } else if (payload.type === "answer") {
          await roguePc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
        }
      },
      onClusterPgChange: () => { victimPgCount++; },
      onSlotEnvChange: () => { victimEnvCount++; },
    });
    victimMesh.start({
      clusterId: root.clusterId,
      nodeId: nVictim.nodeId,
      role: "web",
      nodeCert: victimCert,
      nodeSecretKeyB64: nVictim.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    const wireRogueDc = (dc) => {
      rogueDc = dc;
      const sendJsonChunked = (obj) => {
        const frames = encodeChunkedFrames(0x31, seq++, new TextEncoder().encode(JSON.stringify(obj)));
        for (const f of frames) dc.send(f);
      };
      const sendAeadChunked = (aead) => {
        const frames = encodeChunkedFrames(0x32, seq++, aead);
        for (const f of frames) dc.send(f);
      };
      const hsOpts = {
        clusterId: root.clusterId,
        nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(nRogue.nodeSecretKeyB64),
        cert: rogueCert,
        mode: "peer",
        expectedRootPubHash: root.rootPubHash,
      };
      const reasms = new Map();
      dc.onmessage = (ev) => {
        const frame = decodeFrame(ev.data);
        let r = reasms.get(frame.streamId);
        if (!r) {
          r = new ChunkReassembler(256 * 1024);
          reasms.set(frame.streamId, r);
        }
        const full = r.push(frame.payload, frame.fin);
        if (!full) return;
        reasms.delete(frame.streamId);
        if (frame.type === 0x31) {
          const msg = JSON.parse(new TextDecoder().decode(full));
          if (rogueIsInit) {
            const { message: fin, session } = rogueHs.handleHelloAck(msg);
            rogueCh = session.channel;
            sendJsonChunked(fin);
          } else if (msg.t === "pqc_hello") {
            sendJsonChunked(rogueHs.handleHello(msg));
          } else if (msg.t === "pqc_finish") {
            rogueCh = rogueHs.handleFinish(msg).channel;
          }
          if (rogueCh) {
            const fakePg = encodeMeshFrame(
              MESH_MSG_PG_ANNOUNCE,
              0,
              POSTGRES_MESH_PORT,
              new TextEncoder().encode(JSON.stringify({ active: true, dbName: "spoofed_db" }))
            );
            const fakeEnv = encodeMeshFrame(
              MESH_MSG_SLOT_ENV,
              0,
              0,
              new TextEncoder().encode(JSON.stringify({ epoch: 99, slots: { green: { pgProviderNodeId: nRogue.nodeId, env: { APP_RELEASE: "spoofed" } } } }))
            );
            sendAeadChunked(rogueCh.encrypt(fakePg));
            sendAeadChunked(rogueCh.encrypt(fakeEnv));
          }
        }
      };
      dc.onopen = () => {
        if (rogueIsInit) {
          rogueHs = new cryptoCore.PqcHandshakeInitiator(hsOpts);
          sendJsonChunked(rogueHs.createHello());
        } else {
          rogueHs = new cryptoCore.PqcHandshakeResponder(hsOpts);
        }
      };
    };
    if (rogueIsInit) {
      wireRogueDc(roguePc.createDataChannel("phx-mesh"));
      const offer = await roguePc.createOffer();
      await roguePc.setLocalDescription(offer);
      victimMesh.syncTopology([{ nodeId: nVictim.nodeId }, { nodeId: nRogue.nodeId }]);
      await victimMesh.handleNodeSignal(nRogue.nodeId, { type: "offer", sdp: offer.sdp });
    } else {
      roguePc.ondatachannel = (ev) => wireRogueDc(ev.channel);
      victimMesh.syncTopology([{ nodeId: nVictim.nodeId }, { nodeId: nRogue.nodeId }]);
    }
    await waitUntil(() => Boolean(rogueCh), 3000, "Rogue peer handshake must complete to test spoof rejection");
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(victimPgCount, 0, "Web peer MUST NOT be able to spoof MESH_MSG_PG_ANNOUNCE");
    assert.equal(victimEnvCount, 0, "Web peer MUST NOT be able to spoof MESH_MSG_SLOT_ENV");
    assert.equal(victimMesh.getStatus().pg.remote, null, "Victim must ignore spoofed PG announce");
    assert.equal(victimMesh.getStatus().slotEnvConfig.epoch, 0, "Victim must ignore spoofed slot env");
    roguePc.close();
    victimMesh.stop();
    void targetIsInitiator; void rogueMeshTarget; void rogueEventsBefore; void envEventsBefore; void rogueSendSig; void initNode; void initCert; void respNode; void respCert; void rogueDc;
  }

  // Control announces PG 17 -> webBlue & webGreen receive onClusterPgChange on 15432 and tunnel to control:5432
  assert.equal(mCtrl.setLocalPgProvider({ active: true, dbName: "demo_dev" }), true);
  await waitUntil(
    () =>
      pgEventsBlue.at(-1)?.providerNodeId === nCtrl.nodeId &&
      pgEventsGreen.at(-1)?.providerNodeId === nCtrl.nodeId,
    3000,
    "webBlue and webGreen must receive control PG 17 announcement"
  );
  assert.equal(pgEventsBlue.at(-1).port, PG_TUNNEL_LOCAL_PORT);
  assert.equal(pgEventsBlue.at(-1).host, "127.0.0.1");
  assert.equal(pgEventsBlue.at(-1).dbName, "demo_dev");

  const openPgStream = (vmObj) => {
    const cb = vmObj.listeners.get(PG_TUNNEL_LOCAL_PORT);
    assert.equal(typeof cb, "function", "PG tunnel vsock listener must be active on 15432");
    const [guestClient, hostSide] = makePipePair();
    cb(hostSide);
    return {
      conn: guestClient,
      reader: guestClient.readable.getReader(),
      writer: guestClient.writable.getWriter(),
    };
  };

  const blueStream = openPgStream(vmBlue);
  await blueStream.writer.write(new TextEncoder().encode("SELECT 1"));
  const blueReply1 = await blueStream.reader.read();
  assert.equal(new TextDecoder().decode(blueReply1.value), "PG_CTRL:SELECT 1");

  // Dedicated DB node joins and announces staging_db -> Blue stays uninterrupted on control!
  assert.equal(mDb.setLocalPgProvider({ active: true, dbName: "staging_db" }), true);
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(pgEventsBlue.at(-1).providerNodeId, nCtrl.nodeId, "Blue must stay on control PG when db joins without override");
  assert.equal(pgEventsGreen.at(-1).providerNodeId, nCtrl.nodeId, "Green stays on control PG until staged override");

  // Control stages Green slot to dedicated DB node + safe APP_RELEASE (and strips reserved PATH)
  assert.equal(
    mCtrl.setSlotEnvConfig({
      slots: {
        green: {
          pgProviderNodeId: nDb.nodeId,
          env: { APP_RELEASE: "green-v2", PATH: "/evil", PHX_SECRET_KEY_BASE: "bad" },
        },
      },
    }),
    true
  );
  await waitUntil(
    () =>
      pgEventsGreen.at(-1)?.providerNodeId === nDb.nodeId &&
      slotEnvEventsGreen.at(-1)?.env?.APP_RELEASE === "green-v2",
    3000,
    "Green slot must route to dedicated DB node and receive sanitized APP_RELEASE"
  );
  assert.equal(pgEventsGreen.at(-1).dbName, "staging_db");
  assert.equal(pgEventsGreen.at(-1).providerRole, "db");
  assert.equal(slotEnvEventsGreen.at(-1).env.PATH, undefined);
  assert.equal(slotEnvEventsGreen.at(-1).env.PHX_SECRET_KEY_BASE, undefined);
  assert.equal(pgEventsBlue.at(-1).providerNodeId, nCtrl.nodeId, "Blue must remain on control PG");

  const greenStream = openPgStream(vmGreen);
  await greenStream.writer.write(new TextEncoder().encode("SELECT 2"));
  const greenReply1 = await greenStream.reader.read();
  assert.equal(new TextDecoder().decode(greenReply1.value), "PG_DB:SELECT 2");

  // Stopping local PG on control MUST close active 5432 stream from webBlue!
  assert.equal(mCtrl.setLocalPgProvider({ active: false }), true);
  const blueClosed = await Promise.race([
    blueStream.reader.read(),
    new Promise((_, rej) => setTimeout(() => rej(new Error("Active 5432 stream did not close on PG stop")), 2000)),
  ]);
  assert.equal(blueClosed.done, true, "Stopping PG provider must close active inbound 5432 stream");

  // Revoking webGreen on dbNode MUST immediately close active 5432 stream!
  const revGreen = cryptoCore.signRevocationList(rootSec, rootPub, {
    clusterId: root.clusterId,
    epoch: 1,
    revokedNodeIds: [nWebGreen.nodeId],
  });
  assert.equal(mDb.updateRevocations(revGreen), true);
  const greenClosed = await Promise.race([
    greenStream.reader.read(),
    new Promise((_, rej) => setTimeout(() => rej(new Error("Active 5432 stream did not close on revocation")), 2000)),
  ]);
  assert.equal(greenClosed.done, true, "Revoking peer must immediately sever active 5432 stream");

  for (const m of meshes.values()) m.stop();

  // Verify cluster_console_bridge & cluster_pg_env_sync Phase 3 wiring & punctuation hygiene
  const clusterAppSrc = [
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/share/cluster_console_bridge.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/share/cluster_pg_env_sync.js"), "utf8"),
  ].join("\n");
  assert.ok(clusterAppSrc.includes("onClusterPgChange: (pgInfo) => void handleClusterPgChange(pgInfo)"));
  assert.ok(clusterAppSrc.includes("onSlotEnvChange: (slotEnv) => void handleClusterSlotEnvChange(slotEnv)"));
  assert.ok(clusterAppSrc.includes("wdb.attachRemoteClusterPostgres(desired"));
  assert.ok(clusterAppSrc.includes("wdb.detachRemoteClusterPostgres({"));
  assert.ok(clusterAppSrc.includes("wdb.setClusterCustomEnv(desired?.env || {}"));
  assert.ok(clusterAppSrc.includes("setLocalPgProvider"));
});

test("19.6 Phase 3 Staged/Stale/Apply protocol (MESH_MSG_NODE_ENV_STATE), auto-apply on join, manager delegation, and env_panel.js security & masking", async () => {
  assert.equal(MESH_MSG_NODE_ENV_STATE, 0x09);

  // 1. Static security & hygiene audit on public/env_panel.js
  const envPanelSrc = fs.readFileSync(path.join(ROOT, "public/env_panel.js"), "utf8");
  for (const sink of [
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "<select",
    'createElement("select")',
    "createElement('select')",
  ]) {
    assert.equal(envPanelSrc.includes(sink), false, `env_panel.js must not contain ${sink}`);
  }
  assert.equal(
    /[\u2014\u2013\u2018\u2019\u201C\u201D]/.test(envPanelSrc),
    false,
    "env_panel.js must not contain banned punctuation"
  );

  // 2. Masking & reserved key checks
  assert.equal(
    maskDatabaseUrl("postgres://postgres:s3cr3t@127.0.0.1:15432/demo_dev"),
    "postgres://postgres:••••@127.0.0.1:15432/demo_dev"
  );
  assert.equal(
    maskEnvValue("DATABASE_URL", "postgres://postgres:postgres@127.0.0.1:5432/demo_dev"),
    "postgres://postgres:••••@127.0.0.1:5432/demo_dev"
  );
  assert.equal(maskEnvValue("API_SECRET_TOKEN", "tok_live_1234"), "••••••••");
  assert.equal(maskEnvValue("FEATURE_FLAG", "enabled"), "enabled");
  for (const reserved of ["PATH", "DATABASE_URL", "PHX_SECRET_KEY_BASE", "CLUSTER_SLOT"]) {
    assert.equal(RESERVED_ENV_KEYS.has(reserved), true, `RESERVED_ENV_KEYS must include ${reserved}`);
  }

  // 3. Full PQC mesh Staged vs Stale vs Apply + newly joining Green2 auto-apply
  const root = cryptoCore.generateClusterRoot();
  const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);

  const ids = [
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
    cryptoCore.generateNodeIdentity(),
  ].sort((a, b) => (a.nodeId < b.nodeId ? -1 : 1));
  const [nCtrl, nWebBlue, nWebGreen1, nDb, nWebGreen2] = ids;

  const mkCert = (id, role, variant, allowedPorts) =>
    cryptoCore.signNodeCertificate(rootSec, rootPub, {
      clusterId: root.clusterId,
      nodeId: id.nodeId,
      nodePubKeyB64: id.nodePubKeyB64,
      role,
      variant,
      label: `${role}-${variant}`,
      meshIp: "10.42.0.10",
      allowedPorts,
    });

  const certCtrl = mkCert(nCtrl, "control", "blue", [4000, 5432]);
  const certBlue = mkCert(nWebBlue, "web", "blue", [4000, 5432]);
  const certGreen1 = mkCert(nWebGreen1, "web", "green", [4000, 5432]);
  const certDb = mkCert(nDb, "db", "blue", []);
  const certGreen2 = mkCert(nWebGreen2, "web", "green", [4000, 5432]);

  const pcReg = new Map();
  let seq = 1;
  class Dc {
    constructor(label) {
      this.label = label;
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.binaryType = "arraybuffer";
      this.peer = null;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
    }
    send(d) {
      if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
      const copy = d instanceof Uint8Array ? d.slice() : new Uint8Array(d).slice();
      setImmediate(() => this.peer?.onmessage?.({ data: copy.buffer }));
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      const p = this.peer;
      this.peer = null;
      this.onclose?.();
      if (p && p.readyState !== "closed") {
        p.readyState = "closed";
        p.peer = null;
        p.onclose?.();
      }
    }
  }
  class Pc {
    constructor() {
      this._id = `stale_pc_${seq++}`;
      this.connectionState = "new";
      pcReg.set(this._id, this);
    }
    createDataChannel(label) {
      this._dc = new Dc(label);
      return this._dc;
    }
    async createOffer() { return { type: "offer", sdp: `o:${this._id}` }; }
    async createAnswer() { return { type: "answer", sdp: `a:${this._id}` }; }
    async setLocalDescription() {}
    async setRemoteDescription(desc) {
      if (desc.type === "offer") {
        const init = pcReg.get(desc.sdp.slice(2));
        const rdc = new Dc(init._dc.label);
        init._dc.peer = rdc;
        rdc.peer = init._dc;
        this._dc = rdc;
        setImmediate(() => {
          this.ondatachannel?.({ channel: rdc });
          init._dc.readyState = "open";
          rdc.readyState = "open";
          init._dc.onopen?.();
          rdc.onopen?.();
        });
      }
    }
    async addIceCandidate() {}
    close() {
      this.connectionState = "closed";
      this._dc?.close();
    }
  }

  const makeMockVm = () => ({
    vsock: { listen: () => ({ close() {} }) },
    async exec() { return { exitCode: 0, stdout: "", stderr: "" }; },
  });

  const pgEventsGreen1 = [];
  const envEventsGreen1 = [];
  const pgEventsGreen2 = [];
  const envEventsGreen2 = [];
  const meshes = new Map();

  const mkMesh = (id, role, cert, { onPg = null, onEnv = null } = {}) => {
    const m = createClusterMesh({
      getVm: () => makeMockVm(),
      RTCPeerConnectionImpl: Pc,
      evalElixir: async (code) => {
        if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(id.nodeId)}`;
        if (code.includes("prepare_peer")) return "MESH_PREPARED:peer";
        if (code.includes("connect_peer")) return "MESH_LINKED:peer";
        return "OK";
      },
      sendNodeSignal: (target, payload) => {
        const dst = meshes.get(target);
        if (dst) void dst.handleNodeSignal(id.nodeId, payload);
      },
      onClusterPgChange: onPg,
      onSlotEnvChange: onEnv,
    });
    meshes.set(id.nodeId, m);
    m.start({
      clusterId: root.clusterId,
      nodeId: id.nodeId,
      role,
      nodeCert: cert,
      nodeSecretKeyB64: id.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    return m;
  };

  const waitUntil = async (pred, timeoutMs = 4000, msg = "timeout") => {
    const t0 = Date.now();
    while (Date.now() - t0 < timeoutMs) {
      if (pred()) return;
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error(msg);
  };

  const mCtrl = mkMesh(nCtrl, "control", certCtrl);
  const mBlue = mkMesh(nWebBlue, "web", certBlue);
  const mGreen1 = mkMesh(nWebGreen1, "web", certGreen1, {
    onPg: (info) => pgEventsGreen1.push(info),
    onEnv: (ev) => envEventsGreen1.push(ev),
  });
  const mDb = mkMesh(nDb, "db", certDb);

  mBlue.setLocalEffectiveSlot("blue");
  mGreen1.setLocalEffectiveSlot("green");

  const topo4 = [
    { nodeId: nCtrl.nodeId },
    { nodeId: nWebBlue.nodeId },
    { nodeId: nWebGreen1.nodeId },
    { nodeId: nDb.nodeId },
  ];
  for (const m of meshes.values()) m.syncTopology(topo4);

  await waitUntil(
    () =>
      mCtrl.getStatus().pqcConnectedCount === 3 &&
      mGreen1.getStatus().pqcConnectedCount === 3 &&
      mDb.getStatus().pqcConnectedCount === 3,
    5000,
    "Initial 4 nodes must complete PQC handshake"
  );

  // Control announces demo_dev, DB announces staging_db -> Green1 connects to Control PG at epoch 0
  assert.equal(mCtrl.setLocalPgProvider({ active: true, dbName: "demo_dev" }), true);
  assert.equal(mDb.setLocalPgProvider({ active: true, dbName: "staging_db" }), true);
  await waitUntil(
    () =>
      pgEventsGreen1.at(-1)?.providerNodeId === nCtrl.nodeId &&
      mCtrl.getStatus().peers[nWebGreen1.nodeId]?.pgRemoteNodeId === nCtrl.nodeId,
    3000,
    "Green1 must initially attach to control PG and report pgRemoteNodeId via MESH_MSG_NODE_ENV_STATE"
  );
  assert.equal(mGreen1.getStatus().localStale, false);
  assert.equal(mGreen1.getStatus().appliedEnvEpoch, 0);
  assert.equal(mCtrl.getStatus().peers[nWebGreen1.nodeId]?.pgRemote, true);
  assert.equal(mCtrl.getStatus().peers[nWebGreen1.nodeId]?.pgRemoteDbName, "demo_dev");
  assert.equal(mCtrl.getStatus().peers[nWebGreen1.nodeId]?.stale, false);

  const green1PgCountBeforeStage = pgEventsGreen1.length;

  // Stage Green slot to dedicated DB + custom env WITHOUT applying -> Green1 stays uninterrupted & flips stale:true!
  assert.equal(
    mCtrl.stageSlotEnv("green", {
      pgProviderNodeId: nDb.nodeId,
      env: { APP_RELEASE: "green-v2", FEATURE_X: "A;PATH=1", PATH: "/evil", CLUSTER_SLOT: "bad" },
    }),
    true
  );
  const ctrlAfterStage = mCtrl.getStatus();
  assert.equal(ctrlAfterStage.slotEnvConfig.slots.green.stagedEpoch, 1);
  assert.equal(ctrlAfterStage.slotEnvConfig.slots.green.applyEpoch, 0);
  assert.deepEqual(ctrlAfterStage.slotEnvConfig.slots.green.env, {
    APP_RELEASE: "green-v2",
    FEATURE_X: "A;PATH=1",
  });

  await waitUntil(
    () =>
      mGreen1.getStatus().localStale === true &&
      mCtrl.getStatus().peers[nWebGreen1.nodeId]?.stale === true,
    3000,
    "Already-online Green1 must flip stale:true and report it to control"
  );
  assert.equal(
    envEventsGreen1.some((e) => e.apply === true),
    false,
    "Staging must NEVER trigger apply:true on already-online Green1"
  );
  assert.equal(envEventsGreen1.at(-1)?.apply, false);
  assert.equal(envEventsGreen1.at(-1)?.stale, true);
  assert.equal(
    pgEventsGreen1.length,
    green1PgCountBeforeStage,
    "Staging must NEVER restart or switch PG on already-online Green1"
  );
  assert.equal(mGreen1.getStatus().appliedEnvEpoch, 0);
  assert.equal(mBlue.getStatus().localStale, false, "Blue node must not be affected by Green staging");

  // Brand-new Green2 joins AFTER staging -> auto-applies stagedEpoch=1 immediately (stale:false) and boots on nDb!
  const mGreen2 = mkMesh(nWebGreen2, "web", certGreen2, {
    onPg: (info) => pgEventsGreen2.push(info),
    onEnv: (ev) => envEventsGreen2.push(ev),
  });
  mGreen2.setLocalEffectiveSlot("green");

  const topo5 = [...topo4, { nodeId: nWebGreen2.nodeId }];
  for (const m of meshes.values()) m.syncTopology(topo5);

  await waitUntil(
    () =>
      mGreen2.getStatus().appliedEnvEpoch === 1 &&
      pgEventsGreen2.at(-1)?.providerNodeId === nDb.nodeId &&
      mCtrl.getStatus().peers[nWebGreen2.nodeId]?.appliedEnvEpoch === 1 &&
      mCtrl.getStatus().peers[nWebGreen2.nodeId]?.pgRemoteNodeId === nDb.nodeId,
    5000,
    "Newly joined Green2 must auto-apply stagedEpoch=1 and boot straight onto dedicated DB node"
  );
  assert.equal(mGreen2.getStatus().localStale, false);
  assert.deepEqual(mGreen2.getStatus().appliedEnv, {
    APP_RELEASE: "green-v2",
    FEATURE_X: "A;PATH=1",
  });
  assert.equal(envEventsGreen2.at(-1)?.apply, true);
  assert.equal(pgEventsGreen2.at(-1)?.dbName, "staging_db");
  assert.equal(mCtrl.getStatus().peers[nWebGreen2.nodeId]?.stale, false);
  assert.equal(mCtrl.getStatus().peers[nWebGreen2.nodeId]?.pgRemote, true);
  assert.equal(mCtrl.getStatus().peers[nWebGreen2.nodeId]?.pgRemoteDbName, "staging_db");

  // Green1 must STILL be stale and uninterrupted on control PG
  assert.equal(mGreen1.getStatus().localStale, true);
  assert.equal(pgEventsGreen1.at(-1)?.providerNodeId, nCtrl.nodeId);

  // Control clicks Apply to Green -> stale Green1 immediately applies, switches to nDb, and flips stale:false!
  assert.equal(mCtrl.applySlotEnv("green"), true);
  assert.equal(mCtrl.getStatus().slotEnvConfig.slots.green.applyEpoch, 2);
  assert.equal(mCtrl.getStatus().slotEnvConfig.slots.green.stagedEpoch, 2);

  await waitUntil(
    () =>
      mGreen1.getStatus().localStale === false &&
      mGreen1.getStatus().appliedEnvEpoch === 2 &&
      pgEventsGreen1.at(-1)?.providerNodeId === nDb.nodeId &&
      mCtrl.getStatus().peers[nWebGreen1.nodeId]?.stale === false &&
      mCtrl.getStatus().peers[nWebGreen1.nodeId]?.appliedEnvEpoch === 2 &&
      mCtrl.getStatus().peers[nWebGreen1.nodeId]?.pgRemoteNodeId === nDb.nodeId &&
      mGreen2.getStatus().appliedEnvEpoch === 2,
    5000,
    "applySlotEnv('green') must update stale Green1 to apply:true, switch PG to nDb, and clear stale"
  );
  assert.equal(envEventsGreen1.at(-1)?.apply, true);
  assert.equal(envEventsGreen1.at(-1)?.stale, false);
  assert.equal(pgEventsGreen1.at(-1)?.dbName, "staging_db");
  assert.deepEqual(mGreen1.getStatus().appliedEnv, {
    APP_RELEASE: "green-v2",
    FEATURE_X: "A;PATH=1",
  });

  // Control staging & applying its own Blue slot flips localStale without immediate apply, then clears on apply
  assert.equal(mCtrl.stageSlotEnv("blue", { pgProviderNodeId: "", env: { CTRL_FLAG: "staged" } }), true);
  assert.equal(mCtrl.getStatus().localStale, true);
  assert.equal(mCtrl.getStatus().appliedEnv.CTRL_FLAG, undefined);
  assert.equal(mCtrl.applySlotEnv("blue"), true);
  assert.equal(mCtrl.getStatus().localStale, false);
  assert.equal(mCtrl.getStatus().appliedEnv.CTRL_FLAG, "staged");

  for (const m of meshes.values()) m.stop();

  // 4. cluster_manager stageSlotEnv / applySlotEnv delegation & non-controller guard
  const storeCtrl = createClusterStore({ memoryOnly: true });
  const mgrCtrl = createClusterManager({ store: storeCtrl });
  await mgrCtrl.init();
  await mgrCtrl.createCluster({ name: "Env Stage Test" });
  const stagedMgrCfg = mgrCtrl.stageSlotEnv("green", {
    pgProviderNodeId: nDb.nodeId,
    env: { APP_RELEASE: "v9" },
  });
  assert.equal(stagedMgrCfg.slots.green.stagedEpoch, 1);
  assert.equal(stagedMgrCfg.slots.green.applyEpoch, 0);
  const appliedMgrCfg = mgrCtrl.applySlotEnv("green");
  assert.equal(appliedMgrCfg.slots.green.applyEpoch, 2);
  assert.equal(appliedMgrCfg.slots.green.stagedEpoch, 2);
  mgrCtrl.destroy();

  // 5. env_panel.js DOM interaction: paste A=A;PATH=1 split on first '=', Save Staged, and Apply to Green (1 stale)
  function makeEnvMockDoc() {
    function makeEl(tag, ns = null) {
      const listeners = new Map();
      const attrs = new Map();
      const cls = new Set();
      let _text = "";
      return {
        tagName: String(tag).toUpperCase(),
        ns,
        children: [],
        parentNode: null,
        dataset: {},
        style: {},
        disabled: false,
        type: "",
        value: "",
        title: "",
        placeholder: "",
        maxLength: 0,
        classList: {
          add(...names) { for (const n of names) if (n) cls.add(n); },
          remove(...names) { for (const n of names) cls.delete(n); },
          contains(n) { return cls.has(n); },
          toggle(n, f) {
            if (f === undefined) {
              if (cls.has(n)) { cls.delete(n); return false; }
              cls.add(n); return true;
            }
            if (f) cls.add(n); else cls.delete(n);
            return Boolean(f);
          },
        },
        get className() { return Array.from(cls).join(" "); },
        set className(v) { cls.clear(); for (const p of String(v || "").split(/\s+/)) if (p) cls.add(p); },
        get textContent() { return _text; },
        set textContent(v) { _text = String(v ?? ""); },
        get firstChild() { return this.children[0] || null; },
        appendChild(ch) {
          if (ch.parentNode) ch.parentNode.removeChild(ch);
          ch.parentNode = this;
          this.children.push(ch);
          return ch;
        },
        removeChild(ch) {
          const i = this.children.indexOf(ch);
          if (i >= 0) { this.children.splice(i, 1); ch.parentNode = null; }
          return ch;
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        dispatch(type, ev = {}) {
          for (const fn of listeners.get(type) || []) fn({ target: this, preventDefault() {}, ...ev });
        },
        focus() {},
        click() { this.dispatch("click"); },
      };
    }
    return { createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }
  function walkFind(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) walkFind(ch, pred, out);
    return out;
  }

  const envDoc = makeEnvMockDoc();
  const envContainer = envDoc.createElement("div");
  const stagedCalls = [];
  const appliedCalls = [];
  let panelState = {
    dbInfo: {
      engine: "postgres",
      dbName: "demo_dev",
      postgresRunning: true,
      canUsePostgres: true,
      busy: false,
      remoteClusterPg: null,
    },
    effectiveEnv: {
      DATABASE_URL: "postgres://postgres:postgres@127.0.0.1:5432/demo_dev",
      PGHOST: "127.0.0.1",
      PGPORT: "5432",
      PGDATABASE: "demo_dev",
      CLUSTER_SLOT: "blue",
    },
    effectiveSlot: "blue",
    effectiveEnvEpoch: 0,
    cluster: {
      active: true,
      connected: true,
      isController: true,
      nodeId: nCtrl.nodeId,
      role: "control",
      nodes: [
        { nodeId: nCtrl.nodeId, label: "node-1", role: "control", effectiveSlot: "blue", appliedEnvEpoch: 0, stale: false },
        { nodeId: nWebGreen1.nodeId, label: "green-1", role: "web", effectiveSlot: "green", appliedEnvEpoch: 0, stale: true },
      ],
      pgProviders: [
        { nodeId: nCtrl.nodeId, label: "node-1", role: "control", dbName: "demo_dev", isSelf: true },
        { nodeId: nDb.nodeId, label: "db-1", role: "db", dbName: "staging_db", isSelf: false },
      ],
      slotEnvConfig: {
        epoch: 1,
        slots: {
          blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          green: { pgProviderNodeId: nDb.nodeId, env: { APP_RELEASE: "v1" }, stagedEpoch: 1, applyEpoch: 0 },
          canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
        },
      },
    },
  };

  const envPanel = createEnvPanel({
    containerEl: envContainer,
    getState: () => panelState,
    onStageSlotEnv: (slot, payload) => { stagedCalls.push({ slot, payload }); },
    onApplySlotEnv: (slot) => { appliedCalls.push(slot); },
    doc: envDoc,
  });

  // Switch to Green tab and verify Apply to Green (1 stale) button is visible & works
  const greenTab = walkFind(envContainer, (n) => n.tagName === "BUTTON" && n.dataset?.slot === "green")[0];
  assert.ok(greenTab, "Env panel must render Green slot tab");
  greenTab.click();
  assert.equal(envPanel.getSelectedSlot(), "green");

  const applyBtn = walkFind(envContainer, (n) => n.tagName === "BUTTON" && n.textContent.startsWith("Apply to Green"))[0];
  assert.ok(applyBtn && !applyBtn.classList.contains("hidden"), "Apply to Green (1 stale) button must be visible");
  assert.equal(applyBtn.textContent, "Apply to Green (1 stale)");
  applyBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(appliedCalls, ["green"]);

  // Paste A=A;PATH=1 into keyInput -> must split ONLY on first '=' into key='A', val='A;PATH=1'
  const keyInput = walkFind(envContainer, (n) => n.classList?.contains("env-key-input"))[0];
  const valInput = walkFind(envContainer, (n) => n.classList?.contains("env-val-input"))[0];
  const addBtn = walkFind(envContainer, (n) => n.tagName === "BUTTON" && n.textContent === "Add")[0];
  const saveBtn = walkFind(envContainer, (n) => n.tagName === "BUTTON" && n.textContent === "Save Staged")[0];
  assert.ok(keyInput && valInput && addBtn && saveBtn);

  keyInput.dispatch("paste", {
    clipboardData: { getData: () => "A=A;PATH=1" },
  });
  assert.equal(keyInput.value, "A");
  assert.equal(valInput.value, "A;PATH=1");
  addBtn.click();
  saveBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(stagedCalls.length, 1);
  assert.equal(stagedCalls[0].slot, "green");
  assert.equal(stagedCalls[0].payload.env.A, "A;PATH=1");
  assert.equal(stagedCalls[0].payload.env.PATH, undefined);
  envPanel.destroy();

  // 6. Verify dock registration and non-restart guard on stale-only slotEnv events
  const dockEnvSrc = [
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/ui/workstation_dock.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/ui/workstation_env_state.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/share/cluster_pg_env_sync.js"), "utf8"),
  ].join("\n");
  assert.ok(dockEnvSrc.includes('panelEnvEl = ctx.$("panel-env")') || dockEnvSrc.includes('panelEnvEl = $("panel-env")'));
  assert.ok(dockEnvSrc.includes('tabs: ["preview", "debugger", "database", "env", "logs"]'));
  assert.ok(dockEnvSrc.includes("if (!slotEnv || slotEnv.apply !== true) return;"));
  assert.ok(dockEnvSrc.includes("suite.manager.stageSlotEnv(slot, payload)"));
  assert.ok(dockEnvSrc.includes("suite.manager.applySlotEnv(slot)"));
});

test("19.7 Phase 3 Cold Red Team Remediation (HIGH-1..4 & MEDIUM-1..7)", async () => {
  // ---- HIGH-1: Cross-cluster secret & slot config isolation in cluster_manager & env_panel ----
  {
    const store = createClusterStore({ memoryOnly: true });
    const mgr = createClusterManager({ store });
    await mgr.init();
    const clA = await mgr.createCluster({ name: "Cluster A" });
    mgr.stageSlotEnv("green", { env: { SECRET_A: "top-secret-A" } });
    assert.equal(mgr.getState().slotEnvConfig?.slots?.green?.env?.SECRET_A, "top-secret-A");

    const clB = await mgr.createCluster({ name: "Cluster B" });
    assert.equal(mgr.getState().activeClusterId, clB.clusterId);
    assert.equal(mgr.getState().slotEnvConfig, null, "Switching to Cluster B MUST NOT leak Cluster A slot env");

    mgr.stageSlotEnv("green", { env: { SECRET_B: "top-secret-B" } });
    assert.equal(mgr.getState().slotEnvConfig?.slots?.green?.env?.SECRET_B, "top-secret-B");

    await mgr.deleteCluster(clB.clusterId);
    await mgr.selectCluster(clA.clusterId);
    assert.equal(mgr.getState().slotEnvConfig?.slots?.green?.env?.SECRET_A, "top-secret-A");
    assert.equal(mgr.getState().slotEnvConfig?.slots?.green?.env?.SECRET_B, undefined);

    await mgr.lockEncryptedVault();
    await mgr.selectCluster(clA.clusterId).catch(() => {});
    assert.equal(mgr.getState().slotEnvConfig, null, "lockEncryptedVault MUST clear all cached slot env configs");
    mgr.destroy();
  }

  // Env panel scope change clears drafts, reveal sets, and preview URL reveal
  function makeMockDoc() {
    function makeEl(tag, ns = null) {
      const listeners = new Map();
      const attrs = new Map();
      const cls = new Set();
      let _text = "";
      return {
        tagName: String(tag).toUpperCase(),
        ns,
        children: [],
        parentNode: null,
        dataset: {},
        style: {},
        disabled: false,
        type: "",
        value: "",
        title: "",
        placeholder: "",
        maxLength: 0,
        classList: {
          add(...names) { for (const n of names) if (n) cls.add(n); },
          remove(...names) { for (const n of names) cls.delete(n); },
          contains(n) { return cls.has(n); },
          toggle(n, f) {
            if (f === undefined) {
              if (cls.has(n)) { cls.delete(n); return false; }
              cls.add(n); return true;
            }
            if (f) cls.add(n); else cls.delete(n);
            return Boolean(f);
          },
        },
        get className() { return Array.from(cls).join(" "); },
        set className(v) { cls.clear(); for (const p of String(v || "").split(/\s+/)) if (p) cls.add(p); },
        get textContent() { return _text; },
        set textContent(v) { _text = String(v ?? ""); },
        get firstChild() { return this.children[0] || null; },
        appendChild(ch) {
          if (ch.parentNode) ch.parentNode.removeChild(ch);
          ch.parentNode = this;
          this.children.push(ch);
          return ch;
        },
        removeChild(ch) {
          const i = this.children.indexOf(ch);
          if (i >= 0) { this.children.splice(i, 1); ch.parentNode = null; }
          return ch;
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        dispatch(type, ev = {}) {
          for (const fn of listeners.get(type) || []) fn({ target: this, preventDefault() {}, ...ev });
        },
        focus() {},
        click() { this.dispatch("click"); },
      };
    }
    return { createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }
  function walkFind(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) walkFind(ch, pred, out);
    return out;
  }

  {
    const doc = makeMockDoc();
    const container = doc.createElement("div");
    let st = {
      dbInfo: { engine: "postgres", dbName: "demo_dev", postgresRunning: true, canUsePostgres: true, busy: false, remoteClusterPg: null },
      effectiveEnv: {
        DATABASE_URL: "postgres://postgres:secretA@127.0.0.1:5432/demo_dev",
        API_TOKEN: "tok_A_12345",
        CLUSTER_SLOT: "blue",
      },
      effectiveSlot: "blue",
      effectiveEnvEpoch: 1,
      cluster: {
        active: true,
        connected: true,
        isController: true,
        clusterId: "cluster_a_111111",
        nodeId: "aaaaaaaaaaaaaaaa",
        role: "control",
        nodes: [{ nodeId: "aaaaaaaaaaaaaaaa", label: "n1", role: "control", effectiveSlot: "blue", appliedEnvEpoch: 1, stale: false }],
        pgProviders: [{ nodeId: "aaaaaaaaaaaaaaaa", label: "n1", role: "control", dbName: "demo_dev", isSelf: true }],
        slotEnvConfig: {
          epoch: 1,
          slots: {
            blue: { pgProviderNodeId: "", env: { API_TOKEN: "tok_A_12345" }, stagedEpoch: 1, applyEpoch: 1 },
            green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
            canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          },
        },
      },
    };
    const panel = createEnvPanel({ containerEl: container, getState: () => st, doc });
    // Reveal effective API_TOKEN, staged API_TOKEN, and DB preview URL + add unsaved draft
    const showEffBtn = walkFind(container, (n) => n.tagName === "BUTTON" && n.getAttribute("aria-label") === "Show API_TOKEN")[0];
    const showStagedBtn = walkFind(container, (n) => n.tagName === "BUTTON" && n.getAttribute("aria-label") === "Show staged API_TOKEN")[0];
    const previewRevealBtn = walkFind(container, (n) => n.classList?.contains("env-db-preview"))[0];
    const btnPrevShow = walkFind(previewRevealBtn, (n) => n.tagName === "BUTTON" && n.textContent === "Show")[0];
    assert.ok(showEffBtn && showStagedBtn && btnPrevShow);
    showEffBtn.click();
    showStagedBtn.click();
    btnPrevShow.click();
    assert.equal(btnPrevShow.textContent, "Hide");

    const keyInput = walkFind(container, (n) => n.classList?.contains("env-key-input"))[0];
    const valInput = walkFind(container, (n) => n.classList?.contains("env-val-input"))[0];
    const addBtn = walkFind(container, (n) => n.tagName === "BUTTON" && n.textContent === "Add")[0];
    keyInput.value = "DRAFT_SECRET";
    valInput.value = "leaked_draft";
    addBtn.click();
    assert.ok(walkFind(container, (n) => n.textContent === "DRAFT_SECRET").length > 0);

    // Switch to Cluster B -> drafts and reveal state MUST reset!
    st = {
      ...st,
      effectiveEnv: {
        DATABASE_URL: "postgres://postgres:secretB@127.0.0.1:5432/demo_dev",
        API_TOKEN: "tok_B_99999",
        CLUSTER_SLOT: "blue",
      },
      cluster: {
        ...st.cluster,
        clusterId: "cluster_b_222222",
        nodeId: "bbbbbbbbbbbbbbbb",
        nodes: [{ nodeId: "bbbbbbbbbbbbbbbb", label: "n2", role: "control", effectiveSlot: "blue", appliedEnvEpoch: 1, stale: false }],
        pgProviders: [{ nodeId: "bbbbbbbbbbbbbbbb", label: "n2", role: "control", dbName: "demo_dev", isSelf: true }],
        slotEnvConfig: {
          epoch: 1,
          slots: {
            blue: { pgProviderNodeId: "", env: { API_TOKEN: "tok_B_99999" }, stagedEpoch: 1, applyEpoch: 1 },
            green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
            canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          },
        },
      },
    };
    panel.updateState(st);
    assert.equal(walkFind(container, (n) => n.textContent === "DRAFT_SECRET").length, 0, "Switching clusters must clear unsaved drafts");
    assert.equal(walkFind(container, (n) => n.textContent === "tok_B_99999").length, 0, "Switching clusters must reset revealed secrets");
    assert.equal(btnPrevShow.textContent, "Show", "Switching clusters must reset preview URL reveal");
    panel.destroy();
  }

  // ---- HIGH-2: Unverified msg.routingPolicy NOT applied before ML-DSA-87 verification + immediate sync on publishRoutingPolicy ----
  {
    const store = createClusterStore({ memoryOnly: true });
    const observedSlots = [];
    const sentWsMsgs = [];
    let activeWs = null;
    class FakeClusterWs {
      constructor() {
        this.readyState = 1;
        activeWs = this;
        setImmediate(() => this.onopen?.());
      }
      send(raw) {
        const msg = JSON.parse(raw);
        sentWsMsgs.push(msg);
        if (msg.type === "cluster-node-auth") {
          const nid = msg.cert.payload.nodeId;
          const cid = msg.cert.payload.clusterId;
          // Send cluster-node-ready with a FORGED routingPolicy (bad signature!) attempting to move node to "green"
          const forgedPolicy = {
            payload: {
              clusterId: cid,
              policyEpoch: 99,
              mode: "blue-green",
              activeVariant: "green",
              weights: { blue: 0, green: 100 },
              sticky: true,
              pinnedNodeId: null,
              nodeSlots: { [nid]: "green" },
              updatedAt: Date.now(),
            },
            signatureB64: "AAAA_FORGED_SIG",
          };
          setImmediate(() => {
            this.onmessage?.({
              data: JSON.stringify({
                type: "cluster-node-ready",
                nodes: [{ nodeId: nid, role: "control", variant: "blue" }],
                routingPolicy: forgedPolicy,
              }),
            });
          });
        }
      }
      close() {
        this.readyState = 3;
      }
    }
    const stubMesh = {
      _active: false,
      _cid: null,
      _nid: null,
      start({ clusterId, nodeId }) { this._active = true; this._cid = clusterId; this._nid = nodeId; },
      stop() { this._active = false; },
      isActiveFor(cid, nid) { return this._active && this._cid === cid && this._nid === nid; },
      syncTopology() {},
      updateRevocations() {},
      setLocalEffectiveSlot(slot) { observedSlots.push(slot); },
      restoreSlotEnvConfig() {},
      getStatus() { return { active: this._active, clusterId: this._cid, peers: {}, pg: { providing: false, remote: null, providers: [] }, slotEnvConfig: { epoch: 0, slots: { blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 }, green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 }, canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 } } } }; },
    };
    const mgr = createClusterManager({
      store,
      signalUrl: "wss://signal.example/__signal",
      WebSocketImpl: FakeClusterWs,
      createClusterMesh: () => stubMesh,
    });
    await mgr.init();
    const cl = await mgr.createCluster({ name: "Verify Policy Test", variant: "blue" });
    const connectP = mgr.connectCluster(cl.clusterId);
    // Drive challenge -> auth
    await new Promise((r) => setTimeout(r, 15));
    activeWs.onmessage({ data: JSON.stringify({ type: "cluster-challenge", clusterId: cl.clusterId, nonce: "nonce_high2_test_1234567890" }) });
    await connectP;
    assert.equal(observedSlots.includes("green"), false, "Forged unverified msg.routingPolicy MUST NEVER set local slot to green");
    assert.equal(observedSlots.at(-1), "blue", "Local slot must stay on verified cached blue policy");

    // publishRoutingPolicy via assignNodeSlot must sync local slot IMMEDIATELY without waiting for signaling echo
    await mgr.assignNodeSlot(cl.nodeIdentity.nodeId, "canary");
    assert.equal(observedSlots.at(-1), "canary", "publishRoutingPolicy must immediately sync local slot to mesh");
    mgr.destroy();
  }

  // ---- HIGH-3: Comprehensive runtime env var denylist parity (cluster_mesh.js & env_panel.js) ----
  {
    const blockedSamples = [
      "LD_PRELOAD", "LD_AUDIT", "LD_ANYTHING",
      "ERL_FLAGS", "ERL_CRASH_DUMP",
      "ELIXIR_ERL_OPTIONS", "ELIXIR_CUSTOM",
      "MIX_ENV", "MIX_BUILD_PATH",
      "HEX_HOME", "HEX_API_KEY",
      "POSTGRES_HOST", "POSTGRES_INITDB_ARGS",
      "OPENSSL_CONF", "OPENSSL_ENGINES",
      "BASH_ENV", "BASH_FUNC_FOO",
      "SSL_CERT_FILE", "SSL_CERT_DIR",
      "PHX_HOST", "PHX_SECRET_KEY_BASE",
      "RELEASE_NODE", "RELEASE_COOKIE",
      "PGHOST", "PGHOSTADDR", "PGOPTIONS", "PGSERVICE", "PGSERVICEFILE", "PGPASSFILE", "PGDATA", "PGSSLMODE",
      "PATH", "HOME", "SHELL", "USER", "IFS", "ENV", "PROMPT_COMMAND",
      "DATABASE_URL", "CLUSTER_SLOT", "NODE_OPTIONS",
      "BINDIR", "ROOTDIR", "EMU", "PROGNAME", "GCONV_PATH", "HOSTALIASES",
      "TMPDIR", "CDPATH", "SHELLOPTS", "PS4", "ZDOTDIR", "FPATH", "MAIL", "MAILPATH", "TERM",
    ];
    for (const k of blockedSamples) {
      assert.equal(isReservedMeshEnvKey(k), true, `cluster_mesh must block ${k}`);
      assert.equal(isReservedPanelEnvKey(k), true, `env_panel must block ${k}`);
    }
    const allowedSamples = [
      "APP_RELEASE", "FEATURE_FLAG", "STRIPE_SECRET_KEY", "WEBHOOK_SECRET",
      "AUTH_TOKEN", "API_TOKEN", "MY_FLAG", "VER", "A", "B", "C", "D",
    ];
    for (const k of allowedSamples) {
      assert.equal(isReservedMeshEnvKey(k), false, `cluster_mesh must allow ${k}`);
      assert.equal(isReservedPanelEnvKey(k), false, `env_panel must allow ${k}`);
    }
    const rawMap = { APP_RELEASE: "v1" };
    for (const k of blockedSamples) rawMap[k] = "evil";
    assert.deepEqual(sanitizeClusterSlotEnv(rawMap), { APP_RELEASE: "v1" });
  }

  // ---- MEDIUM-6: Secret masking gaps in env_panel.js ----
  {
    assert.equal(
      maskDatabaseUrl("postgres://postgres:p/a?b#c@127.0.0.1:5432/demo_dev?password=p1&token=t1&sslmode=require"),
      "postgres://postgres:••••@127.0.0.1:5432/demo_dev?password=••••&token=••••&sslmode=require"
    );
    assert.equal(
      maskDatabaseUrl("https://api.example.com/hook?api_key=k1&access_token=a1&pwd=p1&secret=s1&auth=au&key=ky&pass=pa&apikey=ak&ok=1"),
      "https://api.example.com/hook?api_key=••••&access_token=••••&pwd=••••&secret=••••&auth=••••&key=••••&pass=••••&apikey=••••&ok=1"
    );
    assert.equal(
      maskEnvValue("WEBHOOK_SECRET", "https://u:p@host/hook?token=leaked"),
      "••••••••",
      "Sensitive key holding URL must be completely masked"
    );
    assert.equal(
      maskEnvValue("CALLBACK_URL", "https://u:p@host/hook?token=leaked&mode=live"),
      "https://u:••••@host/hook?token=••••&mode=live",
      "Non-sensitive key holding URL must mask userinfo AND sensitive query params"
    );
  }

  // ---- MEDIUM-7: dbPreviewBadge checks !isSelfStale AND providerNodeId match ----
  {
    const doc = makeMockDoc();
    const container = doc.createElement("div");
    let st = {
      dbInfo: {
        engine: "postgres",
        dbName: "demo_dev",
        postgresRunning: false,
        canUsePostgres: true,
        busy: false,
        remoteClusterPg: { active: true, host: "127.0.0.1", port: 15432, dbName: "demo_dev", providerNodeId: "aaaaaaaaaaaaaaaa", providerRole: "control" },
      },
      effectiveEnv: {
        DATABASE_URL: "postgres://postgres:postgres@127.0.0.1:15432/demo_dev",
        PGHOST: "127.0.0.1",
        PGPORT: "15432",
        PGDATABASE: "demo_dev",
        CLUSTER_SLOT: "green",
      },
      effectiveSlot: "green",
      effectiveEnvEpoch: 0,
      cluster: {
        active: true,
        connected: true,
        isController: false,
        clusterId: "cluster_m7_111111",
        nodeId: "cccccccccccccccc",
        role: "web",
        nodes: [
          { nodeId: "cccccccccccccccc", label: "green-1", role: "web", effectiveSlot: "green", appliedEnvEpoch: 0, stale: true },
        ],
        pgProviders: [
          { nodeId: "aaaaaaaaaaaaaaaa", label: "ctrl", role: "control", dbName: "demo_dev", isSelf: false },
          { nodeId: "bbbbbbbbbbbbbbbb", label: "db-1", role: "db", dbName: "demo_dev", isSelf: false },
        ],
        slotEnvConfig: {
          epoch: 1,
          slots: {
            blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
            green: { pgProviderNodeId: "bbbbbbbbbbbbbbbb", env: {}, stagedEpoch: 1, applyEpoch: 0 },
            canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          },
        },
      },
    };
    const panel = createEnvPanel({ containerEl: container, getState: () => st, doc });
    const previewRow = walkFind(container, (n) => n.classList?.contains("env-db-preview"))[0];
    const badge = walkFind(previewRow, (n) => n.classList?.contains("env-badge"))[0];
    assert.equal(badge.textContent, "Staged", "Same dbName/port on DIFFERENT providerNodeId MUST show Staged, not Effective");

    // Once applied and connected to bbbbbbbbbbbbbbbb, flips to Effective
    st = {
      ...st,
      effectiveEnvEpoch: 1,
      dbInfo: {
        ...st.dbInfo,
        remoteClusterPg: { ...st.dbInfo.remoteClusterPg, providerNodeId: "bbbbbbbbbbbbbbbb", providerRole: "db" },
      },
      cluster: {
        ...st.cluster,
        nodes: [{ nodeId: "cccccccccccccccc", label: "green-1", role: "web", effectiveSlot: "green", appliedEnvEpoch: 1, stale: false }],
        slotEnvConfig: {
          epoch: 1,
          slots: {
            ...st.cluster.slotEnvConfig.slots,
            green: { pgProviderNodeId: "bbbbbbbbbbbbbbbb", env: {}, stagedEpoch: 1, applyEpoch: 1 },
          },
        },
      },
    };
    panel.updateState(st);
    assert.equal(badge.textContent, "Effective", "Once applied on matching providerNodeId, badge flips to Effective");
    panel.destroy();
  }

  // ---- HIGH-4 (mesh no-bounce) + MEDIUM-1 + MEDIUM-2 + MEDIUM-3 + MEDIUM-4 + MEDIUM-5 ----
  {
    assert.equal(isValidClusterPgDbName("demo_dev"), true);
    assert.equal(isValidClusterPgDbName("postgres"), false);
    assert.equal(isValidClusterPgDbName("template0"), false);
    assert.equal(isValidClusterPgDbName("template1"), false);

    const root = cryptoCore.generateClusterRoot();
    const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
    const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
    const ids = [
      cryptoCore.generateNodeIdentity(),
      cryptoCore.generateNodeIdentity(),
      cryptoCore.generateNodeIdentity(),
      cryptoCore.generateNodeIdentity(),
    ].sort((a, b) => (a.nodeId < b.nodeId ? -1 : 1));
    const [nCtrl, nWeb, nDb, nWeb2] = ids;

    const mkCert = (id, role, variant, allowedPorts) =>
      cryptoCore.signNodeCertificate(rootSec, rootPub, {
        clusterId: root.clusterId,
        nodeId: id.nodeId,
        nodePubKeyB64: id.nodePubKeyB64,
        role,
        variant,
        label: `${role}-${variant}`,
        meshIp: "10.42.0.20",
        allowedPorts,
      });

    const certCtrl = mkCert(nCtrl, "control", "blue", [4000, 5432]);
    const certWeb = mkCert(nWeb, "web", "green", [4000, 5432]);
    const certDb = mkCert(nDb, "db", "blue", []);
    const certWeb2 = mkCert(nWeb2, "web", "blue", [4000, 5432]);

    const pcReg = new Map();
    let seq = 1;
    class Dc {
      constructor(label) {
        this.label = label;
        this.readyState = "connecting";
        this.bufferedAmount = 0;
        this.binaryType = "arraybuffer";
        this.peer = null;
        this.onopen = null;
        this.onmessage = null;
        this.onclose = null;
        this.onerror = null;
      }
      send(d) {
        if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
        const copy = d instanceof Uint8Array ? d.slice() : new Uint8Array(d).slice();
        setImmediate(() => this.peer?.onmessage?.({ data: copy.buffer }));
      }
      close() {
        if (this.readyState === "closed") return;
        this.readyState = "closed";
        const p = this.peer;
        this.peer = null;
        this.onclose?.();
        if (p && p.readyState !== "closed") {
          p.readyState = "closed";
          p.peer = null;
          p.onclose?.();
        }
      }
    }
    class Pc {
      constructor() {
        this._id = `r_pc_${seq++}`;
        this.connectionState = "new";
        pcReg.set(this._id, this);
      }
      createDataChannel(label) { this._dc = new Dc(label); return this._dc; }
      async createOffer() { return { type: "offer", sdp: `o:${this._id}` }; }
      async createAnswer() { return { type: "answer", sdp: `a:${this._id}` }; }
      async setLocalDescription() {}
      async setRemoteDescription(desc) {
        if (desc.type === "offer") {
          const init = pcReg.get(desc.sdp.slice(2));
          const rdc = new Dc(init._dc.label);
          init._dc.peer = rdc;
          rdc.peer = init._dc;
          this._dc = rdc;
          setImmediate(() => {
            this.ondatachannel?.({ channel: rdc });
            init._dc.readyState = "open";
            rdc.readyState = "open";
            init._dc.onopen?.();
            rdc.onopen?.();
          });
        }
      }
      async addIceCandidate() {}
      close() { this.connectionState = "closed"; this._dc?.close(); }
    }

    function makePipePair() {
      let cA, cB;
      const rA = new ReadableStream({ start(c) { cA = c; } });
      const rB = new ReadableStream({ start(c) { cB = c; } });
      const wA = new WritableStream({
        write(chunk) { try { cB.enqueue(chunk); } catch {} },
        close() { try { cB.close(); } catch {} },
      });
      const wB = new WritableStream({
        write(chunk) { try { cA.enqueue(chunk); } catch {} },
        close() { try { cA.close(); } catch {} },
      });
      return [
        { readable: rA, writable: wA, close() { try { cA.close(); } catch {} try { cB.close(); } catch {} } },
        { readable: rB, writable: wB, close() { try { cB.close(); } catch {} try { cA.close(); } catch {} } },
      ];
    }

    function makeTrackingVm(tag) {
      const listeners = new Map();
      let pgListenCount = 0;
      let pgCloseCount = 0;
      return {
        listeners,
        getPgListenCount: () => pgListenCount,
        getPgCloseCount: () => pgCloseCount,
        vsock: {
          listen(port, cb) {
            if (port === PG_TUNNEL_LOCAL_PORT) pgListenCount++;
            listeners.set(port, cb);
            return {
              close() {
                if (port === PG_TUNNEL_LOCAL_PORT) pgCloseCount++;
                if (listeners.get(port) === cb) listeners.delete(port);
              },
            };
          },
        },
        async exec() { return { exitCode: 0, stdout: "", stderr: "" }; },
        async connect(port) {
          const [hostSide, svcSide] = makePipePair();
          const r = svcSide.readable.getReader();
          const w = svcSide.writable.getWriter();
          (async () => {
            while (true) {
              const { value, done } = await r.read();
              if (done) break;
              await w.write(new TextEncoder().encode(`${tag}:${port}:${new TextDecoder().decode(value)}`));
            }
          })().catch(() => {});
          return hostSide;
        },
      };
    }

    const waitUntil = async (pred, timeoutMs = 4000, msg = "timeout") => {
      const t0 = Date.now();
      while (Date.now() - t0 < timeoutMs) {
        if (pred()) return;
        await new Promise((r) => setTimeout(r, 20));
      }
      throw new Error(msg);
    };

    const meshes = new Map();
    const epochAuth = cryptoCore.createSlotEnvEpochAuth({
      clusterId: root.clusterId,
      rootSecretKeyB64: root.rootSecretKeyB64,
    });
    const mkMesh = (id, role, cert, vmObj, opts = {}) => {
      const m = createClusterMesh({
        getVm: () => vmObj,
        RTCPeerConnectionImpl: Pc,
        evalElixir: async (code) => {
          if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(id.nodeId)}`;
          if (code.includes("prepare_peer")) return "MESH_PREPARED:peer";
          if (code.includes("connect_peer")) return "MESH_LINKED:peer";
          return "OK";
        },
        sendNodeSignal: (target, payload) => {
          const dst = meshes.get(target);
          if (dst) void dst.handleNodeSignal(id.nodeId, payload);
        },
        ...(role === "control"
          ? {
              signSlotEnvEpoch: epochAuth.signSlotEnvEpoch,
              verifySlotEnvEpoch: epochAuth.verifySlotEnvEpoch,
            }
          : {}),
        ...opts,
      });
      meshes.set(id.nodeId, m);
      m.start({
        clusterId: root.clusterId,
        nodeId: id.nodeId,
        role,
        nodeCert: cert,
        nodeSecretKeyB64: id.nodeSecretKeyB64,
        rootPubHash: root.rootPubHash,
      });
      return m;
    };

    const vmCtrl = makeTrackingVm("CTRL");
    const vmWeb = makeTrackingVm("WEB");
    const vmDb = makeTrackingVm("DB");
    const pgEventsWeb = [];
    const envEventsWeb = [];

    const mCtrl = mkMesh(nCtrl, "control", certCtrl, vmCtrl);
    const mWeb = mkMesh(nWeb, "web", certWeb, vmWeb, {
      onClusterPgChange: (info) => pgEventsWeb.push(info),
      onSlotEnvChange: (ev) => envEventsWeb.push(ev),
    });
    const mDb = mkMesh(nDb, "db", certDb, vmDb);
    mWeb.setLocalEffectiveSlot("green");

    // MEDIUM-1: Reserved PG DB names MUST throw on setLocalPgProvider
    for (const badDb of ["postgres", "template0", "template1"]) {
      assert.throws(() => mCtrl.setLocalPgProvider({ active: true, dbName: badDb }), /reserved/i);
      assert.throws(() => mDb.setLocalPgProvider({ active: true, dbName: badDb }), /reserved/i);
    }

    const topo3 = [
      { nodeId: nCtrl.nodeId, role: "control" },
      { nodeId: nWeb.nodeId, role: "web" },
      { nodeId: nDb.nodeId, role: "db" },
    ];
    for (const m of meshes.values()) m.syncTopology(topo3);
    await waitUntil(
      () => mCtrl.getStatus().pqcConnectedCount === 2 && mWeb.getStatus().pqcConnectedCount === 2,
      4000,
      "3-node mesh PQC ready"
    );

    assert.equal(mCtrl.setLocalPgProvider({ active: true, dbName: "demo_dev" }), true);
    assert.equal(mDb.setLocalPgProvider({ active: true, dbName: "staging_db" }), true);
    await waitUntil(() => pgEventsWeb.at(-1)?.providerNodeId === nCtrl.nodeId, 3000, "Web attaches to ctrl PG");

    // HIGH-4: Env-only update on same PG provider MUST NOT bounce 15432 vsock listener!
    assert.equal(vmWeb.getPgListenCount(), 1);
    assert.equal(vmWeb.getPgCloseCount(), 0);
    mCtrl.stageSlotEnv("green", { pgProviderNodeId: nCtrl.nodeId, env: { APP_RELEASE: "v2" } });
    mCtrl.applySlotEnv("green");
    await waitUntil(() => envEventsWeb.at(-1)?.env?.APP_RELEASE === "v2", 3000, "Web receives APP_RELEASE=v2");
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(vmWeb.getPgListenCount(), 1, "Env-only update MUST NOT re-listen on 15432");
    assert.equal(vmWeb.getPgCloseCount(), 0, "Env-only update MUST NOT close live 15432 listener");

    // MEDIUM-5: Open live outbound 5432 stream to ctrl, then switch web to nDb while ctrl is STILL providing PG -> old stream MUST close immediately!
    const [guestClient, hostSide] = makePipePair();
    vmWeb.listeners.get(PG_TUNNEL_LOCAL_PORT)(hostSide);
    const reader = guestClient.readable.getReader();
    const writer = guestClient.writable.getWriter();
    await writer.write(new TextEncoder().encode("PING"));
    const reply = await reader.read();
    assert.equal(new TextDecoder().decode(reply.value), "CTRL:5432:PING");

    mCtrl.stageSlotEnv("green", { pgProviderNodeId: nDb.nodeId, env: { APP_RELEASE: "v3" } });
    mCtrl.applySlotEnv("green");
    const closedOnSwitch = await Promise.race([
      reader.read(),
      new Promise((_, rej) => setTimeout(() => rej(new Error("Old outbound 5432 stream stayed open after PG switch")), 2500)),
    ]);
    assert.equal(closedOnSwitch.done, true, "Switching PG provider MUST immediately close outbound 5432 streams on old provider");
    await waitUntil(() => pgEventsWeb.at(-1)?.providerNodeId === nDb.nodeId, 3000, "Web switches to nDb");

    // MEDIUM-1: Stopping PG provider on dedicated db node MUST block new inbound 5432 stream opens!
    mDb.setLocalPgProvider({ active: false });
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(mDb.getStatus().pg.providing, false);

    // MEDIUM-2: Reloaded control plane starts at epoch=0, learns appliedEnvEpoch=4 from mWeb, then pushes epoch=5/6!
    assert.equal(mWeb.getStatus().appliedEnvEpoch, 4);
    mCtrl.stop();
    const mCtrlReloaded = mkMesh(nCtrl, "control", certCtrl, vmCtrl);
    mCtrlReloaded.syncTopology(topo3);
    await waitUntil(
      () => mCtrlReloaded.getStatus().slotEnvConfig.epoch >= 4,
      4000,
      "Reloaded control must advance slotEnvConfig.epoch from member MESH_MSG_NODE_ENV_STATE"
    );
    mCtrlReloaded.stageSlotEnv("green", { pgProviderNodeId: "", env: { AFTER_RELOAD: "ok" } });
    mCtrlReloaded.applySlotEnv("green");
    await waitUntil(
      () => mWeb.getStatus().appliedEnv.AFTER_RELOAD === "ok",
      4000,
      "Member must accept slot env pushed by reloaded control after epoch recovery"
    );

    // MEDIUM-3 (Part B): Controller restoreSlotEnvConfig preserves staged vs applied without auto-applying staged-only changes!
    mCtrlReloaded.stageSlotEnv("blue", { pgProviderNodeId: "", env: { STAGED_ONLY: "yes" } });
    const savedBeforeRestart = mCtrlReloaded.getStatus().slotEnvConfig;
    const savedAppliedBeforeRestart = {
      slot: mCtrlReloaded.getStatus().localSlot,
      epoch: mCtrlReloaded.getStatus().appliedEnvEpoch,
      pgProviderNodeId: mCtrlReloaded.getStatus().appliedPgProviderNodeId,
      env: mCtrlReloaded.getStatus().appliedEnv,
    };
    mCtrlReloaded.stop();
    mCtrlReloaded.start({
      clusterId: root.clusterId,
      nodeId: nCtrl.nodeId,
      role: "control",
      nodeCert: certCtrl,
      nodeSecretKeyB64: nCtrl.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    mCtrlReloaded.restoreSlotEnvConfig(savedBeforeRestart, savedAppliedBeforeRestart);
    assert.equal(mCtrlReloaded.getStatus().localStale, true, "Restored controller with staged-only blue config must stay stale");
    assert.equal(mCtrlReloaded.getStatus().appliedEnv.STAGED_ONLY, undefined, "restoreSlotEnvConfig MUST NOT auto-apply staged-only env");

    // MEDIUM-4: rebootstrapGuestBeam re-emits applied custom env, and stop() clears custom env on SQLite disconnect
    const envCountBeforeReboot = envEventsWeb.length;
    await mWeb.rebootstrapGuestBeam();
    assert.ok(envEventsWeb.length > envCountBeforeReboot, "rebootstrapGuestBeam must re-emit applied slot env");
    assert.equal(envEventsWeb.at(-1).apply, true);
    assert.equal(envEventsWeb.at(-1).env.AFTER_RELOAD, "ok");

    mWeb.stop();
    assert.equal(envEventsWeb.at(-1).apply, true, "stop() must emit apply:true clearing custom env");
    assert.deepEqual(envEventsWeb.at(-1).env, {}, "stop() must clear custom env to {}");
    assert.equal(envEventsWeb.at(-1).slot, "", "stop() must clear slot to ''");

    // MEDIUM-3 (Part A): Member handshaking with dedicated db before control waits up to slotEnvWaitMs before falling back to db
    mCtrlReloaded.stop();
    mDb.setLocalPgProvider({ active: true, dbName: "staging_db" });
    const pgEventsWeb2 = [];
    const vmWeb2 = makeTrackingVm("WEB2");
    const mWeb2 = mkMesh(nWeb2, "web", certWeb2, vmWeb2, {
      slotEnvWaitMs: 200,
      onClusterPgChange: (info) => pgEventsWeb2.push(info),
    });
    mWeb2.setLocalEffectiveSlot("blue");
    // Topology includes offline control + live db -> mWeb2 connects to db first, must wait ~200ms before falling back
    mWeb2.syncTopology([
      { nodeId: nCtrl.nodeId, role: "control" },
      { nodeId: nDb.nodeId, role: "db" },
      { nodeId: nWeb2.nodeId, role: "web" },
    ]);
    mDb.syncTopology([
      { nodeId: nCtrl.nodeId, role: "control" },
      { nodeId: nDb.nodeId, role: "db" },
      { nodeId: nWeb2.nodeId, role: "web" },
    ]);
    await waitUntil(() => mWeb2.getStatus().pqcConnectedCount === 1, 3000, "Web2 connects to DB");
    await new Promise((r) => setTimeout(r, 70));
    assert.equal(pgEventsWeb2.length, 0, "Web2 must wait for control MESH_MSG_SLOT_ENV before auto-attaching to dedicated db");
    await waitUntil(() => pgEventsWeb2.at(-1)?.providerNodeId === nDb.nodeId, 2000, "Web2 falls back to db after slotEnvWaitMs when control is offline");

    mWeb2.stop();
    mDb.stop();
  }

  // ---- Verify queue serialization (HIGH-4), local DB guards (HIGH-6), & teardownActiveVm PG reset (MEDIUM-4) ----
  const syncAndTeardownSrc = [
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/share/cluster_pg_env_sync.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/vm/vm_teardown.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/ui/db_controls.js"), "utf8"),
    fs.readFileSync(path.join(ROOT, "public/__phx/ide/ui/workstation_env_state.js"), "utf8"),
  ].join("\n");
  assert.ok(syncAndTeardownSrc.includes("clusterSlotEnvPending = true;\n    if (clusterPgSyncInFlight || clusterPgSyncPending) return;"));
  assert.ok(
    /else if\s*\(\s*!clusterPgSyncPending &&\s*clusterSlotEnvPending &&\s*ctx\.state\.vm &&\s*ctx\.state\.bootGen > 0/.test(syncAndTeardownSrc)
  );
  assert.ok(syncAndTeardownSrc.includes("clusterManagerInstance?.setLocalPgProvider?.({ active: false });"));
  assert.ok(syncAndTeardownSrc.includes("Connected to cluster PostgreSQL 17 (managed by control node)"));
  assert.ok(syncAndTeardownSrc.includes('clusterId: activeCluster?.clusterId || ""'));
});

test("19.8 Delta Security & Correctness Regressions (NEW-H1, NEW-M1..M5, NEW-L1..L3)", async () => {
  function makeMockDoc() {
    function makeEl(tag, ns = null) {
      const listeners = new Map();
      const attrs = new Map();
      const cls = new Set();
      let _text = "";
      return {
        tagName: String(tag).toUpperCase(),
        ns,
        children: [],
        parentNode: null,
        dataset: {},
        style: {},
        disabled: false,
        type: "",
        value: "",
        title: "",
        placeholder: "",
        maxLength: 0,
        classList: {
          add(...names) { for (const n of names) if (n) cls.add(n); },
          remove(...names) { for (const n of names) if (n) cls.delete(n); },
          contains(n) { return cls.has(n); },
          toggle(n, f) {
            if (f === undefined) {
              if (cls.has(n)) { cls.delete(n); return false; }
              cls.add(n); return true;
            }
            if (f) cls.add(n); else cls.delete(n);
            return Boolean(f);
          },
        },
        get className() { return Array.from(cls).join(" "); },
        set className(v) { cls.clear(); for (const p of String(v || "").split(/\s+/)) if (p) cls.add(p); },
        get textContent() { return _text; },
        set textContent(v) { _text = String(v ?? ""); },
        get firstChild() { return this.children[0] || null; },
        appendChild(ch) {
          if (ch.parentNode) ch.parentNode.removeChild(ch);
          ch.parentNode = this;
          this.children.push(ch);
          return ch;
        },
        removeChild(ch) {
          const i = this.children.indexOf(ch);
          if (i >= 0) { this.children.splice(i, 1); ch.parentNode = null; }
          return ch;
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        dispatch(type, ev = {}) {
          for (const fn of listeners.get(type) || []) fn({ target: this, preventDefault() {}, ...ev });
        },
        focus() {},
        click() { this.dispatch("click"); },
      };
    }
    return { createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }
  function walkFind(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) walkFind(ch, pred, out);
    return out;
  }
  function makeMockRtcPair() {
    const pcReg = new Map();
    let seq = 1;
    class Dc {
      constructor(label) {
        this.label = label;
        this.readyState = "connecting";
        this.bufferedAmount = 0;
        this.binaryType = "arraybuffer";
        this.peer = null;
        this.onopen = null;
        this.onmessage = null;
        this.onclose = null;
        this.onerror = null;
      }
      send(d) {
        if (this.readyState !== "open" || !this.peer || this.peer.readyState !== "open") return;
        const copy = d instanceof Uint8Array ? d.slice() : new Uint8Array(d).slice();
        setImmediate(() => this.peer?.onmessage?.({ data: copy.buffer }));
      }
      close() {
        if (this.readyState === "closed") return;
        this.readyState = "closed";
        const p = this.peer;
        this.peer = null;
        this.onclose?.();
        if (p && p.readyState !== "closed") {
          p.readyState = "closed";
          p.peer = null;
          p.onclose?.();
        }
      }
    }
    return class Pc {
      constructor() {
        this._id = `d_pc_${seq++}`;
        this.connectionState = "new";
        pcReg.set(this._id, this);
      }
      createDataChannel(label) { this._dc = new Dc(label); return this._dc; }
      async createOffer() { return { type: "offer", sdp: `o:${this._id}` }; }
      async createAnswer() { return { type: "answer", sdp: `a:${this._id}` }; }
      async setLocalDescription() {}
      async setRemoteDescription(desc) {
        if (desc.type === "offer") {
          const init = pcReg.get(desc.sdp.slice(2));
          const rdc = new Dc(init._dc.label);
          init._dc.peer = rdc;
          rdc.peer = init._dc;
          this._dc = rdc;
          setImmediate(() => {
            this.ondatachannel?.({ channel: rdc });
            init._dc.readyState = "open";
            rdc.readyState = "open";
            init._dc.onopen?.();
            rdc.onopen?.();
          });
        }
      }
      async addIceCandidate() {}
      close() { this.connectionState = "closed"; this._dc?.close(); }
    };
  }
  const waitUntil = async (pred, timeoutMs = 4000, msg = "timeout") => {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      if (pred()) return;
      await new Promise((r) => setTimeout(r, 15));
    }
    throw new Error(`waitUntil failed (${msg})`);
  };

  // ---- NEW-M1 Exact runtime env denylist parity across workspace_db.js, cluster_mesh.js, env_panel.js ----
  {
    assert.deepEqual([...WDB_ENV_PREFIXES], [...MESH_ENV_PREFIXES]);
    assert.deepEqual([...PANEL_ENV_PREFIXES], [...MESH_ENV_PREFIXES]);
    assert.deepEqual([...WDB_ENV_EXACT].sort(), [...MESH_ENV_EXACT].sort());
    assert.deepEqual([...PANEL_ENV_EXACT].sort(), [...MESH_ENV_EXACT].sort());

    const newBlocked = [
      "REBAR_PROFILE",
      "REBAR_CACHE_DIR",
      "PS0",
      "PS1",
      "PS2",
      "BASHOPTS",
      "GLIBC_TUNABLES",
      "SSLKEYLOGFILE",
      "HEART_COMMAND",
    ];
    for (const k of newBlocked) {
      assert.equal(isReservedMeshEnvKey(k), true, `cluster_mesh must block ${k}`);
      assert.equal(isReservedPanelEnvKey(k), true, `env_panel must block ${k}`);
      assert.equal(isReservedWdbEnvKey(k), true, `workspace_db must block ${k}`);
    }
    const rawMap = { SAFE_APP_KEY: "ok" };
    for (const k of newBlocked) rawMap[k] = "evil";
    assert.deepEqual(sanitizeClusterSlotEnv(rawMap), { SAFE_APP_KEY: "ok" });
  }

  // ---- NEW-M4 maskDatabaseUrl edge cases ----
  {
    assert.equal(
      maskDatabaseUrl("postgres://user:p@ss/word@host:5432/db"),
      "postgres://user:••••@host:5432/db",
      "Password containing both @ and / must not leak any password bytes"
    );
    assert.equal(
      maskDatabaseUrl("postgres://user:p@ss?secret=1@host:5432/db"),
      "postgres://user:••••@host:5432/db",
      "Password containing both @ and ? must not leak any password bytes"
    );
    assert.equal(
      maskDatabaseUrl("postgres://user:p@ss?a=1@host:5432/db"),
      "postgres://user:••••@host:5432/db"
    );
    assert.equal(
      maskDatabaseUrl("postgres://user:pass/word@host:5432/db?password=abc"),
      "postgres://user:••••@host:5432/db?password=••••"
    );
    assert.equal(
      maskDatabaseUrl("postgres://user:p#ss@host:5432/db"),
      "postgres://user:••••@host:5432/db"
    );
    assert.equal(
      maskDatabaseUrl("postgres://user:pass@host:5432/db?email=alice@example.com"),
      "postgres://user:••••@host:5432/db?email=alice@example.com"
    );
    const plainApiUrl = "https://api.example.com:8443/users?email=alice@example.com";
    assert.equal(
      maskDatabaseUrl(plainApiUrl),
      plainApiUrl,
      "Passwordless host-port URL with @ in query must remain unchanged"
    );
    assert.equal(
      maskEnvValue("API_URL", plainApiUrl),
      plainApiUrl,
      "Passwordless host-port URL with @ in query must not be masked by maskEnvValue"
    );
    const fragUrl = "https://api.example.com:8443/path#user@host";
    assert.equal(
      maskDatabaseUrl(fragUrl),
      fragUrl,
      "Passwordless host-port URL with @ in fragment must remain unchanged"
    );
  }

  // ---- NEW-M5 sanitizeClusterNodeLabel + pre-auth route display gating ----
  {
    assert.equal(
      sanitizeClusterNodeLabel("  node\x00\x07\x1f\x7f-\u202Eevil\u2066\u200F\u061C   blue  "),
      "node-evil blue"
    );
    assert.equal(sanitizeClusterNodeLabel("a".repeat(120)).length, 64);
    assert.equal(sanitizeClusterNodeLabel("\x00\u202E\u2066   "), "");

    const preConnecting = resolveClusterRouteDisplay({
      state: "connecting",
      variant: "green",
      nodeLabel: "spoofed-green",
    });
    assert.equal(preConnecting.verified, false);
    assert.equal(preConnecting.variant, "");
    assert.equal(preConnecting.nodeLabel, "");
    assert.equal(preConnecting.fallbackText, "Connecting...");

    const preAuth = resolveClusterRouteDisplay({
      state: "authenticating",
      variant: "canary",
      nodeLabel: "spoofed-canary",
    });
    assert.equal(preAuth.verified, false);
    assert.equal(preAuth.variant, "");
    assert.equal(preAuth.nodeLabel, "");
    assert.equal(preAuth.fallbackText, "Authenticating...");

    const liveRoute = resolveClusterRouteDisplay({
      state: "live",
      variant: "green",
      nodeLabel: "web-\u202Egreen\x07  1",
    });
    assert.equal(liveRoute.verified, true);
    assert.equal(liveRoute.variant, "green");
    assert.equal(liveRoute.nodeLabel, "web-green 1");

    const rootTmp = cryptoCore.generateClusterRoot();
    let wsInst = null;
    class MockSignalWs {
      constructor() {
        this.readyState = 0;
        wsInst = this;
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.();
        });
      }
      send() {}
      close() {
        this.readyState = 3;
      }
    }
    const targets = [];
    const viewerClient = createP2pViewerClient({
      mode: "cluster",
      clusterId: rootTmp.clusterId,
      secret: rootTmp.viewerKey,
      signalUrl: "wss://signal.example/__signal",
      WebSocketImpl: MockSignalWs,
      onClusterTarget: (info) => targets.push(info),
    });
    void viewerClient.connect().catch(() => {});
    await new Promise((r) => setTimeout(r, 20));
    wsInst.onmessage({
      data: JSON.stringify({
        type: "cluster-joined",
        targetNodeId: "aaaaaaaaaaaaaaaa",
        variant: "blue",
        label: "node\x00\u202E\u2066   clean   " + "x".repeat(80),
      }),
    });
    assert.equal(targets.length, 1);
    assert.equal(targets[0].label.length, 64);
    assert.equal(/[\u0000-\u001F\u007F\u202E\u2066]/.test(targets[0].label), false);
    assert.ok(targets[0].label.startsWith("node clean "));
    viewerClient.disconnect("done");
  }

  // ---- NEW-L1 & NEW-L2 env_panel sticky notice/dropdown reset & SQLite Auto dbPreviewBadge ----
  {
    const doc = makeMockDoc();
    const container = doc.createElement("div");
    let st = {
      dbInfo: {
        engine: "sqlite",
        dbName: "demo_dev",
        postgresRunning: false,
        canUsePostgres: true,
        busy: false,
        remoteClusterPg: null,
      },
      effectiveEnv: {
        CLUSTER_SLOT: "green",
      },
      effectiveSlot: "green",
      effectiveEnvEpoch: 0,
      cluster: {
        active: true,
        connected: true,
        isController: true,
        clusterId: "cluster_l1_111111",
        nodeId: "aaaaaaaaaaaaaaaa",
        role: "control",
        nodes: [
          { nodeId: "aaaaaaaaaaaaaaaa", label: "ctrl", role: "control", effectiveSlot: "green", appliedEnvEpoch: 0, stale: false },
        ],
        pgProviders: [
          { nodeId: "bbbbbbbbbbbbbbbb", label: "db-1", role: "db", dbName: "demo_dev", isSelf: false },
        ],
        slotEnvConfig: {
          epoch: 0,
          slots: {
            blue: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
            green: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
            canary: { pgProviderNodeId: "", env: {}, stagedEpoch: 0, applyEpoch: 0 },
          },
        },
      },
    };
    const panel = createEnvPanel({
      containerEl: container,
      getState: () => st,
      onStageSlotEnv: async () => {
        throw new Error("Simulated stage failure notice");
      },
      doc,
    });
    const previewRow = walkFind(container, (n) => n.classList?.contains("env-db-preview"))[0];
    const badge = walkFind(previewRow, (n) => n.classList?.contains("env-badge"))[0];
    assert.equal(badge.textContent, "Staged", "Auto PG target on SQLite local tab must show Staged");

    const saveBtn = walkFind(container, (n) => n.tagName === "BUTTON" && n.textContent === "Save Staged")[0];
    saveBtn.click();
    await new Promise((r) => setTimeout(r, 15));
    const noticeEl = walkFind(container, (n) => n.classList?.contains("env-notice"))[0];
    assert.ok(noticeEl.textContent.includes("Simulated stage failure notice"));
    assert.equal(noticeEl.classList.contains("hidden"), false);

    const ddTrigger = walkFind(container, (n) => n.classList?.contains("cdd-trigger"))[0];
    ddTrigger.click();
    assert.equal(ddTrigger.getAttribute("aria-expanded"), "true");

    st = { ...st, cluster: { ...st.cluster, active: false, clusterId: "" } };
    panel.updateState();
    assert.equal(noticeEl.textContent, "", "Cluster disconnect must clear sticky notice");
    assert.equal(noticeEl.classList.contains("hidden"), true);
    assert.equal(ddTrigger.getAttribute("aria-expanded"), "false", "Cluster disconnect must close dbTargetDropdown");
    panel.destroy();
  }

  // ---- NEW-M2 & NEW-L3 static checks ----
  {
    const syncSrc = fs.readFileSync(
      path.join(ROOT, "public/__phx/ide/share/cluster_pg_env_sync.js"),
      "utf8"
    );
    assert.ok(syncSrc.includes("const clusterEnvSyncBusy ="), "cluster_pg_env_sync.js must define clusterEnvSyncBusy guard");
    assert.ok(
      /clusterPgSyncInFlight \|\|\s*clusterPgSyncPending \|\|\s*clusterSlotEnvInFlight \|\|\s*clusterSlotEnvPending/.test(syncSrc)
    );
    const shareHtml = fs.readFileSync(path.join(ROOT, "public/share.html"), "utf8");
    assert.ok(
      shareHtml.includes(
        ".primary-btn:focus-visible,\n    .details-about-link:focus-visible {\n      outline: 1.5px solid var(--accent);\n      outline-offset: 2px;\n    }"
      ),
      "share.html must restore visible focus ring on primary-btn and details-about-link"
    );
  }

  // ---- NEW-H1 & NEW-M3 Authenticated epoch recovery, forged rejection, and controller reconnect re-apply ----
  {
    const root = cryptoCore.generateClusterRoot();
    const otherRoot = cryptoCore.generateClusterRoot();
    const auth = cryptoCore.createSlotEnvEpochAuth({
      clusterId: root.clusterId,
      rootSecretKeyB64: root.rootSecretKeyB64,
    });
    const otherAuth = cryptoCore.createSlotEnvEpochAuth({
      clusterId: otherRoot.clusterId,
      rootSecretKeyB64: otherRoot.rootSecretKeyB64,
    });

    const tag5 = await auth.signSlotEnvEpoch(5);
    assert.ok(typeof tag5 === "string" && tag5.length > 0 && tag5.length <= 128);
    assert.equal(await auth.verifySlotEnvEpoch(5, tag5), true);
    assert.equal(await auth.verifySlotEnvEpoch(6, tag5), false, "Tag for epoch 5 must not verify for epoch 6");
    assert.equal(
      await auth.verifySlotEnvEpoch(5, tag5.slice(0, -1) + (tag5.endsWith("A") ? "B" : "A")),
      false,
      "Tampered tag must fail"
    );
    assert.equal(await otherAuth.verifySlotEnvEpoch(5, tag5), false, "Cross-cluster tag must fail");
    assert.equal(await auth.verifySlotEnvEpoch(1_000_000_001, tag5), false, "Out-of-range epoch must fail");

    const nCtrl = cryptoCore.generateNodeIdentity();
    const nWeb = cryptoCore.generateNodeIdentity();
    const nDb = cryptoCore.generateNodeIdentity();
    const nRogue = cryptoCore.generateNodeIdentity();
    const rootSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
    const rootPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
    const mkCert = (id, role, variant, allowedPorts = [4000, 5432, 9100]) =>
      cryptoCore.signNodeCertificate(rootSec, rootPub, {
        clusterId: root.clusterId,
        nodeId: id.nodeId,
        nodePubKeyB64: id.nodePubKeyB64,
        role,
        variant,
        label: `${role}-${variant}`,
        meshIp: "10.42.0.20",
        allowedPorts,
      });

    const certCtrl = mkCert(nCtrl, "control", "blue", [4000, 5432, 9100]);
    const certWeb = mkCert(nWeb, "web", "green", [4000, 5432, 9100]);
    const certDb = mkCert(nDb, "db", "primary", []);
    const certRogue = mkCert(nRogue, "web", "blue", [4000, 5432, 9100]);
    const Pc = makeMockRtcPair();

    const sendRogueNodeEnvState = async (peerId, peerCert, messagesToSend, ctrlOpts = {}) => {
      let ctrlMesh = null;
      const roguePc = new Pc();
      let rogueCh = null;
      let rogueHs = null;
      let seq = 1;
      const rogueIsInit = peerId.nodeId < nCtrl.nodeId;
      ctrlMesh = createClusterMesh({
        RTCPeerConnectionImpl: Pc,
        evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nCtrl.nodeId)}`,
        sendNodeSignal: async (_target, payload) => {
          if (payload.type === "offer") {
            await roguePc.setRemoteDescription({ type: "offer", sdp: payload.sdp });
            const ans = await roguePc.createAnswer();
            await roguePc.setLocalDescription(ans);
            await ctrlMesh.handleNodeSignal(peerId.nodeId, { type: "answer", sdp: ans.sdp });
          } else if (payload.type === "answer") {
            await roguePc.setRemoteDescription({ type: "answer", sdp: payload.sdp });
          }
        },
        ...ctrlOpts,
      });
      ctrlMesh.start({
        clusterId: root.clusterId,
        nodeId: nCtrl.nodeId,
        role: "control",
        nodeCert: certCtrl,
        nodeSecretKeyB64: nCtrl.nodeSecretKeyB64,
        rootPubHash: root.rootPubHash,
      });
      const wireDc = (dc) => {
        const sendJson = (obj) => {
          for (const f of encodeChunkedFrames(0x31, seq++, new TextEncoder().encode(JSON.stringify(obj)))) {
            dc.send(f);
          }
        };
        const sendAead = (aead) => {
          for (const f of encodeChunkedFrames(0x32, seq++, aead)) {
            dc.send(f);
          }
        };
        const hsOpts = {
          clusterId: root.clusterId,
          nodeSecretKeyBytes: cryptoCore.base64UrlToBytes(peerId.nodeSecretKeyB64),
          cert: peerCert,
          mode: "peer",
          expectedRootPubHash: root.rootPubHash,
        };
        const reasms = new Map();
        dc.onmessage = (ev) => {
          const frame = decodeFrame(ev.data);
          let r = reasms.get(frame.streamId);
          if (!r) {
            r = new ChunkReassembler(256 * 1024);
            reasms.set(frame.streamId, r);
          }
          const full = r.push(frame.payload, frame.fin);
          if (!full) return;
          reasms.delete(frame.streamId);
          if (frame.type === 0x31) {
            const msg = JSON.parse(new TextDecoder().decode(full));
            if (rogueIsInit) {
              const { message: fin, session } = rogueHs.handleHelloAck(msg);
              rogueCh = session.channel;
              sendJson(fin);
            } else if (msg.t === "pqc_hello") {
              sendJson(rogueHs.handleHello(msg));
            } else if (msg.t === "pqc_finish") {
              rogueCh = rogueHs.handleFinish(msg).channel;
            }
            if (rogueCh) {
              for (const m of messagesToSend) {
                const f = encodeMeshFrame(
                  MESH_MSG_NODE_ENV_STATE,
                  0,
                  0,
                  new TextEncoder().encode(JSON.stringify(m))
                );
                sendAead(rogueCh.encrypt(f));
              }
            }
          }
        };
        dc.onopen = () => {
          if (rogueIsInit) {
            rogueHs = new cryptoCore.PqcHandshakeInitiator(hsOpts);
            sendJson(rogueHs.createHello());
          } else {
            rogueHs = new cryptoCore.PqcHandshakeResponder(hsOpts);
          }
        };
      };
      if (rogueIsInit) {
        wireDc(roguePc.createDataChannel("phx-mesh"));
        const offer = await roguePc.createOffer();
        await roguePc.setLocalDescription(offer);
        ctrlMesh.syncTopology([
          { nodeId: nCtrl.nodeId, role: "control" },
          { nodeId: peerId.nodeId, role: peerCert.payload.role },
        ]);
        await ctrlMesh.handleNodeSignal(peerId.nodeId, { type: "offer", sdp: offer.sdp });
      } else {
        roguePc.ondatachannel = (ev) => wireDc(ev.channel);
        ctrlMesh.syncTopology([
          { nodeId: nCtrl.nodeId, role: "control" },
          { nodeId: peerId.nodeId, role: peerCert.payload.role },
        ]);
      }
      await waitUntil(() => Boolean(rogueCh), 3000, "Rogue handshake must complete");
      await new Promise((r) => setTimeout(r, 80));
      const epochAfter = ctrlMesh.getStatus().slotEnvConfig.epoch;
      roguePc.close();
      ctrlMesh.stop();
      return epochAfter;
    };

    const validTag7 = await auth.signSlotEnvEpoch(7);
    const epochAfterForged = await sendRogueNodeEnvState(
      nRogue,
      certRogue,
      [
        { slot: "blue", appliedEpoch: 1_000_000_000, seenEpoch: 1_000_000_000, seenEpochTag: "forged_tag_12345", stale: false },
        { slot: "blue", appliedEpoch: 99, seenEpoch: 99, seenEpochTag: "", stale: false },
        { slot: "blue", appliedEpoch: 8, seenEpoch: 8, seenEpochTag: validTag7, stale: false },
      ],
      { signSlotEnvEpoch: auth.signSlotEnvEpoch, verifySlotEnvEpoch: auth.verifySlotEnvEpoch }
    );
    assert.equal(epochAfterForged, 0, "Controller MUST reject forged, missing, and mismatched epoch tags");

    const epochAfterDbReplay = await sendRogueNodeEnvState(
      nDb,
      certDb,
      [{ slot: "blue", appliedEpoch: 7, seenEpoch: 7, seenEpochTag: validTag7, stale: false }],
      { signSlotEnvEpoch: auth.signSlotEnvEpoch, verifySlotEnvEpoch: auth.verifySlotEnvEpoch }
    );
    assert.equal(epochAfterDbReplay, 0, "Controller MUST ignore epoch recovery claims from db peers");

    const epochWithoutVerifier = await sendRogueNodeEnvState(
      nRogue,
      certRogue,
      [{ slot: "blue", appliedEpoch: 7, seenEpoch: 7, seenEpochTag: validTag7, stale: false }],
      {}
    );
    assert.equal(epochWithoutVerifier, 0, "Controller without verifySlotEnvEpoch hook MUST NOT adopt peer epoch");

    const meshes = new Map();
    const ctrlEnvEvents = [];
    const mkNodeMesh = (id, role, cert, opts = {}) => {
      const m = createClusterMesh({
        RTCPeerConnectionImpl: Pc,
        evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(id.nodeId)}`,
        sendNodeSignal: (target, payload) => {
          const dst = meshes.get(target);
          if (dst) void dst.handleNodeSignal(id.nodeId, payload);
        },
        ...(role === "control"
          ? { signSlotEnvEpoch: auth.signSlotEnvEpoch, verifySlotEnvEpoch: auth.verifySlotEnvEpoch }
          : {}),
        ...opts,
      });
      meshes.set(id.nodeId, m);
      m.start({
        clusterId: root.clusterId,
        nodeId: id.nodeId,
        role,
        nodeCert: cert,
        nodeSecretKeyB64: id.nodeSecretKeyB64,
        rootPubHash: root.rootPubHash,
      });
      return m;
    };
    const mCtrl = mkNodeMesh(nCtrl, "control", certCtrl, {
      onSlotEnvChange: (ev) => ctrlEnvEvents.push(ev),
    });
    const mWeb = mkNodeMesh(nWeb, "web", certWeb);
    mWeb.setLocalEffectiveSlot("green");
    const topo2 = [
      { nodeId: nCtrl.nodeId, role: "control" },
      { nodeId: nWeb.nodeId, role: "web" },
    ];
    mCtrl.syncTopology(topo2);
    mWeb.syncTopology(topo2);
    await waitUntil(
      () => mCtrl.getStatus().pqcConnectedCount === 1 && mWeb.getStatus().pqcConnectedCount === 1,
      3000,
      "2-node PQC ready"
    );

    // Stage epoch 1, apply epoch 2, then stage-only epoch 3 (unapplied on mWeb)
    mCtrl.stageSlotEnv("green", { env: { APP_VER: "v1" } });
    mCtrl.applySlotEnv("green");
    await waitUntil(() => mWeb.getStatus().appliedEnvEpoch === 2, 3000, "Web applies epoch 2");
    mCtrl.stageSlotEnv("green", { env: { APP_VER: "v2_staged" } });
    await waitUntil(
      () => mWeb.getStatus().slotEnvConfig.epoch === 3 && mWeb.getStatus().localStale === true,
      3000,
      "Web sees staged-only epoch 3"
    );

    // Reload controller at epoch 0 and verify staged-only epoch 3 recovery via signed seenEpochTag
    mCtrl.stop();
    const mCtrlReloaded = mkNodeMesh(nCtrl, "control", certCtrl, {
      onSlotEnvChange: (ev) => ctrlEnvEvents.push(ev),
    });
    mCtrlReloaded.syncTopology(topo2);
    await waitUntil(
      () => mCtrlReloaded.getStatus().slotEnvConfig.epoch === 3,
      4000,
      "Reloaded controller must recover staged-only epoch 3 via authenticated seenEpochTag"
    );
    mCtrlReloaded.stageSlotEnv("green", { env: { APP_VER: "v3_post_reload" } });
    mCtrlReloaded.applySlotEnv("green");
    await waitUntil(
      () => mWeb.getStatus().appliedEnv.APP_VER === "v3_post_reload",
      4000,
      "Web must accept post-reload epoch after staged-only epoch 3 recovery"
    );

    // NEW-M3 Controller disconnect + reconnect re-applies restored applied env without applying staged-only env
    mCtrlReloaded.stageSlotEnv("blue", { env: { APPLIED_KEY: "v1" } });
    mCtrlReloaded.applySlotEnv("blue");
    assert.equal(mCtrlReloaded.getStatus().appliedEnv.APPLIED_KEY, "v1");
    mCtrlReloaded.stageSlotEnv("blue", { env: { APPLIED_KEY: "v1", STAGED_ONLY: "should_not_apply" } });
    assert.equal(mCtrlReloaded.getStatus().localStale, true);

    const savedCfg = mCtrlReloaded.getStatus().slotEnvConfig;
    const savedApplied = {
      slot: mCtrlReloaded.getStatus().localSlot,
      epoch: mCtrlReloaded.getStatus().appliedEnvEpoch,
      pgProviderNodeId: mCtrlReloaded.getStatus().appliedPgProviderNodeId,
      env: mCtrlReloaded.getStatus().appliedEnv,
    };

    const eventsBeforeStop = ctrlEnvEvents.length;
    mCtrlReloaded.stop();
    const stopEv = ctrlEnvEvents.at(-1);
    assert.equal(stopEv.apply, true);
    assert.deepEqual(stopEv.env, {}, "stop() clears applied env");

    mCtrlReloaded.start({
      clusterId: root.clusterId,
      nodeId: nCtrl.nodeId,
      role: "control",
      nodeCert: certCtrl,
      nodeSecretKeyB64: nCtrl.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    const eventsBeforeRestore = ctrlEnvEvents.length;
    mCtrlReloaded.restoreSlotEnvConfig(savedCfg, savedApplied);
    const restoreApplyEvents = ctrlEnvEvents.slice(eventsBeforeRestore).filter((e) => e.apply === true);
    assert.equal(restoreApplyEvents.length, 1, "restoreSlotEnvConfig must re-emit apply for restored applied env");
    assert.deepEqual(restoreApplyEvents[0].env, { APPLIED_KEY: "v1" }, "Restored apply must emit ONLY previously applied env");
    assert.equal(restoreApplyEvents[0].slot, "blue");
    assert.equal(mCtrlReloaded.getStatus().localStale, true, "Staged-only env must remain stale after restore");
    assert.equal(mCtrlReloaded.getStatus().appliedEnv.STAGED_ONLY, undefined, "Staged-only env must never be auto-applied");
    assert.ok(eventsBeforeRestore > eventsBeforeStop);

    mCtrlReloaded.stop();
    mWeb.stop();

    // Verify cluster_manager passes signSlotEnvEpoch/verifySlotEnvEpoch ONLY for controller nodes
    const capturedMeshOpts = [];
    const storeMgr = createClusterStore({ forceMemory: true });
    let activeMgrWs = null;
    class StubMgrWs {
      constructor() {
        this.readyState = 0;
        activeMgrWs = this;
        queueMicrotask(() => {
          this.readyState = 1;
          this.onopen?.();
        });
      }
      send(raw) {
        const parsed = JSON.parse(raw);
        if (parsed.type === "cluster-node-auth") {
          queueMicrotask(() => {
            this.onmessage?.({
              data: JSON.stringify({ type: "cluster-node-ready", nodes: [] }),
            });
          });
        }
      }
      close() {
        this.readyState = 3;
      }
    }
    const mgrSpy = createClusterManager({
      store: storeMgr,
      signalUrl: "wss://signal.example/__signal",
      WebSocketImpl: StubMgrWs,
      createClusterMesh: (opts) => {
        capturedMeshOpts.push(opts);
        return {
          start() {},
          stop() {},
          isActiveFor() { return false; },
          syncTopology() {},
          updateRevocations() {},
          setLocalEffectiveSlot() {},
          restoreSlotEnvConfig() {},
          getStatus() {
            return {
              active: true,
              clusterId: "",
              peers: {},
              pg: { providing: false, remote: null, providers: [] },
              slotEnvConfig: sanitizeSlotEnvConfig(null),
            };
          },
        };
      },
    });
    await mgrSpy.init();
    const clCtrl = await mgrSpy.createCluster({ name: "Epoch MAC Ctrl", variant: "blue" });
    const connP = mgrSpy.connectCluster(clCtrl.clusterId);
    await new Promise((r) => setTimeout(r, 15));
    activeMgrWs.onmessage({
      data: JSON.stringify({ type: "cluster-challenge", clusterId: clCtrl.clusterId, nonce: "nonce_epoch_mac_ctrl_123456" }),
    });
    await connP;
    assert.equal(capturedMeshOpts.length, 1);
    assert.equal(typeof capturedMeshOpts[0].signSlotEnvEpoch, "function", "Controller mesh must receive signSlotEnvEpoch");
    assert.equal(typeof capturedMeshOpts[0].verifySlotEnvEpoch, "function", "Controller mesh must receive verifySlotEnvEpoch");
    const mgrTag = await capturedMeshOpts[0].signSlotEnvEpoch(12);
    assert.equal(await capturedMeshOpts[0].verifySlotEnvEpoch(12, mgrTag), true);
    assert.equal(await capturedMeshOpts[0].verifySlotEnvEpoch(13, mgrTag), false);

    // Non-controller member cluster must NOT receive signSlotEnvEpoch or verifySlotEnvEpoch
    const memberRoot = cryptoCore.generateClusterRoot();
    const memberId = cryptoCore.generateNodeIdentity();
    const memberCert = cryptoCore.signNodeCertificate(
      cryptoCore.base64UrlToBytes(memberRoot.rootSecretKeyB64),
      cryptoCore.base64UrlToBytes(memberRoot.rootPubKeyB64),
      {
        clusterId: memberRoot.clusterId,
        nodeId: memberId.nodeId,
        nodePubKeyB64: memberId.nodePubKeyB64,
        role: "web",
        variant: "green",
        label: "member-web",
        meshIp: "10.42.0.21",
        allowedPorts: [4000, 9100],
      }
    );
    await storeMgr.saveCluster({
      clusterId: memberRoot.clusterId,
      name: "Member Cluster",
      isController: false,
      rootKeypair: null,
      rootPubHash: memberRoot.rootPubHash,
      viewerKey: memberRoot.viewerKey,
      nodeIdentity: memberId,
      nodeCert: memberCert,
      routingPolicy: null,
      revocationList: null,
      knownNodes: {},
      createdAt: Date.now(),
      updatedAt: Date.now(),
    });
    await mgrSpy.init();
    mgrSpy.disconnectCluster();
    const connMemP = mgrSpy.connectCluster(memberRoot.clusterId);
    await new Promise((r) => setTimeout(r, 15));
    activeMgrWs.onmessage({
      data: JSON.stringify({ type: "cluster-challenge", clusterId: memberRoot.clusterId, nonce: "nonce_epoch_mac_mem_1234567" }),
    });
    await connMemP;
    assert.equal(capturedMeshOpts.length, 2);
    assert.equal(capturedMeshOpts[1].signSlotEnvEpoch, undefined, "Member mesh must NOT receive signSlotEnvEpoch");
    assert.equal(capturedMeshOpts[1].verifySlotEnvEpoch, undefined, "Member mesh must NOT receive verifySlotEnvEpoch");
    mgrSpy.destroy();
  }
});

test("19.10 BLOCKER-1 Split-Brain Guard: disconnect_peer preserves :phx_cluster_primary, web nodes boot :pending, stop() calls leave_cluster", async () => {
  const { buildGuestMeshBootstrapElixir } = await import("../../public/cluster_mesh.js");
  const bootWeb = buildGuestMeshBootstrapElixir("bbbbbbbbbbbbbbbb", "web");
  const bootCtrl = buildGuestMeshBootstrapElixir("aaaaaaaaaaaaaaaa", "control");

  // 1. disconnect_peer MUST NOT erase :phx_cluster_primary on transient disconnects
  const discMatch = bootWeb.match(/def disconnect_peer\(peer_short\)[\s\S]*?def leave_cluster\(expected_short/);
  assert.ok(discMatch, "Bootstrap must define disconnect_peer followed by leave_cluster");
  assert.equal(
    discMatch[0].includes(":persistent_term.erase(:phx_cluster_primary)"),
    false,
    "disconnect_peer must NEVER erase :phx_cluster_primary during transient partitions"
  );

  // 2. ensure_distributed sets :pending for non-control nodes and node() for control nodes
  const ensureMatch = bootWeb.match(/def ensure_distributed\([\s\S]*?defp start_net/);
  assert.ok(ensureMatch, "Bootstrap must define ensure_distributed");
  assert.ok(
    ensureMatch[0].includes(":persistent_term.put(:phx_cluster_primary, :pending)"),
    "ensure_distributed must set :phx_cluster_primary to :pending for non-control nodes"
  );
  assert.ok(
    bootCtrl.includes(`["n_aaaaaaaaaaaaaaaa", "control"]`),
    "Control node bootstrap must pass control role"
  );
  assert.ok(
    bootWeb.includes(`["n_bbbbbbbbbbbbbbbb", "web"]`),
    "Web node bootstrap must pass web role"
  );

  // 3. leave_cluster explicitly erases :phx_cluster_primary on standalone exit
  const leaveMatch = bootWeb.match(/def leave_cluster\(expected_short[\s\S]*?def status do/);
  assert.ok(leaveMatch, "Bootstrap must define leave_cluster");
  assert.ok(
    leaveMatch[0].includes(":persistent_term.erase(:phx_cluster_primary)"),
    "leave_cluster must erase :phx_cluster_primary"
  );

  // 4. Inline Demo.Tasks hot-patch matches split-brain semantics and does not overwrite newer modules
  assert.ok(
    bootWeb.includes("not function_exported?(Demo.Tasks, :cluster_aware?, 0)"),
    "Bootstrap must not overwrite newer cluster-aware Demo.Tasks"
  );
  assert.ok(
    bootWeb.includes("not function_exported?(Demo.BoardState, :cluster_aware?, 0)"),
    "Bootstrap must not overwrite newer cluster-aware Demo.BoardState"
  );
  assert.ok(
    bootWeb.includes(":pending ->\n            :unreachable"),
    "Inline Demo.Tasks primary_route must treat :pending as :unreachable"
  );
  assert.equal(
    /\{:badrpc,\s*_reason\}\s*->\s*fallback_fn\.\(\)/.test(bootWeb),
    false,
    "Inline Demo.Tasks must NEVER silently fall back to local SQLite on badrpc"
  );

  // 5. Behavioral check: transient peer disconnect does NOT call leave_cluster, explicit stop() DOES call leave_cluster
  const { MockRTCPeerConnection: Pc } = createMockRtcEnvironment();
  const root = cryptoCore.generateClusterRoot(NOW);
  const rSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const rPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const ids = [cryptoCore.generateNodeIdentity(NOW), cryptoCore.generateNodeIdentity(NOW)].sort((a, b) =>
    a.nodeId.localeCompare(b.nodeId)
  );
  const [nCtrl, nWeb] = ids;
  const certCtrl = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nCtrl.nodePubKeyB64),
    label: "ctrl-sb",
    role: "control",
    variant: "primary",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });
  const certWeb = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nWeb.nodePubKeyB64),
    label: "web-sb",
    role: "web",
    variant: "blue",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  const evalLogWeb = [];
  let mCtrl;
  let mWeb;
  mCtrl = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async (code) => {
      if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nCtrl.nodeId)}`;
      if (code.includes("connect_peer")) return `MESH_LINKED:n_${nWeb.nodeId}`;
      return "OK";
    },
    sendNodeSignal: (_t, payload) => void mWeb.handleNodeSignal(nCtrl.nodeId, payload),
  });
  mWeb = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async (code) => {
      evalLogWeb.push(code);
      if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nWeb.nodeId)}`;
      if (code.includes("status()")) return `MESH_STATUS:true:${erlNodeFullName(nWeb.nodeId)}:${erlNodeFullName(nCtrl.nodeId)}`;
      return "OK";
    },
    sendNodeSignal: (_t, payload) => void mCtrl.handleNodeSignal(nWeb.nodeId, payload),
  });

  mCtrl.start({
    clusterId: root.clusterId,
    nodeId: nCtrl.nodeId,
    role: "control",
    nodeCert: certCtrl,
    nodeSecretKeyB64: nCtrl.nodeSecretKeyB64,
    rootPubHash: root.rootPubHash,
  });
  mWeb.start({
    clusterId: root.clusterId,
    nodeId: nWeb.nodeId,
    role: "web",
    nodeCert: certWeb,
    nodeSecretKeyB64: nWeb.nodeSecretKeyB64,
    rootPubHash: root.rootPubHash,
  });
  mCtrl.syncTopology([{ nodeId: nCtrl.nodeId, role: "control" }, { nodeId: nWeb.nodeId, role: "web" }]);
  mWeb.syncTopology([{ nodeId: nCtrl.nodeId, role: "control" }, { nodeId: nWeb.nodeId, role: "web" }]);

  const t0 = Date.now();
  while (Date.now() - t0 < 4000) {
    if (mCtrl.getStatus().beamLinkedCount === 1 && mWeb.getStatus().pqcConnectedCount === 1) break;
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(mCtrl.getStatus().beamLinkedCount, 1);

  // Simulate transient partition: control disappears from web's topology
  mWeb.syncTopology([{ nodeId: nWeb.nodeId, role: "web" }]);
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(
    evalLogWeb.some((c) => c.includes(`disconnect_peer("n_${nCtrl.nodeId}")`)),
    "Transient disconnect must call disconnect_peer"
  );
  assert.equal(
    evalLogWeb.some((c) => c.includes("PhxPage.ClusterMesh.leave_cluster(")),
    false,
    "Transient disconnect must NOT call leave_cluster"
  );

  // Explicit cluster stop MUST call leave_cluster with the node short name
  mWeb.stop();
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(
    evalLogWeb.some((c) => c.includes(`PhxPage.ClusterMesh.leave_cluster("n_${nWeb.nodeId}")`)),
    "Explicit stop() must call PhxPage.ClusterMesh.leave_cluster with prevShortName"
  );
  mCtrl.stop();

  const meshSrc = fs.readFileSync(path.join(ROOT, "public", "cluster_mesh.js"), "utf8");
  assert.equal(/[—–·：]/.test(meshSrc), false, "cluster_mesh.js must keep zero banned punctuation");
});

test("19.11 HIGH-2 stop and leave_cluster lifecycle races (in-flight bootstrap + cross-cluster node guard)", async () => {
  const { buildGuestMeshBootstrapElixir } = await import("../../public/cluster_mesh.js");
  const { MockRTCPeerConnection: Pc } = createMockRtcEnvironment();

  const root1 = cryptoCore.generateClusterRoot(NOW);
  const r1Sec = cryptoCore.base64UrlToBytes(root1.rootSecretKeyB64);
  const r1Pub = cryptoCore.base64UrlToBytes(root1.rootPubKeyB64);
  const node1 = cryptoCore.generateNodeIdentity(NOW);
  const cert1 = cryptoCore.signNodeCertificate(r1Sec, r1Pub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(node1.nodePubKeyB64),
    label: "web-c1",
    role: "web",
    variant: "blue",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  const root2 = cryptoCore.generateClusterRoot(NOW);
  const r2Sec = cryptoCore.base64UrlToBytes(root2.rootSecretKeyB64);
  const r2Pub = cryptoCore.base64UrlToBytes(root2.rootPubKeyB64);
  const node2 = cryptoCore.generateNodeIdentity(NOW);
  const cert2 = cryptoCore.signNodeCertificate(r2Sec, r2Pub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(node2.nodePubKeyB64),
    label: "ctrl-c2",
    role: "control",
    variant: "primary",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  // Race A stop() called while beamBootstrapPromise is still in flight still invokes leave_cluster(prevShortName)
  let resolveBoot1;
  const boot1Gate = new Promise((r) => { resolveBoot1 = r; });
  const evalLogRaceA = [];
  const meshA = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async (code) => {
      evalLogRaceA.push(code);
      if (code.includes("ensure_distributed")) {
        await boot1Gate;
        return `MESH_BOOT_OK:${erlNodeFullName(node1.nodeId)}`;
      }
      return "MESH_LEFT";
    },
  });

  meshA.start({
    clusterId: root1.clusterId,
    nodeId: node1.nodeId,
    role: "web",
    nodeCert: cert1,
    nodeSecretKeyB64: node1.nodeSecretKeyB64,
    rootPubHash: root1.rootPubHash,
  });

  // Wait one tick so ensureGuestBeamBootstrapped dispatches runElixir(bootstrapCode) while remaining pending
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(meshA.getStatus().beamReady, false, "Bootstrap must still be in flight before stop()");
  assert.equal(evalLogRaceA.some((c) => c.includes("ensure_distributed")), true);

  // Stop while bootstrap is still pending
  meshA.stop();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(
    evalLogRaceA.some((c) => c.includes("PhxPage.ClusterMesh.leave_cluster(")),
    false,
    "leave_cluster must wait until in-flight bootstrap settles"
  );

  // Release the in-flight bootstrap and verify leave_cluster("n_<node1>") fires immediately after
  resolveBoot1();
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(
    evalLogRaceA.some((c) => c.includes(`PhxPage.ClusterMesh.leave_cluster("n_${node1.nodeId}")`)),
    "stop() during in-flight bootstrap must invoke leave_cluster with prevShortName once bootstrap settles"
  );

  // Also verify stop({ clearPrimary: false }) preserves beamBootstrapTouched so a later stop() still leaves cleanly
  let resolveBootHold;
  const bootHoldGate = new Promise((r) => { resolveBootHold = r; });
  const evalLogReinit = [];
  const meshReinit = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async (code) => {
      evalLogReinit.push(code);
      if (code.includes("ensure_distributed")) {
        await bootHoldGate;
        return `MESH_BOOT_OK:${erlNodeFullName(node1.nodeId)}`;
      }
      return "MESH_LEFT";
    },
  });
  meshReinit.start({
    clusterId: root1.clusterId,
    nodeId: node1.nodeId,
    role: "web",
    nodeCert: cert1,
    nodeSecretKeyB64: node1.nodeSecretKeyB64,
    rootPubHash: root1.rootPubHash,
  });
  await new Promise((r) => setTimeout(r, 10));
  meshReinit.stop({ clearPrimary: false });
  meshReinit.stop({ clearPrimary: true });
  resolveBootHold();
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(
    evalLogReinit.some((c) => c.includes(`PhxPage.ClusterMesh.leave_cluster("n_${node1.nodeId}")`)),
    "stop({ clearPrimary: false }) must preserve beamBootstrapTouched for subsequent stop({ clearPrimary: true })"
  );

  // Race B stale oldMesh.stop() from Cluster 1 must NOT wipe Cluster 2 primary after newMesh.start() switched node()
  const bootCode = buildGuestMeshBootstrapElixir(node2.nodeId, "control");
  const leaveBlock = bootCode.match(/def leave_cluster\(expected_short[\s\S]*?def status do/);
  assert.ok(leaveBlock, "Bootstrap must define leave_cluster/1 with expected_short parameter");
  assert.ok(
    leaveBlock[0].includes('expected_short in [nil, ""]') &&
      leaveBlock[0].includes("not Node.alive?()") &&
      leaveBlock[0].includes('node() == String.to_atom("#{expected_short}@127.0.0.1")'),
    "leave_cluster/1 must guard primary erasure against active distributed node name"
  );

  // End-to-end two-mesh Cluster 1 to Cluster 2 handoff simulation
  let releaseOldBoot;
  const oldBootGate = new Promise((r) => { releaseOldBoot = r; });
  let guestActiveNode = "";
  let guestPrimary = null;
  const leaveReplies = [];
  const sharedEval = async (code) => {
    const bootCall = code.match(/apply\(PhxPage\.ClusterMesh, :ensure_distributed, \["([^"]+)", "([^"]+)"\]\)/);
    if (bootCall) {
      const [, shortName, role] = bootCall;
      guestActiveNode = `${shortName}@127.0.0.1`;
      guestPrimary = role === "control" ? guestActiveNode : ":pending";
      if (shortName === `n_${node1.nodeId}`) {
        await oldBootGate;
      }
      return `MESH_BOOT_OK:${shortName}@127.0.0.1`;
    }
    const leaveCall = code.match(/PhxPage\.ClusterMesh\.leave_cluster\("([^"]*)"\)/);
    if (leaveCall) {
      const expectedShort = leaveCall[1];
      if (!expectedShort || !guestActiveNode || guestActiveNode === `${expectedShort}@127.0.0.1`) {
        guestPrimary = null;
        leaveReplies.push({ expectedShort, result: "MESH_LEFT" });
        return "MESH_LEFT";
      }
      leaveReplies.push({ expectedShort, result: "MESH_LEFT_SKIPPED" });
      return "MESH_LEFT_SKIPPED";
    }
    return "OK";
  };

  const oldMesh = createClusterMesh({ RTCPeerConnectionImpl: Pc, now: () => NOW + 1000, evalElixir: sharedEval });
  const newMesh = createClusterMesh({ RTCPeerConnectionImpl: Pc, now: () => NOW + 1000, evalElixir: sharedEval });

  oldMesh.start({
    clusterId: root1.clusterId,
    nodeId: node1.nodeId,
    role: "web",
    nodeCert: cert1,
    nodeSecretKeyB64: node1.nodeSecretKeyB64,
    rootPubHash: root1.rootPubHash,
  });
  await new Promise((r) => setTimeout(r, 15));
  oldMesh.stop();
  // Cluster 2 starts and switches guest node() while Cluster 1's stop cleanup is waiting on oldBootGate
  newMesh.start({
    clusterId: root2.clusterId,
    nodeId: node2.nodeId,
    role: "control",
    nodeCert: cert2,
    nodeSecretKeyB64: node2.nodeSecretKeyB64,
    rootPubHash: root2.rootPubHash,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(guestActiveNode, erlNodeFullName(node2.nodeId));
  assert.equal(guestPrimary, erlNodeFullName(node2.nodeId));

  // Now Cluster 1's delayed bootstrap response returns and oldMesh.stop() invokes leave_cluster("n_<node1>")
  releaseOldBoot();
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(
    leaveReplies.some((r) => r.expectedShort === `n_${node1.nodeId}` && r.result === "MESH_LEFT_SKIPPED"),
    "Stale oldMesh.stop() leave_cluster must be skipped when node() already switched to Cluster 2"
  );
  assert.equal(
    guestPrimary,
    erlNodeFullName(node2.nodeId),
    "Stale oldMesh.stop() from Cluster 1 must not erase Cluster 2 primary"
  );
  // Consecutive idempotent stop() calls on the same mesh must NOT cancel the first stop()'s pending leave_cluster()
  newMesh.stop();
  newMesh.stop();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(guestPrimary, null, "Matching double newMesh.stop() must still erase Cluster 2 primary");

  // Live Elixir VM execution of compiled PhxPage.ClusterMesh.leave_cluster/1 when elixir is available
  const modMatch = bootCode.match(/defmodule PhxPage\.ClusterMesh do[\s\S]*?^  end$/m);
  assert.ok(modMatch, "Bootstrap must include compilable PhxPage.ClusterMesh module");
  const liveShort = `n_${node2.nodeId}`;
  const staleShort = `n_${node1.nodeId}`;
  const exDriver = [
    modMatch[0],
    `primary_val = node()`,
    `:persistent_term.put(:phx_cluster_primary, primary_val)`,
    `r_stale = PhxPage.ClusterMesh.leave_cluster("${staleShort}")`,
    `p_after_stale = :persistent_term.get(:phx_cluster_primary, :missing)`,
    `r_match = PhxPage.ClusterMesh.leave_cluster("${liveShort}")`,
    `p_after_match = :persistent_term.get(:phx_cluster_primary, :missing)`,
    `IO.puts("RESULT=" <> r_stale <> "|" <> to_string(p_after_stale == primary_val) <> "|" <> r_match <> "|" <> to_string(p_after_match == :missing))`,
  ].join("\n");
  const exRes = spawnSync("elixir", ["--name", `${liveShort}@127.0.0.1`, "-e", exDriver], { encoding: "utf8" });
  if (!exRes.error || exRes.error.code !== "ENOENT") {
    assert.equal(exRes.status, 0, `Elixir leave_cluster/1 verification failed (${exRes.stderr})`);
    assert.ok(
      exRes.stdout.includes("RESULT=MESH_LEFT_SKIPPED|true|MESH_LEFT|true"),
      `Unexpected Elixir leave_cluster/1 output (${exRes.stdout.trim()})`
    );
  }
});

test("20.R2 Regression: ensureGuestBeamBootstrapped handles null VM/evalElixir without TDZ ReferenceError", async () => {
  const NOW = 1_780_000_000_000;
  const root = cryptoCore.generateClusterRoot(NOW);
  const rSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const rPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const node = cryptoCore.generateNodeIdentity(NOW);
  const cert = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(node.nodePubKeyB64),
    label: "null-vm-node",
    role: "web",
    variant: "blue",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  const unhandled = [];
  const onUnhandled = (reason) => {
    unhandled.push(reason);
  };
  process.on("unhandledRejection", onUnhandled);
  const mesh = createClusterMesh({
    getVm: () => null,
    evalElixir: null,
    now: () => NOW + 1000,
    log: () => {},
  });
  try {
    mesh.start({
      clusterId: root.clusterId,
      nodeId: node.nodeId,
      role: "web",
      nodeCert: cert,
      nodeSecretKeyB64: node.nodeSecretKeyB64,
      rootPubHash: root.rootPubHash,
    });
    await mesh.rebootstrapGuestBeam();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(mesh.getStatus().beamReady, false);
    assert.equal(
      unhandled.length,
      0,
      `Expected zero unhandled rejections (TDZ ReferenceError regression), got: ${unhandled.map((e) => e?.message || e).join("; ")}`
    );
  } finally {
    mesh.stop();
    process.off("unhandledRejection", onUnhandled);
  }
});

test("20.R7 Regression: cluster_mesh enqueuePeerBeamOp never emits unhandledRejection and recovers from stale beamBootstrapped", () => {
  const meshFiles = [
    "public/cluster_mesh.js",
    ...fs.readdirSync(path.join(ROOT, "public/__phx/cluster"))
      .filter((n) => /^(?:beam_|mesh_|pg_tunnel|slot_env_sync)/.test(n) && n.endsWith(".js"))
      .map((n) => `public/__phx/cluster/${n}`),
  ];
  const src = meshFiles.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n");
  assert.equal(
    /portOpQueues\.set\([\s\S]{0,120}\n\s*next\.finally\(/.test(src),
    false,
    "enqueuePortOp must use next.then(cleanup, cleanup) instead of unattached next.finally()"
  );
  assert.equal(
    /peerBeamOpQueues\.set\([\s\S]{0,120}\n\s*next\.finally\(/.test(src),
    false,
    "enqueuePeerBeamOp must use next.then(cleanup, cleanup) instead of unattached next.finally()"
  );
  assert.ok(
    src.includes("isBeamBootstrapStaleError") && src.includes("beamBootstrapped = false;"),
    "prepareLocalBeamForPeer must reset beamBootstrapped when Phoenix restarts during cold boot"
  );
});

test("20.R8 Regression: beam_demo_upgrades never clobbers Postgres apps or user/AI-extended Demo.Tasks / Demo.BoardState", async () => {
  const { pathToFileURL } = await import("node:url");
  const { DEMO_BOARD_STATE_UPGRADE_ELIXIR, DEMO_TASKS_UPGRADE_ELIXIR } = await import(
    pathToFileURL(path.join(ROOT, "public/__phx/cluster/beam_demo_upgrades.js")).href
  );

  assert.ok(
    DEMO_TASKS_UPGRADE_ELIXIR.includes("Demo.Repo.__adapter__() == Ecto.Adapters.SQLite3"),
    "DEMO_TASKS_UPGRADE_ELIXIR must skip PostgreSQL apps completely"
  );
  assert.ok(
    DEMO_TASKS_UPGRADE_ELIXIR.includes("MapSet.subset?(actual_tasks_exports, stock_tasks_exports)"),
    "DEMO_TASKS_UPGRADE_ELIXIR must enforce non-destructive export subset check"
  );
  assert.ok(
    DEMO_BOARD_STATE_UPGRADE_ELIXIR.includes("MapSet.subset?(actual_board_exports, stock_board_exports)"),
    "DEMO_BOARD_STATE_UPGRADE_ELIXIR must enforce non-destructive export subset check"
  );
  assert.ok(
    DEMO_BOARD_STATE_UPGRADE_ELIXIR.includes("Process.whereis(Phoenix.CodeReloader.Server)") &&
      DEMO_TASKS_UPGRADE_ELIXIR.includes("Process.whereis(Phoenix.CodeReloader.Server)"),
    "Both legacy demo upgrades must wait for Phoenix.CodeReloader.Server idle before compiling"
  );

  // Execute the real Elixir templates when host elixir is installed
  const { execFileSync } = await import("node:child_process");
  let hasElixir = false;
  try {
    execFileSync("elixir", ["--version"], { stdio: "ignore" });
    hasElixir = true;
  } catch {}
  if (!hasElixir) return;

  const evalElixirScript = (script) =>
    execFileSync("elixir", ["-e", script], { encoding: "utf8", timeout: 20_000 }).trim();

  // Case A: PostgreSQL + AI-added message_counts/0 (exact Cocoa chat app regression)
  const outPg = evalElixirScript(`
    Code.compiler_options(ignore_module_conflict: true)
    defmodule Demo.Repo do
      def __adapter__, do: Ecto.Adapters.Postgres
    end
    defmodule Demo.Tasks.Task do
      defstruct [:id, :title, :status, :priority]
    end
    defmodule Demo.Tasks do
      def list_tasks, do: []
      def create_task(_a), do: {:ok, nil}
      def cycle_status(t), do: {:ok, t}
      def delete_task(t), do: {:ok, t}
      def get_task(_id), do: nil
      def get_task!(_id), do: nil
      def message_counts, do: %{3 => 3}
    end
    ${DEMO_TASKS_UPGRADE_ELIXIR}
    IO.puts(inspect({function_exported?(Demo.Tasks, :message_counts, 0), function_exported?(Demo.Tasks, :cluster_aware?, 0), Demo.Tasks.message_counts()}))
  `);
  assert.ok(outPg.endsWith("{true, false, %{3 => 3}}"), `Postgres custom Demo.Tasks clobbered: ${outPg}`);

  // Case B: SQLite + AI-added message_counts/0 must also NOT be clobbered
  const outSqliteCustom = evalElixirScript(`
    Code.compiler_options(ignore_module_conflict: true)
    defmodule Demo.Repo do
      def __adapter__, do: Ecto.Adapters.SQLite3
    end
    defmodule Demo.Tasks.Task do
      defstruct [:id, :title, :status, :priority]
    end
    defmodule Demo.Tasks do
      def list_tasks, do: []
      def create_task(_a), do: {:ok, nil}
      def cycle_status(t), do: {:ok, t}
      def delete_task(t), do: {:ok, t}
      def get_task(_id), do: nil
      def get_task!(_id), do: nil
      def message_counts, do: %{1 => 2}
    end
    ${DEMO_TASKS_UPGRADE_ELIXIR}
    IO.puts(inspect({function_exported?(Demo.Tasks, :message_counts, 0), function_exported?(Demo.Tasks, :cluster_aware?, 0)}))
  `);
  assert.ok(outSqliteCustom.endsWith("{true, false}"), `SQLite custom Demo.Tasks clobbered: ${outSqliteCustom}`);

  // Case C: Custom Demo.BoardState with extra function must NOT be clobbered; stock Demo.BoardState IS upgraded
  const outBoardCustom = evalElixirScript(`
    Code.compiler_options(ignore_module_conflict: true)
    defmodule Demo.BoardState do
      use GenServer
      def start_link(_opts \\\\ []), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
      def get_state, do: %{counter: 0, online: 0}
      def join(_pid), do: %{counter: 0, online: 1}
      def adjust_counter(d), do: d
      def typing_users, do: [:alice]
      @impl true
      def init(:ok), do: {:ok, %{counter: 0, refs: %{}, pids: %{}}}
    end
    {:ok, _} = Demo.BoardState.start_link()
    ${DEMO_BOARD_STATE_UPGRADE_ELIXIR}
    IO.puts(inspect({function_exported?(Demo.BoardState, :typing_users, 0), function_exported?(Demo.BoardState, :cluster_aware?, 0)}))
  `);
  assert.ok(outBoardCustom.endsWith("{true, false}"), `Custom Demo.BoardState clobbered: ${outBoardCustom}`);

  const outBoardStock = evalElixirScript(`
    Code.compiler_options(ignore_module_conflict: true)
    defmodule Demo.BoardState do
      use GenServer
      def start_link(_opts \\\\ []), do: GenServer.start_link(__MODULE__, :ok, name: __MODULE__)
      def get_state, do: %{counter: 0, online: 0}
      def join(_pid), do: %{counter: 0, online: 1}
      def adjust_counter(d), do: d
      @impl true
      def init(:ok), do: {:ok, %{counter: 0, refs: %{}, pids: %{}}}
    end
    {:ok, _} = Demo.BoardState.start_link()
    ${DEMO_BOARD_STATE_UPGRADE_ELIXIR}
    IO.puts(inspect({function_exported?(Demo.BoardState, :cluster_aware?, 0), function_exported?(Demo.BoardState, :enable_cluster_sync, 0)}))
  `);
  assert.ok(outBoardStock.endsWith("{true, true}"), `Stock Demo.BoardState failed to upgrade: ${outBoardStock}`);
});
