import test from "node:test";
import assert from "node:assert/strict";
import * as cryptoCore from "../../public/cluster_crypto.js";
import { createClusterMesh, erlNodeFullName } from "../../public/cluster_mesh.js";

function createInMemoryRtcPair() {
  const pcRegistry = new Map();
  let nextPcId = 1;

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

  class MockPc {
    constructor() {
      this._id = `pc_${nextPcId++}`;
      this.connectionState = "new";
      this.onicecandidate = null;
      this.onconnectionstatechange = null;
      this.ondatachannel = null;
      this._dcs = [];
      pcRegistry.set(this._id, this);
    }
    createDataChannel(label) {
      const dc = new MockDc(label);
      this._dcs.push(dc);
      this._dc = this._dcs[0];
      return dc;
    }
    async createOffer() {
      return { type: "offer", sdp: `offer:${this._id}` };
    }
    async createAnswer() {
      return { type: "answer", sdp: `answer:${this._id}` };
    }
    async setLocalDescription() {}
    async setRemoteDescription(desc) {
      if (desc.type === "offer") {
        const offerId = desc.sdp.slice("offer:".length);
        const initPc = pcRegistry.get(offerId);
        if (initPc && initPc._dcs.length) {
          const pairs = initPc._dcs.map((ldc) => {
            const rdc = new MockDc(ldc.label);
            ldc.peer = rdc;
            rdc.peer = ldc;
            this._dcs.push(rdc);
            return [ldc, rdc];
          });
          this._dc = this._dcs[0];
          queueMicrotask(() => {
            for (const [ldc, rdc] of pairs) {
              this.ondatachannel?.({ channel: rdc });
              ldc.readyState = "open";
              rdc.readyState = "open";
              ldc.onopen?.();
              rdc.onopen?.();
            }
          });
        }
      }
    }
    async addIceCandidate() {}
    close() {
      this.connectionState = "closed";
      for (const dc of this._dcs) dc.close();
    }
  }

  return MockPc;
}

async function waitUntil(pred, timeoutMs = 2000, stepMs = 15) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return true;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  return Boolean(pred());
}

test("cluster_mesh prepareLocalBeamForPeer recovers from stale BEAM error without ReferenceError", async () => {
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

  const MockPc = createInMemoryRtcPair();
  const unhandledErrors = [];
  const onUnhandled = (err) => unhandledErrors.push(err);
  process.on("unhandledRejection", onUnhandled);

  const vmStub = {
    vsock: { listen() { return { close() {} }; } },
    async exec() { return { exitCode: 0, stdout: "", stderr: "" }; },
  };

  let prepareCallsA = 0;
  let bootstrapCallsA = 0;
  const evalA = async (code) => {
    if (code.includes("ensure_distributed")) {
      bootstrapCallsA += 1;
      return `MESH_BOOT_OK:${erlNodeFullName(nA.nodeId)}`;
    }
    if (code.includes("PhxPage.ClusterMesh.prepare_peer(")) {
      prepareCallsA += 1;
      if (prepareCallsA === 1) {
        // Trigger catch-path stale BEAM reset (previously threw ReferenceError on undeclared beamNodeName)
        throw new Error("** (UndefinedFunctionError) function PhxPage.ClusterMesh.prepare_peer/4 is undefined");
      }
      if (prepareCallsA === 2) {
        // Trigger return-text stale BEAM reset path too
        return "** (UndefinedFunctionError) function PhxPage.ClusterMesh.prepare_peer/4 is undefined";
      }
      return `MESH_PREPARED:n_${nB.nodeId}`;
    }
    if (code.includes("connect_peer")) return `MESH_LINKED:n_${nB.nodeId}`;
    return "OK";
  };

  const evalB = async (code) => {
    if (code.includes("ensure_distributed")) return `MESH_BOOT_OK:${erlNodeFullName(nB.nodeId)}`;
    if (code.includes("prepare_peer")) return `MESH_PREPARED:n_${nA.nodeId}`;
    if (code.includes("connect_peer")) return `MESH_LINKED:n_${nA.nodeId}`;
    return "OK";
  };

  let meshA;
  let meshB;
  meshA = createClusterMesh({
    getVm: () => vmStub,
    RTCPeerConnectionImpl: MockPc,
    evalElixir: evalA,
    sendNodeSignal: (to, payload) => {
      if (to === nB.nodeId) void meshB.handleNodeSignal(nA.nodeId, payload);
    },
    log: () => {},
  });
  meshB = createClusterMesh({
    getVm: () => vmStub,
    RTCPeerConnectionImpl: MockPc,
    evalElixir: evalB,
    sendNodeSignal: (to, payload) => {
      if (to === nA.nodeId) void meshA.handleNodeSignal(nB.nodeId, payload);
    },
    log: () => {},
  });

  try {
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
    const topology = [{ nodeId: nA.nodeId }, { nodeId: nB.nodeId }];
    meshA.syncTopology(topology);
    meshB.syncTopology(topology);

    const recovered = await waitUntil(() => prepareCallsA >= 3 && meshA.getStatus().beamLinkedCount === 1, 5000);
    assert.equal(recovered, true, `Expected prepare_peer to recover across both stale branches (calls=${prepareCallsA}, boot=${bootstrapCallsA})`);
    assert.ok(bootstrapCallsA >= 3, `Expected >= 3 BEAM bootstraps after 2 stale resets, got ${bootstrapCallsA}`);
    assert.equal(
      unhandledErrors.length,
      0,
      `Expected zero unhandled rejections/ReferenceErrors, got: ${unhandledErrors.map((e) => e?.message).join("; ")}`
    );
  } finally {
    process.off("unhandledRejection", onUnhandled);
    meshA.stop();
    meshB.stop();
  }
});
