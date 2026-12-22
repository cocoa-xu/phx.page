import path from "node:path";
import { fileURLToPath } from "node:url";
import * as cryptoCore from "../../public/cluster_crypto.js";
import * as workerVerify from "../../infra/signal-worker/src/cluster_verify.js";
import * as codeSync from "../../public/cluster_code_sync.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(__dirname, "../..");

export const NOW = 1_780_000_000_000;
export const clusterRoot = cryptoCore.generateClusterRoot(NOW);
export const rootPubBytes = cryptoCore.base64UrlToBytes(clusterRoot.rootPubKeyB64);
export const rootSecBytes = cryptoCore.base64UrlToBytes(clusterRoot.rootSecretKeyB64);

export const controlNode = cryptoCore.generateNodeIdentity(NOW);
export const controlPubBytes = cryptoCore.base64UrlToBytes(controlNode.nodePubKeyB64);
export const controlSecBytes = cryptoCore.base64UrlToBytes(controlNode.nodeSecretKeyB64);

export const webNodeBlue = cryptoCore.generateNodeIdentity(NOW);
export const webBluePubBytes = cryptoCore.base64UrlToBytes(webNodeBlue.nodePubKeyB64);
export const webBlueSecBytes = cryptoCore.base64UrlToBytes(webNodeBlue.nodeSecretKeyB64);

export const webNodeGreen = cryptoCore.generateNodeIdentity(NOW);
export const webGreenPubBytes = cryptoCore.base64UrlToBytes(webNodeGreen.nodePubKeyB64);

export const otherRoot = cryptoCore.generateClusterRoot(NOW);
export const otherRootPubBytes = cryptoCore.base64UrlToBytes(otherRoot.rootPubKeyB64);
export const otherRootSecBytes = cryptoCore.base64UrlToBytes(otherRoot.rootSecretKeyB64);

export const controlCert = cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, {
  nodePubKeyBytes: controlPubBytes,
  label: "control-1",
  role: "control",
  variant: "primary",
  meshIp: "10.42.0.1",
  allowedPorts: [4000, 4369],
  issuedAt: NOW,
  notBefore: NOW,
  expiresAt: NOW + 3_600_000,
  revocationEpoch: 2,
});

export const webBlueCert = cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, {
  nodePubKeyBytes: webBluePubBytes,
  label: "web-blue-1",
  role: "web",
  variant: "blue",
  meshIp: "10.42.0.10",
  allowedPorts: [4000],
  issuedAt: NOW,
  notBefore: NOW,
  expiresAt: NOW + 3_600_000,
  revocationEpoch: 2,
});

export const revListV2 = cryptoCore.signRevocationList(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  epoch: 2,
  revokedNodeIds: [webNodeGreen.nodeId, webNodeGreen.nodeId],
  updatedAt: NOW,
});

export const revListV3 = cryptoCore.signRevocationList(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  epoch: 3,
  revokedNodeIds: [webNodeGreen.nodeId],
  updatedAt: NOW + 5000,
});

export const policyBlueGreen = cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  policyEpoch: 4,
  mode: "blue-green",
  activeVariant: "blue",
  weights: { blue: 100, green: 0 },
  sticky: true,
  pinnedNodeId: null,
  updatedAt: NOW,
});

export const policyAbWeighted = cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  policyEpoch: 5,
  mode: "ab-weighted",
  activeVariant: "blue",
  weights: { blue: 80, green: 20 },
  sticky: true,
  pinnedNodeId: null,
  updatedAt: NOW + 1000,
});

export function createMockDomDoc() {
  return {
    createElementNS(ns, tag) {
      const attrs = new Map();
      const children = [];
      return {
        namespaceURI: ns,
        tagName: tag,
        attrs,
        children,
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        getAttribute(k) {
          return attrs.get(k) ?? null;
        },
        appendChild(ch) {
          children.push(ch);
          return ch;
        },
      };
    },
  };
}

export function createMockRtcEnvironment() {
  let pcSeq = 1;
  const peersBySdpId = new Map();

  class MockDataChannel {
    constructor(label) {
      this.label = label;
      this.binaryType = "arraybuffer";
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this.peer = null;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      this._listeners = new Map();
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, new Set());
      this._listeners.get(type).add(fn);
    }
    removeEventListener(type, fn) {
      this._listeners.get(type)?.delete(fn);
    }
    _emit(type, ev) {
      const handler = this[`on${type}`];
      if (typeof handler === "function") handler(ev);
      for (const fn of this._listeners.get(type) || []) fn(ev);
    }
    _open() {
      if (this.readyState === "open") return;
      this.readyState = "open";
      this._emit("open", {});
    }
    send(data) {
      if (this.readyState !== "open") throw new Error("MockDataChannel not open");
      const copy = data instanceof Uint8Array
        ? new Uint8Array(data)
        : data instanceof ArrayBuffer
          ? new Uint8Array(data.slice(0))
          : data;
      queueMicrotask(() => {
        if (this.peer && this.peer.readyState === "open") {
          this.peer._emit("message", { data: copy });
        }
      });
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      this._emit("close", {});
      if (this.peer && this.peer.readyState !== "closed") {
        const p = this.peer;
        queueMicrotask(() => p.close());
      }
    }
  }

  class MockRTCPeerConnection {
    constructor() {
      this.id = `pc_${pcSeq++}`;
      this.localDescription = null;
      this.remoteDescription = null;
      this.iceConnectionState = "new";
      this.connectionState = "new";
      this.onicecandidate = null;
      this.ondatachannel = null;
      this.oniceconnectionstatechange = null;
      this.onconnectionstatechange = null;
      this._localChannels = [];
      this._remotePc = null;
      peersBySdpId.set(this.id, this);
    }
    createDataChannel(label) {
      const dc = new MockDataChannel(label);
      this._localChannels.push(dc);
      return dc;
    }
    async createOffer() {
      const fp = "AA:".repeat(31) + "AA";
      return { type: "offer", sdp: `v=0\r\na=fingerprint:sha-256 ${fp}\r\na=mock-pc:${this.id}\r\n` };
    }
    async createAnswer() {
      const fp = "BB:".repeat(31) + "BB";
      return { type: "answer", sdp: `v=0\r\na=fingerprint:sha-256 ${fp}\r\na=mock-pc:${this.id}\r\n` };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription(desc) {
      this.remoteDescription = desc;
      const m = /a=mock-pc:(pc_\d+)/.exec(desc?.sdp || "");
      if (m) {
        const remote = peersBySdpId.get(m[1]);
        if (remote) {
          this._remotePc = remote;
          remote._remotePc = this;
          if (desc.type === "answer") {
            queueMicrotask(() => {
              for (const localDc of this._localChannels) {
                const remoteDc = new MockDataChannel(localDc.label);
                localDc.peer = remoteDc;
                remoteDc.peer = localDc;
                remote.ondatachannel?.({ channel: remoteDc });
                localDc._open();
                remoteDc._open();
              }
            });
          }
        }
      }
    }
    async addIceCandidate() {}
    close() {
      this.iceConnectionState = "closed";
      this.connectionState = "closed";
      for (const dc of this._localChannels) {
        try { dc.close(); } catch {}
      }
    }
  }

  return { MockRTCPeerConnection };
}

export function createMockEnrollSignaling() {
  const rooms = new Map(); // enrollId -> { enrollKnockHash, burned, controllerWs, joinerWs, expiresAt }
  let burnCount = 0;

  class MockEnrollWebSocket {
    constructor(url) {
      this.url = url;
      this.readyState = 0;
      this.onopen = null;
      this.onmessage = null;
      this.onclose = null;
      this.onerror = null;
      const u = new URL(url);
      this.enrollId = u.searchParams.get("enroll");
      this.role = u.searchParams.get("role");
      this.clusterId = u.searchParams.get("clusterId");
      queueMicrotask(() => {
        this.readyState = 1;
        this.onopen?.({});
      });
    }
    _recv(obj) {
      if (this.readyState !== 1) return;
      queueMicrotask(() => {
        if (this.readyState === 1) {
          this.onmessage?.({ data: JSON.stringify(obj) });
        }
      });
    }
    send(raw) {
      if (this.readyState !== 1) return;
      const msg = JSON.parse(String(raw));
      if (msg.type === "enroll-open" && this.role === "controller") {
        if (!this.clusterId || msg.clusterId !== this.clusterId) {
          this._recv({ type: "error", code: "cluster_mismatch", message: "Cluster ID mismatch" });
          queueMicrotask(() => this.close(1008, "Cluster mismatch"));
          return;
        }
        const proofCheck = workerVerify.verifyEnrollOpenProof(
          { rootPubKeyB64: msg.rootPubKeyB64, enrollOpenSigB64: msg.enrollOpenSigB64 },
          {
            expectedEnrollId: this.enrollId,
            expectedEnrollKnockHash: msg.enrollKnockHash,
            expectedClusterId: this.clusterId,
          }
        );
        if (!proofCheck.ok) {
          this._recv({ type: "error", code: "auth_failed", message: proofCheck.error });
          queueMicrotask(() => this.close(1008, "Auth failed"));
          return;
        }
        const expiresAt = Date.now() + (msg.ttlMs || 300_000);
        rooms.set(this.enrollId, {
          enrollKnockHash: msg.enrollKnockHash,
          clusterId: this.clusterId,
          burned: false,
          controllerWs: this,
          joinerWs: null,
          expiresAt,
        });
        this._recv({ type: "enroll-ready", enrollId: this.enrollId, expiresAt, iceServers: [] });
        return;
      }
      if (msg.type === "enroll-join" && this.role === "joiner") {
        const room = rooms.get(this.enrollId);
        if (!room || room.burned) {
          this._recv({ type: "error", code: "not_found", message: "Enrollment invite burned or not found" });
          queueMicrotask(() => this.close(1008, "Invite burned"));
          return;
        }
        const computedHash = cryptoCore.sha512Hex(`phx-enroll-knock-hash-v1:${msg.enrollKnockToken}`);
        if (computedHash !== room.enrollKnockHash) {
          this._recv({ type: "error", code: "unauthorized", message: "Invalid enrollment knock token" });
          queueMicrotask(() => this.close(1008, "Unauthorized"));
          return;
        }
        room.joinerWs = this;
        this._recv({ type: "enroll-joined", enrollId: this.enrollId, iceServers: [] });
        room.controllerWs?._recv({ type: "enroll-peer-joined", enrollId: this.enrollId });
        return;
      }
      if (msg.type === "signal") {
        const room = rooms.get(this.enrollId);
        if (!room) return;
        const target = this.role === "controller" ? room.joinerWs : room.controllerWs;
        target?._recv({ type: "signal", payload: msg.payload });
        return;
      }
      if (msg.type === "enroll-burn" && this.role === "controller") {
        const room = rooms.get(this.enrollId);
        if (room && !room.burned) {
          room.burned = true;
          burnCount += 1;
        }
      }
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.onclose?.({});
    }
  }

  return {
    MockEnrollWebSocket,
    getBurnCount: () => burnCount,
    getRoom: (id) => rooms.get(id),
  };
}

export function createSimulatedCodeSyncCluster({
  clusterId = clusterRoot.clusterId,
  expectedRootPubHash = clusterRoot.rootPubHash,
  routingPolicy,
  nowFn = () => NOW,
  engineOpts = {},
} = {}) {
  const nodes = new Map();
  const frameLog = [];
  const partitions = new Set(); // "a|b" blocked pairs

  const pairKey = (a, b) => (a < b ? `${a}|${b}` : `${b}|${a}`);
  const isPartitioned = (a, b) => partitions.has(pairKey(a, b));

  function makeVm(initialFiles = {}) {
    const files = new Map();
    const enc = new TextEncoder();
    for (const [p, content] of Object.entries(initialFiles)) {
      files.set(p, content instanceof Uint8Array ? content.slice() : enc.encode(String(content)));
    }
    let applyHook = null;
    const applyLog = [];

    const scan = async () => {
      const entries = [];
      for (const [p, bytes] of files.entries()) {
        if (!codeSync.isSyncablePath(p)) continue;
        const digest = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
        let hex = "";
        for (let i = 0; i < digest.length; i++) hex += digest[i].toString(16).padStart(2, "0");
        entries.push({ path: p, size: bytes.byteLength, sha256: hex });
      }
      entries.sort((a, b) => codeSync.compareUtf8Bytes(a.path, b.path));
      const codeHash = codeSync.computeCodeHash(entries);
      return { entries, codeHash, skippedOversize: [] };
    };

    return {
      files,
      applyLog,
      setApplyHook(fn) { applyHook = fn; },
      writeFile(p, content) {
        files.set(p, content instanceof Uint8Array ? content.slice() : enc.encode(String(content)));
      },
      deleteFile(p) {
        files.delete(p);
      },
      readText(p) {
        const b = files.get(p);
        return b ? new TextDecoder().decode(b) : null;
      },
      adapter: {
        scanManifest: scan,
        readFileBytes: async (p) => {
          const b = files.get(p);
          if (!b) throw new Error(`ENOENT ${p}`);
          return b.slice();
        },
        applyRemoteCodeBatch: async (batch) => {
          applyLog.push({ version: { ...batch.version }, fileCount: batch.files.length, deletedCount: batch.deleted.length });
          if (applyHook) await applyHook(batch);
          for (const f of batch.files) files.set(f.path, f.bytes.slice());
          for (const d of batch.deleted) files.delete(d);
        },
      },
    };
  }

  function addNode({
    nodeId,
    role = "web",
    variant = "blue",
    isController = role === "control",
    files = {},
    signRebaseCmd = null,
    extraOpts = {},
  }) {
    const vm = makeVm(files);
    const transport = {
      sendFrame: async (peerId, msgType, streamId, payload, opts = {}) => {
        if (isPartitioned(nodeId, peerId)) return false;
        const target = nodes.get(peerId);
        if (!target) return false;
        frameLog.push({ from: nodeId, to: peerId, msgType, streamId, bytes: payload.byteLength, bulk: Boolean(opts.bulk) });
        queueMicrotask(() => {
          if (!isPartitioned(nodeId, peerId) && nodes.has(peerId)) {
            void target.engine.handleIncomingFrame({
              peerId: nodeId,
              peerRole: role,
              peerVariant: variant,
              msgType,
              streamId,
              payload: payload.slice(),
            });
          }
        });
        return true;
      },
      broadcastFrame: async (msgType, payload, { filter = null, bulk = false } = {}) => {
        const sends = [];
        for (const [pid, n] of nodes.entries()) {
          if (pid === nodeId || !codeSync.CODE_SYNC_ROLES.has(n.role)) continue;
          if (isPartitioned(nodeId, pid)) continue;
          if (filter && !filter(pid, { nodeId: pid, role: n.role, variant: n.variant })) continue;
          sends.push(transport.sendFrame(pid, msgType, 0, payload, { bulk }));
        }
        return Promise.all(sends);
      },
      getPeers: () => {
        const out = [];
        for (const [pid, n] of nodes.entries()) {
          if (pid === nodeId || !codeSync.CODE_SYNC_ROLES.has(n.role)) continue;
          if (isPartitioned(nodeId, pid)) continue;
          out.push({ nodeId: pid, role: n.role, variant: n.variant });
        }
        return out;
      },
    };

    const engine = codeSync.createCodeSyncEngine({
      clusterId,
      selfNodeId: nodeId,
      selfRole: role,
      selfVariant: variant,
      isController,
      routingPolicy,
      expectedRootPubHash,
      transport,
      vm: vm.adapter,
      signRebaseCmd,
      verifyRebaseCmd: (payload, sigBytes, opts) => cryptoCore.verifyTagRebaseCmd(payload, sigBytes, opts),
      now: nowFn,
      joinSettleMs: 30,
      deltaGraceMs: 15,
      heartbeatMs: 0,
      ...engineOpts,
      ...extraOpts,
    });

    const entry = { nodeId, role, variant, vm, engine };
    nodes.set(nodeId, entry);
    return entry;
  }

  function connectAll() {
    for (const [aid, a] of nodes.entries()) {
      for (const [bid, b] of nodes.entries()) {
        if (aid === bid || isPartitioned(aid, bid)) continue;
        a.engine.handlePeerConnected({ nodeId: bid, role: b.role, variant: b.variant });
      }
    }
  }

  function partition(groupA, groupB) {
    for (const a of groupA) {
      for (const b of groupB) {
        partitions.add(pairKey(a, b));
        nodes.get(a)?.engine.handlePeerDisconnected(b);
        nodes.get(b)?.engine.handlePeerDisconnected(a);
      }
    }
  }

  function healAll() {
    partitions.clear();
    connectAll();
  }

  function updatePolicy(nextPol) {
    routingPolicy = nextPol;
    for (const n of nodes.values()) {
      n.engine.handleRoutingPolicyUpdate(nextPol);
    }
  }

  function destroyAll() {
    for (const n of nodes.values()) n.engine.destroy();
  }

  return { nodes, frameLog, addNode, connectAll, partition, healAll, updatePolicy, destroyAll };
}

export async function waitUntil(pred, timeoutMs = 2500, stepMs = 10) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return true;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  return Boolean(pred());
}
