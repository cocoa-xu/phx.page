import test from "node:test";
import assert from "node:assert/strict";

import * as cryptoCore from "../../public/cluster_crypto.js";
import { createClusterMesh } from "../../public/cluster_mesh.js";
import {
  MESH_MSG_DB_STATUS,
  POSTGRES_HA_APP_PORT,
  POSTGRES_HA_REPL_PORT,
  STREAM_INITIAL_CREDIT_BYTES,
} from "../../public/__phx/cluster/mesh_codec.js";
import { defaultAllowedPortsForRole } from "../../public/__phx/cluster/policy_controller.js";
import { createMockRtcEnvironment, waitUntil } from "../helpers/cluster_fixtures.mjs";

function makeControllablePipe() {
  let rxCtrl = null;
  const readable = new ReadableStream({
    start(c) { rxCtrl = c; },
  });
  let paused = false;
  let resumeFn = null;
  const received = [];
  let totalReceived = 0;
  let closed = false;
  const writable = new WritableStream({
    async write(chunk) {
      const copy = new Uint8Array(chunk);
      if (paused) {
        await new Promise((r) => { resumeFn = r; });
      }
      received.push(copy);
      totalReceived += copy.byteLength;
    },
    close() { closed = true; },
  });
  return {
    duplex: { readable, writable, close() { closed = true; try { rxCtrl?.close(); } catch {} } },
    push(bytes) { rxCtrl.enqueue(bytes); },
    endPush() { try { rxCtrl.close(); } catch {} },
    pauseWrites() { paused = true; },
    resumeWrites() {
      paused = false;
      const fn = resumeFn;
      resumeFn = null;
      fn?.();
    },
    get totalReceived() { return totalReceived; },
    get received() { return received; },
    get closed() { return closed; },
  };
}

async function setupTwoNodeMesh() {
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
    allowedPorts: defaultAllowedPortsForRole("control"),
  });
  const certB = cryptoCore.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: nB.nodeId,
    nodePubKeyB64: nB.nodePubKeyB64,
    role: "web",
    variant: "blue",
    label: "node-2",
    meshIp: "10.42.0.2",
    allowedPorts: defaultAllowedPortsForRole("web"),
  });

  const { MockRTCPeerConnection } = createMockRtcEnvironment();
  let meshA;
  let meshB;

  const evalStub = async () => "ok";
  meshA = createClusterMesh({
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    evalElixir: evalStub,
    deferBeamBootstrap: true,
    sendNodeSignal: (to, payload) => {
      if (to === nB.nodeId) void meshB.handleNodeSignal(nA.nodeId, payload);
    },
  });
  meshB = createClusterMesh({
    RTCPeerConnectionImpl: MockRTCPeerConnection,
    evalElixir: evalStub,
    deferBeamBootstrap: true,
    sendNodeSignal: (to, payload) => {
      if (to === nA.nodeId) void meshA.handleNodeSignal(nB.nodeId, payload);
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

  const topo = [
    { nodeId: nA.nodeId, role: "control" },
    { nodeId: nB.nodeId, role: "web" },
  ];
  meshA.syncTopology(topo);
  meshB.syncTopology(topo);

  await waitUntil(
    () => meshA.getOnlinePqcPeers().some((p) => p.nodeId === nB.nodeId && p.bulkReady) &&
      meshB.getOnlinePqcPeers().some((p) => p.nodeId === nA.nodeId && p.bulkReady),
    5000,
    "Both peers must establish PQC + mesh-bulk channels"
  );

  return { nA, nB, meshA, meshB };
}

test("M3.1 mesh-bulk independent AEAD channel + credit flow control pauses at 512 KiB and refills on drain without closing (port 5434 & 5433)", async () => {
  const { nA, nB, meshA, meshB } = await setupTwoNodeMesh();
  try {
    for (const targetPort of [POSTGRES_HA_REPL_PORT, POSTGRES_HA_APP_PORT]) {
      const serverPipe = makeControllablePipe();
      serverPipe.pauseWrites();

      meshA.setDbHaHooks({
        disableLegacyPgTunnel: true,
        getHaPortPolicy: () => ({
          localHaAppAllowed: true,
          localHaReplAllowed: true,
          charterAllowsAppPeer: true,
          charterAllowsReplPeer: true,
        }),
        onInboundHaStream: (_peer, _sid, port) => {
          assert.equal(port, targetPort);
          return serverPipe.duplex;
        },
      });

      const clientPipe = makeControllablePipe();
      const sid = meshB.openOutboundHaStream(nA.nodeId, targetPort, clientPipe.duplex);
      assert.ok(Number.isInteger(sid) && sid > 0);

      // Push 1 MiB (2x initial 512 KiB credit window) then close cleanly
      const totalBytes = 1024 * 1024;
      const chunkSize = 16 * 1024;
      const expected = new Uint8Array(totalBytes);
      for (let i = 0; i < totalBytes; i += 1) expected[i] = (i * 31 + targetPort) & 0xff;
      for (let off = 0; off < totalBytes; off += chunkSize) {
        clientPipe.push(expected.subarray(off, off + chunkSize));
      }
      clientPipe.endPush();

      // Give sender time to hit credit cap while receiver sink is paused
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(serverPipe.closed, false, `Stream on port ${targetPort} must NOT close while backpressured`);
      assert.ok(serverPipe.totalReceived <= STREAM_INITIAL_CREDIT_BYTES, "Receiver must stay within paused credit window");

      // Resume draining -> credit refills -> all 1 MiB arrives in exact order BEFORE close
      serverPipe.resumeWrites();
      await waitUntil(() => serverPipe.closed, 5000, `Stream on port ${targetPort} must drain and close cleanly`);
      assert.equal(serverPipe.totalReceived, totalBytes, `All 1 MiB must arrive BEFORE CLOSE on port ${targetPort}`);

      // Verify exact byte-for-byte integrity (proves independent bulk AEAD + in-order delivery)
      let pos = 0;
      for (const part of serverPipe.received) {
        for (let i = 0; i < part.byteLength; i += 1) {
          assert.equal(part[i], expected[pos], `Byte mismatch at offset ${pos} on port ${targetPort}`);
          pos += 1;
        }
      }
    }
  } finally {
    meshA.stop();
    meshB.stop();
  }
});

test("M3.2 DB HA JSON dispatch (0x30) and port ACL blocking when HA policy denies", async () => {
  const { nA, nB, meshA, meshB } = await setupTwoNodeMesh();
  try {
    const receivedFrames = [];
    meshA.setDbHaHooks({
      disableLegacyPgTunnel: true,
      getHaPortPolicy: () => ({
        localHaAppAllowed: false,
        localHaReplAllowed: false,
        charterAllowsAppPeer: false,
        charterAllowsReplPeer: false,
      }),
      onInboundHaStream: () => {
        throw new Error("Should never invoke onInboundHaStream when ACL denies");
      },
      onDbFrame: (frame) => receivedFrames.push(frame),
    });

    // JSON DB status frame succeeds over PQC AEAD
    assert.equal(meshB.sendDbJson(nA.nodeId, MESH_MSG_DB_STATUS, { dbEpoch: 3, fsmState: "REPLICA_STREAMING" }), true);
    await waitUntil(() => receivedFrames.length === 1, 3000, "DB status frame must arrive");
    assert.equal(receivedFrames[0].peerId, nB.nodeId);
    assert.equal(receivedFrames[0].data.dbEpoch, 3);

    // Outbound stream to disallowed port 5434 is rejected cleanly (OPEN_ERR closes client pipe)
    const deniedPipe = makeControllablePipe();
    meshB.openOutboundHaStream(nA.nodeId, POSTGRES_HA_REPL_PORT, deniedPipe.duplex);
    await waitUntil(() => deniedPipe.closed, 3000, "Denied port 5434 stream must close via OPEN_ERR");
  } finally {
    meshA.stop();
    meshB.stop();
  }
});
