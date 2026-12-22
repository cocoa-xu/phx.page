import test from "node:test";
import assert from "node:assert/strict";
import * as browserCrypto from "../../public/cluster_crypto.js";
import * as workerVerify from "../../infra/signal-worker/src/cluster_verify.js";

test("verify_core golden parity across browser cluster_crypto.js and worker cluster_verify.js", () => {
  const root = browserCrypto.generateClusterRoot();
  const rootPub = browserCrypto.base64UrlToBytes(root.rootPubKeyB64);
  const rootSec = browserCrypto.base64UrlToBytes(root.rootSecretKeyB64);
  const node = browserCrypto.generateNodeIdentity();
  const nodePub = browserCrypto.base64UrlToBytes(node.nodePubKeyB64);
  const nodeSec = browserCrypto.base64UrlToBytes(node.nodeSecretKeyB64);

  // 1. Deterministic ID and 2-stage knock parity
  assert.equal(workerVerify.deriveClusterId(rootPub), root.clusterId);
  assert.equal(workerVerify.deriveNodeId(nodePub), node.nodeId);
  const tokB = browserCrypto.computeClusterViewerKnockToken(root.clusterId, root.viewerKey);
  const tokW = workerVerify.computeClusterViewerKnockToken(root.clusterId, root.viewerKey);
  assert.equal(tokB, tokW);
  assert.equal(
    browserCrypto.computeClusterViewerKnockHash(root.clusterId, root.viewerKey),
    workerVerify.hashClusterViewerKnockToken(tokW)
  );
  const enroll = browserCrypto.generateEnrollmentSecret();
  assert.equal(
    browserCrypto.computeEnrollKnockHash(enroll.enrollSecret),
    workerVerify.hashEnrollKnockToken(workerVerify.computeEnrollKnockToken(enroll.enrollSecret))
  );

  // 2. Certificate, challenge, revocation, routing policy, viewer key policy, and enroll proof parity
  const now = Date.now();
  const cert = browserCrypto.signNodeCertificate(rootSec, rootPub, {
    clusterId: root.clusterId,
    nodeId: node.nodeId,
    nodePubKeyB64: node.nodePubKeyB64,
    role: "web",
    variant: "blue",
    label: "node-1",
    meshIp: "10.42.0.1",
    issuedAt: now,
    notBefore: now - 1000,
    expiresAt: now + 60_000,
  });
  assert.equal(browserCrypto.verifyNodeCertificate(cert, { expectedClusterId: root.clusterId, now }).ok, true);
  assert.equal(workerVerify.verifyNodeCertificate(cert, { expectedClusterId: root.clusterId, now }).ok, true);

  const chSig = browserCrypto.signChallenge(nodeSec, {
    purpose: "cluster-node-auth",
    clusterId: root.clusterId,
    nodeId: node.nodeId,
    nonce: "abcdef1234567890abcd",
    ts: now,
  });
  const chOpts = { purpose: "cluster-node-auth", clusterId: root.clusterId, nodeId: node.nodeId, nonce: "abcdef1234567890abcd", ts: now, now };
  assert.equal(browserCrypto.verifyChallenge(chSig, nodePub, chOpts).ok, true);
  assert.equal(workerVerify.verifyChallenge(chSig, nodePub, chOpts).ok, true);

  const rev = browserCrypto.signRevocationList(rootSec, rootPub, {
    clusterId: root.clusterId,
    epoch: 2,
    revokedNodeIds: [node.nodeId],
    updatedAt: now,
  });
  assert.equal(browserCrypto.verifyRevocationList(rev, { expectedClusterId: root.clusterId, expectedRootPubHash: root.rootPubHash }).ok, true);
  assert.equal(workerVerify.verifyRevocationList(rev, { expectedClusterId: root.clusterId }).ok, true);

  // 3a. verifyRevocationList expectedRootPubHash enforced identically by browser and worker
  const wrongHash = "0".repeat(128);
  assert.equal(
    browserCrypto.verifyRevocationList(rev, { expectedClusterId: root.clusterId, expectedRootPubHash: wrongHash }).ok,
    false
  );
  assert.equal(
    workerVerify.verifyRevocationList(rev, { expectedClusterId: root.clusterId, expectedRootPubHash: wrongHash }).ok,
    false
  );

  // 3b. verifyRoutingPolicy rejects nodeSlots: null identically in browser and worker
  const validPolicy = browserCrypto.signRoutingPolicy(rootSec, rootPub, {
    clusterId: root.clusterId,
    policyEpoch: 1,
    mode: "blue-green",
    activeVariant: "blue",
    weights: { blue: 100 },
    sticky: true,
    pinnedNodeId: null,
    updatedAt: now,
  });
  assert.equal(browserCrypto.verifyRoutingPolicy(validPolicy, { expectedClusterId: root.clusterId }).ok, true);
  assert.equal(workerVerify.verifyRoutingPolicy(validPolicy, { expectedClusterId: root.clusterId }).ok, true);
  const nullSlotsPolicy = {
    payload: { ...validPolicy.payload, nodeSlots: null },
    sigB64: validPolicy.sigB64,
  };
  assert.equal(browserCrypto.verifyRoutingPolicy(nullSlotsPolicy, { expectedClusterId: root.clusterId }).ok, false);
  assert.equal(workerVerify.verifyRoutingPolicy(nullSlotsPolicy, { expectedClusterId: root.clusterId }).ok, false);

  // 3c. selectRouteTarget enforces unified default capacity=10 and supports Infinity uncapped override
  const busyNodes = [{ nodeId: node.nodeId, role: "web", variant: "blue", healthy: true, viewerCount: 15 }];
  assert.equal(browserCrypto.selectRouteTarget(validPolicy, busyNodes), null);
  assert.equal(workerVerify.selectRouteTarget(validPolicy, busyNodes), null);
  assert.equal(browserCrypto.selectRouteTarget(validPolicy, busyNodes, { maxViewersPerNode: Infinity })?.nodeId, node.nodeId);
  assert.equal(workerVerify.selectRouteTarget(validPolicy, busyNodes, { maxViewersPerNode: Infinity })?.nodeId, node.nodeId);
});
