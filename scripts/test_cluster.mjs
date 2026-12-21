#!/usr/bin/env node
// ============================================================================
// Post-Quantum Cluster Crypto & Protocol Core Test Suite
// Tests public/cluster_crypto.js and infra/signal-worker/src/cluster_verify.js
// ============================================================================

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as cryptoCore from "../public/cluster_crypto.js";
import * as workerVerify from "../infra/signal-worker/src/cluster_verify.js";
import { createClusterStore, CLUSTER_VAULT_BLOB_FORMAT } from "../public/cluster_store.js";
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
} from "../public/cluster_manager.js";
import { createP2pHost } from "../public/p2p_host.js";
import { createClusterConsole, createClusterJoinDialog } from "../public/cluster_console.js";
import {
  ERLANG_DIST_PORT,
  POSTGRES_MESH_PORT,
  MESH_MSG_OPEN,
  MESH_MSG_DATA,
  encodeMeshFrame,
  decodeMeshFrame,
  isMeshPortAllowedForPeer,
  erlNodeFullName,
  createClusterMesh,
} from "../public/cluster_mesh.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

let passed = 0;
let failed = 0;

async function runTest(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed++;
    console.error(`  FAIL  ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

console.log("Running PQC cluster crypto & protocol test suite...\n");

// ============================================================================
// 1. Static Security, PQC-Only & Punctuation Audits
// ============================================================================

await runTest("1.1 Static audit rejects DOM XSS sinks, Node builtins, and classical-only algorithms", () => {
  const files = [
    "public/cluster_crypto.js",
    "infra/signal-worker/src/cluster_verify.js",
    "public/vendor/pqc_core.min.mjs",
    "infra/signal-worker/src/vendor/pqc_verify.min.mjs",
  ];
  const forbiddenSinks = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
    /\bfrom\s*["']node:/,
  ];
  for (const rel of files) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    for (const rx of forbiddenSinks) {
      assert.equal(rx.test(src), false, `Forbidden pattern ${rx} matched in ${rel}`);
    }
  }

  for (const rel of ["public/cluster_crypto.js", "infra/signal-worker/src/cluster_verify.js"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(/\bed25519\b/i.test(src), false, `Unexpected classical ed25519 in ${rel}`);
    assert.equal(/\bx25519\b/i.test(src), false, `Unexpected classical x25519 in ${rel}`);
    assert.equal(/\becdsa\b/i.test(src), false, `Unexpected classical ecdsa in ${rel}`);
    assert.equal(/\brsa\b/i.test(src), false, `Unexpected classical rsa in ${rel}`);
  }
});

await runTest("1.2 Static audit confirms zero banned UI punctuation in source files", () => {
  const files = [
    "public/cluster_crypto.js",
    "infra/signal-worker/src/cluster_verify.js",
    "scripts/build_pqc_vendor.mjs",
  ];
  const banned = /[\u2014\u2013\u00B7\uFF1A]/; // em dash, en dash, middle dot, fullwidth colon
  for (const rel of files) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(banned.test(src), false, `Banned UI punctuation found in ${rel}`);
  }
});

// ============================================================================
// 2. RFC 8785 JCS & Encoding Primitives
// ============================================================================

await runTest("2.1 jcsStringify canonicalizes objects, arrays, numbers, -0, and rejects non-finite or cyclic values", () => {
  const a = { z: 1, a: [true, false, null, -0, 3.5], m: { b: "hi", a: undefined, c: 2 } };
  const b = { m: { c: 2, b: "hi" }, a: [true, false, null, 0, 3.5], z: 1 };
  const expected = '{"a":[true,false,null,0,3.5],"m":{"b":"hi","c":2},"z":1}';
  assert.equal(cryptoCore.jcsStringify(a), expected);
  assert.equal(cryptoCore.jcsStringify(b), expected);

  assert.throws(() => cryptoCore.jcsStringify(NaN), TypeError);
  assert.throws(() => cryptoCore.jcsStringify(Infinity), TypeError);
  assert.throws(() => cryptoCore.jcsStringify(-Infinity), TypeError);
  const cyclic = {};
  cyclic.self = cyclic;
  assert.throws(() => cryptoCore.jcsStringify(cyclic), TypeError);
});

await runTest("2.2 base32LowerEncode matches RFC 4648 test vectors without padding", () => {
  const enc = new TextEncoder();
  const vectors = [
    ["", ""],
    ["f", "my"],
    ["fo", "mzxq"],
    ["foo", "mzxw6"],
    ["foob", "mzxw6yq"],
    ["fooba", "mzxw6ytb"],
    ["foobar", "mzxw6ytboi"],
  ];
  for (const [input, expected] of vectors) {
    assert.equal(cryptoCore.base32LowerEncode(enc.encode(input)), expected);
  }
});

await runTest("2.3 base64url, hex, and constantTimeEqualBytes round-trip and reject malformed inputs", () => {
  const sample = cryptoCore.randomBytes(67);
  const b64u = cryptoCore.bytesToBase64Url(sample);
  assert.equal(/^[A-Za-z0-9_-]+$/.test(b64u), true);
  assert.deepEqual(cryptoCore.base64UrlToBytes(b64u), sample);
  assert.deepEqual(cryptoCore.base64UrlToBytes(""), new Uint8Array(0));

  assert.throws(() => cryptoCore.base64UrlToBytes("bad+char"));
  assert.throws(() => cryptoCore.base64UrlToBytes("a")); // length % 4 === 1
  assert.throws(() => cryptoCore.base64UrlToBytes("AB")); // non-canonical trailing bits ('A'=0, 'B'=1 -> low 4 bits non-zero)

  const hex = cryptoCore.bytesToHex(sample);
  assert.equal(hex.length, sample.length * 2);
  assert.deepEqual(cryptoCore.hexToBytes(hex), sample);
  assert.throws(() => cryptoCore.hexToBytes("abc"));
  assert.throws(() => cryptoCore.hexToBytes("zzzz"));

  const copy = new Uint8Array(sample);
  assert.equal(cryptoCore.constantTimeEqualBytes(sample, copy), true);
  copy[copy.length - 1] ^= 1;
  assert.equal(cryptoCore.constantTimeEqualBytes(sample, copy), false);
  assert.equal(cryptoCore.constantTimeEqualBytes(sample, sample.subarray(0, 10)), false);
  assert.equal(cryptoCore.constantTimeEqualBytes(sample, "not-bytes"), false);
});

// ============================================================================
// 3. Key Generation & Deterministic Derivations
// ============================================================================

const NOW = 1_780_000_000_000;
const clusterRoot = cryptoCore.generateClusterRoot(NOW);
const rootPubBytes = cryptoCore.base64UrlToBytes(clusterRoot.rootPubKeyB64);
const rootSecBytes = cryptoCore.base64UrlToBytes(clusterRoot.rootSecretKeyB64);

const controlNode = cryptoCore.generateNodeIdentity(NOW);
const controlPubBytes = cryptoCore.base64UrlToBytes(controlNode.nodePubKeyB64);
const controlSecBytes = cryptoCore.base64UrlToBytes(controlNode.nodeSecretKeyB64);

const webNodeBlue = cryptoCore.generateNodeIdentity(NOW);
const webBluePubBytes = cryptoCore.base64UrlToBytes(webNodeBlue.nodePubKeyB64);
const webBlueSecBytes = cryptoCore.base64UrlToBytes(webNodeBlue.nodeSecretKeyB64);

const webNodeGreen = cryptoCore.generateNodeIdentity(NOW);
const webGreenPubBytes = cryptoCore.base64UrlToBytes(webNodeGreen.nodePubKeyB64);

const otherRoot = cryptoCore.generateClusterRoot(NOW);
const otherRootPubBytes = cryptoCore.base64UrlToBytes(otherRoot.rootPubKeyB64);
const otherRootSecBytes = cryptoCore.base64UrlToBytes(otherRoot.rootSecretKeyB64);

await runTest("3.1 generateClusterRoot and generateNodeIdentity produce CNSA 2.0 ML-DSA-87 keys and valid IDs", () => {
  assert.equal(rootPubBytes.length, cryptoCore.ML_DSA_87_PUB_BYTES);
  assert.equal(rootSecBytes.length, cryptoCore.ML_DSA_87_SEC_BYTES);
  assert.match(clusterRoot.clusterId, cryptoCore.CLUSTER_ID_RE);
  assert.equal(cryptoCore.deriveClusterId(rootPubBytes), clusterRoot.clusterId);
  assert.match(clusterRoot.rootPubHash, cryptoCore.SHA512_HEX_RE);
  assert.equal(clusterRoot.rootPubHash, cryptoCore.sha512Hex(rootPubBytes));
  assert.match(clusterRoot.viewerKnockHash, cryptoCore.SHA512_HEX_RE);
  assert.equal(cryptoCore.deriveViewerKnockHash(clusterRoot.viewerKey), clusterRoot.viewerKnockHash);

  assert.equal(controlPubBytes.length, cryptoCore.ML_DSA_87_PUB_BYTES);
  assert.equal(controlSecBytes.length, cryptoCore.ML_DSA_87_SEC_BYTES);
  assert.match(controlNode.nodeId, cryptoCore.NODE_ID_RE);
  assert.equal(cryptoCore.deriveNodeId(controlPubBytes), controlNode.nodeId);

  assert.throws(() => cryptoCore.deriveClusterId(new Uint8Array(32)), TypeError);
  assert.throws(() => cryptoCore.deriveNodeId(new Uint8Array(32)), TypeError);
  assert.throws(() => cryptoCore.deriveViewerKnockHash("short"));
});

await runTest("3.2 deriveEnrollmentIds derives deterministic enrollId and enrollKnockHash", () => {
  const gen = cryptoCore.generateEnrollmentSecret();
  assert.match(gen.enrollId, cryptoCore.ENROLL_ID_RE);
  assert.match(gen.enrollKnockHash, cryptoCore.SHA512_HEX_RE);
  const again = cryptoCore.deriveEnrollmentIds(gen.enrollSecret);
  assert.deepEqual(again, { enrollId: gen.enrollId, enrollKnockHash: gen.enrollKnockHash });
  assert.notEqual(gen.enrollId, cryptoCore.deriveEnrollmentIds(`${gen.enrollSecret}x`).enrollId);
  assert.throws(() => cryptoCore.deriveEnrollmentIds("too-short"));
});

// ============================================================================
// 4. Node Certificates
// ============================================================================

const controlCert = cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, {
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

const webBlueCert = cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, {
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

await runTest("4.1 signNodeCertificate and verifyNodeCertificate succeed on valid certificates and pin rootPubHash", () => {
  const res = cryptoCore.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: clusterRoot.clusterId,
    now: NOW + 1000,
    minEpoch: 2,
    expectedRootPubHash: clusterRoot.rootPubHash,
  });
  assert.equal(res.ok, true);
  assert.equal(res.payload.nodeId, webNodeBlue.nodeId);
  assert.equal(res.payload.role, "web");
  assert.equal(res.payload.variant, "blue");
  assert.deepEqual(res.rootPubKey, rootPubBytes);
  assert.deepEqual(res.nodePubKey, webBluePubBytes);

  // Exact expiry boundary passes
  const atExpiry = cryptoCore.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: clusterRoot.clusterId,
    now: webBlueCert.payload.expiresAt,
  });
  assert.equal(atExpiry.ok, true);
});

await runTest("4.2 verifyNodeCertificate rejects expired certs with zero expiry grace and rejects not-yet-valid certs", () => {
  const expired = cryptoCore.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: clusterRoot.clusterId,
    now: webBlueCert.payload.expiresAt + 1,
  });
  assert.equal(expired.ok, false);
  assert.match(expired.error, /expired/i);

  const tooEarly = cryptoCore.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: clusterRoot.clusterId,
    now: webBlueCert.payload.notBefore - 30_001,
    maxNotBeforeSkewMs: 30_000,
  });
  assert.equal(tooEarly.ok, false);
  assert.match(tooEarly.error, /not yet valid/i);

  // Within allowed clock skew passes
  const withinSkew = cryptoCore.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: clusterRoot.clusterId,
    now: webBlueCert.payload.notBefore - 30_000,
    maxNotBeforeSkewMs: 30_000,
  });
  assert.equal(withinSkew.ok, true);
});

await runTest("4.3 verifyNodeCertificate rejects wrong clusterId, tampered fields, revoked nodeId, stale epoch, and forged root", () => {
  // Wrong expectedClusterId
  const wrongCluster = cryptoCore.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: otherRoot.clusterId,
    now: NOW + 1000,
  });
  assert.equal(wrongCluster.ok, false);

  // Tampered role
  const tamperedRole = structuredClone(webBlueCert);
  tamperedRole.payload.role = "control";
  assert.equal(
    cryptoCore.verifyNodeCertificate(tamperedRole, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
    }).ok,
    false
  );

  // Extra unexpected field
  const extraField = structuredClone(webBlueCert);
  extraField.payload.isAdmin = true;
  assert.equal(
    cryptoCore.verifyNodeCertificate(extraField, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
    }).ok,
    false
  );

  // Revoked nodeId (Set and Array)
  assert.equal(
    cryptoCore.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
      revokedNodeIds: new Set([webNodeBlue.nodeId]),
    }).ok,
    false
  );
  assert.equal(
    cryptoCore.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
      revokedNodeIds: [webNodeBlue.nodeId],
    }).ok,
    false
  );

  // Stale revocationEpoch
  assert.equal(
    cryptoCore.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
      minEpoch: 3,
    }).ok,
    false
  );

  // Mismatched rootPubHash pin
  assert.equal(
    cryptoCore.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
      expectedRootPubHash: otherRoot.rootPubHash,
    }).ok,
    false
  );

  // Cert validly signed by attacker cluster root cannot verify under victim clusterId
  const otherCert = cryptoCore.signNodeCertificate(otherRootSecBytes, otherRootPubBytes, {
    nodePubKeyBytes: webBluePubBytes,
    label: "spoof",
    role: "web",
    variant: "blue",
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
  });
  assert.equal(
    cryptoCore.verifyNodeCertificate(otherCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
    }).ok,
    false
  );
});

await runTest("4.4 signNodeCertificate rejects invalid roles, variants, IPs, ports, and labels", () => {
  const base = {
    nodePubKeyBytes: webBluePubBytes,
    label: "web-1",
    role: "web",
    variant: "blue",
    meshIp: "10.42.0.5",
    allowedPorts: [4000],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 60_000,
  };
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, role: "superadmin" }));
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, variant: "red" }));
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, meshIp: "999.1.1.1" }));
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, allowedPorts: [4000, 4000] }));
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, allowedPorts: [70000] }));
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, label: "bad\nlabel" }));
  assert.throws(() => cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, { ...base, expiresAt: NOW - 1 }));
});

// ============================================================================
// 5. Challenge Signing & Verification
// ============================================================================

await runTest("5.1 signChallenge and verifyChallenge validate freshness, nodeId binding, and signature", () => {
  const nonce = cryptoCore.bytesToBase64Url(cryptoCore.randomBytes(24));
  const params = {
    purpose: "signal-register",
    clusterId: clusterRoot.clusterId,
    nodeId: webNodeBlue.nodeId,
    nonce,
    ts: NOW,
  };
  const sigB64 = cryptoCore.signChallenge(webBlueSecBytes, params);

  assert.equal(
    cryptoCore.verifyChallenge(sigB64, webBluePubBytes, { ...params, now: NOW + 5000 }).ok,
    true
  );

  // Stale / expired replay rejected
  assert.equal(
    cryptoCore.verifyChallenge(sigB64, webBluePubBytes, { ...params, now: NOW + 60_001, maxAgeMs: 60_000 }).ok,
    false
  );

  // Far-future timestamp rejected
  assert.equal(
    cryptoCore.verifyChallenge(sigB64, webBluePubBytes, { ...params, now: NOW - 35_000 }).ok,
    false
  );

  // Different purpose or nonce rejected
  assert.equal(
    cryptoCore.verifyChallenge(sigB64, webBluePubBytes, { ...params, purpose: "other-op", now: NOW }).ok,
    false
  );
  assert.equal(
    cryptoCore.verifyChallenge(sigB64, webBluePubBytes, { ...params, nonce: `${nonce}X`, now: NOW }).ok,
    false
  );

  // Different node public key rejected
  assert.equal(
    cryptoCore.verifyChallenge(sigB64, controlPubBytes, { ...params, now: NOW }).ok,
    false
  );
});

// ============================================================================
// 6. Revocation Lists & Routing Policies
// ============================================================================

const revListV2 = cryptoCore.signRevocationList(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  epoch: 2,
  revokedNodeIds: [webNodeGreen.nodeId, webNodeGreen.nodeId],
  updatedAt: NOW,
});

const revListV3 = cryptoCore.signRevocationList(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  epoch: 3,
  revokedNodeIds: [webNodeGreen.nodeId],
  updatedAt: NOW + 5000,
});

await runTest("6.1 Revocation lists verify signatures, deduplicate IDs, and reject monotonic epoch rollbacks", () => {
  const res = cryptoCore.verifyRevocationList(revListV3, {
    expectedClusterId: clusterRoot.clusterId,
    currentEpoch: 2,
    requireStrictlyNewer: true,
  });
  assert.equal(res.ok, true);
  assert.equal(res.revokedSet.has(webNodeGreen.nodeId), true);
  assert.equal(res.payload.revokedNodeIds.length, 1);

  // Equal epoch rejected with requireStrictlyNewer, accepted without
  assert.equal(
    cryptoCore.verifyRevocationList(revListV3, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 3,
      requireStrictlyNewer: true,
    }).ok,
    false
  );
  assert.equal(
    cryptoCore.verifyRevocationList(revListV3, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 3,
      requireStrictlyNewer: false,
    }).ok,
    true
  );

  // Rollback from epoch 3 -> epoch 2 rejected
  assert.equal(
    cryptoCore.verifyRevocationList(revListV2, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 3,
    }).ok,
    false
  );

  // Tampered list rejected
  const tampered = structuredClone(revListV3);
  tampered.payload.revokedNodeIds = [];
  assert.equal(
    cryptoCore.verifyRevocationList(tampered, { expectedClusterId: clusterRoot.clusterId }).ok,
    false
  );
});

const policyBlueGreen = cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  policyEpoch: 4,
  mode: "blue-green",
  activeVariant: "blue",
  weights: { blue: 100, green: 0 },
  sticky: true,
  pinnedNodeId: null,
  updatedAt: NOW,
});

const policyAbWeighted = cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
  clusterId: clusterRoot.clusterId,
  policyEpoch: 5,
  mode: "ab-weighted",
  activeVariant: "blue",
  weights: { blue: 80, green: 20 },
  sticky: true,
  pinnedNodeId: null,
  updatedAt: NOW + 1000,
});

await runTest("6.2 Routing policies enforce valid modes, integer weights summing to 100, and monotonic epochs", () => {
  assert.equal(
    cryptoCore.verifyRoutingPolicy(policyAbWeighted, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 4,
      requireStrictlyNewer: true,
    }).ok,
    true
  );

  // Epoch rollback rejected
  assert.equal(
    cryptoCore.verifyRoutingPolicy(policyBlueGreen, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 5,
    }).ok,
    false
  );

  // Tampered weights rejected
  const badSig = structuredClone(policyAbWeighted);
  badSig.payload.weights = { blue: 50, green: 50 };
  assert.equal(
    cryptoCore.verifyRoutingPolicy(badSig, { expectedClusterId: clusterRoot.clusterId }).ok,
    false
  );

  // Invalid policy construction fails closed
  assert.throws(() =>
    cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
      mode: "ab-weighted",
      weights: { blue: 70, green: 20 },
    })
  );
  assert.throws(() =>
    cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
      mode: "ab-weighted",
      weights: { blue: 80.5, green: 19.5 },
    })
  );
  assert.throws(() =>
    cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
      mode: "ab-weighted",
      weights: { purple: 100 },
    })
  );
  assert.throws(() =>
    cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
      mode: "random-round-robin",
    })
  );
});

// ============================================================================
// 7. selectRouteTarget Deterministic Router
// ============================================================================

await runTest("7.1 selectRouteTarget handles Blue-Green switching and automatic failover", () => {
  const blue1 = { nodeId: "aaaaaaaaaaaaaaaa", role: "web", variant: "blue", viewerCount: 1 };
  const green1 = { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "green", viewerCount: 0 };
  const db1 = { nodeId: "cccccccccccccccc", role: "db", variant: "primary", viewerCount: 0 };

  // Active blue
  const pickBlue = cryptoCore.selectRouteTarget(policyBlueGreen, [blue1, green1, db1], {
    viewerSeedHex: "seed-1",
  });
  assert.equal(pickBlue.nodeId, blue1.nodeId);

  // Switch active to green
  const policyGreen = { ...policyBlueGreen.payload, activeVariant: "green" };
  const pickGreen = cryptoCore.selectRouteTarget(policyGreen, [blue1, green1, db1], {
    viewerSeedHex: "seed-1",
  });
  assert.equal(pickGreen.nodeId, green1.nodeId);

  // Auto-failover when active blue has 0 healthy nodes
  const failover = cryptoCore.selectRouteTarget(policyBlueGreen, [green1, db1], {
    viewerSeedHex: "seed-1",
  });
  assert.equal(failover.nodeId, green1.nodeId);

  // No healthy web nodes -> null
  assert.equal(cryptoCore.selectRouteTarget(policyBlueGreen, [db1]), null);
  assert.equal(cryptoCore.selectRouteTarget(policyBlueGreen, [{ ...blue1, healthy: false }]), null);
});

await runTest("7.2 selectRouteTarget handles A/B 80/20 distribution, stickiness, and dead-variant re-normalization", () => {
  const blue = { nodeId: "aaaaaaaaaaaaaaaa", role: "web", variant: "blue", viewerCount: 0 };
  const green = { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "green", viewerCount: 0 };
  const canary = { nodeId: "cccccccccccccccc", role: "web", variant: "canary", viewerCount: 0 };

  let blueHits = 0;
  let greenHits = 0;
  for (let i = 0; i < 1000; i++) {
    const seed = cryptoCore.sha512Hex(`viewer-session-${i}`);
    const first = cryptoCore.selectRouteTarget(policyAbWeighted, [blue, green], { viewerSeedHex: seed });
    const second = cryptoCore.selectRouteTarget(policyAbWeighted, [blue, green], { viewerSeedHex: seed });
    assert.equal(first.nodeId, second.nodeId, "Viewer routing must be strictly sticky");
    if (first.variant === "blue") blueHits++;
    else if (first.variant === "green") greenHits++;
  }
  assert.equal(blueHits + greenHits, 1000);
  assert.ok(blueHits >= 740 && blueHits <= 860, `Expected ~800 blue hits, got ${blueHits}`);
  assert.ok(greenHits >= 140 && greenHits <= 260, `Expected ~200 green hits, got ${greenHits}`);

  // Dead blue variant in 80/20 -> 100% traffic seamlessly routed to green
  for (let i = 0; i < 50; i++) {
    const target = cryptoCore.selectRouteTarget(policyAbWeighted, [green], {
      viewerSeedHex: `dead-blue-${i}`,
    });
    assert.equal(target.nodeId, green.nodeId);
  }

  // 60/20/20 with canary dead -> re-normalizes to 75% blue / 25% green with zero drops
  const triPolicy = {
    clusterId: clusterRoot.clusterId,
    mode: "ab-weighted",
    activeVariant: "blue",
    weights: { blue: 60, green: 20, canary: 20 },
    sticky: true,
    pinnedNodeId: null,
  };
  let renormBlue = 0;
  let renormGreen = 0;
  for (let i = 0; i < 1000; i++) {
    const t = cryptoCore.selectRouteTarget(triPolicy, [blue, green], { viewerSeedHex: `tri-${i}` });
    assert.ok(t !== null);
    if (t.variant === "blue") renormBlue++;
    if (t.variant === "green") renormGreen++;
  }
  assert.equal(renormBlue + renormGreen, 1000);
  assert.ok(renormBlue >= 690 && renormBlue <= 810, `Expected ~750 renorm blue, got ${renormBlue}`);
  assert.ok(renormGreen >= 190 && renormGreen <= 310, `Expected ~250 renorm green, got ${renormGreen}`);

  // ?variant= override picks canary when healthy, falls back to policy when offline
  assert.equal(
    cryptoCore.selectRouteTarget(policyAbWeighted, [blue, green, canary], {
      viewerSeedHex: "override-seed",
      requestedVariant: "canary",
    }).nodeId,
    canary.nodeId
  );
  assert.ok(
    ["blue", "green"].includes(
      cryptoCore.selectRouteTarget(policyAbWeighted, [blue, green], {
        viewerSeedHex: "override-seed",
        requestedVariant: "canary",
      }).variant
    )
  );
});

await runTest("7.3 selectRouteTarget handles manual-pin, fallback, and least-viewer load balancing with deterministic tie-break", () => {
  const n1 = { nodeId: "aaaaaaaaaaaaaaaa", role: "web", variant: "blue", viewerCount: 5 };
  const n2 = { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", viewerCount: 2 };
  const n3 = { nodeId: "cccccccccccccccc", role: "web", variant: "blue", viewerCount: 2 };

  // Manual pin to n1 despite higher viewerCount
  const pinPolicy = {
    clusterId: clusterRoot.clusterId,
    mode: "manual-pin",
    activeVariant: "blue",
    weights: { blue: 100 },
    sticky: true,
    pinnedNodeId: n1.nodeId,
  };
  assert.equal(cryptoCore.selectRouteTarget(pinPolicy, [n1, n2, n3], { viewerSeedHex: "abc" }).nodeId, n1.nodeId);

  // Manual pin fallback when n1 is offline -> lowest viewerCount among n2/n3
  const fb = cryptoCore.selectRouteTarget(pinPolicy, [n2, n3], { viewerSeedHex: "abc" });
  assert.ok(fb.nodeId === n2.nodeId || fb.nodeId === n3.nodeId);

  // Least-viewer picks n2 over n1, deterministic tie-break across n2 & n3
  assert.equal(cryptoCore.selectRouteTarget(policyBlueGreen, [n1, n2], { viewerSeedHex: "abc" }).nodeId, n2.nodeId);
  const tied1 = cryptoCore.selectRouteTarget(policyBlueGreen, [n1, n2, n3], { viewerSeedHex: "tie-seed-42" });
  const tied2 = cryptoCore.selectRouteTarget(policyBlueGreen, [n3, n2, n1], { viewerSeedHex: "tie-seed-42" });
  assert.equal(tied1.nodeId, tied2.nodeId, "Tie-break must be order-independent and deterministic");
  assert.notEqual(tied1.nodeId, n1.nodeId);
});

// ============================================================================
// 8. P2P Mutual PQC Handshake (MLKEM1024-P384 + ML-DSA-87) & AEAD Channel
// ============================================================================

await runTest("8.1 Mutual PQC peer handshake derives identical keys, matching SAS code, and bidirectional AEAD channel", () => {
  const { initiator, responder } = cryptoCore.createPqcHandshakePair(
    {
      clusterId: clusterRoot.clusterId,
      nodeSecretKeyBytes: webBlueSecBytes,
      cert: webBlueCert,
      now: NOW + 5000,
    },
    {
      clusterId: clusterRoot.clusterId,
      nodeSecretKeyBytes: controlSecBytes,
      cert: controlCert,
      now: NOW + 5000,
    }
  );

  const msg1 = initiator.createHello();
  assert.equal(msg1.t, "pqc_hello");
  assert.equal(msg1.proto, cryptoCore.PQC_PROTO_VERSION);

  const msg2 = responder.handleHello(msg1);
  assert.equal(msg2.t, "pqc_hello_ack");

  const { message: msg3, session: initSession } = initiator.handleHelloAck(msg2);
  assert.equal(msg3.t, "pqc_finish");

  const respSession = responder.handleFinish(msg3);

  assert.equal(initSession.sasCode, respSession.sasCode);
  assert.match(initSession.sasCode, /^[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}-[23456789ABCDEFGHJKMNPQRSTUVWXYZ]{3}$/);
  assert.equal(/[0O1IL]/.test(initSession.sasCode), false);
  assert.equal(initSession.transcriptHashHex, respSession.transcriptHashHex);
  assert.equal(cryptoCore.constantTimeEqualBytes(initSession.i2rKey, respSession.i2rKey), true);
  assert.equal(cryptoCore.constantTimeEqualBytes(initSession.r2iKey, respSession.r2iKey), true);
  assert.equal(cryptoCore.constantTimeEqualBytes(initSession.i2rKey, initSession.r2iKey), false);
  assert.equal(initSession.peerNodeId, controlNode.nodeId);
  assert.equal(respSession.peerNodeId, webNodeBlue.nodeId);

  // Bidirectional AEAD traffic
  const f1 = initSession.channel.encryptJson({ op: "hello", n: 1 });
  assert.deepEqual(respSession.channel.decryptJson(f1), { op: "hello", n: 1 });
  assert.equal(initSession.channel.txSeq, 1n);
  assert.equal(respSession.channel.rxSeq, 1n);

  const f2 = respSession.channel.encrypt(new Uint8Array([1, 2, 3, 4, 5]));
  assert.deepEqual(initSession.channel.decrypt(f2), new Uint8Array([1, 2, 3, 4, 5]));

  // Replay rejected
  assert.throws(() => respSession.channel.decrypt(f1), /Replayed/i);

  // Tampered ciphertext rejected without advancing rxSeq
  const f3 = initSession.channel.encrypt("secret-payload-2");
  const tampered = new Uint8Array(f3);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => respSession.channel.decrypt(tampered), /authentication failed/i);
  assert.equal(respSession.channel.rxSeq, 1n);

  // Out-of-order frame rejected (send f4 before f3 is received)
  const f4 = initSession.channel.encrypt("secret-payload-3");
  assert.throws(() => respSession.channel.decrypt(f4), /Out-of-order/i);

  // Valid f3 then f4 succeed in order
  assert.equal(new TextDecoder().decode(respSession.channel.decrypt(f3)), "secret-payload-2");
  assert.equal(new TextDecoder().decode(respSession.channel.decrypt(f4)), "secret-payload-3");

  // Cross-direction reflection attack rejected
  const f5 = initSession.channel.encrypt("reflect-me");
  assert.throws(() => initSession.channel.decrypt(f5));

  // Destroyed channel refuses operations
  initSession.channel.destroy();
  assert.equal(initSession.channel.closed, true);
  assert.throws(() => initSession.channel.encrypt("nope"), /closed/i);
});

await runTest("8.2 Enrollment PQC handshake pins rootPubHash, mixes PSK without transmitting it, and establishes AEAD channel", () => {
  const newNode = cryptoCore.generateNodeIdentity(NOW);
  const newNodePubBytes = cryptoCore.base64UrlToBytes(newNode.nodePubKeyB64);
  const newNodeSecBytes = cryptoCore.base64UrlToBytes(newNode.nodeSecretKeyB64);
  const { enrollSecret } = cryptoCore.generateEnrollmentSecret();

  const initiator = new cryptoCore.PqcHandshakeInitiator({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: newNodeSecBytes,
    nodePubKeyBytes: newNodePubBytes,
    enrollSecret,
    expectedRootPubHash: clusterRoot.rootPubHash,
    requestedRole: "web",
    requestedVariant: "canary",
    requestedLabel: "edge-canary-1",
    now: NOW + 2000,
  });

  const responder = new cryptoCore.PqcHandshakeResponder({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    enrollSecret,
    now: NOW + 2000,
  });

  const msg1 = initiator.createHello();
  assert.equal(msg1.certI, undefined);
  assert.equal(msg1.mode, "enroll");
  assert.equal(msg1.requestedRole, "web");
  assert.equal(msg1.requestedLabel, "edge-canary-1");

  const msg2 = responder.handleHello(msg1);
  const { message: msg3, session: initSession } = initiator.handleHelloAck(msg2);
  const respSession = responder.handleFinish(msg3);

  // Raw enrollSecret MUST NEVER appear anywhere on the wire
  const wireBlob = JSON.stringify([msg1, msg2, msg3]);
  assert.equal(wireBlob.includes(enrollSecret), false);

  assert.equal(initSession.sasCode, respSession.sasCode);
  assert.equal(respSession.enrollRequest.nodeId, newNode.nodeId);
  assert.equal(respSession.enrollRequest.requestedRole, "web");
  assert.equal(respSession.enrollRequest.requestedVariant, "canary");
  assert.equal(respSession.enrollRequest.requestedLabel, "edge-canary-1");

  // Control node delivers signed certificate over the newly established PQC AEAD channel
  const issuedCert = cryptoCore.signNodeCertificate(rootSecBytes, rootPubBytes, {
    nodePubKeyBytes: newNodePubBytes,
    label: respSession.enrollRequest.requestedLabel,
    role: respSession.enrollRequest.requestedRole,
    variant: respSession.enrollRequest.requestedVariant,
    meshIp: "10.42.0.99",
    allowedPorts: [4000],
    issuedAt: NOW + 2000,
    notBefore: NOW + 2000,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 2,
  });
  const encCert = respSession.channel.encryptJson({ type: "issued_cert", cert: issuedCert });
  const decCert = initSession.channel.decryptJson(encCert);
  assert.equal(
    cryptoCore.verifyNodeCertificate(decCert.cert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 3000,
      expectedRootPubHash: clusterRoot.rootPubHash,
    }).ok,
    true
  );
});

await runTest("8.3 PQC handshake rejects MITM, downgrade, wrong PSK, wrong rootPubHash, wrong cluster, expired and revoked certs", () => {
  // 1. Protocol downgrade rejected
  const rDowngrade = new cryptoCore.PqcHandshakeResponder({
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    now: NOW + 1000,
  });
  const iDowngrade = new cryptoCore.PqcHandshakeInitiator({
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: webBlueSecBytes,
    cert: webBlueCert,
    now: NOW + 1000,
  });
  const m1Down = { ...iDowngrade.createHello(), proto: "classical-v1" };
  assert.throws(() => rDowngrade.handleHello(m1Down), /downgraded|protocol/i);

  // 2. MITM tampering kemCtB64 in msg2 rejected
  const pairMitm = cryptoCore.createPqcHandshakePair(
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: webBlueSecBytes, cert: webBlueCert, now: NOW + 1000 },
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: controlSecBytes, cert: controlCert, now: NOW + 1000 }
  );
  const m1 = pairMitm.initiator.createHello();
  const m2 = pairMitm.responder.handleHello(m1);
  const ctBytes = cryptoCore.base64UrlToBytes(m2.kemCtB64);
  ctBytes[0] ^= 0x01;
  const tamperedM2 = { ...m2, kemCtB64: cryptoCore.bytesToBase64Url(ctBytes) };
  assert.throws(() => pairMitm.initiator.handleHelloAck(tamperedM2), /signature verification failed/i);

  // 3. Wrong PSK in enrollment mode rejected immediately at msg2
  const candidate = cryptoCore.generateNodeIdentity(NOW);
  const candPub = cryptoCore.base64UrlToBytes(candidate.nodePubKeyB64);
  const candSec = cryptoCore.base64UrlToBytes(candidate.nodeSecretKeyB64);
  const { enrollSecret: secretA } = cryptoCore.generateEnrollmentSecret();
  const { enrollSecret: secretB } = cryptoCore.generateEnrollmentSecret();

  const iBadPsk = new cryptoCore.PqcHandshakeInitiator({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: candSec,
    nodePubKeyBytes: candPub,
    enrollSecret: secretA,
    expectedRootPubHash: clusterRoot.rootPubHash,
    requestedRole: "worker",
    requestedLabel: "worker-1",
    now: NOW + 1000,
  });
  const rBadPsk = new cryptoCore.PqcHandshakeResponder({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    enrollSecret: secretB,
    now: NOW + 1000,
  });
  const em1 = iBadPsk.createHello();
  const em2 = rBadPsk.handleHello(em1);
  assert.throws(() => iBadPsk.handleHelloAck(em2), /signature verification failed/i);

  // 4. Wrong expectedRootPubHash in enrollment mode rejected
  const iBadPin = new cryptoCore.PqcHandshakeInitiator({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: candSec,
    nodePubKeyBytes: candPub,
    enrollSecret: secretA,
    expectedRootPubHash: otherRoot.rootPubHash,
    requestedRole: "worker",
    requestedLabel: "worker-1",
    now: NOW + 1000,
  });
  const rGoodPin = new cryptoCore.PqcHandshakeResponder({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    enrollSecret: secretA,
    now: NOW + 1000,
  });
  assert.throws(() => iBadPin.handleHelloAck(rGoodPin.handleHello(iBadPin.createHello())), /hash mismatch/i);

  // 5. Enrollment against non-control responder rejected
  const iNonCtrl = new cryptoCore.PqcHandshakeInitiator({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: candSec,
    nodePubKeyBytes: candPub,
    enrollSecret: secretA,
    expectedRootPubHash: clusterRoot.rootPubHash,
    requestedRole: "worker",
    requestedLabel: "worker-1",
    now: NOW + 1000,
  });
  const rWebNotCtrl = new cryptoCore.PqcHandshakeResponder({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: webBlueSecBytes,
    cert: webBlueCert,
    enrollSecret: secretA,
    now: NOW + 1000,
  });
  assert.throws(() => iNonCtrl.handleHelloAck(rWebNotCtrl.handleHello(iNonCtrl.createHello())), /control role/i);

  // 6. Revoked initiator cert rejected by responder
  const pairRevoked = cryptoCore.createPqcHandshakePair(
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: webBlueSecBytes, cert: webBlueCert, now: NOW + 1000 },
    {
      clusterId: clusterRoot.clusterId,
      nodeSecretKeyBytes: controlSecBytes,
      cert: controlCert,
      revokedNodeIds: new Set([webNodeBlue.nodeId]),
      now: NOW + 1000,
    }
  );
  assert.throws(() => pairRevoked.responder.handleHello(pairRevoked.initiator.createHello()), /revoked/i);

  // 7. Expired initiator cert rejected by responder
  const pairExpired = cryptoCore.createPqcHandshakePair(
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: webBlueSecBytes, cert: webBlueCert, now: NOW + 9_999_999 },
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: controlSecBytes, cert: controlCert, now: NOW + 9_999_999 }
  );
  assert.throws(() => pairExpired.responder.handleHello(pairExpired.initiator.createHello()), /expired/i);

  // 8. Wrong clusterId rejected
  const otherNodeCert = cryptoCore.signNodeCertificate(otherRootSecBytes, otherRootPubBytes, {
    nodePubKeyBytes: webBluePubBytes,
    label: "other-web",
    role: "web",
    variant: "blue",
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
  });
  const iOtherCluster = new cryptoCore.PqcHandshakeInitiator({
    clusterId: otherRoot.clusterId,
    nodeSecretKeyBytes: webBlueSecBytes,
    cert: otherNodeCert,
    now: NOW + 1000,
  });
  const rClusterA = new cryptoCore.PqcHandshakeResponder({
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    now: NOW + 1000,
  });
  assert.throws(() => rClusterA.handleHello(iOtherCluster.createHello()), /clusterId mismatch/i);
});

await runTest("8.4 PQC handshake blocks enrollment role escalation MITM, mode confusion, tampered sigI, revoked responder, and state replay", () => {
  // 1. Compromised signaling server tries to escalate requestedRole from worker -> control in msg1
  const candidate = cryptoCore.generateNodeIdentity(NOW);
  const candPub = cryptoCore.base64UrlToBytes(candidate.nodePubKeyB64);
  const candSec = cryptoCore.base64UrlToBytes(candidate.nodeSecretKeyB64);
  const { enrollSecret } = cryptoCore.generateEnrollmentSecret();

  const iEsc = new cryptoCore.PqcHandshakeInitiator({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: candSec,
    nodePubKeyBytes: candPub,
    enrollSecret,
    expectedRootPubHash: clusterRoot.rootPubHash,
    requestedRole: "worker",
    requestedLabel: "worker-1",
    now: NOW + 1000,
  });
  const rEsc = new cryptoCore.PqcHandshakeResponder({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    enrollSecret,
    now: NOW + 1000,
  });
  const mutatedHello = { ...iEsc.createHello(), requestedRole: "control" };
  const escAck = rEsc.handleHello(mutatedHello);
  assert.throws(() => iEsc.handleHelloAck(escAck), /signature verification failed/i);

  // 2. Mode confusion: peer initiator talking to enroll responder
  const iPeer = new cryptoCore.PqcHandshakeInitiator({
    mode: "peer",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: webBlueSecBytes,
    cert: webBlueCert,
    now: NOW + 1000,
  });
  const rEnroll = new cryptoCore.PqcHandshakeResponder({
    mode: "enroll",
    clusterId: clusterRoot.clusterId,
    nodeSecretKeyBytes: controlSecBytes,
    cert: controlCert,
    enrollSecret,
    now: NOW + 1000,
  });
  assert.throws(() => rEnroll.handleHello(iPeer.createHello()), /mode mismatch/i);

  // 3. Revoked responder cert rejected by initiator
  const pairRevResp = cryptoCore.createPqcHandshakePair(
    {
      clusterId: clusterRoot.clusterId,
      nodeSecretKeyBytes: webBlueSecBytes,
      cert: webBlueCert,
      revokedNodeIds: new Set([controlNode.nodeId]),
      now: NOW + 1000,
    },
    {
      clusterId: clusterRoot.clusterId,
      nodeSecretKeyBytes: controlSecBytes,
      cert: controlCert,
      now: NOW + 1000,
    }
  );
  const rm1 = pairRevResp.initiator.createHello();
  const rm2 = pairRevResp.responder.handleHello(rm1);
  assert.throws(() => pairRevResp.initiator.handleHelloAck(rm2), /revoked/i);

  // 4. Tampered msg3.sigI rejected by responder, and state-machine double calls rejected
  const pairSigI = cryptoCore.createPqcHandshakePair(
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: webBlueSecBytes, cert: webBlueCert, now: NOW + 1000 },
    { clusterId: clusterRoot.clusterId, nodeSecretKeyBytes: controlSecBytes, cert: controlCert, now: NOW + 1000 }
  );
  const sm1 = pairSigI.initiator.createHello();
  assert.throws(() => pairSigI.initiator.createHello(), /already created/i);
  const sm2 = pairSigI.responder.handleHello(sm1);
  assert.throws(() => pairSigI.responder.handleHello(sm1), /already processed/i);
  const { message: sm3 } = pairSigI.initiator.handleHelloAck(sm2);
  assert.throws(() => pairSigI.initiator.handleHelloAck(sm2), /not awaiting/i);

  const sigIBytes = cryptoCore.base64UrlToBytes(sm3.sigI);
  sigIBytes[0] ^= 0x80;
  assert.throws(
    () => pairSigI.responder.handleFinish({ t: "pqc_finish", sigI: cryptoCore.bytesToBase64Url(sigIBytes) }),
    /finish signature verification failed/i
  );
  // Responder transitions to failed state and refuses subsequent finish attempts
  assert.throws(() => pairSigI.responder.handleFinish(sm3), /not awaiting/i);
});

// ============================================================================
// 9. Encrypted Cluster Backup
// ============================================================================

await runTest("9.1 encryptClusterBackup and decryptClusterBackup round-trip and reject wrong passphrases or tampering", () => {
  const secretState = {
    clusterId: clusterRoot.clusterId,
    rootSecretKeyB64: clusterRoot.rootSecretKeyB64,
    viewerKey: clusterRoot.viewerKey,
    policyEpoch: 5,
  };
  const backupJson = cryptoCore.encryptClusterBackup(secretState, "correct-horse-battery-staple");
  const parsed = JSON.parse(backupJson);
  assert.equal(parsed.format, cryptoCore.CLUSTER_BACKUP_FORMAT);
  assert.equal(parsed.kdf.alg, "scrypt");
  assert.equal(parsed.aead.alg, "AES-256-GCM");
  assert.equal(backupJson.includes(clusterRoot.rootSecretKeyB64), false);

  // Round-trip from string, Uint8Array, and object
  assert.deepEqual(cryptoCore.decryptClusterBackup(backupJson, "correct-horse-battery-staple"), secretState);
  assert.deepEqual(
    cryptoCore.decryptClusterBackup(new TextEncoder().encode(backupJson), "correct-horse-battery-staple"),
    secretState
  );
  assert.deepEqual(cryptoCore.decryptClusterBackup(parsed, "correct-horse-battery-staple"), secretState);

  // Wrong passphrase rejected
  assert.throws(() => cryptoCore.decryptClusterBackup(backupJson, "wrong-passphrase-123"), /decryption failed/i);

  // Tampered KDF param (AAD binding check) rejected
  const tamperedHeader = structuredClone(parsed);
  tamperedHeader.kdf.p = 2;
  assert.throws(
    () => cryptoCore.decryptClusterBackup(tamperedHeader, "correct-horse-battery-staple"),
    /decryption failed/i
  );

  // Out-of-range DoS N parameter rejected
  const dosBackup = structuredClone(parsed);
  dosBackup.kdf.N = 1 << 25;
  assert.throws(() => cryptoCore.decryptClusterBackup(dosBackup, "correct-horse-battery-staple"), /Out-of-range/i);
});

// ============================================================================
// 10. Dual-Mode Share URL & Enrollment URL Helpers
// ============================================================================

await runTest("10.1 buildClusterShareUrl and parseClusterShareLocation support path, subdomain, and legacy room URLs", () => {
  const pathUrl = cryptoCore.buildClusterShareUrl("https://live-staging.phx.page", clusterRoot.clusterId, clusterRoot.viewerKey);
  assert.equal(pathUrl, `https://live-staging.phx.page/c/${clusterRoot.clusterId}#k=${clusterRoot.viewerKey}`);
  const parsedPath = cryptoCore.parseClusterShareLocation(pathUrl, {
    knownPathHosts: ["live-staging.phx.page", "phx.live"],
  });
  assert.deepEqual(parsedPath, {
    mode: "cluster",
    clusterId: clusterRoot.clusterId,
    roomId: "",
    viewerKey: clusterRoot.viewerKey,
    requestedVariant: null,
    urlStyle: "path",
  });

  const subUrl = cryptoCore.buildClusterShareUrl("https://phx.live", clusterRoot.clusterId, clusterRoot.viewerKey, {
    useSubdomain: true,
    variant: "canary",
  });
  assert.equal(subUrl, `https://${clusterRoot.clusterId}.phx.live/?variant=canary#k=${clusterRoot.viewerKey}`);
  const parsedSub = cryptoCore.parseClusterShareLocation(subUrl, {
    knownPathHosts: ["live-staging.phx.page", "phx.live"],
  });
  assert.deepEqual(parsedSub, {
    mode: "cluster",
    clusterId: clusterRoot.clusterId,
    roomId: "",
    viewerKey: clusterRoot.viewerKey,
    requestedVariant: "canary",
    urlStyle: "subdomain",
  });

  // Legacy room URL still parses as mode: "room"
  const roomUrl = "https://live-staging.phx.page/s/AbCdEf1234567890#k=roomSecret1234567890";
  assert.deepEqual(cryptoCore.parseClusterShareLocation(roomUrl), {
    mode: "room",
    clusterId: "",
    roomId: "AbCdEf1234567890",
    viewerKey: "roomSecret1234567890",
    requestedVariant: null,
    urlStyle: "path",
  });

  // Localhost subdomain with port and window.location-like object
  const localSub = cryptoCore.buildClusterShareUrl("http://localhost:8080/", clusterRoot.clusterId, clusterRoot.viewerKey, {
    useSubdomain: true,
    variant: "blue",
  });
  assert.equal(localSub, `http://${clusterRoot.clusterId}.localhost:8080/?variant=blue#k=${clusterRoot.viewerKey}`);
  const parsedLocObj = cryptoCore.parseClusterShareLocation({
    hostname: `${clusterRoot.clusterId}.localhost`,
    pathname: "/",
    search: "?variant=blue",
    hash: `#k=${clusterRoot.viewerKey}`,
  });
  assert.deepEqual(parsedLocObj, {
    mode: "cluster",
    clusterId: clusterRoot.clusterId,
    roomId: "",
    viewerKey: clusterRoot.viewerKey,
    requestedVariant: "blue",
    urlStyle: "subdomain",
  });

  // Exact knownPathHosts entry is excluded from subdomain matching
  const excludedHost = cryptoCore.parseClusterShareLocation(
    `https://${clusterRoot.clusterId}.phx.live/#k=${clusterRoot.viewerKey}`,
    { knownPathHosts: [`${clusterRoot.clusterId}.phx.live`] }
  );
  assert.equal(excludedHost.mode, "room");
  assert.equal(excludedHost.urlStyle, "none");
});

await runTest("10.2 buildEnrollmentUrl and parseEnrollmentLocation round-trip and reject forged or mismatched links", () => {
  const { enrollSecret, enrollId, enrollKnockHash } = cryptoCore.generateEnrollmentSecret();
  const url = cryptoCore.buildEnrollmentUrl("https://staging.phx.page", {
    enrollId,
    enrollSecret,
    clusterId: clusterRoot.clusterId,
    rootPubHash: clusterRoot.rootPubHash,
    role: "web",
    variant: "green",
    label: "web-green-1",
  });

  const u = new URL(url);
  assert.equal(u.searchParams.get("join"), enrollId);
  assert.equal(u.searchParams.get("role"), "web");
  assert.equal(u.searchParams.get("variant"), "green");
  assert.equal(u.searchParams.get("label"), "web-green-1");
  // Secrets stay strictly in fragment, NEVER in query string
  assert.equal(u.search.includes(enrollSecret), false);
  assert.equal(u.search.includes(clusterRoot.rootPubHash), false);

  const parsed = cryptoCore.parseEnrollmentLocation(url);
  assert.deepEqual(parsed, {
    ok: true,
    enrollId,
    enrollSecret,
    enrollKnockHash,
    clusterId: clusterRoot.clusterId,
    rootPubHash: clusterRoot.rootPubHash,
    role: "web",
    variant: "green",
    label: "web-green-1",
  });

  // Non-enrollment URL returns null
  assert.equal(cryptoCore.parseEnrollmentLocation("https://staging.phx.page/"), null);

  // Mismatched secret vs enrollId returns ok: false
  const badSecretUrl = url.replace(enrollSecret, cryptoCore.generateEnrollmentSecret().enrollSecret);
  assert.equal(cryptoCore.parseEnrollmentLocation(badSecretUrl).ok, false);

  // Missing rpk returns ok: false
  const missingRpk = `https://staging.phx.page/?join=${enrollId}&role=web#ek=${enrollSecret}&cid=${clusterRoot.clusterId}`;
  assert.equal(cryptoCore.parseEnrollmentLocation(missingRpk).ok, false);
});

// ============================================================================
// 11. Cross-Verification Parity (public/cluster_crypto.js <-> signal-worker)
// ============================================================================

await runTest("11.1 Cross-verification parity between public/cluster_crypto.js and infra/signal-worker/src/cluster_verify.js", () => {
  // Identical JCS and derivations
  const obj = { b: [1, -0, "x"], a: { d: true, c: null } };
  assert.equal(workerVerify.jcsStringify(obj), cryptoCore.jcsStringify(obj));
  assert.equal(workerVerify.deriveClusterId(rootPubBytes), cryptoCore.deriveClusterId(rootPubBytes));
  assert.equal(workerVerify.deriveNodeId(webBluePubBytes), cryptoCore.deriveNodeId(webBluePubBytes));
  assert.equal(
    workerVerify.deriveViewerKnockHash(clusterRoot.viewerKey),
    cryptoCore.deriveViewerKnockHash(clusterRoot.viewerKey)
  );
  const { enrollSecret } = cryptoCore.generateEnrollmentSecret();
  assert.deepEqual(workerVerify.deriveEnrollmentIds(enrollSecret), cryptoCore.deriveEnrollmentIds(enrollSecret));

  // Certificate verification parity (valid + invalid cases)
  const wCertOk = workerVerify.verifyNodeCertificate(webBlueCert, {
    expectedClusterId: clusterRoot.clusterId,
    now: NOW + 1000,
    minEpoch: 2,
    expectedRootPubHash: clusterRoot.rootPubHash,
  });
  assert.equal(wCertOk.ok, true);
  assert.equal(wCertOk.payload.nodeId, webNodeBlue.nodeId);

  assert.equal(
    workerVerify.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: webBlueCert.payload.expiresAt + 1,
    }).ok,
    false
  );
  assert.equal(
    workerVerify.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
      revokedNodeIds: new Set([webNodeBlue.nodeId]),
    }).ok,
    false
  );
  assert.equal(
    workerVerify.verifyNodeCertificate(webBlueCert, {
      expectedClusterId: clusterRoot.clusterId,
      now: NOW + 1000,
      minEpoch: 3,
    }).ok,
    false
  );

  // Challenge verification parity
  const nonce = cryptoCore.bytesToBase64Url(cryptoCore.randomBytes(24));
  const chall = {
    purpose: "cluster-node-auth",
    clusterId: clusterRoot.clusterId,
    nodeId: controlNode.nodeId,
    nonce,
    ts: NOW,
  };
  const challSig = cryptoCore.signChallenge(controlSecBytes, chall);
  assert.equal(workerVerify.verifyChallenge(challSig, controlPubBytes, { ...chall, now: NOW + 1000 }).ok, true);
  assert.equal(workerVerify.verifyChallenge(challSig, controlPubBytes, { ...chall, now: NOW + 120_000 }).ok, true);
  assert.equal(workerVerify.verifyChallenge(challSig, controlPubBytes, { ...chall, now: NOW + 300_001 }).ok, false);
  assert.equal(workerVerify.verifyChallenge(challSig, webBluePubBytes, { ...chall, now: NOW + 1000 }).ok, false);

  // Viewer key policy cross-verification parity (CLAUDE-4)
  const parityVkHash = computeClusterViewerKnockHash(clusterRoot.clusterId, clusterRoot.viewerKey);
  const parityVkPol = cryptoCore.signViewerKeyPolicy(rootSecBytes, rootPubBytes, {
    clusterId: clusterRoot.clusterId,
    keyEpoch: 2,
    viewerKnockHash: parityVkHash,
    updatedAt: NOW,
  });
  assert.equal(
    workerVerify.verifyViewerKeyPolicy(parityVkPol, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 1,
      requireStrictlyNewer: true,
    }).ok,
    true
  );
  assert.equal(
    workerVerify.verifyViewerKeyPolicy(parityVkPol, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 2,
      requireStrictlyNewer: true,
    }).ok,
    false
  );

  // Revocation list & routing policy verification parity
  const wRevOk = workerVerify.verifyRevocationList(revListV3, {
    expectedClusterId: clusterRoot.clusterId,
    currentEpoch: 2,
    requireStrictlyNewer: true,
  });
  assert.equal(wRevOk.ok, true);
  assert.equal(wRevOk.revokedSet.has(webNodeGreen.nodeId), true);
  assert.equal(
    workerVerify.verifyRevocationList(revListV2, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 3,
    }).ok,
    false
  );

  const wPolOk = workerVerify.verifyRoutingPolicy(policyAbWeighted, {
    expectedClusterId: clusterRoot.clusterId,
    currentEpoch: 4,
    requireStrictlyNewer: true,
  });
  assert.equal(wPolOk.ok, true);
  assert.equal(
    workerVerify.verifyRoutingPolicy(policyBlueGreen, {
      expectedClusterId: clusterRoot.clusterId,
      currentEpoch: 5,
    }).ok,
    false
  );

  // Deterministic routing parity across 100 viewer seeds
  const nodes = [
    { nodeId: "aaaaaaaaaaaaaaaa", role: "web", variant: "blue", viewerCount: 1 },
    { nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", viewerCount: 1 },
    { nodeId: "cccccccccccccccc", role: "web", variant: "green", viewerCount: 0 },
  ];
  for (let i = 0; i < 100; i++) {
    const seed = `parity-seed-${i}`;
    const cPick = cryptoCore.selectRouteTarget(policyAbWeighted, nodes, { viewerSeedHex: seed });
    const wPick = workerVerify.selectRouteTarget(policyAbWeighted, nodes, { viewerSeedHex: seed });
    assert.equal(wPick.nodeId, cPick.nodeId);
  }
});

// ============================================================================
// 12. Cluster Vault Store (Multi-Cluster CRUD, Encrypted Backup, Monotonic Merge)
// ============================================================================

await runTest("12.1 cluster_store.js supports multi-cluster CRUD, active selection, and encrypted backup restore", async () => {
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

// ============================================================================
// 13. Simulated Online Enrollment (PQC MLKEM1024-P384 + ML-DSA-87 + PSK + SAS)
// ============================================================================

function createMockDomDoc() {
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

function createMockRtcEnvironment() {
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

function createMockEnrollSignaling() {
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
        const expiresAt = Date.now() + (msg.ttlMs || 300_000);
        rooms.set(this.enrollId, {
          enrollKnockHash: msg.enrollKnockHash,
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

await runTest("13.1 Full online enrollment PQC handshake requires explicit SAS approval, delivers verified cert, and burns single-use invite", async () => {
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

// ============================================================================
// 14. Pure Offline Manual CSR / Cert Fallback
// ============================================================================

await runTest("14.1 Offline manual CSR, Sign, Import round-trip keeps private key local and rejects mismatched key", async () => {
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

// ============================================================================
// 15. Cluster Signaling, Traffic Router Policies, Revocation & P2pHost Adapter
// ============================================================================

await runTest("15.1 Cluster signaling auth, traffic router mutations, monotonic revocation, key rotation, and P2pHost cluster adapter", async () => {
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

  // Monotonic node revocation + self-revocation guard (CLAUDE-3: no cluster-wide cert wipe)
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

// ============================================================================
// 16. Track 3 Static Security, VM Key Isolation, Punctuation & SW Allowlist Audit
// ============================================================================

await runTest("16.1 Static audit confirms zero DOM XSS sinks, zero VM key leaks, zero banned punctuation, and sw.js cluster paths", () => {
  const newClusterFiles = [
    "public/cluster_store.js",
    "public/cluster_manager.js",
    "public/cluster_console.js",
  ];
  const editedUiFiles = [
    "public/ide.html",
    "public/app.css",
    "public/p2p_host.js",
    "public/sw.js",
  ];

  const xssSinks = [
    /\binnerHTML\b/,
    /\bouterHTML\b/,
    /\binsertAdjacentHTML\b/,
    /\bdocument\.write\b/,
    /\beval\s*\(/,
    /\bnew\s+Function\b/,
  ];
  for (const rel of [...newClusterFiles, "public/p2p_host.js", "public/ide.html"]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    for (const rx of xssSinks) {
      assert.equal(rx.test(src), false, `Forbidden DOM sink ${rx} found in ${rel}`);
    }
  }

  // Strict VM key isolation: cluster vault & manager must NEVER write secrets to OPFS, localStorage, or VM paths
  // (cluster_store.js may only store the non-secret per-tab public nodeId pin in sessionStorage)
  const vmStorageForbidden = [
    /\bnavigator\.storage\.getDirectory\b/,
    /\blocalStorage\b/,
    /\/workspace\/app\b/,
    /\/data\/databases\b/,
  ];
  for (const rel of newClusterFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    for (const rx of vmStorageForbidden) {
      assert.equal(rx.test(src), false, `Forbidden storage/VM path ${rx} found in ${rel}`);
    }
    if (rel !== "public/cluster_store.js") {
      assert.equal(/\bsessionStorage\b/.test(src), false, `Unexpected sessionStorage in ${rel}`);
    }
  }

  // Zero banned UI punctuation (em dash, en dash, middle dot, fullwidth colon)
  const bannedPunct = /[\u2014\u2013\u00B7\uFF1A]/;
  for (const rel of [...newClusterFiles, ...editedUiFiles]) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(bannedPunct.test(src), false, `Banned UI punctuation found in ${rel}`);
  }

  // Verify sw.js static shell allowlist includes all 5 cluster files
  const swSrc = fs.readFileSync(path.join(ROOT, "public/sw.js"), "utf8");
  for (const p of [
    "/cluster_crypto.js",
    "/cluster_store.js",
    "/cluster_manager.js",
    "/cluster_console.js",
    "/vendor/pqc_core.min.mjs",
  ]) {
    assert.ok(swSrc.includes(`"${p}"`), `Missing ${p} in public/sw.js isStaticShellPath`);
  }

  // Verify IDE HTML wires Cluster button, Console modal, and Joiner modal
  const ideHtml = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  assert.ok(ideHtml.includes('id="btn-cluster-console"'), "Missing #btn-cluster-console in ide.html");
  assert.ok(ideHtml.includes('id="cluster-console-modal"'), "Missing #cluster-console-modal in ide.html");
  assert.ok(ideHtml.includes('id="cluster-join-modal"'), "Missing #cluster-join-modal in ide.html");
});

await runTest("16.2 cluster_console.js mounts safely with zero DOM XSS sinks and renders SAS approval and joiner dialogs", async () => {
  function createRichMockDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      const el = {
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
        textContent: "",
        get firstChild() {
          return children[0] || null;
        },
        get className() {
          return Array.from(classes).join(" ");
        },
        set className(val) {
          classes.clear();
          for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
        },
        classList: {
          add(...cs) { cs.forEach((c) => classes.add(c)); },
          remove(...cs) { cs.forEach((c) => classes.delete(c)); },
          toggle(c, force) {
            if (force === undefined) {
              if (classes.has(c)) classes.delete(c);
              else classes.add(c);
            } else if (force) {
              classes.add(c);
            } else {
              classes.delete(c);
            }
          },
          contains(c) { return classes.has(c); },
        },
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) {
          children.push(ch);
          return ch;
        },
        removeChild(ch) {
          const i = children.indexOf(ch);
          if (i >= 0) children.splice(i, 1);
          return ch;
        },
        focus() {},
        select() {},
        click() {},
      };
      return el;
    }
    return {
      activeElement: null,
      createElement: (tag) => makeEl(tag),
      createElementNS: (ns, tag) => makeEl(tag, ns),
    };
  }

  function collectAllText(node, out = []) {
    if (node.textContent) out.push(node.textContent);
    for (const ch of node.children || []) collectAllText(ch, out);
    return out;
  }

  const doc = createRichMockDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarBtn = doc.createElement("button");
  const topbarDot = doc.createElement("span");
  const topbarLabel = doc.createElement("span");

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({
    store,
    shareOrigin: "https://live-staging.phx.page",
    ideOrigin: "https://staging.phx.page",
    doc,
  });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Console UI Test", variant: "blue", label: "web-blue" });

  const ui = createClusterConsole({
    modalEl,
    rootEl,
    manager: mgr,
    topbarBtnEl: topbarBtn,
    topbarDotEl: topbarDot,
    topbarLabelEl: topbarLabel,
    doc,
  });
  ui.open();
  assert.equal(ui.isOpen(), true);

  // Inject a simulated pending enrollment approval state to verify SAS banner rendering
  const st = mgr.getState();
  ui.updateState({
    ...st,
    connectionState: "connected",
    pendingEnrollments: [
      {
        enrollId: "enr_aaaaaaaaaaaaaaaaaaaa",
        clusterId: rec.clusterId,
        sasCode: "K7M-4Q2",
        nodeId: "bbbbbbbbbbbbbbbb",
        nodePubKeyB64: "pub",
        requestedRole: "web",
        requestedVariant: "green",
        requestedLabel: "web-green",
        expiresAt: Date.now() + 120_000,
        receivedAt: Date.now(),
      },
    ],
  });

  const allConsoleText = collectAllText(rootEl);
  assert.ok(allConsoleText.includes("K7M-4Q2"), "Console approval banner must render 6-char SAS code");
  assert.ok(allConsoleText.includes("Approve Node"), "Console approval banner must render Approve Node button");
  assert.ok(allConsoleText.includes("Reject"), "Console approval banner must render Reject button");
  assert.ok(
    allConsoleText.some((t) => t.includes("Permanent URL derived from your cluster key")),
    "Console must display honest permanent URL note"
  );

  // Verify zero banned punctuation & zero prose colons across all rendered UI text
  for (const txt of allConsoleText) {
    assert.equal(/[\u2014\u2013\u00B7\uFF1A]/.test(txt), false, `Banned punctuation in console text: ${txt}`);
    if (!/^https?:\/\//.test(txt)) {
      assert.equal(txt.includes(":"), false, `Unexpected prose colon in console text (${txt})`);
    }
  }

  // Test Joiner dialog rendering
  const joinModalEl = doc.createElement("div");
  joinModalEl.classList.add("hidden");
  const joinDialog = createClusterJoinDialog({ modalEl: joinModalEl, doc });
  joinDialog.show({ clusterId: rec.clusterId, role: "web", variant: "green", label: "web-green" });
  joinDialog.setSasCode("K7M-4Q2");
  assert.equal(joinDialog.isOpen(), true);
  const joinTexts = collectAllText(joinModalEl);
  assert.ok(joinTexts.includes("K7M-4Q2"));
  for (const txt of joinTexts) {
    assert.equal(/[\u2014\u2013\u00B7\uFF1A]/.test(txt), false, `Banned punctuation in join dialog text: ${txt}`);
    assert.equal(txt.includes(":"), false, `Unexpected prose colon in join dialog text (${txt})`);
  }

  ui.close();
  assert.equal(ui.isOpen(), false);
  ui.destroy();
  mgr.destroy();
});

// ============================================================================
// 17. Cold Red Team & Opus Performance/Correctness Audit Regression Suite
// ============================================================================

await runTest("17.1 HIGH-3 and CLAUDE-15 RAM-only default, encrypted-only IDB blob, lock wipe, and transient error recovery", async () => {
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

await runTest("17.2 HIGH-4, CLAUDE-1, CLAUDE-2 Multi-tab composite storage, atomic updateCluster, Web Lock contention, and node_replaced", async () => {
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

  // CLAUDE-2: Concurrent updateCluster mutations serialize cleanly without lost epochs
  await Promise.all([
    tab1Mgr.setBlueGreen("green"),
    tab1Mgr.setBlueGreen("blue"),
    tab1Mgr.setSticky(false),
  ]);
  const afterConcurrent = await tab1Store.getCluster(ctrlRec.clusterId);
  assert.equal(afterConcurrent.routingPolicy.payload.policyEpoch, 4);

  // CLAUDE-1: Web Lock contention blocks second tab for same nodeId, and node_replaced stops reconnects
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

await runTest("17.3 HIGH-1 and HIGH-2 Least privilege for db/worker nodes, TOCTOU double-CSR rejection, and role escalation blocks", async () => {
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
  const p2pProto = await import("../public/p2p_protocol.js");
  await new Promise((resolve) => {
    const rws = new MockEnrollWebSocket(`wss://signal.example.test/__signal?enroll=${parsedToctou.enrollId}&role=joiner`);
    let rpc = null;
    let rSession = null;
    let sid = 1;
    const sendF = (dc, type, bytes) => {
      for (const f of p2pProto.encodeChunkedFrames(type, sid++, bytes)) dc.send(f);
    };
    rws.onopen = () => rws.send(JSON.stringify({ type: "enroll-join", enrollKnockToken: computeEnrollKnockToken(parsedToctou.enrollSecret) }));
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

await runTest("17.4 CLAUDE-9 enroll-peer-left resets controller invite for retrying joiner and post-ready WS close cleans up dead invite", async () => {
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

await runTest("17.5 MEDIUM-2, CLAUDE-4, CLAUDE-6, CLAUDE-11, CLAUDE-12, CLAUDE-14, CLAUDE-16 Unsigned epoch ignored, early peer-joined, clock skew, cancel connect, routing capacity & non-sticky", async () => {
  // CLAUDE-4: signViewerKeyPolicy / verifyViewerKeyPolicy + rollback rejection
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

  // CLAUDE-11: Default 5-min clock skew tolerance on notBefore, zero grace on expiresAt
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

  // CLAUDE-16: selectRouteTarget skips saturated nodes (>= maxViewersPerNode) and honors sticky: false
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

  // MEDIUM-2 + CLAUDE-6 + CLAUDE-14: Unsigned revocationEpoch ignored, early peer-joined handled synchronously, cancel connectCluster rejects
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
  // CLAUDE-11: createCluster backdates notBefore by 5 min
  assert.ok(rec.nodeCert.payload.issuedAt - rec.nodeCert.payload.notBefore >= 4 * 60 * 1000);

  await mgr.connectCluster(rec.clusterId, { serveWeb: true });
  await new Promise((r) => setTimeout(r, 25));

  // MEDIUM-2: unsigned MAX_SAFE_INTEGER revocationEpoch was completely ignored
  assert.equal(mgr.getState().revocationEpoch, 1);

  // CLAUDE-6: Early peer-joined immediately produced a WebRTC offer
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

  // CLAUDE-14: Cancelling an in-flight connectCluster rejects immediately both synchronously and mid-socket (never hangs)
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

await runTest("17.6 CLAUDE-13 and app.js HIGH-3 Console skips hidden renders, preserves DOM across unchanged fingerprints, and app.js locks cluster vault on untrusted import", async () => {
  function makeMockDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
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
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener() {},
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
        focus() {},
        select() {},
        click() {},
      };
    }
    return { activeElement: null, createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }

  const doc = makeMockDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarLabel = doc.createElement("span");

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({ store, doc });
  await mgr.init();
  const rec = await mgr.createCluster({ name: "Perf Console", variant: "blue", label: "web-blue" });

  const ui = createClusterConsole({ modalEl, rootEl, manager: mgr, topbarLabelEl: topbarLabel, doc });
  // Hidden modal MUST skip full DOM render on updateState while updating topbar label
  assert.equal(ui.getRenderCount(), 0);
  const st = mgr.getState();
  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });
  assert.equal(ui.getRenderCount(), 0, "Hidden modal must skip full render on updateState");
  assert.equal(topbarLabel.textContent, "Cluster (1)", "Topbar indicator must still update while modal is hidden");

  // Open modal -> renders once; repeating identical state preserves select option & node card DOM references!
  ui.open();
  assert.equal(ui.getRenderCount(), 1);
  function findByClass(node, cls) {
    if (node.classList?.contains(cls)) return node;
    for (const ch of node.children || []) {
      const hit = findByClass(ch, cls);
      if (hit) return hit;
    }
    return null;
  }
  const clusterDdBefore = findByClass(rootEl, "cc-cluster-dd");
  const clusterMenuBefore = findByClass(clusterDdBefore, "cdd-menu");
  const firstOptBefore = clusterMenuBefore.children[0];
  const nodesListEl = findByClass(rootEl, "cc-nodes-list");
  const firstNodeCardBefore = nodesListEl.children[0];

  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });
  assert.equal(clusterMenuBefore.children[0], firstOptBefore, "Unchanged cluster dropdown option node must NOT be recreated");
  assert.equal(nodesListEl.children[0], firstNodeCardBefore, "Unchanged node card DOM element must NOT be recreated");

  // Static verification that app.js clears/locks cluster vault on untrusted external imports
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(appSrc.includes("hasUnlockedClusterVault()"), "app.js must warn when cluster vault is unlocked before untrusted import");
  assert.ok(appSrc.includes("await lockAndClearClusterVault()"), "app.js must lock and clear cluster vault before untrusted import");

  ui.destroy();
  mgr.destroy();
});

await runTest("17.7 Delta Sign-Off: stale member disconnects live peers and keeps held viewerKeyEpoch on rotation + cross-tab encrypted vault merge preserves roots", async () => {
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

// ============================================================================
// 18. Dynamic Traffic Router nodeSlots, Auto Standby & 3-Tab Custom Dropdown UI
// ============================================================================

await runTest("18.1 Dynamic nodeSlots cross-verification parity, assignNodeSlot preservation, and auto Blue/Green Standby invites", async () => {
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

await runTest("18.2 3-Tab Cluster Console has ZERO native selects, calm 1-node Traffic empty state, and live custom slot dropdowns", async () => {
  // Static check: ZERO createElement("select") or el(doc, "select") in cluster_console.js
  const consoleSrc = fs.readFileSync(path.join(ROOT, "public/cluster_console.js"), "utf8");
  assert.equal(/createElement\s*\(\s*["']select["']\s*\)/i.test(consoleSrc), false, "cluster_console.js must never call createElement('select')");
  assert.equal(/\bel\s*\(\s*doc\s*,\s*["']select["']/i.test(consoleSrc), false, "cluster_console.js must never create native select elements");
  assert.ok(consoleSrc.includes('from "./ui_dropdown.js"'), "cluster_console.js must import custom dropdowns from ui_dropdown.js");

  // Interactive mock DOM check
  function makeInteractiveDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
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
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) { const i = children.indexOf(ch); if (i >= 0) children.splice(i, 1); return ch; },
        focus() {},
        select() {},
        click() {
          for (const fn of listeners.get("click") || []) fn({ target: this, stopPropagation() {} });
        },
      };
    }
    return { activeElement: null, createElement: (t) => makeEl(t), createElementNS: (ns, t) => makeEl(t, ns) };
  }

  function findAll(node, pred, out = []) {
    if (pred(node)) out.push(node);
    for (const ch of node.children || []) findAll(ch, pred, out);
    return out;
  }

  const doc = makeInteractiveDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");

  const store = createClusterStore({ memoryOnly: true });
  const mgr = createClusterManager({ store, doc });
  await mgr.init();

  // First verify clean empty onboarding before any cluster exists:
  // tab bar and redundant cluster controls must be hidden so Nodes/Traffic never show duplicate empty cards
  const ui = createClusterConsole({ modalEl, rootEl, manager: mgr, doc });
  ui.open();

  const tabBarEl = findAll(rootEl, (n) => n.classList?.contains("cc-tab-bar"))[0];
  assert.ok(tabBarEl && tabBarEl.classList.contains("hidden"), "Tab bar must be hidden when no cluster exists");
  const emptyTitleEl = findAll(rootEl, (n) => n.classList?.contains("cc-header-title"))[0];
  assert.ok(emptyTitleEl && !emptyTitleEl.classList.contains("hidden"), "Header title must show when no cluster exists");
  const emptyCardsInit = findAll(rootEl, (n) => n.classList?.contains("cc-empty-card") && !n.classList?.contains("hidden"));
  assert.equal(emptyCardsInit.length, 1, "Single Create a Multi-Tab Cluster card must be visible when empty");

  // Switching to traffic while empty must remain in clean onboarding (never exposing empty traffic duplicate)
  ui.switchTab("traffic");
  assert.equal(ui.getActiveTab(), "nodes");
  assert.ok(tabBarEl.classList.contains("hidden"));

  // Clicking Import Backup reveals Backup import view with Back to Create Cluster button
  const importBtn = findAll(emptyCardsInit[0], (n) => n.tagName === "BUTTON" && n.textContent === "Import Backup")[0];
  assert.ok(importBtn, "Onboarding card must have Import Backup button");
  importBtn.click();
  const backRow = findAll(rootEl, (n) => n.classList?.contains("cc-onboarding-back"))[0];
  assert.ok(backRow && !backRow.classList.contains("hidden"), "Back to Create Cluster row must show during empty backup import");
  const backBtn = findAll(backRow, (n) => n.tagName === "BUTTON")[0];
  backBtn.click();
  assert.ok(backRow.classList.contains("hidden"), "Clicking Back must return to onboarding card");
  const emptyCardsAfterBack = findAll(rootEl, (n) => n.classList?.contains("cc-empty-card") && !n.classList?.contains("hidden"));
  assert.equal(emptyCardsAfterBack.length, 1, "Onboarding card must be visible again after clicking Back");

  // Now create a cluster and confirm 3-tab bar and cluster controls appear
  const rec = await mgr.createCluster({ name: "Three Tab UX" });
  const peerNode = cryptoCore.generateNodeIdentity();
  ui.updateState(mgr.getState());
  assert.ok(!tabBarEl.classList.contains("hidden"), "Tab bar must appear once a cluster exists");
  assert.ok(emptyTitleEl.classList.contains("hidden"), "Empty header title must hide once a cluster exists");

  // Confirm ZERO native <select> elements exist anywhere in mounted DOM
  const nativeSelects = findAll(rootEl, (n) => n.tagName === "SELECT");
  assert.equal(nativeSelects.length, 0, "Mounted Cluster Console DOM must contain ZERO native <select> elements");

  // Confirm 3 tabs exist and default tab is Nodes
  const tabBtns = findAll(rootEl, (n) => n.classList?.contains("cc-tab-btn"));
  assert.equal(tabBtns.length, 3, "Must render 3 primary tabs (Nodes, Traffic, Keys)");
  assert.equal(ui.getActiveTab(), "nodes");

  // Nodes tab must NOT contain Drain button (Drain belongs in Traffic tab)
  const nodesPaneEl = findAll(rootEl, (n) => n.classList?.contains("cc-tab-pane"))[0];
  const drainInNodes = findAll(nodesPaneEl, (n) => n.tagName === "BUTTON" && (n.textContent === "Drain" || n.textContent === "Resume"));
  assert.equal(drainInNodes.length, 0, "Drain button must live in Traffic tab, not Nodes tab");

  // Add Node panel exposes Scale live vs Stage standby pool intent buttons
  const poolBtns = findAll(rootEl, (n) => n.dataset?.pool === "live" || n.dataset?.pool === "standby");
  assert.equal(poolBtns.length, 2, "Add Node must expose Scale live and Stage standby target pool selector");

  // With 1 web node: Traffic tab shows live flow visualizer, Accepting traffic badge, and disables Switch when standby is empty
  ui.switchTab("traffic");
  assert.equal(ui.getActiveTab(), "traffic");
  const flowEl = findAll(rootEl, (n) => n.classList?.contains("cc-flow-diagram"))[0];
  assert.ok(flowEl && flowEl.children.length >= 2, "Traffic tab must render live traffic flow visualizer even with 1 web node");
  const bgSwitchBtn1 = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent.includes("Stage a Green node first"))[0];
  assert.ok(bgSwitchBtn1 && bgSwitchBtn1.disabled, "Switch to Green must be disabled when Green standby pool has 0 ready nodes");

  // With 2 connected web nodes: Traffic tab shows Drain on self row, enables Switch to Green (1 node), and exposes custom slot dropdowns
  const twoNodes = [
    { nodeId: rec.nodeIdentity.nodeId, label: "node-1", role: "control", variant: "blue", viewerCount: 1 },
    { nodeId: peerNode.nodeId, label: "node-2", role: "web", variant: "green", viewerCount: 0 },
  ];
  ui.updateState({ ...mgr.getState(), connectionState: "connected", nodes: twoNodes });

  const trafficPaneEl = findAll(rootEl, (n) => n.classList?.contains("cc-tab-pane"))[1];
  const drainInTraffic = findAll(trafficPaneEl, (n) => n.tagName === "BUTTON" && n.textContent === "Drain");
  assert.equal(drainInTraffic.length, 1, "Drain button must appear in Traffic tab for connected self node");

  const bgSwitchBtn2 = findAll(trafficPaneEl, (n) => n.tagName === "BUTTON" && n.textContent === "Switch to Green (1 node)")[0];
  assert.ok(bgSwitchBtn2 && !bgSwitchBtn2.disabled, "Switch to Green must enable once Green has a ready node");

  const acceptingText = findAll(flowEl, (n) => typeof n.textContent === "string" && n.textContent.includes("Accepting traffic (100%)"));
  assert.ok(acceptingText.length >= 1, "Flow visualizer must explicitly label the Accepting traffic pool");

  const slotWidgets = findAll(rootEl, (n) => n.classList?.contains("cc-node-slot-dd"));
  assert.ok(slotWidgets.length >= 2, "2-node cluster must render custom slot dropdowns for web nodes");

  // Click 'canary' menu item on first node slot dropdown -> triggers manager.assignNodeSlot live!
  const canaryBtn = findAll(slotWidgets[0], (n) => n.dataset?.value === "canary")[0];
  assert.ok(canaryBtn, "Slot dropdown must expose Canary menu item");
  canaryBtn.click();
  await new Promise((r) => setTimeout(r, 40));

  const updatedState = mgr.getState();
  assert.equal(
    updatedState.routingPolicy?.payload?.nodeSlots?.[rec.nodeIdentity.nodeId],
    "canary",
    "Clicking Canary in custom slot dropdown must persist signed nodeSlots update"
  );

  // Clicking Keys tab shows Save Cluster Across Reloads, Encrypted Backup File, and Danger Zone
  ui.switchTab("keys");
  assert.equal(ui.getActiveTab(), "keys");
  const allTitles = findAll(rootEl, (n) => n.classList?.contains("cc-panel-title")).map((n) => n.textContent);
  assert.ok(allTitles.includes("Save Cluster Across Reloads"));
  assert.ok(allTitles.includes("Encrypted Backup File"));
  assert.ok(allTitles.includes("Share Link & Danger Zone"));

  ui.destroy();
  mgr.destroy();
});

await runTest("19.1 Phase 2 cluster_mesh.js static security audit, cookie derivation, frame codec, and least-privilege port allowlist", () => {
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

await runTest("19.2 Phase 2 PQC node-to-node mesh handshake, AEAD TCP tunneling on 9100, BEAM link, and revocation teardown", async () => {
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

await runTest("19.3 Phase 2 Security Hardening: Root Pinning (Responder & Fail-Closed), Cumulative Revocation Epoch Survival, and Cert Expiry Teardown", async () => {
  const { createClusterMesh, erlNodeFullName } = await import("../public/cluster_mesh.js");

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

await runTest("19.4 SQLite Demo.Tasks cluster RPC bootstrap + restrained PostgreSQL 17 recommendation strip", async () => {
  const { buildGuestMeshBootstrapElixir } = await import("../public/cluster_mesh.js");
  const bootCtrl = buildGuestMeshBootstrapElixir("aaaaaaaaaaaaaaaa", "control");
  assert.ok(bootCtrl.includes("Demo.Tasks"), "Bootstrap must hot-upgrade stock Demo.Tasks");
  assert.ok(bootCtrl.includes(":phx_cluster_primary"), "Bootstrap must track primary node");
  assert.ok(bootCtrl.includes(`["n_aaaaaaaaaaaaaaaa", "control"]`), "Bootstrap must pass validated role");

  const consoleSrc = fs.readFileSync(path.join(ROOT, "public/cluster_console.js"), "utf8");
  assert.equal(/[—–·：]/.test(consoleSrc), false, "cluster_console.js must keep zero banned punctuation");
  assert.ok(consoleSrc.includes("Switch to PG 17"), "Restrained PG 17 switch CTA must exist");
  assert.ok(consoleSrc.includes("cc-db-hint"), "SQLite -> PG 17 hint bar must exist");
});

console.log(`\nCluster test summary (${passed} passed, ${failed} failed)\n`);
if (failed > 0) process.exit(1);
