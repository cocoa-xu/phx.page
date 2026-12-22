#!/usr/bin/env node
// ============================================================================
// Post-Quantum Cluster Crypto & Protocol Core Test Suite
// Tests public/cluster_crypto.js and infra/signal-worker/src/cluster_verify.js
// ============================================================================

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as cryptoCore from "../public/cluster_crypto.js";
import * as workerVerify from "../infra/signal-worker/src/cluster_verify.js";
import { createClusterStore, CLUSTER_VAULT_BLOB_FORMAT, sanitizeVerifiedRebaseCmds } from "../public/cluster_store.js";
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
import {
  MSG as P2P_MSG,
  encodeJsonFrames as encodeP2pJsonFrames,
  decodeFrame as decodeP2pFrame,
  decodeJsonPayload as decodeP2pJsonPayload,
  computeAuthProof as computeP2pAuthProof,
} from "../public/p2p_protocol.js";
import { createClusterConsole, createClusterJoinDialog, getNodeTrafficStatus } from "../public/cluster_console.js";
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
} from "../public/cluster_mesh.js";
import * as codeSync from "../public/cluster_code_sync.js";
import { encodeChunkedFrames, decodeFrame, ChunkReassembler } from "../public/p2p_protocol.js";
import {
  createEnvPanel,
  maskDatabaseUrl,
  maskEnvValue,
  RESERVED_ENV_KEYS,
  RESERVED_RUNTIME_ENV_PREFIXES as PANEL_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as PANEL_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedPanelEnvKey,
} from "../public/env_panel.js";
import {
  RESERVED_RUNTIME_ENV_PREFIXES as WDB_ENV_PREFIXES,
  RESERVED_RUNTIME_ENV_EXACT as WDB_ENV_EXACT,
  isReservedRuntimeEnvKey as isReservedWdbEnvKey,
} from "../public/workspace_db.js";
import {
  sanitizeClusterNodeLabel,
  resolveClusterRouteDisplay,
  createP2pViewerClient,
} from "../public/share_viewer.js";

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
      weights: { all: 100 },
    })
  );
  assert.throws(() =>
    cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
      mode: "ab-weighted",
      weights: { BAD_TAG: 100 },
    })
  );
  const customTagPol = cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
    mode: "ab-weighted",
    activeVariant: "preview-42",
    weights: { "preview-42": 100 },
    nodeSlots: { [webNodeBlue.nodeId]: "preview-42" },
  });
  assert.equal(
    cryptoCore.verifyRoutingPolicy(customTagPol, { expectedClusterId: clusterRoot.clusterId }).ok,
    true
  );
  assert.equal(
    workerVerify.verifyRoutingPolicy(customTagPol, { expectedClusterId: clusterRoot.clusterId }).ok,
    true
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

  // Viewer key policy cross-verification parity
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

  // Enrollment open proof cross-verification parity
  const parityEnroll = cryptoCore.deriveEnrollmentIds(enrollSecret);
  const parityEnrollOpenProof = cryptoCore.signEnrollOpenProof(rootSecBytes, rootPubBytes, {
    enrollId: parityEnroll.enrollId,
    enrollKnockHash: parityEnroll.enrollKnockHash,
    clusterId: clusterRoot.clusterId,
  });
  assert.equal(
    cryptoCore.verifyEnrollOpenProof(parityEnrollOpenProof, {
      expectedEnrollId: parityEnroll.enrollId,
      expectedEnrollKnockHash: parityEnroll.enrollKnockHash,
      expectedClusterId: clusterRoot.clusterId,
    }).ok,
    true
  );
  assert.equal(
    workerVerify.verifyEnrollOpenProof(parityEnrollOpenProof, {
      expectedEnrollId: parityEnroll.enrollId,
      expectedEnrollKnockHash: parityEnroll.enrollKnockHash,
      expectedClusterId: clusterRoot.clusterId,
    }).ok,
    true
  );
  assert.equal(
    workerVerify.verifyEnrollOpenProof(parityEnrollOpenProof, {
      expectedEnrollId: parityEnroll.enrollId,
      expectedEnrollKnockHash: "0".repeat(128),
      expectedClusterId: clusterRoot.clusterId,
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
// 17. Security & Reliability Regression Suite
// ============================================================================

await runTest("17.1 RAM-only default, encrypted-only IDB blob, lock wipe, and transient error recovery", async () => {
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

await runTest("17.2 Multi-tab composite storage, atomic updateCluster, Web Lock contention, and node_replaced", async () => {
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

await runTest("17.4 enroll-peer-left resets controller invite for retrying joiner and post-ready WS close cleans up dead invite", async () => {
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

await runTest("17.5 Unsigned epoch ignored, early peer-joined, clock skew, cancel connect, routing capacity & non-sticky", async () => {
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

await runTest("17.6 Console skips hidden renders, preserves DOM across unchanged fingerprints, and app.js locks cluster vault on untrusted import", async () => {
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
  // Hidden modal MUST skip full DOM render on updateState while keeping 1-node topbar quiet and updating at 2+ nodes
  assert.equal(ui.getRenderCount(), 0);
  const st = mgr.getState();
  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });
  assert.equal(ui.getRenderCount(), 0, "Hidden modal must skip full render on updateState");
  assert.equal(topbarLabel.textContent, "Cluster", "1-node live cluster keeps topbar label quiet");
  ui.updateState({
    ...st,
    connectionState: "connected",
    nodes: [
      { nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 },
      { nodeId: "bbbbbbbbbbbbbbbb", label: "web-green", role: "web", variant: "green", viewerCount: 0 },
    ],
  });
  assert.equal(ui.getRenderCount(), 0, "Hidden modal must still skip full render at 2+ nodes");
  assert.equal(topbarLabel.textContent, "Cluster (2)", "Topbar indicator must still update while modal is hidden at 2+ nodes");
  ui.updateState({ ...st, connectionState: "connected", nodes: [{ nodeId: rec.nodeIdentity.nodeId, label: "web-blue", role: "control", variant: "blue", viewerCount: 1 }] });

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

  // Blue/Green actions row exposes only Switch and Move connected viewers (no redundant checkbox)
  const bgActionsEl = findAll(trafficPaneEl, (n) => n.classList?.contains("cc-bg-actions"))[0];
  assert.ok(bgActionsEl, "Blue/Green actions row must exist");
  const bgMoveBtn = findAll(bgActionsEl, (n) => n.tagName === "BUTTON" && n.textContent === "Move connected viewers")[0];
  assert.ok(bgMoveBtn && !bgMoveBtn.disabled, "Move connected viewers button must appear and enable when connected");
  const bgCheckboxes = findAll(bgActionsEl, (n) => n.tagName === "INPUT" && n.type === "checkbox");
  assert.equal(bgCheckboxes.length, 0, "Blue/Green actions row must not render redundant checkbox");
  const bgCompactNotes = findAll(
    trafficPaneEl,
    (n) =>
      n.tagName === "P" &&
      n.textContent === "Switch routes new visitors. Click Move connected viewers to reconnect existing visitors immediately."
  );
  assert.equal(bgCompactNotes.length, 1, "Blue/Green compact note must explain Switch and Move connected viewers clearly");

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

await runTest("19.5 Phase 3 Shared PostgreSQL 17 ACLs, slot env sanitization, spoof resistance, Blue/Green routing, and stream revocation", async () => {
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

  // Verify app.js Phase 3 wiring & punctuation hygiene
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(appSrc.includes("onClusterPgChange: (pgInfo) => void handleClusterPgChange(pgInfo)"));
  assert.ok(appSrc.includes("onSlotEnvChange: (slotEnv) => void handleClusterSlotEnvChange(slotEnv)"));
  assert.ok(appSrc.includes("wdb.attachRemoteClusterPostgres(desired"));
  assert.ok(appSrc.includes("wdb.detachRemoteClusterPostgres({"));
  assert.ok(appSrc.includes("wdb.setClusterCustomEnv(desired?.env || {}"));
  assert.ok(appSrc.includes("setLocalPgProvider"));
});

await runTest("19.6 Phase 3 Staged/Stale/Apply protocol (MESH_MSG_NODE_ENV_STATE), auto-apply on join, manager delegation, and env_panel.js security & masking", async () => {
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

  // 6. Verify app.js dock registration and non-restart guard on stale-only slotEnv events
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(appSrc.includes('const panelEnvEl = $("panel-env");'));
  assert.ok(appSrc.includes('tabs: ["preview", "debugger", "database", "env", "logs"]'));
  assert.ok(appSrc.includes("if (!slotEnv || slotEnv.apply !== true) return;"));
  assert.ok(appSrc.includes("suite.manager.stageSlotEnv(slot, payload)"));
  assert.ok(appSrc.includes("suite.manager.applySlotEnv(slot)"));
});

await runTest("19.7 Phase 3 Cold Red Team Remediation (HIGH-1..4 & MEDIUM-1..7)", async () => {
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

  // ---- Verify app.js queue serialization (HIGH-4), local DB guards (HIGH-6), & teardownActiveVm PG reset (MEDIUM-4) ----
  const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
  assert.ok(appSrc.includes("clusterSlotEnvPending = true;\n  if (clusterPgSyncInFlight || clusterPgSyncPending) return;"));
  assert.ok(appSrc.includes("else if (!clusterPgSyncPending && clusterSlotEnvPending && vm && bootGen > 0)"));
  assert.ok(appSrc.includes("clusterManagerInstance?.setLocalPgProvider?.({ active: false });"));
  assert.ok(appSrc.includes("Connected to cluster PostgreSQL 17 (managed by control node)"));
  assert.ok(appSrc.includes("clusterId: activeCluster?.clusterId || \"\""));
});

await runTest("19.8 Delta Security & Correctness Regressions (NEW-H1, NEW-M1..M5, NEW-L1..L3)", async () => {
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
    const appSrc = fs.readFileSync(path.join(ROOT, "public/app.js"), "utf8");
    assert.ok(appSrc.includes("const clusterEnvSyncBusy ="), "app.js must define clusterEnvSyncBusy guard");
    assert.ok(
      appSrc.includes(
        "clusterPgSyncInFlight ||\n    clusterPgSyncPending ||\n    clusterSlotEnvInFlight ||\n    clusterSlotEnvPending"
      )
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

await runTest("19.9 Wildcard phx.direct subdomain share URL emission, parsing, and fail-closed validation", async () => {
  const cid = clusterRoot.clusterId;
  const otherCid = otherRoot.clusterId;
  const key = clusterRoot.viewerKey;

  // 1. parseClusterShareLocation with clusterShareBaseHost: "phx.direct"
  assert.deepEqual(
    cryptoCore.parseClusterShareLocation(`https://${cid}.phx.direct/#k=${key}`, {
      clusterShareBaseHost: "phx.direct",
    }),
    {
      mode: "cluster",
      clusterId: cid,
      roomId: "",
      viewerKey: key,
      requestedVariant: null,
      urlStyle: "subdomain",
    }
  );
  assert.deepEqual(
    cryptoCore.parseClusterShareLocation(`https://${cid}.phx.direct/?variant=green#k=${key}`, {
      clusterShareBaseHost: "phx.direct",
    }),
    {
      mode: "cluster",
      clusterId: cid,
      roomId: "",
      viewerKey: key,
      requestedVariant: "green",
      urlStyle: "subdomain",
    }
  );

  // Subdomain mismatch, multi-level, apex, and /s/ or /c/ paths on phx.direct all fail closed
  for (const badUrl of [
    `https://${cid}.phx.direct/?cluster=${otherCid}#k=${key}`,
    `https://${cid}.phx.direct/c/${cid}#k=${key}`,
    `https://${cid}.phx.direct/s/room_abc123456789#k=${key}`,
    `https://evil.${cid}.phx.direct/#k=${key}`,
    `https://${cid}.evil.phx.direct/#k=${key}`,
    `https://phx.direct/#k=${key}`,
    `https://www.phx.direct/#k=${key}`,
  ]) {
    const parsed = cryptoCore.parseClusterShareLocation(badUrl, { clusterShareBaseHost: "phx.direct" });
    assert.equal(parsed.clusterId, "", `Expected empty clusterId for ${badUrl}`);
    assert.equal(parsed.roomId, "", `Expected empty roomId for ${badUrl}`);
  }

  // Non-phx.direct hosts keep /s/<roomId> and staging /c/<clusterId> intact
  assert.equal(
    cryptoCore.parseClusterShareLocation("https://live.phx.page/s/room_abc123456789#k=roomSecret1234567890", {
      clusterShareBaseHost: "phx.direct",
    }).roomId,
    "room_abc123456789"
  );
  assert.equal(
    cryptoCore.parseClusterShareLocation(`https://live-staging.phx.page/c/${cid}#k=${key}`, {
      clusterShareBaseHost: "phx.direct",
    }).clusterId,
    cid
  );

  // 2. createClusterManager emits https://<clusterId>.phx.direct/#k=<viewerKey> when clusterShareBaseHost is valid
  const prodStore = createClusterStore({ forceMemory: true });
  const prodMgr = createClusterManager({
    store: prodStore,
    signalUrl: "wss://signal.phx.page/__signal",
    shareOrigin: "https://live.phx.page",
    clusterShareBaseHost: "phx.direct",
  });
  await prodMgr.init();
  const created = await prodMgr.createCluster({ name: "Prod Subdomain", label: "web-1" });
  const activeShareUrl = prodMgr.getState().activeCluster.shareUrl;
  const expectedPrefix = `https://${created.clusterId}.phx.direct/#k=`;
  assert.ok(activeShareUrl.startsWith(expectedPrefix), `Expected ${activeShareUrl} to start with ${expectedPrefix}`);
  assert.equal(prodMgr.getClusterShareUrl(created.clusterId), activeShareUrl);
  assert.equal(
    prodMgr.getClusterShareUrl(created.clusterId, { variant: "canary" }),
    `https://${created.clusterId}.phx.direct/?variant=canary#k=${created.viewerKey}`
  );
  const rotated = await prodMgr.rotateViewerKey(created.clusterId);
  assert.equal(rotated.shareUrl, `https://${created.clusterId}.phx.direct/#k=${rotated.viewerKey}`);
  assert.equal(prodMgr.getState().activeCluster.shareUrl, rotated.shareUrl);
  prodMgr.destroy();

  // 3. Invalid or blank clusterShareBaseHost falls back cleanly to shareOrigin/c/<clusterId>
  for (const invalidHost of ["", "*.phx.direct", "https://phx.direct", "localhost", "phx.direct:8443"]) {
    const fbStore = createClusterStore({ forceMemory: true });
    const fbMgr = createClusterManager({
      store: fbStore,
      signalUrl: "wss://signal-staging.phx.page/__signal",
      shareOrigin: "https://live-staging.phx.page",
      clusterShareBaseHost: invalidHost,
    });
    await fbMgr.init();
    const rec = await fbMgr.createCluster({ name: "Fallback Cluster", label: "web-1" });
    const expectedPathUrl = `https://live-staging.phx.page/c/${rec.clusterId}#k=${rec.viewerKey}`;
    assert.equal(
      fbMgr.getState().activeCluster.shareUrl,
      expectedPathUrl,
      `Expected path fallback for invalid clusterShareBaseHost=${JSON.stringify(invalidHost)}`
    );
    assert.equal(fbMgr.getClusterShareUrl(rec.clusterId), expectedPathUrl);
    fbMgr.destroy();
  }
});

await runTest("19.10 BLOCKER-1 Split-Brain Guard: disconnect_peer preserves :phx_cluster_primary, web nodes boot :pending, stop() calls leave_cluster", async () => {
  const { buildGuestMeshBootstrapElixir } = await import("../public/cluster_mesh.js");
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

await runTest("19.11 HIGH-2 stop and leave_cluster lifecycle races (in-flight bootstrap + cross-cluster node guard)", async () => {
  const { buildGuestMeshBootstrapElixir } = await import("../public/cluster_mesh.js");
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

// ============================================================================
// 20. Generic Tag-Scoped Code Sync Engine & Blue/Green Release Tests (U1..U12, M1..M5)
// ============================================================================

function createSimulatedCodeSyncCluster({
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

async function waitUntil(pred, timeoutMs = 2500, stepMs = 10) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return true;
    await new Promise((r) => setTimeout(r, stepMs));
  }
  return Boolean(pred());
}

await runTest("20.U1 deriveTagReleaseStatus covers all 12 transition rows, custom tag preview-42, ab-weighted, and manual-pin", () => {
  const H1 = "1".repeat(64);
  const H2 = "2".repeat(64);
  const H3 = "3".repeat(64);
  const H4 = "4".repeat(64);
  const H5 = "5".repeat(64);
  const bgBlue = { mode: "blue-green", activeVariant: "blue" };
  const bgGreen = { mode: "blue-green", activeVariant: "green" };

  // Row 1: Cold boot V1 on blue, green hidden
  let state = { blue: { tag: "blue", codeHash: H1, baseCodeHash: null } };
  let views = { blue: [{ nodeId: "a", appliedCodeHash: H1, syncing: null, error: null, mismatchSinceMs: null }] };
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Live");
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }), null);

  // Row 2: green-1 forks from blue -> Synced
  state.green = { tag: "green", codeHash: H1, baseCodeHash: H1 };
  views.green = [{ nodeId: "b", appliedCodeHash: H1, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Synced");

  // Row 3: Edit green to V2 -> Staged
  state.green = { tag: "green", codeHash: H2, baseCodeHash: H1 };
  views.green = [{ nodeId: "b", appliedCodeHash: H2, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Staged");

  // Row 4: Switch to green -> blue Stale with Sync from green, green Live
  const r4Blue = codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW });
  assert.equal(r4Blue.status, "Stale");
  assert.equal(r4Blue.action.kind, "sync-from");
  assert.equal(r4Blue.action.sourceTag, "green");
  assert.equal(r4Blue.action.label, "Sync from green");
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW }).status, "Live");

  // Row 5: Instant rollback to blue -> blue Live, green Staged
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Live");
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Staged");

  // Row 6: Re-switch to green -> blue Stale, green Live
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW }).status, "Stale");

  // Row 7: Rebase in flight on blue -> Syncing...
  state.blue = { tag: "blue", codeHash: H2, baseCodeHash: H2 };
  views.blue = [{ nodeId: "a", appliedCodeHash: H1, syncing: { targetCodeHash: H2, pct: 40 }, error: null, mismatchSinceMs: NOW }];
  const r7 = codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW + 500 });
  assert.equal(r7.status, "Syncing...");
  assert.equal(r7.done, 0);
  assert.equal(r7.total, 1);

  // Stall escalation (> 30s without syncing flag -> Error STALLED)
  views.blue = [{ nodeId: "a", appliedCodeHash: H1, syncing: null, error: null, mismatchSinceMs: NOW }];
  const rStalled = codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW + codeSync.SYNC_STALL_MS + 1 });
  assert.equal(rStalled.status, "Error");
  assert.equal(rStalled.reason, "STALLED");

  // Row 8: Rebase completes on blue -> Synced
  views.blue = [{ nodeId: "a", appliedCodeHash: H2, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW }).status, "Synced");

  // Row 9: Edit blue to V3 -> Staged
  state.blue = { tag: "blue", codeHash: H3, baseCodeHash: H2 };
  views.blue = [{ nodeId: "a", appliedCodeHash: H3, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW }).status, "Staged");

  // Manual revert back to H2 -> Synced
  state.blue = { tag: "blue", codeHash: H2, baseCodeHash: H2 };
  views.blue = [{ nodeId: "a", appliedCodeHash: H2, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgGreen, memberViews: views, nowMs: NOW }).status, "Synced");

  // Row 10: Edit back to V3 & switch to blue -> blue Live, green Stale (Sync from blue)
  state.blue = { tag: "blue", codeHash: H3, baseCodeHash: H2 };
  views.blue = [{ nodeId: "a", appliedCodeHash: H3, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Live");
  const r10Green = codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW });
  assert.equal(r10Green.status, "Stale");
  assert.equal(r10Green.action.sourceTag, "blue");

  // Row 11: Hotfix on live blue to H4 -> green still Stale
  state.blue = { tag: "blue", codeHash: H4, baseCodeHash: H2 };
  views.blue = [{ nodeId: "a", appliedCodeHash: H4, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW }).status, "Stale");

  // Row 12: Error precedence overrides everything
  views.blue = [{ nodeId: "a", appliedCodeHash: H4, syncing: null, error: { code: "limit:file", atMs: NOW }, mismatchSinceMs: null }];
  const r12 = codeSync.deriveTagReleaseStatus("blue", { tagCodeState: state, routingPolicy: bgBlue, memberViews: views, nowMs: NOW });
  assert.equal(r12.status, "Error");
  assert.equal(r12.reason, "limit:file");

  // LIVE_UNKNOWN when refLiveTag has no state
  const liveUnk = codeSync.deriveTagReleaseStatus("green", {
    tagCodeState: { green: { tag: "green", codeHash: H1, baseCodeHash: H1 } },
    routingPolicy: bgBlue,
    memberViews: { green: [{ nodeId: "b", appliedCodeHash: H1, syncing: null, error: null, mismatchSinceMs: null }] },
    nowMs: NOW,
  });
  assert.equal(liveUnk.status, "Syncing...");
  assert.equal(liveUnk.reason, "LIVE_UNKNOWN");

  // Custom tag preview-42: Synced -> Staged -> Stale when live moves from H2 to H3
  const pvState = {
    blue: { tag: "blue", codeHash: H2, baseCodeHash: null },
    "preview-42": { tag: "preview-42", codeHash: H2, baseCodeHash: H2 },
  };
  const pvViews = {
    blue: [{ nodeId: "a", appliedCodeHash: H2, syncing: null, error: null, mismatchSinceMs: null }],
    "preview-42": [{ nodeId: "p", appliedCodeHash: H2, syncing: null, error: null, mismatchSinceMs: null }],
  };
  assert.equal(codeSync.deriveTagReleaseStatus("preview-42", { tagCodeState: pvState, routingPolicy: bgBlue, memberViews: pvViews, nowMs: NOW }).status, "Synced");
  pvState["preview-42"] = { tag: "preview-42", codeHash: H5, baseCodeHash: H2 };
  pvViews["preview-42"] = [{ nodeId: "p", appliedCodeHash: H5, syncing: null, error: null, mismatchSinceMs: null }];
  assert.equal(codeSync.deriveTagReleaseStatus("preview-42", { tagCodeState: pvState, routingPolicy: bgBlue, memberViews: pvViews, nowMs: NOW }).status, "Staged");
  pvState.blue = { tag: "blue", codeHash: H3, baseCodeHash: null };
  pvViews.blue = [{ nodeId: "a", appliedCodeHash: H3, syncing: null, error: null, mismatchSinceMs: null }];
  const pvStale = codeSync.deriveTagReleaseStatus("preview-42", { tagCodeState: pvState, routingPolicy: bgBlue, memberViews: pvViews, nowMs: NOW });
  assert.equal(pvStale.status, "Stale");
  assert.equal(pvStale.action.sourceTag, "blue");

  // ab-weighted mode: { blue: 90, canary: 10 } and equal-weight tie-break { blue: 50, green: 50 }
  const ab1 = { mode: "ab-weighted", activeVariant: "blue", weights: { blue: 90, canary: 10 } };
  const live1 = codeSync.liveTagsOf(ab1);
  assert.equal(live1.refLiveTag, "blue");
  assert.deepEqual(Array.from(live1.liveSet).sort(), ["blue", "canary"]);
  const abTie = { mode: "ab-weighted", activeVariant: "green", weights: { green: 50, blue: 50 } };
  const liveTie = codeSync.liveTagsOf(abTie);
  assert.equal(liveTie.refLiveTag, "blue");

  // manual-pin mode
  const pinPol = { mode: "manual-pin", activeVariant: "green", pinnedNodeId: "aaaaaaaaaaaaaaaa" };
  assert.deepEqual(Array.from(codeSync.liveTagsOf(pinPol).liveSet), ["green"]);
  assert.equal(codeSync.deriveTagReleaseStatus("green", { tagCodeState: state, routingPolicy: pinPol, memberViews: views, nowMs: NOW }).status, "Live");
});

await runTest("20.U2 Concurrent-save Lamport tie-break converges across all 6 delivery permutations with zero oscillation", () => {
  const mk = (nodeId, hashChar, ep = 6, re = 0) => ({
    rebaseEpoch: re,
    codeEpoch: ep,
    updatedByNodeId: nodeId,
    codeHash: hashChar.repeat(64),
  });
  const versions = [mk("aaaa000000000001", "a"), mk("bbbb000000000002", "b"), mk("cccc000000000003", "c")];
  const perms = [
    [0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0],
  ];
  for (const perm of perms) {
    let cur = null;
    for (const idx of perm) {
      const cand = versions[idx];
      if (!cur || codeSync.compareCodeVersion(cand, cur) > 0) cur = cand;
    }
    assert.equal(cur.updatedByNodeId, "cccc000000000003");
  }
  // Rebase epoch dominates higher codeEpoch
  assert.ok(codeSync.compareCodeVersion(mk("aaaa000000000001", "a", 1, 2), mk("zzzz000000000099", "f", 999, 1)) > 0);
});

await runTest("20.U3 1-RTT TAG_CODE_DELTA fast path applies with 0 MANIFEST_REQ frames", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "defmodule A, do: 1\n" } });
    const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { "lib/a.ex": "defmodule A, do: 1\n" } });
    await a.engine.start();
    await b.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => b.engine.getLocalCodeHash() === a.engine.getLocalCodeHash() && b.engine.getTagCodeState().blue?.codeEpoch === 1), true);

    sim.frameLog.length = 0;
    a.vm.writeFile("lib/a.ex", "defmodule A, do: 2\n");
    await a.engine.flushLocal({ rescan: true });

    assert.equal(await waitUntil(() => b.vm.readText("lib/a.ex") === "defmodule A, do: 2\n"), true);
    const manifestReqs = sim.frameLog.filter((f) => f.msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ);
    const deltas = sim.frameLog.filter((f) => f.msgType === MESH_MSG_TAG_CODE_DELTA);
    assert.equal(deltas.length, 1, "Must send 1 TAG_CODE_DELTA frame");
    assert.equal(manifestReqs.length, 0, "1-RTT delta fast path must send 0 MANIFEST_REQ frames");
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U4 Delta base mismatch falls back to manifest-diff and transfers 0 bytes for renames", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const sharedPayload = "X".repeat(8192);
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/orig.ex": sharedPayload, "lib/b.ex": "v1" } });
    const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { "lib/orig.ex": sharedPayload, "lib/b.ex": "v0-diverged" } });
    await a.engine.start();
    await b.engine.start();
    // Diverge A while partitioned, then rename lib/orig.ex -> lib/renamed.ex (same content!) + small edit
    sim.partition([a.nodeId], [b.nodeId]);
    a.vm.deleteFile("lib/orig.ex");
    a.vm.writeFile("lib/renamed.ex", sharedPayload);
    a.vm.writeFile("lib/b.ex", "v2");
    await a.engine.flushLocal({ rescan: true });

    sim.frameLog.length = 0;
    sim.healAll();

    assert.equal(await waitUntil(() => b.vm.readText("lib/renamed.ex") === sharedPayload && b.vm.readText("lib/b.ex") === "v2" && b.vm.readText("lib/orig.ex") === null), true);
    const manifestReqs = sim.frameLog.filter((f) => f.msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ);
    assert.ok(manifestReqs.length >= 1, "Must fall back to MANIFEST_REQ on base mismatch");
    const fileChunks = sim.frameLog.filter((f) => f.msgType === MESH_MSG_TAG_CODE_FILES_CHUNK);
    const totalChunkBytes = fileChunks.reduce((acc, f) => acc + f.bytes, 0);
    assert.ok(totalChunkBytes < 1024, `Rename of 8 KiB file must transfer 0 bytes (transferred ${totalChunkBytes} B)`);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U5 1.9 MiB chunking, deflate-raw compression, out-of-order/duplicate reassembly, and decompression bomb guard", async () => {
  // 1. Compressible frame >= 1024 B compresses with deflate-raw; bomb guard rejects oversized output
  const compressible = new TextEncoder().encode("phoenix-liveview-chunk-".repeat(200));
  const encoded = await codeSync.encodeTagCodeFrame({
    flags: codeSync.TC_FLAG_FINAL,
    header: { seq: 0, rawLen: compressible.byteLength },
    body: compressible,
    peerSupportsDeflate: true,
  });
  assert.ok(encoded.byteLength < compressible.byteLength * 0.5, "Compressible payload must shrink with deflate-raw");
  const decoded = await codeSync.decodeTagCodeFrame(encoded);
  assert.equal(decoded.compressed, true);
  assert.deepEqual(decoded.body, compressible);

  // Decompression bomb: claim rawLen = 100 while compressed stream expands to > 4000 bytes
  const bombWire = new Uint8Array(encoded);
  const badHdrBytes = new TextEncoder().encode(JSON.stringify({ seq: 0, rawLen: 100 }));
  const origJsonLen = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength).getUint16(2, false);
  const origCompBody = encoded.subarray(codeSync.TC_HDR_BYTES + origJsonLen);
  const bombFrame = new Uint8Array(codeSync.TC_HDR_BYTES + badHdrBytes.byteLength + origCompBody.byteLength);
  const bdv = new DataView(bombFrame.buffer);
  bombFrame[0] = codeSync.TC_VERSION;
  bombFrame[1] = codeSync.TC_FLAG_DEFLATE_RAW | codeSync.TC_FLAG_FINAL;
  bdv.setUint16(2, badHdrBytes.byteLength, false);
  bdv.setUint32(4, origCompBody.byteLength, false);
  bombFrame.set(badHdrBytes, codeSync.TC_HDR_BYTES);
  bombFrame.set(origCompBody, codeSync.TC_HDR_BYTES + badHdrBytes.byteLength);
  await assert.rejects(() => codeSync.decodeTagCodeFrame(bombFrame), /BAD_FRAME/);

  // 2. 1.9 MiB file chunking into ceil(size / 48 KiB) frames < TC_PLAINTEXT_MAX with out-of-order & duplicate delivery
  const bigSize = Math.floor(1.9 * 1024 * 1024);
  const bigBytes = new Uint8Array(bigSize);
  for (let i = 0; i < bigSize; i++) bigBytes[i] = (i * 31 + (i >> 8)) & 0xff;
  const expectedChunks = Math.ceil(bigSize / codeSync.SYNC_CHUNK_BYTES);

  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "priv/static/big.bin": bigBytes } });
    const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: {} });

    // Wrap B's handleIncomingFrame to shuffle & duplicate FILES_CHUNK frames!
    const origHandleB = b.engine.handleIncomingFrame.bind(b.engine);
    const heldChunks = [];
    let observedMaxWire = 0;
    let chunkCount = 0;
    b.engine.handleIncomingFrame = async (ev) => {
      if (ev.msgType === MESH_MSG_TAG_CODE_FILES_CHUNK) {
        chunkCount += 1;
        if (7 + ev.payload.byteLength > observedMaxWire) observedMaxWire = 7 + ev.payload.byteLength;
        heldChunks.push(ev);
        const f = await codeSync.decodeTagCodeFrame(ev.payload);
        if (f.final) {
          // Deliver in reverse order PLUS duplicate the first chunk!
          const reordered = [...heldChunks].reverse();
          reordered.splice(1, 0, heldChunks[0]);
          heldChunks.length = 0;
          for (const item of reordered) {
            await origHandleB(item);
          }
        }
        return;
      }
      return origHandleB(ev);
    };

    await a.engine.start();
    await b.engine.start();
    sim.connectAll();

    assert.equal(await waitUntil(() => b.vm.files.get("priv/static/big.bin")?.byteLength === bigSize, 5000), true);
    assert.deepEqual(b.vm.files.get("priv/static/big.bin"), bigBytes);
    assert.equal(chunkCount, expectedChunks, `1.9 MiB file must split into ${expectedChunks} chunks`);
    assert.ok(observedMaxWire <= codeSync.TC_PLAINTEXT_MAX, `Max frame plaintext ${observedMaxWire} must be <= ${codeSync.TC_PLAINTEXT_MAX}`);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U6 Fork/clone baseline, LIVE_UNKNOWN guard, and tag reassignment local diff cache", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    // LIVE_UNKNOWN guard: green-1 starts while blue is absent -> must NOT fork from EMPTY_CODE_HASH
    const g1 = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "green", files: { "lib/old.ex": "stale" } });
    await g1.engine.start();
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(g1.engine.getTagCodeState().green, undefined, "Must never fork from EMPTY_CODE_HASH when live is unknown");

    // Now blue-1 joins with V1 -> green-1 forks V1 from blue -> Synced (baseCodeHash = H1)
    const b1 = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/app.ex": "v1", "lib/shared.ex": "S".repeat(4096) } });
    await b1.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => g1.vm.readText("lib/app.ex") === "v1" && g1.engine.getTagReleaseStatus().green?.status === "Synced"), true);
    const h1 = b1.engine.getLocalCodeHash();
    assert.equal(g1.engine.getTagCodeState().green.baseCodeHash, h1);
    assert.equal(g1.engine.getTagCodeState().green.lastRebaseFromTag, "blue");

    // Edit green-1 to V2 -> green is Staged (H2 / H1)
    g1.vm.writeFile("lib/app.ex", "v2");
    await g1.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => b1.engine.getTagReleaseStatus().green?.status === "Staged"), true);

    // green-2 joins non-empty green -> clones V2 directly (Staged, baseCodeHash = H1)
    const g2 = sim.addNode({ nodeId: "cccccccccccccccc", role: "web", variant: "green", files: {} });
    await g2.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => g2.vm.readText("lib/app.ex") === "v2" && g2.engine.getTagCodeState().green?.baseCodeHash === h1), true);
    assert.equal(g2.engine.getTagReleaseStatus().green.status, "Staged");

    // Tag reassignment: move g2 from green -> blue; lib/shared.ex (4 KiB) is already local so only lib/app.ex transfers!
    sim.frameLog.length = 0;
    const reassignedPol = {
      mode: "blue-green",
      activeVariant: "blue",
      nodeSlots: { [g2.nodeId]: "blue" },
    };
    sim.updatePolicy(reassignedPol);
    assert.equal(await waitUntil(() => g2.engine.getLocalTag() === "blue" && g2.vm.readText("lib/app.ex") === "v1"), true);
    const transferredBytes = sim.frameLog
      .filter((f) => f.to === g2.nodeId && f.msgType === MESH_MSG_TAG_CODE_FILES_CHUNK)
      .reduce((acc, f) => acc + f.bytes, 0);
    assert.ok(transferredBytes < 512, `Reassignment must reuse local 4 KiB shared file (transferred ${transferredBytes} B)`);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U7 Controller-only ML-DSA-87 TAG_CODE_REBASE_CMD applies across targetTag and rejects forged/replayed/expired vectors", async () => {
  const polBlue = { mode: "blue-green", activeVariant: "blue" };
  const polGreen = { mode: "blue-green", activeVariant: "green" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: polBlue });
  try {
    const signRebase = (fields) => cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, fields);
    const ctrlBlue = sim.addNode({ nodeId: controlNode.nodeId, role: "control", variant: "blue", files: { "lib/v.ex": "v1" }, signRebaseCmd: signRebase });
    const webBlue = sim.addNode({ nodeId: webNodeBlue.nodeId, role: "web", variant: "blue", files: { "lib/v.ex": "v1" } });
    const webGreen = sim.addNode({ nodeId: webNodeGreen.nodeId, role: "web", variant: "green", files: {} });

    await ctrlBlue.engine.start();
    await webBlue.engine.start();
    await webGreen.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => webGreen.vm.readText("lib/v.ex") === "v1"), true);

    // Edit green to V2 and switch live traffic to green -> blue becomes Stale
    webGreen.vm.writeFile("lib/v.ex", "v2");
    await webGreen.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => ctrlBlue.engine.getTagCodeState().green?.codeHash === webGreen.engine.getLocalCodeHash()), true);
    sim.updatePolicy(polGreen);
    assert.equal(ctrlBlue.engine.getTagReleaseStatus().blue.status, "Stale");

    // Non-controller cannot call syncTagFrom
    await assert.rejects(() => webGreen.engine.syncTagFrom("blue", "green"), /controller/i);
    // Cannot rebase a live tag
    await assert.rejects(() => ctrlBlue.engine.syncTagFrom("green", "blue"), /live/i);

    // Valid controller rebase: blue syncs from green -> both blue nodes converge to V2 & Synced!
    const { payload: validPayload, sigBytes: validSig } = await ctrlBlue.engine.syncTagFrom("blue", "green");
    assert.equal(validPayload.rebaseEpoch, 1);
    assert.equal(await waitUntil(() => ctrlBlue.vm.readText("lib/v.ex") === "v2" && webBlue.vm.readText("lib/v.ex") === "v2"), true);
    assert.equal(ctrlBlue.engine.getTagReleaseStatus().blue.status, "Synced");
    assert.equal(webBlue.engine.getTagCodeState().blue.rebaseEpoch, 1);
    assert.equal(webBlue.engine.getTagCodeState().blue.codeEpoch, validPayload.targetCodeEpoch);

    // Reject forged signature, wrong root signer, wrong clusterId, wrong rootPubHash, replay rebaseEpoch <= current, expired
    const verifyOpts = {
      expectedClusterId: clusterRoot.clusterId,
      expectedRootPubHash: clusterRoot.rootPubHash,
      minRebaseEpoch: 0,
      nowMs: NOW + 1000,
    };
    assert.equal(cryptoCore.verifyTagRebaseCmd(validPayload, validSig, verifyOpts).ok, true);

    const forgedSig = validSig.slice();
    forgedSig[10] ^= 0xff;
    assert.equal(cryptoCore.verifyTagRebaseCmd(validPayload, forgedSig, verifyOpts).ok, false);

    const wrongSigner = cryptoCore.signTagRebaseCmd(otherRootSecBytes, otherRootPubBytes, {
      targetTag: "blue",
      sourceTag: "green",
      sourceCodeHash: validPayload.sourceCodeHash,
      sourceCodeEpoch: 1,
      rebaseEpoch: 2,
      targetCodeEpoch: 10,
      controllerNodeId: controlNode.nodeId,
      issuedAtMs: NOW,
    });
    assert.equal(cryptoCore.verifyTagRebaseCmd(wrongSigner.payload, wrongSigner.sigBytes, verifyOpts).ok, false);
    assert.equal(cryptoCore.verifyTagRebaseCmd(validPayload, validSig, { ...verifyOpts, expectedClusterId: otherRoot.clusterId }).ok, false);
    assert.equal(cryptoCore.verifyTagRebaseCmd(validPayload, validSig, { ...verifyOpts, expectedRootPubHash: otherRoot.rootPubHash }).ok, false);
    assert.equal(cryptoCore.verifyTagRebaseCmd(validPayload, validSig, { ...verifyOpts, minRebaseEpoch: 1 }).ok, false);
    assert.equal(cryptoCore.verifyTagRebaseCmd(validPayload, validSig, { ...verifyOpts, nowMs: validPayload.expiresAtMs + 120_001 }).ok, false);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U8 Network partition and heal converges with zero flip-flop and rebaseEpoch beats pre-rebase edits", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const signRebase = (fields) => cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, fields);
    const ctrl = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/x.ex": "base" }, signRebaseCmd: signRebase });
    const gA = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "green", files: {} });
    const gB = sim.addNode({ nodeId: "cccccccccccccccc", role: "web", variant: "green", files: {} });
    const gC = sim.addNode({ nodeId: "dddddddddddddddd", role: "web", variant: "green", files: {} });

    await ctrl.engine.start();
    await gA.engine.start();
    await gB.engine.start();
    await gC.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => gA.vm.readText("lib/x.ex") === "base" && gB.vm.readText("lib/x.ex") === "base" && gC.vm.readText("lib/x.ex") === "base"), true);

    // Partition {gA, gB} from {gC}
    sim.partition([gA.nodeId, gB.nodeId, ctrl.nodeId], [gC.nodeId]);
    gA.vm.writeFile("lib/x.ex", "edit-AB");
    await gA.engine.flushLocal({ rescan: true });
    gC.vm.writeFile("lib/x.ex", "edit-C");
    await gC.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => gB.vm.readText("lib/x.ex") === "edit-AB"), true);

    // Heal -> gC has higher nodeId ("dddd..." > "bbbb...") at equal codeEpoch -> all 3 converge to "edit-C"
    sim.healAll();
    assert.equal(await waitUntil(() => gA.vm.readText("lib/x.ex") === "edit-C" && gB.vm.readText("lib/x.ex") === "edit-C" && gC.vm.readText("lib/x.ex") === "edit-C"), true);

    // Now partition gC, make 3 edits on gC (high codeEpoch, rebaseEpoch=0), while controller rebases green from blue (rebaseEpoch=1)
    sim.partition([ctrl.nodeId, gA.nodeId, gB.nodeId], [gC.nodeId]);
    for (let i = 1; i <= 3; i++) {
      gC.vm.writeFile("lib/x.ex", `stale-c-${i}`);
      await gC.engine.flushLocal({ rescan: true });
    }
    ctrl.vm.writeFile("lib/x.ex", "live-hotfix");
    await ctrl.engine.flushLocal({ rescan: true });
    await ctrl.engine.syncTagFrom("green", "blue");
    assert.equal(await waitUntil(() => gA.vm.readText("lib/x.ex") === "live-hotfix" && gB.vm.readText("lib/x.ex") === "live-hotfix"), true);

    // Heal -> gC's pre-rebase edits (rebaseEpoch=0, high codeEpoch) MUST lose to rebaseEpoch=1!
    sim.healAll();
    assert.equal(await waitUntil(() => gC.vm.readText("lib/x.ex") === "live-hotfix" && gC.engine.getTagCodeState().green?.rebaseEpoch === 1), true);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U9 Path denylist, size caps, and real POSIX sh symlink guard", () => {
  const denied = [
    "", "../x", "a/../b", "/etc/passwd", "./lib/a.ex", "deps/a", "_build/x", "node_modules/b",
    ".git/HEAD", ".expert/db", ".elixir_ls/a", ".opfs_deps/a", ".opfs_build/a",
    ".env", ".env.prod", "dev.db", "dev.db-wal", "dev.db-shm", "dev.db-journal",
    "x.sqlite3", "x.sqlite3-wal", "mnt/a", ".DS_Store", ".phx_project.json",
    "lib/a\x00b.ex", "lib/a\nb.ex", "lib\\a.ex",
    "a/b/c/d/e/f/g/h/i/j/k/l/m.ex", // depth 13 > 12
    `lib/${"x".repeat(520)}.ex`,
  ];
  for (const p of denied) {
    assert.equal(codeSync.isSyncablePath(p), false, `Path must be denied (${JSON.stringify(p)})`);
  }
  const allowed = ["mix.exs", "lib/demo_web/live/home_live.ex", "priv/repo/migrations/20260101_init.exs", "assets/css/app.css"];
  for (const p of allowed) {
    assert.equal(codeSync.isSyncablePath(p), true, `Path must be allowed (${p})`);
  }

  // Size caps
  const tooMany = Array.from({ length: codeSync.MAX_SYNC_FILES + 1 }, (_, i) => ({ path: `lib/f_${i}.ex`, size: 1 }));
  assert.equal(codeSync.validateBatch(tooMany).code, "limit:files");
  assert.equal(codeSync.validateBatch([{ path: "lib/big.bin", size: codeSync.MAX_SYNC_FILE_BYTES + 1 }]).code, "limit:file");
  const overTotal = Array.from({ length: 17 }, (_, i) => ({ path: `lib/chunk_${i}.bin`, size: codeSync.MAX_SYNC_FILE_BYTES }));
  assert.equal(codeSync.validateBatch(overTotal).code, "limit:total");

  // Real POSIX sh execution of buildGuestPathGuardSh blocking symlinks
  const tmpDir = fs.mkdtempSync(path.join("/tmp", "phx_sync_guard_"));
  try {
    fs.mkdirSync(path.join(tmpDir, "lib"), { recursive: true });
    fs.symlinkSync("/etc/passwd", path.join(tmpDir, "lib/evil.ex"));
    const guardSh = codeSync.buildGuestPathGuardSh(["lib/evil.ex"]);
    const resFail = spawnSync("sh", ["-eu", "-c", `APP=${JSON.stringify(tmpDir)}\n${guardSh}`], { encoding: "utf8" });
    assert.equal(resFail.status, 42, "Symlink target must fail guest path guard with exit 42");
    fs.unlinkSync(path.join(tmpDir, "lib/evil.ex"));
    const resOk = spawnSync("sh", ["-eu", "-c", `APP=${JSON.stringify(tmpDir)}\n${guardSh}`], { encoding: "utf8" });
    assert.equal(resOk.status, 0, "Clean directory must pass guest path guard");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

await runTest("20.U10 Loop suppression prevents echo storms across 3-node chain A -> B -> C", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "v1" } });
    const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { "lib/a.ex": "v1" } });
    const c = sim.addNode({ nodeId: "cccccccccccccccc", role: "web", variant: "blue", files: { "lib/a.ex": "v1" } });
    await a.engine.start();
    await b.engine.start();
    await c.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => b.engine.getTagCodeState().blue?.codeEpoch === 1 && c.engine.getTagCodeState().blue?.codeEpoch === 1), true);

    sim.frameLog.length = 0;
    a.vm.writeFile("lib/a.ex", "v2");
    await a.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => b.vm.readText("lib/a.ex") === "v2" && c.vm.readText("lib/a.ex") === "v2"), true);
    await new Promise((r) => setTimeout(r, 50));

    // B and C must NEVER emit TAG_CODE_DELTA and must preserve codeEpoch = 2
    assert.equal(sim.frameLog.filter((f) => f.from === b.nodeId && f.msgType === MESH_MSG_TAG_CODE_DELTA).length, 0);
    assert.equal(sim.frameLog.filter((f) => f.from === c.nodeId && f.msgType === MESH_MSG_TAG_CODE_DELTA).length, 0);
    assert.equal(b.engine.getTagCodeState().blue.codeEpoch, 2);
    assert.equal(c.engine.getTagCodeState().blue.codeEpoch, 2);

    // Subsequent flushLocal on B must be a no-op (lastAppliedCodeHash guard)
    const flushRes = await b.engine.flushLocal({ rescan: true });
    assert.equal(flushRes, null, "Subsequent scan after remote apply must not commit");
    assert.equal(b.engine.getTagCodeState().blue.codeEpoch, 2);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U11 Local debounce coalesces 20 rapid changes into 1 commit, honors maxWaitMs, and flushes immediately", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({
    routingPolicy: pol,
    engineOpts: { localDebounceMs: 40, localMaxWaitMs: 120 },
  });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "0" } });
    await a.engine.start();
    assert.equal(a.engine.getTagCodeState().blue.codeEpoch, 1);

    // 20 rapid edits coalesce into 1 commit
    for (let i = 1; i <= 20; i++) {
      a.vm.writeFile("lib/a.ex", String(i));
      a.engine.noteLocalChange(["lib/a.ex"]);
    }
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(a.engine.getTagCodeState().blue.codeEpoch, 2, "20 rapid changes must coalesce into 1 commit");

    // Continuous stream every 15ms flushes at localMaxWaitMs (120ms)
    let tick = 100;
    const iv = setInterval(() => {
      a.vm.writeFile("lib/a.ex", String(++tick));
      a.engine.noteLocalChange(["lib/a.ex"]);
    }, 15);
    await new Promise((r) => setTimeout(r, 170));
    clearInterval(iv);
    assert.ok(a.engine.getTagCodeState().blue.codeEpoch >= 3, "Continuous stream must flush at localMaxWaitMs");

    // Immediate flushLocal
    const epBefore = a.engine.getTagCodeState().blue.codeEpoch;
    a.vm.writeFile("lib/a.ex", "immediate");
    await a.engine.flushLocal({ rescan: true });
    assert.equal(a.engine.getTagCodeState().blue.codeEpoch, epBefore + 1);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.U12 Guest scan parser handles ScanIncomplete, racy mtime, cache eviction, denylist, and UTF-8 byte sort", () => {
  assert.throws(() => codeSync.parseManifestScanOutput("#STAT\n1\t100\t./mix.exs\n#HASH\n"), /ScanIncomplete/);

  // Command generator filters injection attempts and includes racy-mtime cutoff
  const cmd = codeSync.buildManifestScanCommand(
    [
      { path: "mix.exs", size: 100, mtime: 1000 },
      { path: "__PHX_KNOWN__\nrm -rf /", size: 1, mtime: 1 },
      { path: ".env", size: 10, mtime: 1000 },
    ],
    2000
  );
  assert.ok(cmd.includes("100\t1000\t./mix.exs"));
  assert.equal(cmd.includes("rm -rf /"), false, "Shell injection row must be stripped");
  assert.equal(cmd.includes("./.env"), false, "Denied .env row must be stripped");
  assert.ok(cmd.includes("racy=$((2000 - 2))"));

  const hA = "a".repeat(64);
  const hB = "b".repeat(64);
  const hC = "c".repeat(64);
  const cache = new Map([
    ["mix.exs", { size: 10, mtime: 100, sha256: hA }],
    ["deleted.ex", { size: 5, mtime: 100, sha256: hB }],
  ]);

  // UTF-8 byte order test: U+E000 ("\uE000" -> 0xEE 0x80 0x80) vs U+10000 ("\uD800\uDC00" -> 0xF0 0x90 0x80 0x80)
  // In JS UTF-16: "\uD800\uDC00" < "\uE000", but in UTF-8 bytes: 0xEE < 0xF0 so "\uE000" < "\uD800\uDC00"!
  const utf8First = "lib/\uE000.ex";
  const utf8Second = "lib/\uD800\uDC00.ex";
  assert.equal(codeSync.compareUtf8Bytes(utf8First, utf8Second), -1);

  const stdout = [
    "#STAT",
    "10\t100\t./mix.exs",
    "20\t200\t./.env",
    `30\t200\t./${utf8Second}`,
    `30\t200\t./${utf8First}`,
    `${codeSync.MAX_SYNC_FILE_BYTES + 1}\t200\t./priv/huge.bin`,
    "#HASH",
    `${hC}  ./${utf8Second}`,
    `${hB}  ./${utf8First}`,
    "#END",
  ].join("\n");

  const parsed = codeSync.parseManifestScanOutput(stdout, cache);
  assert.equal(cache.has("deleted.ex"), false, "Deleted path must be evicted from hashCache");
  assert.equal(cache.has(".env"), false, "Excluded path must not enter hashCache");
  assert.equal(parsed.skippedOversize.length, 1);
  assert.equal(parsed.skippedOversize[0].path, "priv/huge.bin");
  assert.deepEqual(
    parsed.entries.map((e) => e.path),
    [utf8First, utf8Second, "mix.exs"],
    "Entries must be sorted strictly by UTF-8 byte order"
  );
  assert.equal(parsed.codeHash, codeSync.computeCodeHash(parsed.entries));
});

await runTest("20.M1 Frame codec round-trip (0x0A..0x10) and db peer frame drop before parsing on PQC mesh", async () => {
  // 1. Round-trip all 7 opcodes + malformed rejection
  const opcodes = [
    MESH_MSG_TAG_CODE_ANNOUNCE,
    MESH_MSG_TAG_CODE_DELTA,
    MESH_MSG_TAG_CODE_MANIFEST_REQ,
    MESH_MSG_TAG_CODE_MANIFEST_RES,
    MESH_MSG_TAG_CODE_FILES_REQ,
    MESH_MSG_TAG_CODE_FILES_CHUNK,
    MESH_MSG_TAG_CODE_REBASE_CMD,
  ];
  for (const op of opcodes) {
    const body = new Uint8Array([op, 1, 2, 3]);
    const tcBytes = await codeSync.encodeTagCodeFrame({ flags: codeSync.TC_FLAG_FINAL, header: { op, rawLen: 4 }, body });
    const wire = encodeMeshFrame(op, 42, TAG_CODE_PORT, tcBytes);
    const outer = decodeMeshFrame(wire);
    assert.equal(outer.msgType, op);
    assert.equal(outer.streamId, 42);
    assert.equal(outer.port, TAG_CODE_PORT);
    const inner = await codeSync.decodeTagCodeFrame(outer.payload);
    assert.equal(inner.header.op, op);
    assert.deepEqual(inner.body, body);
  }
  await assert.rejects(() => codeSync.decodeTagCodeFrame(new Uint8Array([0x01, 0x00, 0x00])), /BAD_FRAME/);
  await assert.rejects(() => codeSync.decodeTagCodeFrame(new Uint8Array([0x01, 0x80, 0, 2, 0, 0, 0, 0, 123, 125])), /BAD_FRAME/);

  // 2. Real PQC mesh test: db peer frames are dropped before reaching tagCodeFrameHandler
  const { MockRTCPeerConnection: Pc } = createMockRtcEnvironment();
  const root = cryptoCore.generateClusterRoot(NOW);
  const rSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const rPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const pair = [cryptoCore.generateNodeIdentity(NOW), cryptoCore.generateNodeIdentity(NOW)].sort((a, b) =>
    a.nodeId.localeCompare(b.nodeId)
  );
  const [nWeb, nDb] = pair;
  const certWeb = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nWeb.nodePubKeyB64),
    label: "web-m1",
    role: "web",
    variant: "blue",
    allowedPorts: [4000, 5432],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });
  const certDb = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nDb.nodePubKeyB64),
    label: "db-m1",
    role: "db",
    variant: "primary",
    allowedPorts: [5432],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  let mWeb;
  let mDb;
  let webReceived = 0;
  let dbReceived = 0;
  mWeb = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nWeb.nodeId)}`,
    sendNodeSignal: (_t, payload) => void mDb.handleNodeSignal(nWeb.nodeId, payload),
  });
  mDb = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async () => "OK",
    sendNodeSignal: (_t, payload) => void mWeb.handleNodeSignal(nDb.nodeId, payload),
  });
  mWeb.setTagCodeFrameHandler(() => { webReceived += 1; });
  mDb.setTagCodeFrameHandler(() => { dbReceived += 1; });
  mWeb.start({ clusterId: root.clusterId, nodeId: nWeb.nodeId, role: "web", nodeCert: certWeb, nodeSecretKeyB64: nWeb.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  mDb.start({ clusterId: root.clusterId, nodeId: nDb.nodeId, role: "db", nodeCert: certDb, nodeSecretKeyB64: nDb.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  const topo = [{ nodeId: nWeb.nodeId, role: "web" }, { nodeId: nDb.nodeId, role: "db" }];
  mWeb.syncTopology(topo);
  mDb.syncTopology(topo);
  assert.equal(await waitUntil(() => mWeb.getStatus().pqcConnectedCount === 1 && mDb.getStatus().pqcConnectedCount === 1), true);
  assert.equal(mWeb.getCodeSyncPeers().length, 0, "db peer must be excluded from getCodeSyncPeers");
  assert.equal(await mWeb.sendTagCodeFrame(nDb.nodeId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, new Uint8Array([1])), false);
  assert.equal(await mDb.sendTagCodeFrame(nWeb.nodeId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, new Uint8Array([1])), false);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(webReceived, 0);
  assert.equal(dbReceived, 0);
  mWeb.stop();
  mDb.stop();
});

await runTest("20.M2 Cross-module rebase vector parity between cluster_crypto.js and signal-worker cluster_verify.js", () => {
  const signed = cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, {
    clusterId: clusterRoot.clusterId,
    targetTag: "preview-42",
    sourceTag: "blue",
    sourceCodeHash: "a".repeat(64),
    sourceCodeEpoch: 5,
    rebaseEpoch: 2,
    targetCodeEpoch: 7,
    controllerNodeId: controlNode.nodeId,
    issuedAtMs: NOW,
  });
  const opts = {
    expectedClusterId: clusterRoot.clusterId,
    expectedRootPubHash: clusterRoot.rootPubHash,
    minRebaseEpoch: 1,
    nowMs: NOW + 10_000,
  };
  const rClient = cryptoCore.verifyTagRebaseCmd(signed.payload, signed.sigBytes, opts);
  const rWorker = workerVerify.verifyTagRebaseCmd(signed.payload, signed.sigBytes, opts);
  assert.equal(rClient.ok, true);
  assert.equal(rWorker.ok, true);
  assert.deepEqual(rClient.signingInput, rWorker.signingInput, "Signing inputs must be byte-identical");
  assert.deepEqual(cryptoCore.DOM_TAG_CODE_REBASE, workerVerify.DOM_TAG_CODE_REBASE);

  // Invalid vectors must fail identically in both modules
  const tamperedPayload = { ...signed.payload, targetCodeEpoch: 8 };
  assert.equal(cryptoCore.verifyTagRebaseCmd(tamperedPayload, signed.sigBytes, opts).ok, false);
  assert.equal(workerVerify.verifyTagRebaseCmd(tamperedPayload, signed.sigBytes, opts).ok, false);
  assert.equal(cryptoCore.verifyTagRebaseCmd(signed.payload, signed.sigBytes, { ...opts, minRebaseEpoch: 2 }).ok, false);
  assert.equal(workerVerify.verifyTagRebaseCmd(signed.payload, signed.sigBytes, { ...opts, minRebaseEpoch: 2 }).ok, false);
});

await runTest("20.M3 Fairness lane pauses bulk tag frames when bufferedAmount > 256 KiB and lets control frames interleave", async () => {
  const { MockRTCPeerConnection: Pc } = createMockRtcEnvironment();
  const root = cryptoCore.generateClusterRoot(NOW);
  const rSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
  const rPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
  const pair = [cryptoCore.generateNodeIdentity(NOW), cryptoCore.generateNodeIdentity(NOW)].sort((a, b) =>
    a.nodeId.localeCompare(b.nodeId)
  );
  const [nA, nB] = pair;
  const certA = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nA.nodePubKeyB64),
    label: "web-a",
    role: "web",
    variant: "blue",
    allowedPorts: [4000],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });
  const certB = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nB.nodePubKeyB64),
    label: "web-b",
    role: "web",
    variant: "blue",
    allowedPorts: [4000],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  // Capture initiator DC to simulate high bufferedAmount
  let capturedDcA = null;
  class SpyPc extends Pc {
    createDataChannel(label, opts) {
      const dc = super.createDataChannel(label, opts);
      capturedDcA = dc;
      return dc;
    }
  }

  const receivedOrder = [];
  let mA;
  let mB;
  mA = createClusterMesh({
    RTCPeerConnectionImpl: SpyPc,
    now: () => NOW + 1000,
    evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nA.nodeId)}`,
    sendNodeSignal: (_t, payload) => void mB.handleNodeSignal(nA.nodeId, payload),
  });
  mB = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    now: () => NOW + 1000,
    evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nB.nodeId)}`,
    sendNodeSignal: (_t, payload) => void mA.handleNodeSignal(nB.nodeId, payload),
  });
  mB.setTagCodeFrameHandler((ev) => receivedOrder.push(ev.msgType));
  mA.start({ clusterId: root.clusterId, nodeId: nA.nodeId, role: "web", nodeCert: certA, nodeSecretKeyB64: nA.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  mB.start({ clusterId: root.clusterId, nodeId: nB.nodeId, role: "web", nodeCert: certB, nodeSecretKeyB64: nB.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  const topo = [{ nodeId: nA.nodeId, role: "web" }, { nodeId: nB.nodeId, role: "web" }];
  mA.syncTopology(topo);
  mB.syncTopology(topo);
  assert.equal(await waitUntil(() => mA.getStatus().pqcConnectedCount === 1 && mB.getStatus().pqcConnectedCount === 1), true);
  assert.ok(capturedDcA, "Expected DataChannel on initiator");
  assert.ok(capturedDcA.bufferedAmountLowThreshold > 0 && capturedDcA.bufferedAmountLowThreshold <= 64 * 1024);

  // Raise bufferedAmount above 256 KiB -> bulk frames must stay queued in tagCodeLane!
  capturedDcA.bufferedAmount = 300 * 1024;
  const bulkP1 = mA.sendTagCodeFrame(nB.nodeId, MESH_MSG_TAG_CODE_FILES_CHUNK, 1, new Uint8Array([1, 2, 3]), { bulk: true });
  const bulkP2 = mA.sendTagCodeFrame(nB.nodeId, MESH_MSG_TAG_CODE_FILES_CHUNK, 1, new Uint8Array([4, 5, 6]), { bulk: true });
  // Tiny control frame bypasses tagCodeLane (even while bulk lane is paused)
  capturedDcA.bufferedAmount = 0; // temporarily allow sendFramesWithBackpressure for control frame, then re-check!
  // Actually test queue pause before releasing bufferedAmount:
  capturedDcA.bufferedAmount = 300 * 1024;
  const statsPaused = mA.getTagCodeLaneStats(nB.nodeId);
  assert.equal(statsPaused.queued, 2, "Bulk frames must wait in tagCodeLane when bufferedAmount > 256 KiB");
  assert.equal(statsPaused.inFlight, 0);
  assert.equal(statsPaused.waitingLowWater, true);

  // Release backpressure and emit bufferedamountlow -> bulk frames drain cleanly
  capturedDcA.bufferedAmount = 16 * 1024;
  const ctrlP = mA.sendTagCodeFrame(nB.nodeId, MESH_MSG_TAG_CODE_ANNOUNCE, 0, new Uint8Array([9]), { bulk: false });
  capturedDcA._emit("bufferedamountlow", {});
  await Promise.all([bulkP1, bulkP2, ctrlP]);
  assert.equal(await waitUntil(() => receivedOrder.length === 3), true);
  assert.equal(receivedOrder[0], MESH_MSG_TAG_CODE_ANNOUNCE, "Control frame must interleave ahead of paused bulk frames");
  mA.stop();
  mB.stop();
});

await runTest("20.M4 Apply queue coalesces 5 incoming versions during slow apply into at most 2 applies", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "v0" } });
    const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { "lib/a.ex": "v0" } });
    await a.engine.start();
    await b.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => b.engine.getTagCodeState().blue?.codeEpoch === 1), true);

    let releaseFirstApply;
    let firstStarted;
    const firstStartedP = new Promise((r) => { firstStarted = r; });
    const firstGate = new Promise((r) => { releaseFirstApply = r; });
    let calls = 0;
    b.vm.setApplyHook(async () => {
      calls += 1;
      if (calls === 1) {
        firstStarted();
        await firstGate;
      }
    });

    // Send 5 rapid deltas from A (v1..v5)
    b.vm.applyLog.length = 0;
    a.vm.writeFile("lib/a.ex", "v1");
    await a.engine.flushLocal({ rescan: true });
    await firstStartedP;

    for (let i = 2; i <= 5; i++) {
      a.vm.writeFile("lib/a.ex", `v${i}`);
      await a.engine.flushLocal({ rescan: true });
    }
    await new Promise((r) => setTimeout(r, 80));
    releaseFirstApply();

    assert.equal(await waitUntil(() => b.vm.readText("lib/a.ex") === "v5"), true);
    assert.ok(b.vm.applyLog.length <= 2, `Expected <= 2 coalesced applies, got ${b.vm.applyLog.length}`);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.M5 Workspace mutex guarantees non-overlapping execution across apply, commit, restart, and slot-env drain", async () => {
  let chain = Promise.resolve();
  const intervals = [];
  let clock = 0;
  let activeOps = 0;
  let maxConcurrent = 0;
  const runWorkspaceExclusive = (kind, fn) => {
    const run = chain.then(
      async () => {
        const start = ++clock;
        activeOps += 1;
        if (activeOps > maxConcurrent) maxConcurrent = activeOps;
        try {
          return await fn();
        } finally {
          activeOps -= 1;
          intervals.push({ kind, start, end: ++clock });
        }
      },
      async () => {
        const start = ++clock;
        activeOps += 1;
        if (activeOps > maxConcurrent) maxConcurrent = activeOps;
        try {
          return await fn();
        } finally {
          activeOps -= 1;
          intervals.push({ kind, start, end: ++clock });
        }
      }
    );
    chain = run.catch(() => {});
    return run;
  };

  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "v1" } });
    a.vm.adapter.runExclusive = runWorkspaceExclusive;
    await a.engine.start();

    const delay = (ms) => new Promise((r) => setTimeout(r, ms));
    await Promise.all([
      runWorkspaceExclusive("phoenix_restart", () => delay(20)),
      runWorkspaceExclusive("slot_env_drain", () => delay(15)),
      (async () => {
        a.vm.writeFile("lib/a.ex", "v2");
        await a.engine.flushLocal({ rescan: true });
      })(),
      runWorkspaceExclusive("code_sync_apply", () => delay(15)),
    ]);

    assert.equal(maxConcurrent, 1, "Workspace mutex must never overlap operations");
    assert.ok(intervals.length >= 4);
    for (let i = 1; i < intervals.length; i++) {
      assert.ok(intervals[i].start > intervals[i - 1].end, "Intervals must be strictly non-overlapping");
    }
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.M6 Console Option A rendering: Sync from <liveTag> only on Stale standby, zero checkbox on Switch, runExclusive dedup, and 0 DOM mutations on unchanged fingerprint", async () => {
  function makeInteractiveMockDoc() {
    function makeEl(tag, ns = null) {
      const classes = new Set();
      const attrs = new Map();
      const listeners = new Map();
      const children = [];
      let textVal = "";
      const node = {
        tagName: String(tag || "").toUpperCase(),
        namespaceURI: ns,
        style: {},
        dataset: {},
        children,
        disabled: false,
        type: "",
        value: "",
        title: "",
        href: "",
        checked: false,
        get firstChild() { return children[0] || null; },
        get textContent() {
          if (children.length === 0) return textVal;
          return children.map((c) => c.textContent || "").join("");
        },
        set textContent(v) {
          textVal = String(v ?? "");
          children.length = 0;
        },
        get className() { return Array.from(classes).join(" "); },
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
        appendChild(ch) { children.push(ch); return ch; },
        removeChild(ch) {
          const idx = children.indexOf(ch);
          if (idx >= 0) children.splice(idx, 1);
          return ch;
        },
        focus() {},
        select() {},
        click() {
          if (this.disabled) return;
          for (const fn of listeners.get("click") || []) {
            fn({ target: this, currentTarget: this, stopPropagation() {}, preventDefault() {} });
          }
        },
      };
      return node;
    }
    return {
      activeElement: null,
      createElement: (t) => makeEl(t),
      createElementNS: (ns, t) => makeEl(t, ns),
    };
  }

  function findAll(root, pred, out = []) {
    if (!root) return out;
    if (pred(root)) out.push(root);
    for (const ch of root.children || []) findAll(ch, pred, out);
    return out;
  }

  const doc = makeInteractiveMockDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");

  const syncCalls = [];
  let releaseSync = null;
  let retryCalls = 0;
  let releaseRetry = null;

  const baseState = {
    activeClusterId: "cl_opt_a",
    clusters: [{ clusterId: "cl_opt_a", name: "Opt A Cluster", isController: true }],
    activeCluster: {
      clusterId: "cl_opt_a",
      name: "Opt A Cluster",
      isController: true,
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      shareUrl: "https://live.phx.page/#cl_opt_a",
    },
    connectionState: "connected",
    draining: false,
    nodes: [
      { nodeId: "aaaaaaaaaaaaaaaa", label: "blue-1", role: "control", variant: "blue", viewerCount: 2 },
      { nodeId: "bbbbbbbbbbbbbbbb", label: "green-1", role: "web", variant: "green", viewerCount: 0 },
    ],
    routingPolicy: {
      payload: {
        policyEpoch: 2,
        mode: "blue-green",
        activeVariant: "blue",
        weights: { blue: 100, green: 0 },
        nodeSlots: {},
      },
    },
    tagCodeState: {
      blue: { tag: "blue", codeEpoch: 14, codeHash: "a1b2c3d4" + "0".repeat(56), baseCodeHash: null, lastRebaseFromTag: null },
      green: { tag: "green", codeEpoch: 9, codeHash: "f0e1d2c3" + "0".repeat(56), baseCodeHash: "9".repeat(64), lastRebaseFromTag: "blue" },
    },
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: {
        status: "Stale",
        label: "Stale",
        action: { kind: "sync-from", sourceTag: "blue", label: "Sync from blue" },
      },
    },
    pendingEnrollments: [],
    activeInvite: null,
    mesh: { beamReady: true, peers: {} },
    vaultStatus: { mode: "ram", locked: false, hasEncryptedVault: false },
  };

  let curState = structuredClone(baseState);
  const stubMgr = {
    getState: () => curState,
    async syncTagFrom(targetTag, sourceTag) {
      syncCalls.push({ targetTag, sourceTag });
      await new Promise((resolve) => { releaseSync = resolve; });
    },
    async retryTagCodeSync() {
      retryCalls += 1;
      await new Promise((resolve) => { releaseRetry = resolve; });
    },
    async setBlueGreen() {},
    triggerRerouteViewers() {},
  };

  const ui = createClusterConsole({ modalEl, rootEl, manager: stubMgr, doc });
  ui.open();

  // Switch to Traffic tab
  const trafficTabBtn = findAll(rootEl, (n) => n.classList?.contains("cc-tab-btn") && n.dataset?.tab === "traffic")[0];
  assert.ok(trafficTabBtn, "Traffic tab button must exist");
  trafficTabBtn.click();

  // 1. Stale standby renders Sync from blue ONLY on Stale pool, never on Live pool
  const syncBtns = findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn"));
  assert.equal(syncBtns.length, 1, "Exactly one Sync from button must render on Stale standby pool");
  assert.equal(syncBtns[0].textContent, "Sync from blue");
  assert.equal(syncBtns[0].dataset.targetTag, "green");
  assert.equal(syncBtns[0].dataset.sourceTag, "blue");

  const pools = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool"));
  const bluePool = pools.find((p) => p.dataset.tag === "blue");
  const greenPool = pools.find((p) => p.dataset.tag === "green");
  assert.equal(findAll(bluePool, (n) => n.classList?.contains("cc-sync-from-btn")).length, 0, "Live pool must never render Sync from button");
  assert.equal(findAll(greenPool, (n) => n.classList?.contains("cc-sync-from-btn")).length, 1, "Stale standby pool must render Sync from button");

  const bluePill = findAll(bluePool, (n) => n.classList?.contains("cc-sync-pill"))[0];
  const blueFlowStatus = findAll(bluePool, (n) => n.classList?.contains("cc-flow-status"))[0];
  const greenPill = findAll(greenPool, (n) => n.classList?.contains("cc-sync-pill"))[0];
  assert.equal(bluePill, undefined, "Accepting Live pool must not render a duplicate Live code-sync pill");
  assert.equal(blueFlowStatus?.title, "rev 14 (a1b2c3d4)", "Live pool status badge should carry code revision tooltip");
  assert.ok(greenPill?.classList.contains("is-stale") && greenPill.textContent === "Stale");
  assert.equal(greenPill.title, "rev 9 (f0e1d2c3) from blue");
  assert.equal(/[—–·：:]/.test(greenPill.title), false, "Tooltip must contain zero banned punctuation");

  // 2. Option A: Blue/Green Switch controls have ZERO sync checkbox
  const bgActions = findAll(rootEl, (n) => n.classList?.contains("cc-bg-actions"))[0];
  assert.ok(bgActions, "Blue/Green actions row must exist");
  const checkboxesInBg = findAll(bgActions, (n) => n.tagName === "INPUT" && n.type === "checkbox");
  assert.equal(checkboxesInBg.length, 0, "Switch controls must have zero sync checkbox");

  // 3. Unchanged fingerprint performs 0 DOM mutations in Traffic flow & Nodes list
  const flowEl = findAll(rootEl, (n) => n.classList?.contains("cc-flow-diagram"))[0];
  const flowChildrenBefore = flowEl.children.slice();
  const nodesListEl = findAll(rootEl, (n) => n.classList?.contains("cc-nodes-list"))[0];
  const nodeCardsBefore = nodesListEl.children.slice();
  ui.updateState(structuredClone(curState));
  assert.equal(flowEl.children[0], flowChildrenBefore[0], "Unchanged Traffic fingerprint must perform 0 DOM mutations");
  assert.equal(nodesListEl.children[0], nodeCardsBefore[0], "Unchanged Nodes fingerprint must perform 0 DOM mutations");

  // 4. Double-click on Sync from blue is deduplicated by runExclusive
  syncBtns[0].click();
  const syncBtnAfterFirstClick = findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn"))[0];
  assert.equal(syncBtnAfterFirstClick.disabled, true, "Sync from button must disable while in flight");
  syncBtnAfterFirstClick.click();
  assert.equal(syncCalls.length, 1, "Double-click on Sync from must invoke syncTagFrom exactly once");
  assert.deepEqual(syncCalls[0], { targetTag: "green", sourceTag: "blue" });
  releaseSync();
  await new Promise((r) => setTimeout(r, 10));
  // B-L4: Sync from button remains disabled until status leaves Stale or epoch/hash advances
  const syncBtnAfterResolve = findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn"))[0];
  assert.equal(syncBtnAfterResolve?.disabled, true, "Sync from button must stay disabled until rebase lands");

  // 5. Synced and Staged standby pools NEVER render Sync from button
  for (const [status, cssCls] of [["Synced", "is-synced"], ["Staged", "is-staged"]]) {
    curState = {
      ...structuredClone(baseState),
      tagReleaseStatus: {
        blue: { status: "Live", label: "Live" },
        green: { status, label: status },
      },
    };
    ui.updateState(curState);
    assert.equal(findAll(rootEl, (n) => n.classList?.contains("cc-sync-from-btn")).length, 0, `${status} pool must never render Sync from button`);
    const gPool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset.tag === "green")[0];
    const pill = findAll(gPool, (n) => n.classList?.contains("cc-sync-pill"))[0];
    assert.ok(pill?.classList.contains(cssCls), `Expected ${cssCls} pill for ${status}`);
  }

  // 6. MEDIUM-4 / B-M15: Retry Sync renders ONLY on local node / local tag, NEVER on remote node / remote tag
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: { status: "Error", label: "Error", reason: "STALLED", nodeId: "bbbbbbbbbbbbbbbb" },
    },
  };
  ui.updateState(curState);
  const gErrPool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset.tag === "green")[0];
  assert.equal(
    findAll(gErrPool, (n) => n.classList?.contains("cc-sync-retry-btn")).length,
    0,
    "Non-local tag pool must never render Retry Sync button"
  );
  const remoteNodeCard = findAll(nodesListEl, (n) => n.classList?.contains("cc-node-card") && !n.classList?.contains("is-self"))[0];
  assert.equal(
    findAll(remoteNodeCard, (n) => n.classList?.contains("cc-sync-retry-btn")).length,
    0,
    "Remote node card must never render Retry Sync button"
  );

  // When local tag (blue) is in Error state, Retry Sync renders on local pool & self card and deduplicates via runExclusive
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Error", label: "Error", reason: "STALLED", nodeId: "aaaaaaaaaaaaaaaa" },
      green: { status: "Synced", label: "Synced" },
    },
  };
  ui.updateState(curState);
  const bErrPool = findAll(rootEl, (n) => n.classList?.contains("cc-flow-pool") && n.dataset.tag === "blue")[0];
  const retryBtn = findAll(bErrPool, (n) => n.classList?.contains("cc-sync-retry-btn"))[0];
  assert.ok(retryBtn, "Local tag Error pool must render Retry Sync button");
  const selfNodeCard = findAll(nodesListEl, (n) => n.classList?.contains("cc-node-card") && n.classList?.contains("is-self"))[0];
  assert.equal(
    findAll(selfNodeCard, (n) => n.classList?.contains("cc-sync-retry-btn")).length,
    1,
    "Local self node card must render Retry Sync button when local tag is Error"
  );
  retryBtn.click();
  const retryBtnInFlight = findAll(bErrPool, (n) => n.classList?.contains("cc-sync-retry-btn"))[0];
  retryBtnInFlight.click();
  assert.equal(retryCalls, 1, "Double-click on Retry Sync must invoke retryTagCodeSync once");
  releaseRetry();
  await new Promise((r) => setTimeout(r, 10));

  // 7. B-L3: Progress percentage ticks do NOT tear down Nodes list cards / open dropdowns
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: { status: "Syncing...", label: "Syncing... 15%", pct: 15 },
    },
  };
  ui.updateState(curState);
  const cardsAt15 = nodesListEl.children.slice();
  curState = {
    ...structuredClone(baseState),
    tagReleaseStatus: {
      blue: { status: "Live", label: "Live" },
      green: { status: "Syncing...", label: "Syncing... 70%", pct: 70 },
    },
  };
  ui.updateState(curState);
  assert.equal(nodesListEl.children[0], cardsAt15[0], "Progress pct tick must not tear down node cards or slot dropdowns");
  const greenPillUpdated = findAll(nodesListEl, (n) => n.classList?.contains("cc-sync-pill")).find((p) => p.textContent.includes("70%"));
  assert.ok(greenPillUpdated, "Progress pct tick must update sync pill text in place");

  ui.destroy();
});

await runTest("20.S1 Static security and punctuation audit on Wave 1 & Wave 2 files", () => {
  const files = [
    "public/cluster_code_sync.js",
    "public/cluster_crypto.js",
    "infra/signal-worker/src/cluster_verify.js",
    "public/cluster_mesh.js",
    "public/cluster_manager.js",
    "public/cluster_store.js",
    "public/cluster_console.js",
    "public/editor_workbench.js",
    "public/agent.js",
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
  const bannedPunct = /[\u2014\u2013\u00B7\uFF1A]/;
  for (const rel of files) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    for (const rx of forbiddenSinks) {
      assert.equal(rx.test(src), false, `Forbidden sink ${rx} in ${rel}`);
    }
    assert.equal(bannedPunct.test(src), false, `Banned punctuation in ${rel}`);
  }
});

await runTest("20.S2 cluster_manager.js code-sync API surface, classifyPostApply, shouldMigrate, and mid-transfer cancellation", async () => {
  // classifyPostApply matrix
  assert.deepEqual(codeSync.classifyPostApply(["mix.exs"]), { migrate: false, tier: "restart", fetchDeps: true });
  assert.deepEqual(codeSync.classifyPostApply(["mix.lock"]), { migrate: false, tier: "restart", fetchDeps: true });
  assert.deepEqual(codeSync.classifyPostApply(["config/runtime.exs"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(codeSync.classifyPostApply(["lib/demo/application.ex"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(codeSync.classifyPostApply(["lib/demo_web/endpoint.ex"]), { migrate: false, tier: "restart", fetchDeps: false });
  assert.deepEqual(codeSync.classifyPostApply(["lib/demo_web/live/home_live.ex"]), { migrate: false, tier: "recompile", fetchDeps: false });
  assert.deepEqual(codeSync.classifyPostApply(["priv/repo/migrations/20260101_a.exs", "lib/demo/post.ex"]), { migrate: true, tier: "recompile", fetchDeps: false });
  assert.deepEqual(codeSync.classifyPostApply(["priv/static/app.js"]), { migrate: false, tier: "preview", fetchDeps: false });
  assert.deepEqual(codeSync.classifyPostApply(["test/demo_test.exs", "README.md"]), { migrate: false, tier: "none", fetchDeps: false });

  // shouldMigrate policy
  assert.equal(codeSync.shouldMigrate({ dbEngine: "local_sqlite", isController: false, isLocalAuthor: false }), true);
  assert.equal(codeSync.shouldMigrate({ dbEngine: "local_pg", isController: false, isLocalAuthor: false }), true);
  assert.equal(codeSync.shouldMigrate({ dbEngine: "postgres", sharedDb: false, isController: false, isLocalAuthor: false }), true);
  assert.equal(codeSync.shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: false, isLocalAuthor: false }), false);
  assert.equal(codeSync.shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: false, isLocalAuthor: false, updatedByNodeId: "aaaaaaaaaaaaaaaa", selfNodeId: "aaaaaaaaaaaaaaaa" }), false);
  assert.equal(codeSync.shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: false, isLocalAuthor: true }), true);
  assert.equal(codeSync.shouldMigrate({ dbEngine: "shared_pg", sharedDb: true, isController: true, isLocalAuthor: false }), true);

  // cluster_manager.js exposes all required Wave 1 code sync methods & state keys
  const mgr = createClusterManager({ store: createClusterStore({ memoryOnly: true }) });
  try {
    assert.equal(typeof mgr.setCodeSyncVmAdapter, "function");
    assert.equal(typeof mgr.syncTagFrom, "function");
    assert.equal(typeof mgr.notifyLocalCodeChange, "function");
    assert.equal(typeof mgr.flushLocalCodeSync, "function");
    assert.equal(typeof mgr.getTagCodeState, "function");
    assert.equal(typeof mgr.getTagReleaseStatus, "function");
    assert.equal(typeof mgr.retryTagCodeSync, "function");
    const st = mgr.getState();
    assert.deepEqual(st.tagCodeState, {});
    assert.deepEqual(st.tagReleaseStatus, {});
    assert.deepEqual(mgr.getTagCodeState(), {});
    assert.deepEqual(mgr.getTagReleaseStatus(), {});
  } finally {
    mgr.destroy();
  }
});

await runTest("20.A1 Pass 1 Security BLOCKER-1 cross-tag isolation, tag-flood cap, and BLOCKER-2 unsigned rebaseEpoch / overflow guard", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const signRebase = (fields) => cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, fields);
    const ctrlBlue = sim.addNode({
      nodeId: controlNode.nodeId,
      role: "control",
      variant: "blue",
      files: { "lib/a.ex": "blue-v1" },
      signRebaseCmd: signRebase,
    });
    const webGreen = sim.addNode({
      nodeId: webNodeGreen.nodeId,
      role: "web",
      variant: "green",
      files: {},
    });
    await ctrlBlue.engine.start();
    await webGreen.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => webGreen.vm.readText("lib/a.ex") === "blue-v1"), true);

    const blueHashBefore = ctrlBlue.engine.getLocalCodeHash();

    // 1. Cross-tag ANNOUNCE spoofing green peer claims tag "blue" with high codeEpoch -> MUST be dropped
    const spoofAnnBytes = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: {
        tag: "blue",
        v: {
          rebaseEpoch: 0,
          codeEpoch: 999,
          updatedByNodeId: webGreen.nodeId,
          codeHash: "f".repeat(64),
        },
        baseCodeHash: null,
        applied: true,
        fileCount: 1,
        totalBytes: 10,
        caps: ["deflate-raw", "delta1"],
      },
    });
    await ctrlBlue.engine.handleIncomingFrame({
      peerId: webGreen.nodeId,
      peerRole: "web",
      peerVariant: "green",
      msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
      streamId: 0,
      payload: spoofAnnBytes,
    });
    assert.equal(ctrlBlue.engine.getTagCodeState().blue.codeHash, blueHashBefore, "Cross-tag ANNOUNCE must not overwrite blue state");
    assert.equal(ctrlBlue.engine.getTagCodeState().blue.codeEpoch, 1);

    // 2. Tag flood with 50 unknown tags -> MUST NOT grow tagCodeState
    for (let i = 0; i < 50; i++) {
      const floodTag = `flood-${i}`;
      const floodBytes = await codeSync.encodeTagCodeFrame({
        flags: codeSync.TC_FLAG_FINAL,
        header: {
          tag: floodTag,
          v: {
            rebaseEpoch: 0,
            codeEpoch: 1,
            updatedByNodeId: webGreen.nodeId,
            codeHash: "e".repeat(64),
          },
          baseCodeHash: null,
          applied: true,
        },
      });
      await ctrlBlue.engine.handleIncomingFrame({
        peerId: webGreen.nodeId,
        peerRole: "web",
        peerVariant: "green",
        msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
        streamId: 0,
        payload: floodBytes,
      });
    }
    const trackedTags = Object.keys(ctrlBlue.engine.getTagCodeState());
    assert.ok(trackedTags.length <= 4, `Tag flood must stay bounded (got ${trackedTags.length} keys)`);
    assert.equal(ctrlBlue.engine.getTagCodeState()["flood-0"], undefined);

    // 3. Unsigned high rebaseEpoch & MAX_SAFE_INTEGER poison on green ANNOUNCE -> MUST be dropped & cannot break syncTagFrom
    for (const badRebase of [5, Number.MAX_SAFE_INTEGER]) {
      const badRebaseBytes = await codeSync.encodeTagCodeFrame({
        flags: codeSync.TC_FLAG_FINAL,
        header: {
          tag: "green",
          v: {
            rebaseEpoch: badRebase,
            codeEpoch: 99,
            updatedByNodeId: webGreen.nodeId,
            codeHash: "d".repeat(64),
          },
          baseCodeHash: null,
          applied: true,
        },
      });
      await ctrlBlue.engine.handleIncomingFrame({
        peerId: webGreen.nodeId,
        peerRole: "web",
        peerVariant: "green",
        msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
        streamId: 0,
        payload: badRebaseBytes,
      });
    }
    assert.equal(ctrlBlue.engine.getSnapshot().controllerRebaseEpoch, 0, "Unsigned ANNOUNCE must never advance controllerRebaseEpoch");
    assert.equal(ctrlBlue.engine.getTagCodeState().green.rebaseEpoch, 0, "Unsigned rebaseEpoch must never enter tagCodeState");

    // Controller syncTagFrom still succeeds cleanly at rebaseEpoch 1
    ctrlBlue.vm.writeFile("lib/a.ex", "blue-v2");
    await ctrlBlue.engine.flushLocal({ rescan: true });
    const rebased = await ctrlBlue.engine.syncTagFrom("green", "blue");
    assert.equal(rebased.payload.rebaseEpoch, 1);
    assert.equal(await waitUntil(() => webGreen.vm.readText("lib/a.ex") === "blue-v2"), true);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.A2 Pass 1 Security HIGH-1 live-tag rebase reject, A-H5 reconnect rebase resend, MEDIUM-1/LOW-1 delta validation", async () => {
  const polBlue = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: polBlue });
  try {
    const signRebase = (fields) => cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, fields);
    const ctrlBlue = sim.addNode({
      nodeId: controlNode.nodeId,
      role: "control",
      variant: "blue",
      files: { "lib/a.ex": "live-v1" },
      signRebaseCmd: signRebase,
    });
    const webBlue = sim.addNode({
      nodeId: webNodeBlue.nodeId,
      role: "web",
      variant: "blue",
      files: { "lib/a.ex": "live-v1" },
    });
    const webGreen = sim.addNode({
      nodeId: webNodeGreen.nodeId,
      role: "web",
      variant: "green",
      files: {},
    });
    await ctrlBlue.engine.start();
    await webBlue.engine.start();
    await webGreen.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => webGreen.vm.readText("lib/a.ex") === "live-v1"), true);

    // 1. HIGH-1 receiver must reject signed TAG_CODE_REBASE_CMD targeting a live tag ("blue")
    const evilLiveRebase = cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, {
      clusterId: clusterRoot.clusterId,
      targetTag: "blue",
      sourceTag: "green",
      sourceCodeHash: "b".repeat(64),
      sourceCodeEpoch: 5,
      rebaseEpoch: 2,
      targetCodeEpoch: 10,
      controllerNodeId: controlNode.nodeId,
      issuedAtMs: NOW,
      expiresAtMs: NOW + 600_000,
    });
    const evilLiveWire = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      rawJson: evilLiveRebase.canonicalJson,
      body: evilLiveRebase.sigBytes,
    });
    await webBlue.engine.handleIncomingFrame({
      peerId: ctrlBlue.nodeId,
      peerRole: "control",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_REBASE_CMD,
      streamId: 0,
      payload: evilLiveWire,
    });
    assert.equal(webBlue.engine.getTagCodeState().blue.rebaseEpoch, 0, "Receiver must reject rebase targeting live tag");

    // 2. A-H5 offline standby node receives cached signed TAG_CODE_REBASE_CMD on reconnect
    sim.partition([ctrlBlue.nodeId, webBlue.nodeId], [webGreen.nodeId]);
    ctrlBlue.vm.writeFile("lib/a.ex", "live-v2-rebased");
    await ctrlBlue.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => webBlue.vm.readText("lib/a.ex") === "live-v2-rebased"), true);
    await ctrlBlue.engine.syncTagFrom("green", "blue");
    sim.healAll();
    assert.equal(
      await waitUntil(() => webGreen.vm.readText("lib/a.ex") === "live-v2-rebased" && webGreen.engine.getTagCodeState().green?.rebaseEpoch === 1),
      true,
      "Reconnected standby node must receive cached signed rebase command and converge"
    );

    // 3. MEDIUM-1 & LOW-1 handleDelta rejects bad updatedByNodeId, mismatched sender, and cross-tag control delta
    const badDeltaPayload = new TextEncoder().encode("hijacked");
    const badDigest = await globalThis.crypto.subtle.digest("SHA-256", badDeltaPayload);
    const badHex = Array.from(new Uint8Array(badDigest), (x) => x.toString(16).padStart(2, "0")).join("");
    const postHash = codeSync.computeCodeHash([{ path: "lib/a.ex", size: badDeltaPayload.byteLength, sha256: badHex }]);
    const crossTagCtrlDelta = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: {
        tag: "green",
        v: {
          rebaseEpoch: 1,
          codeEpoch: 99,
          updatedByNodeId: ctrlBlue.nodeId,
          codeHash: postHash,
        },
        baseCodeHash: null,
        prevCodeHash: webGreen.engine.getLocalCodeHash(),
        rawLen: badDeltaPayload.byteLength,
        ops: [{ op: "put", path: "lib/a.ex", sha256: badHex, size: badDeltaPayload.byteLength, off: 0 }],
      },
      body: badDeltaPayload,
    });
    await webGreen.engine.handleIncomingFrame({
      peerId: ctrlBlue.nodeId,
      peerRole: "control",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_DELTA,
      streamId: 0,
      payload: crossTagCtrlDelta,
    });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(webGreen.vm.readText("lib/a.ex"), "live-v2-rebased", "Cross-tag DELTA from control peer must be rejected");

    // Bad updatedByNodeId with whitespace/control chars rejected
    const badNodeIdAnn = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: {
        tag: "green",
        v: {
          rebaseEpoch: 1,
          codeEpoch: 100,
          updatedByNodeId: "bad node\nid",
          codeHash: postHash,
        },
        baseCodeHash: null,
        applied: true,
      },
    });
    await webGreen.engine.handleIncomingFrame({
      peerId: webGreen.nodeId,
      peerRole: "web",
      peerVariant: "green",
      msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
      streamId: 0,
      payload: badNodeIdAnn,
    });
    assert.notEqual(webGreen.engine.getTagCodeState().green.codeHash, postHash);
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.A3 Pass 1 Reliability A-C1 150-file chunked pull, A-C2 lone standby reload preservation, A-H1 undo-revert, HIGH-2 aborted apply, A-H3 >8KiB DELTA fallback", async () => {
  // 1. A-C1 150 distinct files chunk into <= 96 want batches and sync cleanly without TC_JSON_MAX overflow
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const manyFiles = {};
      for (let i = 0; i < 150; i++) {
        manyFiles[`lib/mod_${String(i).padStart(3, "0")}.ex`] = `defmodule M${i}, do: ${i}\n`;
      }
      const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: manyFiles });
      const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: {} });
      await a.engine.start();
      await b.engine.start();
      sim.connectAll();

      assert.equal(await waitUntil(() => b.vm.files.size === 150, 5000), true, "All 150 files must sync cleanly");
      assert.equal(b.engine.getLocalCodeHash(), a.engine.getLocalCodeHash());
      const filesReqs = sim.frameLog.filter((f) => f.msgType === MESH_MSG_TAG_CODE_FILES_REQ);
      assert.ok(filesReqs.length >= 2, `150 files must split into >= 2 FILES_REQ batches (got ${filesReqs.length})`);
    } finally {
      sim.destroyAll();
    }
  }

  // 2. A-C2 Lone standby node preserves staged work across reload/reconnect
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      let persistedBlob = null;
      const b1 = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/app.ex": "live-v1" } });
      const g1 = sim.addNode({
        nodeId: "bbbbbbbbbbbbbbbb",
        role: "web",
        variant: "green",
        files: {},
        extraOpts: {
          onPersistTagCodeState: (p) => { persistedBlob = structuredClone(p); },
        },
      });
      await b1.engine.start();
      await g1.engine.start();
      sim.connectAll();
      assert.equal(await waitUntil(() => g1.vm.readText("lib/app.ex") === "live-v1"), true);

      // Stage changes on lone green node
      g1.vm.writeFile("lib/app.ex", "staged-green-v2");
      g1.vm.writeFile("lib/new_feature.ex", "defmodule NewFeature, do: :ok");
      await g1.engine.flushLocal({ rescan: true });
      assert.ok(persistedBlob?.tagCodeState?.green, "Standby state must be persisted");

      // Simulate tab reload destroy old green engine and start new green engine with same disk & persisted state
      const savedDiskFiles = {};
      for (const [k, v] of g1.vm.files.entries()) savedDiskFiles[k] = v.slice();
      g1.engine.destroy();
      sim.nodes.delete(g1.nodeId);
      b1.engine.handlePeerDisconnected(g1.nodeId);

      const g1Reloaded = sim.addNode({
        nodeId: "bbbbbbbbbbbbbbbb",
        role: "web",
        variant: "green",
        files: savedDiskFiles,
        extraOpts: {
          initialTagCodeState: persistedBlob.tagCodeState,
        },
      });
      await g1Reloaded.engine.start();
      sim.connectAll();
      await new Promise((r) => setTimeout(r, 80));

      assert.equal(g1Reloaded.vm.readText("lib/app.ex"), "staged-green-v2", "Reloaded lone standby must preserve staged edits");
      assert.equal(g1Reloaded.vm.readText("lib/new_feature.ex"), "defmodule NewFeature, do: :ok");
      assert.equal(g1Reloaded.engine.getTagReleaseStatus().green?.status, "Staged");
    } finally {
      sim.destroyAll();
    }
  }

  // 3. HIGH-4 / A-H1 Edit H1 -> H2 then revert back to H1 commits cleanly (not blocked by stale lastAppliedCodeHash)
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "H1" } });
      const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: {} });
      await a.engine.start();
      await b.engine.start();
      sim.connectAll();
      assert.equal(await waitUntil(() => b.vm.readText("lib/a.ex") === "H1"), true);

      // B edits H1 -> H2
      b.vm.writeFile("lib/a.ex", "H2");
      const s2 = await b.engine.flushLocal({ rescan: true });
      assert.ok(s2, "B edit H1 -> H2 must commit");
      assert.equal(await waitUntil(() => a.vm.readText("lib/a.ex") === "H2"), true);

      // B reverts H2 -> H1 (back to previously applied hash!)
      b.vm.writeFile("lib/a.ex", "H1");
      const s3 = await b.engine.flushLocal({ rescan: true });
      assert.ok(s3, "Revert H2 -> H1 must commit and not be suppressed by stale lastAppliedCodeHash");
      assert.equal(s3.codeEpoch, s2.codeEpoch + 1);
      assert.equal(await waitUntil(() => a.vm.readText("lib/a.ex") === "H1"), true);
    } finally {
      sim.destroyAll();
    }
  }

  // 4. HIGH-2 executeApplyBatch inspects { ok: false, aborted: true } and never updates localCodeHash
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "v1" } });
      const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { "lib/a.ex": "v1" } });
      await a.engine.start();
      await b.engine.start();
      sim.connectAll();
      assert.equal(await waitUntil(() => b.engine.getTagCodeState().blue?.codeEpoch === 1), true);
      const h1 = b.engine.getLocalCodeHash();

      b.vm.adapter.applyRemoteCodeBatch = async () => ({ ok: false, aborted: true });
      a.vm.writeFile("lib/a.ex", "v2");
      await a.engine.flushLocal({ rescan: true });
      await new Promise((r) => setTimeout(r, 60));

      assert.equal(b.engine.getLocalCodeHash(), h1, "Aborted apply must never advance localCodeHash");
    } finally {
      sim.destroyAll();
    }
  }

  // 5. A-H3 DELTA header > 8 KiB (~55 long paths) falls back cleanly without throwing and still announces
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/base.ex": "ok" } });
      const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: { "lib/base.ex": "ok" } });
      await a.engine.start();
      await b.engine.start();
      sim.connectAll();
      assert.equal(await waitUntil(() => b.engine.getTagCodeState().blue?.codeEpoch === 1), true);

      // Write 55 small files with ~80-char paths (~55 * 200 B > 8 KiB DELTA JSON header!)
      for (let i = 0; i < 55; i++) {
        a.vm.writeFile(`lib/very_long_directory_name_segment_alpha/sub_segment_beta/file_${String(i).padStart(2, "0")}.ex`, `v${i}`);
      }
      const committed = await a.engine.flushLocal({ rescan: true });
      assert.ok(committed, "Commit with >8KiB DELTA header must not throw");
      assert.equal(await waitUntil(() => b.vm.files.size === 56, 4000), true, "Peer must converge via fallback manifest pull");
    } finally {
      sim.destroyAll();
    }
  }
});

await runTest("20.A4 Pass 1 Protocol Hardening HIGH-3 prefix collision, HIGH-5 stream caps, MEDIUM-2/3/5/6, LOW-2 weights cap", async () => {
  // 1. HIGH-3 File vs directory prefix collision in validateBatch & decodeManifestBinary (including non-adjacent "a", "a-b", "a/b")
  const collRes = codeSync.validateBatch([
    { path: "a", size: 1, sha256: "1".repeat(64) },
    { path: "a-b", size: 1, sha256: "2".repeat(64) },
    { path: "a/b", size: 1, sha256: "3".repeat(64) },
  ]);
  assert.equal(collRes.ok, false, "validateBatch must reject file-vs-directory prefix collision");
  assert.equal(collRes.code, "limit:path");

  // Manually craft a binary manifest containing "a", "a-b", "a/b" in strict UTF-8 ascending order
  const mkRec = (p, hChar) => {
    const pb = new TextEncoder().encode(p);
    const rec = new Uint8Array(2 + pb.byteLength + 32 + 4);
    const dv = new DataView(rec.buffer);
    dv.setUint16(0, pb.byteLength, false);
    rec.set(pb, 2);
    rec.fill(parseInt(hChar + hChar, 16), 2 + pb.byteLength, 2 + pb.byteLength + 32);
    dv.setUint32(2 + pb.byteLength + 32, 1, false);
    return rec;
  };
  const r1 = mkRec("a", "1");
  const r2 = mkRec("a-b", "2");
  const r3 = mkRec("a/b", "3");
  const badBin = new Uint8Array(r1.byteLength + r2.byteLength + r3.byteLength);
  badBin.set(r1, 0);
  badBin.set(r2, r1.byteLength);
  badBin.set(r3, r1.byteLength + r2.byteLength);
  assert.throws(() => codeSync.decodeManifestBinary(badBin), /BAD_FRAME/);

  // 2. MEDIUM-2 DENY_FILE_RE blocks .seed_complete and *.phx_tmp.*
  assert.equal(codeSync.isSyncablePath(".seed_complete"), false);
  assert.equal(codeSync.isSyncablePath("lib/foo.phx_tmp.1234"), false);
  const scanCmd = codeSync.buildManifestScanCommand([], 2000);
  assert.ok(scanCmd.includes(".seed_complete"));
  assert.ok(scanCmd.includes("*.phx_tmp.*"));
  assert.ok(scanCmd.includes("|| true"));

  // 3. HIGH-5 & MEDIUM-5 Pull stream caps (duplicate seq, empty parts) and duplicate outbound streamId rejection
  {
    const replies = [];
    let releaseRead;
    const readGate = new Promise((r) => { releaseRead = r; });
    const hFile = await (async () => {
      const d = new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode("abc")));
      return Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("");
    })();
    const codeHash = codeSync.computeCodeHash([{ path: "lib/x.ex", size: 3, sha256: hFile }]);
    const eng = codeSync.createCodeSyncEngine({
      clusterId: clusterRoot.clusterId,
      selfNodeId: "aaaaaaaaaaaaaaaa",
      selfRole: "control",
      selfVariant: "blue",
      routingPolicy: { mode: "blue-green", activeVariant: "blue" },
      transport: {
        sendFrame: async (peerId, msgType, streamId, payload) => {
          replies.push({ peerId, msgType, streamId, frame: await codeSync.decodeTagCodeFrame(payload) });
          return true;
        },
        getPeers: () => [{ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue" }],
      },
      vm: {
        scanManifest: async () => ({ entries: [{ path: "lib/x.ex", size: 3, sha256: hFile }], codeHash }),
        readFileBytes: async () => {
          await readGate;
          return new TextEncoder().encode("abc");
        },
        applyRemoteCodeBatch: async () => {},
      },
      heartbeatMs: 0,
    });
    assert.equal(eng.isStarted(), false, "MEDIUM-6 isStarted must be false before start()");
    await eng.start();
    assert.equal(eng.isStarted(), true, "MEDIUM-6 isStarted must be true after start()");

    const reqBytes = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: { tag: "blue", codeHash, want: [hFile] },
    });
    // Fire two concurrent FILES_REQ with identical streamId = 77 from same peer
    await eng.handleIncomingFrame({
      peerId: "bbbbbbbbbbbbbbbb",
      peerRole: "web",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_FILES_REQ,
      streamId: 77,
      payload: reqBytes,
    });
    await eng.handleIncomingFrame({
      peerId: "bbbbbbbbbbbbbbbb",
      peerRole: "web",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_FILES_REQ,
      streamId: 77,
      payload: reqBytes,
    });
    assert.equal(
      await waitUntil(() => replies.some((r) => r.streamId === 77 && r.frame.error && r.frame.header.code === "BAD_REQ"), 1000),
      true,
      "Duplicate active streamId in handleFilesReq must reply BAD_REQ"
    );
    releaseRead();
    await new Promise((r) => setTimeout(r, 20));

    const overWant = Array.from({ length: 97 }, (_, i) => String(i).padStart(64, "0"));
    const overReqBytes = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: { tag: "blue", codeHash, want: overWant },
    });
    await eng.handleIncomingFrame({
      peerId: "bbbbbbbbbbbbbbbb",
      peerRole: "web",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_FILES_REQ,
      streamId: 78,
      payload: overReqBytes,
    });
    assert.ok(
      replies.some((r) => r.streamId === 78 && r.frame.error && r.frame.header.code === "BAD_REQ"),
      "FILES_REQ with > 96 want hashes must reply BAD_REQ"
    );

    // Test HIGH-5 empty parts rejection on inbound FILES_CHUNK stream
    const peerHash = "7".repeat(64);
    let capturedSid = null;
    const clientEng = codeSync.createCodeSyncEngine({
      clusterId: clusterRoot.clusterId,
      selfNodeId: "bbbbbbbbbbbbbbbb",
      selfRole: "web",
      selfVariant: "blue",
      routingPolicy: { mode: "blue-green", activeVariant: "blue" },
      transport: {
        sendFrame: async (_peerId, msgType, streamId) => {
          if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ) {
            const manifestBin = codeSync.encodeManifestBinary([{ path: "lib/y.ex", size: 3, sha256: hFile }]);
            const res = await codeSync.encodeTagCodeFrame({
              flags: codeSync.TC_FLAG_FINAL,
              header: { tag: "blue", codeHash: codeSync.computeCodeHash([{ path: "lib/y.ex", size: 3, sha256: hFile }]), seq: 0, fileCount: 1, totalBytes: 3, rawLen: manifestBin.byteLength },
              body: manifestBin,
            });
            queueMicrotask(() => {
              void clientEng.handleIncomingFrame({
                peerId: "aaaaaaaaaaaaaaaa",
                peerRole: "control",
                peerVariant: "blue",
                msgType: MESH_MSG_TAG_CODE_MANIFEST_RES,
                streamId,
                payload: res,
              });
            });
          } else if (msgType === MESH_MSG_TAG_CODE_FILES_REQ && !capturedSid) {
            capturedSid = streamId;
            // Send malicious empty parts frame (parts: []) -> must fail with BAD_FRAME immediately!
            const emptyPartsFrame = await codeSync.encodeTagCodeFrame({
              flags: 0,
              header: { seq: 0, rawLen: 0, parts: [] },
              body: new Uint8Array(0),
            });
            queueMicrotask(() => {
              void clientEng.handleIncomingFrame({
                peerId: "aaaaaaaaaaaaaaaa",
                peerRole: "control",
                peerVariant: "blue",
                msgType: MESH_MSG_TAG_CODE_FILES_CHUNK,
                streamId,
                payload: emptyPartsFrame,
              });
            });
          }
          return true;
        },
        getPeers: () => [{ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue" }],
      },
      vm: {
        scanManifest: async () => ({ entries: [], codeHash: codeSync.EMPTY_CODE_HASH }),
        readFileBytes: async () => new Uint8Array(0),
        applyRemoteCodeBatch: async () => {},
      },
      joinSettleMs: 10,
      deltaGraceMs: 0,
      retryBaseMs: 5,
      maxRetryAttempts: 1,
      heartbeatMs: 0,
    });
    const targetCodeHash = codeSync.computeCodeHash([{ path: "lib/y.ex", size: 3, sha256: hFile }]);
    await clientEng.start();
    const annFrame = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: {
        tag: "blue",
        v: { rebaseEpoch: 0, codeEpoch: 1, updatedByNodeId: "aaaaaaaaaaaaaaaa", codeHash: targetCodeHash },
        baseCodeHash: null,
        applied: true,
      },
    });
    await clientEng.handleIncomingFrame({
      peerId: "aaaaaaaaaaaaaaaa",
      peerRole: "control",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
      streamId: 0,
      payload: annFrame,
    });
    assert.equal(
      await waitUntil(() => clientEng.getSnapshot().lastError?.code === "BAD_FRAME", 2000),
      true,
      "Empty parts FILES_CHUNK frame must fail with BAD_FRAME"
    );
    eng.destroy();
    clientEng.destroy();
    void peerHash;
  }

  // 4. MEDIUM-3 tagCodeLane queue cap (128) and !peer.dc guard in cluster_mesh.js
  {
    const { MockRTCPeerConnection: Pc } = createMockRtcEnvironment();
    const root = cryptoCore.generateClusterRoot(NOW);
    const rSec = cryptoCore.base64UrlToBytes(root.rootSecretKeyB64);
    const rPub = cryptoCore.base64UrlToBytes(root.rootPubKeyB64);
    const pair = [cryptoCore.generateNodeIdentity(NOW), cryptoCore.generateNodeIdentity(NOW)].sort((a, b) =>
      a.nodeId.localeCompare(b.nodeId)
    );
    const [nA, nB] = pair;
    const mkC = (id, lbl) =>
      cryptoCore.signNodeCertificate(rSec, rPub, {
        nodePubKeyBytes: cryptoCore.base64UrlToBytes(id.nodePubKeyB64),
        label: lbl,
        role: "web",
        variant: "blue",
        allowedPorts: [4000],
        issuedAt: NOW,
        notBefore: NOW,
        expiresAt: NOW + 3_600_000,
        revocationEpoch: 1,
      });
    let dcA = null;
    class SpyPc extends Pc {
      createDataChannel(label, opts) {
        const dc = super.createDataChannel(label, opts);
        dcA = dc;
        return dc;
      }
    }
    let mA;
    let mB;
    mA = createClusterMesh({
      RTCPeerConnectionImpl: SpyPc,
      now: () => NOW + 1000,
      evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nA.nodeId)}`,
      sendNodeSignal: (_t, payload) => void mB.handleNodeSignal(nA.nodeId, payload),
    });
    mB = createClusterMesh({
      RTCPeerConnectionImpl: Pc,
      now: () => NOW + 1000,
      evalElixir: async () => `MESH_BOOT_OK:${erlNodeFullName(nB.nodeId)}`,
      sendNodeSignal: (_t, payload) => void mA.handleNodeSignal(nB.nodeId, payload),
    });
    mA.start({ clusterId: root.clusterId, nodeId: nA.nodeId, role: "web", nodeCert: mkC(nA, "a"), nodeSecretKeyB64: nA.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
    mB.start({ clusterId: root.clusterId, nodeId: nB.nodeId, role: "web", nodeCert: mkC(nB, "b"), nodeSecretKeyB64: nB.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
    const topo = [{ nodeId: nA.nodeId, role: "web" }, { nodeId: nB.nodeId, role: "web" }];
    mA.syncTopology(topo);
    mB.syncTopology(topo);
    assert.equal(await waitUntil(() => mA.getStatus().pqcConnectedCount === 1 && mB.getStatus().pqcConnectedCount === 1), true);

    // Pause bulk lane above 256 KiB and push 129 bulk frames -> 129th must resolve false immediately!
    dcA.bufferedAmount = 300 * 1024;
    const queued = [];
    for (let i = 0; i < 128; i++) {
      queued.push(mA.sendTagCodeFrame(nB.nodeId, MESH_MSG_TAG_CODE_FILES_CHUNK, 1, new Uint8Array([i & 0xff]), { bulk: true }));
    }
    const overflow = await mA.sendTagCodeFrame(nB.nodeId, MESH_MSG_TAG_CODE_FILES_CHUNK, 1, new Uint8Array([9]), { bulk: true });
    assert.equal(overflow, false, "129th queued bulk frame must fail fast with false when queue cap 128 is reached");

    mA.stop();
    mB.stop();
    const drained = await Promise.all(queued);
    assert.ok(drained.every((r) => r === false), "Stop must resolve queued bulk frames cleanly to false");
  }

  // 5. LOW-2 Routing weights > 32 keys rejected in both cluster_crypto.js and signal-worker cluster_verify.js
  {
    const manyWeights = {};
    for (let i = 0; i < 33; i++) {
      manyWeights[`tag-${i}`] = i === 0 ? 100 : 0;
    }
    assert.throws(
      () =>
        cryptoCore.signRoutingPolicy(rootSecBytes, rootPubBytes, {
          clusterId: clusterRoot.clusterId,
          policyEpoch: 1,
          mode: "ab-weighted",
          activeVariant: "tag-0",
          weights: manyWeights,
          updatedAt: NOW,
        }),
      /maximum entry limit/i
    );
    const fakePol = {
      payload: {
        v: 1,
        clusterId: clusterRoot.clusterId,
        rootPubKeyB64: clusterRoot.rootPubKeyB64,
        policyEpoch: 1,
        mode: "ab-weighted",
        activeVariant: "tag-0",
        weights: manyWeights,
        sticky: true,
        pinnedNodeId: null,
        updatedAt: NOW,
      },
      sigB64: "A".repeat(100),
    };
    const rClient = cryptoCore.verifyRoutingPolicy(fakePol, { expectedClusterId: clusterRoot.clusterId });
    const rWorker = workerVerify.verifyRoutingPolicy(fakePol, { expectedClusterId: clusterRoot.clusterId });
    assert.equal(rClient.ok, false);
    assert.equal(rWorker.ok, false);
    assert.match(rClient.error, /maximum entry limit/i);
    assert.match(rWorker.error, /maximum entry limit/i);
  }
});

await runTest("20.F2 Audit Fix Pass 2 regressions: VM_NOT_READY / BOOT_GEN_STALE no-op and postApply failure surfacing", async () => {
  const sentFrames = [];
  let vmReady = false;
  let scanMode = "VM_NOT_READY";
  const realFiles = new Map([["lib/app.ex", new TextEncoder().encode("defmodule App do end\n")]]);
  const hashBytes = async (b) => {
    const h = await crypto.subtle.digest("SHA-256", b);
    return Array.from(new Uint8Array(h)).map((x) => x.toString(16).padStart(2, "0")).join("");
  };
  const realEntries = [
    { path: "lib/app.ex", size: realFiles.get("lib/app.ex").byteLength, sha256: await hashBytes(realFiles.get("lib/app.ex")) },
  ];
  const realHash = await codeSync.computeCodeHash(realEntries, hashBytes);

  const eng = codeSync.createCodeSyncEngine({
    clusterId: "cl_pass2_vm_ready",
    selfNodeId: "aaaaaaaaaaaaaaaa",
    selfRole: "control",
    selfVariant: "blue",
    isController: true,
    routingPolicy: { payload: { mode: "blue-green", activeVariant: "blue" } },
    transport: {
      getPeers: () => [],
      sendFrame: async (peerId, msgType, streamId, bytes) => {
        sentFrames.push({ peerId, msgType, streamId, bytes });
        return true;
      },
      broadcastFrame: async (msgType, bytes) => {
        sentFrames.push({ peerId: "*", msgType, bytes });
      },
    },
    vm: {
      runExclusive: (_k, fn) => fn(),
      scanManifest: async () => {
        if (!vmReady) {
          const e = new Error(scanMode);
          e.code = scanMode;
          throw e;
        }
        return { entries: realEntries, codeHash: realHash, skippedOversize: [] };
      },
      readFileBytes: async (p) => realFiles.get(p),
      applyRemoteCodeBatch: async () => ({ ok: true }),
    },
    heartbeatMs: 0,
  });

  try {
    // 1. start() while VM_NOT_READY must NOT adopt EMPTY_CODE_HASH or broadcast anything
    await eng.start();
    assert.deepEqual(eng.getTagCodeState(), {}, "Unbooted VM start must not publish EMPTY_CODE_HASH");
    assert.equal(sentFrames.length, 0, "Unbooted VM start must not broadcast announces");

    // 2. flushLocal() while VM_NOT_READY must be a clean no-op
    const res1 = await eng.flushLocal({ rescan: true });
    assert.equal(res1, null);
    assert.deepEqual(eng.getTagCodeState(), {}, "VM_NOT_READY flushLocal must not mutate tagCodeState");
    assert.equal(sentFrames.length, 0);

    // 3. Once VM boots, flushLocal({ rescan: true }) initializes real state cleanly
    vmReady = true;
    const committed = await eng.flushLocal({ rescan: true });
    assert.ok(committed, "Post-boot flushLocal must commit real workspace hash");
    assert.equal(committed.codeHash, realHash);
    assert.equal(eng.getTagCodeState().blue.codeHash, realHash);

    // 4. Subsequent BOOT_GEN_STALE during flushLocal must NEVER overwrite tagCodeState with EMPTY_CODE_HASH
    vmReady = false;
    scanMode = "BOOT_GEN_STALE";
    const beforeCount = sentFrames.length;
    const res2 = await eng.flushLocal({ rescan: true });
    assert.equal(res2, null);
    assert.equal(eng.getTagCodeState().blue.codeHash, realHash, "BOOT_GEN_STALE must preserve previous tagCodeState");
    assert.equal(eng.getTagCodeState().blue.codeEpoch, committed.codeEpoch);
    assert.equal(sentFrames.length, beforeCount, "BOOT_GEN_STALE must not broadcast EMPTY_CODE_HASH");
  } finally {
    eng.destroy();
  }
});

await runTest("20.F3 Final Delta Pass regressions: NEW-B1 epoch-proof vs execution, NEW-H1 non-controller 0-peer flush, NEW-M1 tag-switch race, NEW-M2 reserved tags, NEW-M3 store sanitize, LOW-2/3", async () => {
  // 1. NEW-B1(a): verifyTagRebaseCmd allowExpired parity between cluster_crypto.js and signal-worker cluster_verify.js
  {
    const signed = cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, {
      clusterId: clusterRoot.clusterId,
      targetTag: "green",
      sourceTag: "blue",
      sourceCodeHash: "a".repeat(64),
      sourceCodeEpoch: 1,
      rebaseEpoch: 1,
      targetCodeEpoch: 2,
      controllerNodeId: controlNode.nodeId,
      issuedAtMs: NOW,
      expiresAtMs: NOW + 600_000,
    });
    const expiredNow = NOW + 900_000;
    const strictOpts = {
      expectedClusterId: clusterRoot.clusterId,
      expectedRootPubHash: clusterRoot.rootPubHash,
      minRebaseEpoch: 0,
      nowMs: expiredNow,
    };
    assert.equal(cryptoCore.verifyTagRebaseCmd(signed.payload, signed.sigBytes, strictOpts).ok, false);
    assert.equal(workerVerify.verifyTagRebaseCmd(signed.payload, signed.sigBytes, strictOpts).ok, false);

    const proofOpts = { ...strictOpts, allowExpired: true };
    const rClient = cryptoCore.verifyTagRebaseCmd(signed.payload, signed.sigBytes, proofOpts);
    const rWorker = workerVerify.verifyTagRebaseCmd(signed.payload, signed.sigBytes, proofOpts);
    assert.equal(rClient.ok, true, "Expired root-signed proof must verify with allowExpired: true (client)");
    assert.equal(rWorker.ok, true, "Expired root-signed proof must verify with allowExpired: true (worker)");
    assert.equal(rClient.expired, true);
    assert.equal(rWorker.expired, true);

    const freshOpts = { ...proofOpts, nowMs: NOW + 1000 };
    assert.equal(cryptoCore.verifyTagRebaseCmd(signed.payload, signed.sigBytes, freshOpts).expired, false);
    assert.equal(workerVerify.verifyTagRebaseCmd(signed.payload, signed.sigBytes, freshOpts).expired, false);

    // Tampered signature / bad TTL / extra key STILL rejected under allowExpired: true
    const badSig = signed.sigBytes.slice();
    badSig[0] ^= 0xff;
    assert.equal(cryptoCore.verifyTagRebaseCmd(signed.payload, badSig, proofOpts).ok, false);
    assert.equal(workerVerify.verifyTagRebaseCmd(signed.payload, badSig, proofOpts).ok, false);
    const extraKeyPayload = { ...signed.payload, extra: 1 };
    assert.equal(cryptoCore.verifyTagRebaseCmd(extraKeyPayload, signed.sigBytes, proofOpts).ok, false);
    assert.equal(workerVerify.verifyTagRebaseCmd(extraKeyPayload, signed.sigBytes, proofOpts).ok, false);
  }

  // 2. NEW-B1(b): Rebased green promoted to live + brand-new green-2, standby blue-2, and post-TTL green-3 all converge!
  {
    let clockMs = NOW;
    const polBlueLive = { mode: "blue-green", activeVariant: "blue" };
    const polGreenLive = { mode: "blue-green", activeVariant: "green" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: polBlueLive, nowFn: () => clockMs });
    try {
      const signRebase = (fields) => cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, fields);
      const ctrlBlue = sim.addNode({
        nodeId: controlNode.nodeId,
        role: "control",
        variant: "blue",
        files: { "lib/a.ex": "v1" },
        signRebaseCmd: signRebase,
      });
      const green1 = sim.addNode({
        nodeId: "2222222222222222",
        role: "web",
        variant: "green",
        files: {},
      });
      await ctrlBlue.engine.start();
      await green1.engine.start();
      sim.connectAll();
      assert.equal(await waitUntil(() => green1.vm.readText("lib/a.ex") === "v1"), true);

      // Update blue -> v2, rebase green from blue -> green reaches rebaseEpoch=1
      ctrlBlue.vm.writeFile("lib/a.ex", "v2-rebased");
      await ctrlBlue.engine.flushLocal({ rescan: true });
      const rebaseRes = await ctrlBlue.engine.syncTagFrom("green", "blue");
      assert.equal(rebaseRes.payload.rebaseEpoch, 1);
      assert.equal(
        await waitUntil(
          () => green1.vm.readText("lib/a.ex") === "v2-rebased" && green1.engine.getTagCodeState().green?.rebaseEpoch === 1
        ),
        true
      );

      // Promote green to LIVE (blue-green cutover to green) and advance green to v3
      ctrlBlue.engine.handleRoutingPolicyUpdate(polGreenLive);
      green1.engine.handleRoutingPolicyUpdate(polGreenLive);
      green1.vm.writeFile("lib/a.ex", "v3-live-on-green");
      await green1.engine.flushLocal({ rescan: true });
      assert.equal(
        await waitUntil(() => ctrlBlue.engine.getTagCodeState().green?.codeHash === green1.engine.getLocalCodeHash()),
        true
      );

      // Brand-new green-2 AND brand-new standby blue-2 join AFTER green is live!
      const green2 = sim.addNode({
        nodeId: "3333333333333333",
        role: "web",
        variant: "green",
        files: {},
        extraOpts: { routingPolicy: polGreenLive },
      });
      const blue2 = sim.addNode({
        nodeId: "4444444444444444",
        role: "web",
        variant: "blue",
        files: {},
        extraOpts: { routingPolicy: polGreenLive },
      });
      await green2.engine.start();
      await blue2.engine.start();
      sim.connectAll();

      assert.equal(
        await waitUntil(
          () =>
            green2.vm.readText("lib/a.ex") === "v3-live-on-green" &&
            green2.engine.getTagCodeState().green?.rebaseEpoch === 1
        ),
        true,
        "Brand-new green-2 must accept live green ML-DSA-87 proof without re-executing rebase and sync latest live code"
      );
      assert.equal(
        await waitUntil(
          () =>
            blue2.engine.getTagCodeState().green?.rebaseEpoch === 1 &&
            blue2.engine.getTagCodeState().green?.codeHash === green1.engine.getLocalCodeHash()
        ),
        true,
        "Standby blue-2 must accept live green ML-DSA-87 proof and track live green state"
      );

      // Advance clock past the 10-minute rebase TTL (+ skew) -> nowMs > expiresAtMs + 120_000
      clockMs += 900_000;
      green1.vm.writeFile("lib/a.ex", "v4-after-ttl-expiry");
      await green1.engine.flushLocal({ rescan: true });
      assert.equal(await waitUntil(() => green2.vm.readText("lib/a.ex") === "v4-after-ttl-expiry"), true);

      // Brand-new green-3 joins AFTER TTL expiry -> still accepts expired proof and syncs latest green code!
      const green3 = sim.addNode({
        nodeId: "5555555555555555",
        role: "web",
        variant: "green",
        files: {},
        extraOpts: { routingPolicy: polGreenLive },
      });
      await green3.engine.start();
      sim.connectAll();
      assert.equal(
        await waitUntil(
          () =>
            green3.vm.readText("lib/a.ex") === "v4-after-ttl-expiry" &&
            green3.engine.getTagCodeState().green?.rebaseEpoch === 1
        ),
        true,
        "Brand-new green-3 joining after 10-minute TTL expiry must still accept expired ML-DSA-87 proof and converge"
      );
    } finally {
      sim.destroyAll();
    }
  }

  // 3. NEW-H1: Non-controller calling flushLocal({ rescan: true }) at 0 connected peers must NOT settle or commit codeEpoch=1
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const loneWeb = sim.addNode({
        nodeId: "6666666666666666",
        role: "web",
        variant: "blue",
        isController: false,
        files: { "lib/a.ex": "local-unsettled-boot" },
      });
      await loneWeb.engine.start();
      const flushRes = await loneWeb.engine.flushLocal({ rescan: true });
      assert.equal(flushRes, null, "Non-controller flushLocal at 0 peers must return null");
      assert.deepEqual(
        loneWeb.engine.getTagCodeState(),
        {},
        "Non-controller flushLocal at 0 peers must NOT commit codeEpoch=1"
      );

      // When controller peer later connects, non-controller settles and pulls authoritative controller state
      const ctrl = sim.addNode({
        nodeId: "7777777777777777",
        role: "control",
        variant: "blue",
        isController: true,
        files: { "lib/a.ex": "authoritative-ctrl" },
      });
      await ctrl.engine.start();
      sim.connectAll();
      assert.equal(
        await waitUntil(() => loneWeb.vm.readText("lib/a.ex") === "authoritative-ctrl"),
        true,
        "Unsettled non-controller must pull authoritative controller files upon connecting"
      );
    } finally {
      sim.destroyAll();
    }
  }

  // 4. NEW-M1: Changing localTag mid-scanManifest() aborts committing old tag files onto new tag, and rapid setLocalTag serializes cleanly
  {
    let releaseScan = null;
    let scanStarted = null;
    const scanStartedPromise = new Promise((r) => {
      scanStarted = r;
    });
    const hashA = "c".repeat(64);
    const eng = codeSync.createCodeSyncEngine({
      clusterId: clusterRoot.clusterId,
      selfNodeId: "aaaaaaaaaaaaaaaa",
      selfRole: "control",
      selfVariant: "blue",
      isController: true,
      routingPolicy: { mode: "blue-green", activeVariant: "blue" },
      transport: {
        getPeers: () => [],
        sendFrame: async () => true,
        broadcastFrame: async () => [],
      },
      vm: {
        runExclusive: (_k, fn) => fn(),
        scanManifest: async () => {
          scanStarted?.();
          await new Promise((r) => {
            releaseScan = r;
          });
          return { entries: [{ path: "lib/blue_only.ex", size: 4, sha256: hashA }], codeHash: hashA, skippedOversize: [] };
        },
        readFileBytes: async () => new Uint8Array([1, 2, 3, 4]),
        applyRemoteCodeBatch: async () => ({ ok: true }),
      },
      heartbeatMs: 0,
    });
    try {
      const flushPromise = eng.flushLocal({ rescan: true });
      await scanStartedPromise;
      // Switch localTag mid-scanManifest!
      assert.equal(eng.setLocalTag("green"), true);
      assert.equal(eng.getLocalTag(), "green");
      releaseScan();
      const flushResult = await flushPromise;
      assert.equal(flushResult, null, "flushLocal must abort when localTag changes mid-scanManifest");
      assert.equal(eng.getTagCodeState().green, undefined, "Old tag files must never commit onto new tag");
    } finally {
      eng.destroy();
    }

    // Rapid consecutive setLocalTag calls with pending edits serialize cleanly onto latest tag
    let releaseRapidScan = null;
    let rapidScanStarted = null;
    const rapidStartedPromise = new Promise((r) => {
      rapidScanStarted = r;
    });
    const engRapid = codeSync.createCodeSyncEngine({
      clusterId: clusterRoot.clusterId,
      selfNodeId: "aaaaaaaaaaaaaaaa",
      selfRole: "control",
      selfVariant: "blue",
      isController: true,
      routingPolicy: { mode: "blue-green", activeVariant: "blue" },
      transport: {
        getPeers: () => [],
        sendFrame: async () => true,
        broadcastFrame: async () => [],
      },
      vm: {
        runExclusive: (_k, fn) => fn(),
        scanManifest: async () => {
          rapidScanStarted?.();
          await new Promise((r) => {
            releaseRapidScan = r;
          });
          return { entries: [{ path: "lib/blue_edit.ex", size: 4, sha256: hashA }], codeHash: hashA, skippedOversize: [] };
        },
        readFileBytes: async () => new Uint8Array([1, 2, 3, 4]),
        applyRemoteCodeBatch: async () => ({ ok: true }),
      },
      heartbeatMs: 0,
    });
    try {
      engRapid.noteLocalChange("lib/blue_edit.ex");
      assert.equal(engRapid.setLocalTag("green"), true);
      await rapidStartedPromise;
      // Second rapid switch while first flush is still in flight
      assert.equal(engRapid.setLocalTag("canary"), true);
      assert.equal(engRapid.getLocalTag(), "blue", "Must not flip localTag before old-tag flush finishes");
      releaseRapidScan();
      assert.equal(await waitUntil(() => engRapid.getLocalTag() === "canary"), true, "Must converge on latest tag canary");
      assert.equal(engRapid.getTagCodeState().blue?.codeHash, hashA, "Blue flush must land on blue");
      assert.equal(engRapid.getTagCodeState().canary, undefined, "Blue files must never commit onto canary");
    } finally {
      engRapid.destroy();
    }
  }

  // 5. NEW-M2: constructor and prototype blocked in RESERVED_TAGS across all 3 modules + deriveTagReleaseStatus safe
  {
    for (const badTag of ["constructor", "prototype"]) {
      assert.equal(codeSync.isValidTag(badTag), false, `codeSync.isValidTag(${badTag}) must be false`);
      assert.equal(cryptoCore.isValidTag(badTag), false, `cryptoCore.isValidTag(${badTag}) must be false`);
      assert.equal(workerVerify.isValidTag(badTag), false, `workerVerify.isValidTag(${badTag}) must be false`);
      assert.equal(
        codeSync.deriveTagReleaseStatus(badTag, {
          tagCodeState: {},
          routingPolicy: { mode: "blue-green", activeVariant: "blue" },
          memberViews: {},
          nowMs: NOW,
        }),
        null,
        `deriveTagReleaseStatus(${badTag}) must return null without throwing`
      );
    }
  }

  // 6. NEW-M3: sanitizeVerifiedRebaseCmds strict schema, sigB64 cap, targetTag match, and extra-key rejection
  {
    const signed = cryptoCore.signTagRebaseCmd(rootSecBytes, rootPubBytes, {
      clusterId: clusterRoot.clusterId,
      targetTag: "green",
      sourceTag: "blue",
      sourceCodeHash: "d".repeat(64),
      sourceCodeEpoch: 2,
      rebaseEpoch: 1,
      targetCodeEpoch: 3,
      controllerNodeId: controlNode.nodeId,
      issuedAtMs: NOW,
      expiresAtMs: NOW + 600_000,
    });
    const validSanitized = sanitizeVerifiedRebaseCmds({
      green: { payload: signed.payload, sigB64: signed.sigB64 },
    });
    assert.ok(validSanitized.green, "Valid 12-key rebase command must pass sanitizeVerifiedRebaseCmds");
    assert.equal(Object.keys(validSanitized.green.payload).length, 12);

    // Oversized sigB64 (> 8192), short sigB64 (< 64), invalid chars
    assert.deepEqual(
      sanitizeVerifiedRebaseCmds({ green: { payload: signed.payload, sigB64: "A".repeat(8193) } }),
      {}
    );
    assert.deepEqual(
      sanitizeVerifiedRebaseCmds({ green: { payload: signed.payload, sigB64: "A".repeat(32) } }),
      {}
    );
    assert.deepEqual(
      sanitizeVerifiedRebaseCmds({ green: { payload: signed.payload, sigB64: "A".repeat(64) + "!" } }),
      {}
    );

    // Mismatched payload.targetTag !== map key
    assert.deepEqual(
      sanitizeVerifiedRebaseCmds({ blue: { payload: signed.payload, sigB64: signed.sigB64 } }),
      {}
    );

    // Reserved tag key ("constructor" / "prototype")
    assert.deepEqual(
      sanitizeVerifiedRebaseCmds({
        constructor: { payload: { ...signed.payload, targetTag: "constructor" }, sigB64: signed.sigB64 },
        prototype: { payload: { ...signed.payload, targetTag: "prototype" }, sigB64: signed.sigB64 },
      }),
      {}
    );

    // Unexpected extra key in payload rejected
    const withExtra = sanitizeVerifiedRebaseCmds({
      green: { payload: { ...signed.payload, evilBlob: "x".repeat(1000) }, sigB64: signed.sigB64 },
    });
    assert.equal(withExtra.green, undefined, "Unexpected extra keys in verifiedRebaseCmds payload must be rejected");
  }

  // 7. LOW-2 & LOW-3: buildManifestScanCommand prunes BAD_CHARS dirs, and retrySync announces when already at target hash
  {
    const cmd = codeSync.buildManifestScanCommand([], 2000);
    assert.ok(
      cmd.includes('-o -path ./mnt -o -name "$BAD_CHARS"'),
      "buildManifestScanCommand must prune directories matching $BAD_CHARS"
    );

    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "lib/a.ex": "v1" } });
      const b = sim.addNode({
        nodeId: "bbbbbbbbbbbbbbbb",
        role: "web",
        variant: "blue",
        files: { "lib/a.ex": "v0" },
      });
      const origApply = b.vm.adapter.applyRemoteCodeBatch;
      b.vm.adapter.applyRemoteCodeBatch = async (batch) => {
        await origApply(batch);
        return { ok: true, postApply: { ok: false, error: "boom" } };
      };
      await a.engine.start();
      await b.engine.start();
      sim.connectAll();
      assert.equal(
        await waitUntil(() => b.engine.getSnapshot().lastError?.code === "post_apply_failed"),
        true,
        "postApply error must surface"
      );
      assert.equal(b.engine.getLocalCodeHash(), a.engine.getLocalCodeHash(), "Files already applied at target hash");

      const beforeAnnounces = sim.frameLog.filter(
        (f) => f.from === b.nodeId && f.msgType === MESH_MSG_TAG_CODE_ANNOUNCE
      ).length;
      b.engine.retrySync();
      assert.equal(
        await waitUntil(
          () =>
            sim.frameLog.filter((f) => f.from === b.nodeId && f.msgType === MESH_MSG_TAG_CODE_ANNOUNCE).length >
              beforeAnnounces && a.engine.getTagReleaseStatus().blue?.status === "Live"
        ),
        true,
        "retrySync when already at target hash must broadcast ANNOUNCE so peers clear stale Error pill"
      );
    } finally {
      sim.destroyAll();
    }
  }
});

await runTest("20.R2 Regression: ensureGuestBeamBootstrapped handles null VM/evalElixir without TDZ ReferenceError", async () => {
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

await runTest("20.R3 Regression: buildManifestScanCommand writes #K sentinel so cold awk scan hashes files", () => {
  const coldCmd = codeSync.buildManifestScanCommand(new Map(), 2000);
  assert.ok(
    coldCmd.includes("cat > \"$K\" <<'__PHX_KNOWN__'\n#K\n__PHX_KNOWN__"),
    "Cold scan must write #K sentinel line into $K so awk sees NR > FNR for $S"
  );
  assert.ok(
    coldCmd.includes('if($0!="#K")'),
    "awk must ignore the #K sentinel line when populating k[]"
  );

  // Extract the exact heredoc + awk command generated by buildManifestScanCommand and run it in /bin/sh
  const extractAwkPipeline = (cmd) => {
    const heredocMatch = cmd.match(/cat > "\$K" <<'__PHX_KNOWN__'[\s\S]*?__PHX_KNOWN__/);
    const awkMatch = cmd.match(/awk -F'\\t'[^\n]+?"\$K" "\$S"/);
    assert.ok(heredocMatch, "Could not extract $K heredoc from buildManifestScanCommand");
    assert.ok(awkMatch, "Could not extract awk command from buildManifestScanCommand");
    return { heredoc: heredocMatch[0], awkCmd: awkMatch[0] };
  };

  // 1. Cold scan (empty knownCacheRows): all non-oversize files in $S must be printed for hashing
  const coldParts = extractAwkPipeline(coldCmd);
  const sampleStat = [
    "100\t1000\t./mix.exs",
    "250\t1500\t./lib/demo_web/live/home_live.ex",
    `${codeSync.MAX_SYNC_FILE_BYTES + 1}\t1500\t./priv/oversize.bin`,
  ].join("\n");
  const coldShell = [
    "set -eu",
    "K=$(mktemp); S=$(mktemp); trap 'rm -f \"$K\" \"$S\"' EXIT",
    coldParts.heredoc,
    `cat > "$S" <<'__SAMPLE_S__'\n${sampleStat}\n__SAMPLE_S__`,
    coldParts.awkCmd,
  ].join("\n");
  const coldRun = spawnSync("/bin/sh", ["-c", coldShell], { encoding: "utf8" });
  assert.equal(coldRun.status, 0, `Cold awk shell failed: ${coldRun.stderr}`);
  const coldFiles = coldRun.stdout.trim().split("\n").filter(Boolean);
  assert.deepEqual(
    coldFiles,
    ["./mix.exs", "./lib/demo_web/live/home_live.ex"],
    "Cold scan with empty knownCacheRows must emit every non-oversize file for sha256sum"
  );

  // 2. Warm scan (populated knownCacheRows): skip unchanged old file, emit modified + racy files
  const warmCmd = codeSync.buildManifestScanCommand(
    new Map([
      ["mix.exs", { size: 100, mtime: 1000 }],
      ["lib/demo_web/live/home_live.ex", { size: 250, mtime: 1500 }],
      ["lib/racy.ex", { size: 50, mtime: 1999 }],
    ]),
    2000
  );
  const warmParts = extractAwkPipeline(warmCmd);
  const warmStat = [
    "100\t1000\t./mix.exs",
    "260\t1501\t./lib/demo_web/live/home_live.ex",
    "50\t1999\t./lib/racy.ex",
  ].join("\n");
  const warmShell = [
    "set -eu",
    "K=$(mktemp); S=$(mktemp); trap 'rm -f \"$K\" \"$S\"' EXIT",
    warmParts.heredoc,
    `cat > "$S" <<'__SAMPLE_S__'\n${warmStat}\n__SAMPLE_S__`,
    warmParts.awkCmd,
  ].join("\n");
  const warmRun = spawnSync("/bin/sh", ["-c", warmShell], { encoding: "utf8" });
  assert.equal(warmRun.status, 0, `Warm awk shell failed: ${warmRun.stderr}`);
  const warmFiles = warmRun.stdout.trim().split("\n").filter(Boolean);
  assert.deepEqual(
    warmFiles,
    ["./lib/demo_web/live/home_live.ex", "./lib/racy.ex"],
    "Warm scan must skip unchanged non-racy files and emit changed + racy files"
  );
});

await runTest("20.R4 Regression: joiner connecting before VM finishes booting defers cleanly and converges on notifyVmReady", async () => {
  // Case A: Standby joins before VM ready with identical initial template -> 0-byte Synced upon notifyVmReady
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const a = sim.addNode({
        nodeId: "aaaaaaaaaaaaaaaa",
        role: "control",
        variant: "blue",
        files: { "lib/a.ex": "same_v1" },
      });
      const b = sim.addNode({
        nodeId: "bbbbbbbbbbbbbbbb",
        role: "web",
        variant: "green",
        files: { "lib/a.ex": "same_v1" },
      });

      let bVmReady = false;
      const origScan = b.vm.adapter.scanManifest;
      const origApply = b.vm.adapter.applyRemoteCodeBatch;
      b.vm.adapter.scanManifest = async (opts) => {
        if (!bVmReady) {
          const err = new Error("VM_NOT_READY");
          err.code = "VM_NOT_READY";
          throw err;
        }
        return origScan(opts);
      };
      b.vm.adapter.applyRemoteCodeBatch = async (batch) => {
        if (!bVmReady) {
          const err = new Error("VM_NOT_READY");
          err.code = "VM_NOT_READY";
          throw err;
        }
        return origApply(batch);
      };

      await a.engine.start();
      await b.engine.start();
      sim.connectAll();
      await new Promise((r) => setTimeout(r, 120));

      assert.equal(b.engine.getSnapshot().localSyncState, "idle", "Booting joiner must not enter permanent error state");
      assert.equal(b.engine.getSnapshot().lastError, null, "Booting joiner must not surface apply_failed error");

      // Now simulate VM + OPFS finishing boot
      bVmReady = true;
      await b.engine.notifyVmReady();

      assert.equal(
        await waitUntil(
          () =>
            a.engine.getTagReleaseStatus().green?.status === "Synced" &&
            b.engine.getTagReleaseStatus().green?.status === "Synced" &&
            b.engine.getLocalCodeHash() === a.engine.getLocalCodeHash()
        ),
        true,
        "Standby must converge to Synced immediately upon notifyVmReady"
      );
      const filesReqCount = sim.frameLog.filter(
        (f) => f.from === b.nodeId && f.msgType === MESH_MSG_TAG_CODE_FILES_REQ
      ).length;
      assert.equal(filesReqCount, 0, "Identical template disk must converge with 0 FILES_REQ transfers");
    } finally {
      sim.destroyAll();
    }
  }

  // Case B: Standby joins before VM ready while blue already edited -> pulls and converges once notifyVmReady fires
  {
    const pol = { mode: "blue-green", activeVariant: "blue" };
    const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
    try {
      const a = sim.addNode({
        nodeId: "aaaaaaaaaaaaaaaa",
        role: "control",
        variant: "blue",
        files: { "lib/a.ex": "edited_on_blue_v2" },
      });
      const b = sim.addNode({
        nodeId: "bbbbbbbbbbbbbbbb",
        role: "web",
        variant: "green",
        files: { "lib/a.ex": "stale_template_v1" },
      });

      let bVmReady = false;
      const origScan = b.vm.adapter.scanManifest;
      const origApply = b.vm.adapter.applyRemoteCodeBatch;
      b.vm.adapter.scanManifest = async (opts) => {
        if (!bVmReady) {
          const err = new Error("VM_NOT_READY");
          err.code = "VM_NOT_READY";
          throw err;
        }
        return origScan(opts);
      };
      b.vm.adapter.applyRemoteCodeBatch = async (batch) => {
        if (!bVmReady) {
          const err = new Error("VM_NOT_READY");
          err.code = "VM_NOT_READY";
          throw err;
        }
        return origApply(batch);
      };

      await a.engine.start();
      await b.engine.start();
      sim.connectAll();
      await new Promise((r) => setTimeout(r, 120));
      assert.equal(b.engine.getSnapshot().lastError, null);

      bVmReady = true;
      await b.engine.notifyVmReady();

      assert.equal(
        await waitUntil(
          () =>
            a.engine.getTagReleaseStatus().green?.status === "Synced" &&
            b.engine.getLocalCodeHash() === a.engine.getLocalCodeHash() &&
            b.vm.readText("lib/a.ex") === "edited_on_blue_v2"
        ),
        true,
        "Standby with stale disk must pull and converge cleanly once notifyVmReady fires"
      );
    } finally {
      sim.destroyAll();
    }
  }
});

await runTest("20.R5 Regression: new green node joining after two blue nodes edited forks blue latest even if flushLocal fires on boot", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const b1 = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/a.ex": "initial_template_v0" },
    });
    const b2 = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "blue",
      files: { "lib/a.ex": "initial_template_v0" },
    });
    await b1.engine.start();
    await b2.engine.start();
    sim.connectAll();
    assert.equal(
      await waitUntil(() => b1.engine.getLocalCodeHash() === b2.engine.getLocalCodeHash()),
      true
    );

    // Edit on blue-1 and wait for blue-2 to apply and serve the edited code
    b1.vm.writeFile("lib/a.ex", "edited_on_blue_after_2_nodes");
    await b1.engine.flushLocal({ rescan: true });
    assert.equal(
      await waitUntil(
        () =>
          b2.vm.readText("lib/a.ex") === "edited_on_blue_after_2_nodes" &&
          b2.engine.getLocalCodeHash() === b1.engine.getLocalCodeHash()
      ),
      true,
      "blue-2 must apply blue-1 edit before green-1 joins"
    );

    // Now add a brand-new green-1 node whose VM boots later with initial_template_v0
    const g1 = sim.addNode({
      nodeId: "cccccccccccccccc",
      role: "web",
      variant: "green",
      files: { "lib/a.ex": "initial_template_v0" },
    });
    let g1VmReady = false;
    const origScan = g1.vm.adapter.scanManifest;
    const origApply = g1.vm.adapter.applyRemoteCodeBatch;
    g1.vm.adapter.scanManifest = async (opts) => {
      if (!g1VmReady) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      return origScan(opts);
    };
    g1.vm.adapter.applyRemoteCodeBatch = async (batch) => {
      if (!g1VmReady) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      return origApply(batch);
    };

    await g1.engine.start();
    sim.connectAll();
    await new Promise((r) => setTimeout(r, 120));

    // Simulate VM boot completing and calling BOTH flushLocal (the old buggy trigger) and notifyVmReady
    g1VmReady = true;
    await g1.engine.flushLocal({ rescan: true });
    await g1.engine.notifyVmReady();

    assert.equal(
      await waitUntil(
        () =>
          b1.engine.getTagReleaseStatus().green?.status === "Synced" &&
          g1.engine.getLocalCodeHash() === b1.engine.getLocalCodeHash() &&
          g1.vm.readText("lib/a.ex") === "edited_on_blue_after_2_nodes"
      ),
      true,
      "green-1 must fork blue latest edited code and NEVER overwrite green with initial_template_v0"
    );
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.R6 Regression: emptying a standby pool clears ghost tagCodeState so a later fresh joiner forks live cleanly", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const b1 = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/a.ex": "blue_v1" },
    });
    const g1 = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "green",
      files: { "lib/a.ex": "blue_v1" },
    });
    await b1.engine.start();
    await g1.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => b1.engine.getTagReleaseStatus().green?.status === "Synced"), true);

    // Edit green-1 to codeEpoch 2, then close green-1 completely
    g1.vm.writeFile("lib/a.ex", "abandoned_green_experiment");
    await g1.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => b1.engine.getTagReleaseStatus().green?.status === "Staged"), true);

    sim.partition([b1.nodeId], [g1.nodeId]);
    g1.engine.destroy();
    sim.nodes.delete(g1.nodeId);
    assert.equal(b1.engine.getTagCodeState().green, undefined, "Ghost green state must clear when all green members leave");

    // Blue advances to v2, then a brand-new green-2 joins fresh
    b1.vm.writeFile("lib/a.ex", "blue_v2_latest");
    await b1.engine.flushLocal({ rescan: true });

    const g2 = sim.addNode({
      nodeId: "cccccccccccccccc",
      role: "web",
      variant: "green",
      files: { "lib/a.ex": "blue_v1" },
    });
    await g2.engine.start();
    sim.connectAll();

    assert.equal(
      await waitUntil(
        () =>
          b1.engine.getTagReleaseStatus().green?.status === "Synced" &&
          g2.vm.readText("lib/a.ex") === "blue_v2_latest"
      ),
      true,
      "Fresh green-2 after pool emptied must fork blue_v2_latest cleanly without ghost epoch stall"
    );
  } finally {
    sim.destroyAll();
  }
});

await runTest("20.R7 Regression: cluster_mesh enqueuePeerBeamOp never emits unhandledRejection and recovers from stale beamBootstrapped", () => {
  const src = fs.readFileSync(path.join(ROOT, "public/cluster_mesh.js"), "utf8");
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

// ============================================================================
// Section 21 Stage 2 Cluster Store, Manager, Mesh, and Binding Invariants
// ============================================================================

await runTest("21.1 Closure-only ephemeralClusterIds isolation and promoteClusterToPermanent with boundProjectSlug", async () => {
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

await runTest("21.2 needsUnlock after fresh load, resetEncryptedVault, >= 10 char new passphrase vs >= 4 char legacy decrypt, and recovery key", async () => {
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

await runTest("21.3 Fail-closed persistIfEncryptedEnabled on salt mismatch, concurrent creation lock, and cross-device importClusterBackup", async () => {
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

await runTest("21.4 Bounded timestamped tombstones (256 cap, 30d TTL) and stale record comparison in upsertValidatedRecordInMemory", async () => {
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
  const { scrypt: pqcScrypt, gcm: pqcGcm } = await import("../public/vendor/pqc_core.min.mjs");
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

await runTest("21.5 Single-owner approvalMode across reconnect, deferBeamBootstrap, 1-node Stop (0 Phoenix restarts), and 2+ node Stop serving from this tab", async () => {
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

await runTest("21.6 resumeSignaling preserves active viewers and Web Lock on signaling exhaustion and auto-releases when last viewer leaves", async () => {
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

await runTest("21.7 Atomic ifAvailable lock probing, zero locks.query, pinTab false, and unknown topology peer knownNodes refresh", async () => {
  const mgrSrc = fs.readFileSync(path.join(ROOT, "public/cluster_manager.js"), "utf8");
  assert.equal(/\blocks\.query\b/.test(mgrSrc), false, "cluster_manager.js must never call navigator.locks.query()");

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

await runTest("21.8 7d/1d controller cert proactive renewal, mesh updateLocalCert, legacy > 7d re-sign, and 30d member cert local re-sign", async () => {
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

await runTest("21.9 Stage 3 Console quiet 1-node topbar rule (live + error), honest fallback status, explicit Switch live traffic action, and Join as Node 2", async () => {
  // 1. Unit checks for getNodeTrafficStatus fallback across blue-green, ab-weighted, and manual-pin
  const blueCtrl = { nodeId: "aaaaaaaaaaaaaaaa", label: "node-1", role: "control", variant: "blue", viewerCount: 0 };
  const greenWeb = { nodeId: "bbbbbbbbbbbbbbbb", label: "node-2", role: "web", variant: "green", viewerCount: 0 };

  const bgGreenActive = { payload: { mode: "blue-green", activeVariant: "green", weights: { blue: 0, green: 100 } } };
  const fbBlue = getNodeTrafficStatus(blueCtrl, bgGreenActive, [blueCtrl]);
  assert.equal(fbBlue.state, "fallback");
  assert.equal(fbBlue.label, "Accepting traffic (fallback)");
  assert.equal(fbBlue.isFallback, true);

  const normalWithGreen = getNodeTrafficStatus(blueCtrl, bgGreenActive, [blueCtrl, greenWeb]);
  assert.equal(normalWithGreen.state, "standby");
  assert.equal(normalWithGreen.isFallback, false);

  const abGreenOnly = { payload: { mode: "ab-weighted", weights: { blue: 0, green: 100 } } };
  const fbAb = getNodeTrafficStatus(blueCtrl, abGreenOnly, [blueCtrl]);
  assert.equal(fbAb.state, "fallback");
  assert.equal(fbAb.label, "Accepting traffic (fallback)");

  const pinOffline = { payload: { mode: "manual-pin", pinnedNodeId: "cccccccccccccccc" } };
  const fbPin = getNodeTrafficStatus(blueCtrl, pinOffline, [blueCtrl]);
  assert.equal(fbPin.state, "fallback");
  assert.equal(fbPin.label, "Accepting traffic (fallback)");

  // 2. Interactive Console checks (quiet 1-node topbar, fallback switch button, passphrase branching, recovery key, Join as Node 2)
  function makeDoc() {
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

  const doc = makeDoc();
  const modalEl = doc.createElement("div");
  modalEl.classList.add("hidden");
  const rootEl = doc.createElement("div");
  const topbarBtn = doc.createElement("button");
  const topbarDot = doc.createElement("span");
  const topbarLabel = doc.createElement("span");

  const switchedSlots = [];
  const joinNode2Calls = [];
  const unlockCalls = [];
  const importCalls = [];
  let taintedFlag = false;

  let st = {
    clusters: [{
      clusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
      name: "Stage3 App",
      isController: true,
      isEphemeral: false,
      role: "control",
      variant: "blue",
      nodeId: blueCtrl.nodeId,
      label: "node-1",
      shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890",
      knownNodes: { [blueCtrl.nodeId]: { nodeId: blueCtrl.nodeId, role: "control", variant: "blue" } },
    }],
    activeClusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
    activeCluster: {
      clusterId: "aaaaaaaaaaaaaaaaaaaaaaaaaa",
      name: "Stage3 App",
      isController: true,
      isEphemeral: false,
      role: "control",
      variant: "blue",
      nodeId: blueCtrl.nodeId,
      label: "node-1",
      shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890",
      knownNodes: { [blueCtrl.nodeId]: { nodeId: blueCtrl.nodeId, role: "control", variant: "blue" } },
    },
    connectionState: "connected",
    approvalMode: "approval",
    nodes: [blueCtrl],
    routingPolicy: bgGreenActive,
    pendingEnrollments: [],
    activeInvite: null,
    mesh: null,
    vaultStatus: { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false },
  };

  const stubMgr = {
    getState: () => st,
    async setBlueGreen(slot) { switchedSlots.push(slot); },
    async joinLocalClusterAsMember(cid, opts) {
      joinNode2Calls.push({ cid, opts });
      return { clusterId: cid, nodeId: greenWeb.nodeId, label: "node-2", variant: "green" };
    },
    async unlockEncryptedVault(pass) { unlockCalls.push(pass); },
    async resetEncryptedVault() {},
    async importClusterBackup(blob, pass, opts) {
      importCalls.push({ blob, pass, opts });
      return { count: 1 };
    },
    async exportClusterBackup() { return "{}"; },
  };

  const ui = createClusterConsole({
    modalEl,
    rootEl,
    manager: stubMgr,
    topbarBtnEl: topbarBtn,
    topbarDotEl: topbarDot,
    topbarLabelEl: topbarLabel,
    isSessionTainted: () => taintedFlag,
    doc,
  });

  // Quiet 1-node topbar on connected live AND on error
  assert.equal(topbarLabel.textContent, "Cluster");
  assert.equal(topbarDot.classList.contains("hidden"), true, "1-node live topbar must suppress green dot");
  assert.equal(topbarBtn.classList.contains("is-cluster-live"), false);

  st = { ...st, connectionState: "error", nodes: [] };
  ui.updateState(st);
  assert.equal(topbarLabel.textContent, "Cluster");
  assert.equal(topbarDot.classList.contains("hidden"), true, "1-node error topbar must suppress red error dot");

  // 2-node live topbar shows Cluster (2) + green live dot
  st = {
    ...st,
    connectionState: "connected",
    nodes: [blueCtrl, greenWeb],
    activeCluster: {
      ...st.activeCluster,
      knownNodes: {
        [blueCtrl.nodeId]: { nodeId: blueCtrl.nodeId },
        [greenWeb.nodeId]: { nodeId: greenWeb.nodeId },
      },
    },
  };
  ui.updateState(st);
  assert.equal(topbarLabel.textContent, "Cluster (2)");
  assert.equal(topbarDot.classList.contains("is-live"), true);

  // Back to 1-node fallback (activeVariant=green, only blue controller online)
  st = { ...st, connectionState: "connected", nodes: [blueCtrl] };
  ui.open();
  ui.updateState(st);

  const fallbackBtn = findAll(rootEl, (n) => n.classList?.contains("cc-fallback-switch-btn"))[0];
  assert.ok(fallbackBtn, "Fallback banner switch button must exist");
  assert.equal(fallbackBtn.textContent, "Switch live traffic to Blue");
  fallbackBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(switchedSlots, ["blue"], "Clicking Switch live traffic to Blue must call setBlueGreen('blue')");

  // Same-browser Join as Node 2 when unlocked permanent cluster is offline in Tab 2
  st = {
    ...st,
    connectionState: "offline",
    nodes: [],
    approvalMode: "approval",
    vaultStatus: { mode: "encrypted_idb", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  ui.updateState(st);
  const joinBtn = findAll(rootEl, (n) => n.classList?.contains("cc-join-node2-btn"))[0];
  assert.ok(joinBtn && !joinBtn.disabled, "Join as Node 2 button must be active for unlocked offline permanent cluster");
  joinBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(joinNode2Calls.length, 1);
  assert.equal(joinNode2Calls[0].opts.approvalMode, "approval", "Join as Node 2 must inherit approvalMode");

  // Keys tab passphrase branching requires >= 10 chars for new vault and allows >= 4 chars for unlock
  ui.switchTab("keys");
  st = {
    ...st,
    vaultStatus: { mode: "ram", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: false },
  };
  ui.updateState(st);
  const passInputs = findAll(rootEl, (n) => n.tagName === "INPUT" && n.type === "password");
  const vaultPassEl = passInputs[0];
  const vaultSubmitBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Save Encrypted in Browser")[0];
  assert.equal(vaultPassEl.autocomplete, "new-password");
  vaultPassEl.value = "short";
  vaultSubmitBtn.click();
  assert.equal(unlockCalls.length, 0, "New vault creation must reject < 10 char passphrase");

  const genKeyBtns = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Generate recovery key");
  assert.ok(genKeyBtns.length >= 2, "Keys tab must expose Generate recovery key buttons");
  genKeyBtns[0].click();
  assert.ok(vaultPassEl.value.length >= 26, "Generate recovery key must fill high-entropy key");
  vaultSubmitBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(unlockCalls.length, 1);

  // Unlock existing vault allows 4-char legacy passphrase and uses autocomplete=current-password
  st = {
    ...st,
    vaultStatus: { mode: "ram", locked: true, needsUnlock: true, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  ui.updateState(st);
  assert.equal(vaultPassEl.autocomplete, "current-password");
  assert.equal(vaultSubmitBtn.textContent, "Unlock Saved Clusters");
  vaultPassEl.value = "1234";
  vaultSubmitBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(unlockCalls.length, 2, "Unlocking existing vault must accept 4-char legacy passphrase");

  // Tainted session disables unlock & import
  taintedFlag = true;
  ui.updateState(st);
  assert.equal(vaultSubmitBtn.disabled, true, "Tainted session must disable vault unlock button");

  // Route A import passes pinTab false, requireEncryptedVault true, mintFreshNodeId true
  taintedFlag = false;
  st = {
    ...st,
    vaultStatus: { mode: "encrypted_idb", locked: false, needsUnlock: false, vaultChangedInAnotherTab: false, hasEncryptedVault: true },
  };
  ui.updateState(st);
  const backupPassEl = passInputs[2];
  const backupTextEl = findAll(rootEl, (n) => n.tagName === "TEXTAREA" && n.placeholder.includes(".phx-vault.json"))[0];
  const importBackupBtn = findAll(rootEl, (n) => n.tagName === "BUTTON" && n.textContent === "Import Backup").at(-1);
  backupPassEl.value = "valid-passphrase-123";
  backupTextEl.value = "{\"format\":\"phx.cluster.backup/1\"}";
  importBackupBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(importCalls.length, 1);
  assert.deepEqual(importCalls[0].opts, {
    pinTab: false,
    requireEncryptedVault: true,
    mintFreshNodeId: true,
  });

  ui.destroy();
});

await runTest("21.10 Audit remediation store invariants (atomic promote rollback, stale-tab tombstone durability, Date.now-free merge, vaultChangedInAnotherTab RAM clear, vaultProbeState, single-node import knownNodes)", async () => {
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

await runTest("21.11 Audit remediation manager and console invariants (stale pin rejection, lock cancel, in-band cert refresh, certRenewTimer cleanup and backoff, resumeSignaling guard, getNodeTrafficStatus and canary banner)", async () => {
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

await runTest("21.12 Rapid stopSharing/stopWithBye race guards, cert-update ack tracking, unhealthy manual-pin status, and initial-connect resumeSignaling flush", async () => {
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

console.log(`\nCluster test summary (${passed} passed, ${failed} failed)\n`);
if (failed > 0) process.exit(1);
