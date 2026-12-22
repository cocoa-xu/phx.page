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

test("1.1 Static audit rejects DOM XSS sinks, Node builtins, and classical-only algorithms", () => {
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

test("1.2 Static audit confirms zero banned UI punctuation in source files", () => {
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

test("2.1 jcsStringify canonicalizes objects, arrays, numbers, -0, and rejects non-finite or cyclic values", () => {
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

test("2.2 base32LowerEncode matches RFC 4648 test vectors without padding", () => {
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

test("2.3 base64url, hex, and constantTimeEqualBytes round-trip and reject malformed inputs", () => {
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

test("3.1 generateClusterRoot and generateNodeIdentity produce CNSA 2.0 ML-DSA-87 keys and valid IDs", () => {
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

test("3.2 deriveEnrollmentIds derives deterministic enrollId and enrollKnockHash", () => {
  const gen = cryptoCore.generateEnrollmentSecret();
  assert.match(gen.enrollId, cryptoCore.ENROLL_ID_RE);
  assert.match(gen.enrollKnockHash, cryptoCore.SHA512_HEX_RE);
  const again = cryptoCore.deriveEnrollmentIds(gen.enrollSecret);
  assert.deepEqual(again, { enrollId: gen.enrollId, enrollKnockHash: gen.enrollKnockHash });
  assert.notEqual(gen.enrollId, cryptoCore.deriveEnrollmentIds(`${gen.enrollSecret}x`).enrollId);
  assert.throws(() => cryptoCore.deriveEnrollmentIds("too-short"));
});

test("4.1 signNodeCertificate and verifyNodeCertificate succeed on valid certificates and pin rootPubHash", () => {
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

test("4.2 verifyNodeCertificate rejects expired certs with zero expiry grace and rejects not-yet-valid certs", () => {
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

test("4.3 verifyNodeCertificate rejects wrong clusterId, tampered fields, revoked nodeId, stale epoch, and forged root", () => {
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

test("4.4 signNodeCertificate rejects invalid roles, variants, IPs, ports, and labels", () => {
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

test("5.1 signChallenge and verifyChallenge validate freshness, nodeId binding, and signature", () => {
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

test("6.1 Revocation lists verify signatures, deduplicate IDs, and reject monotonic epoch rollbacks", () => {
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

test("6.2 Routing policies enforce valid modes, integer weights summing to 100, and monotonic epochs", () => {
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

test("7.1 selectRouteTarget handles Blue-Green switching and automatic failover", () => {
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

test("7.2 selectRouteTarget handles A/B 80/20 distribution, stickiness, and dead-variant re-normalization", () => {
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

test("7.3 selectRouteTarget handles manual-pin, fallback, and least-viewer load balancing with deterministic tie-break", () => {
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

test("8.1 Mutual PQC peer handshake derives identical keys, matching SAS code, and bidirectional AEAD channel", () => {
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

test("8.2 Enrollment PQC handshake pins rootPubHash, mixes PSK without transmitting it, and establishes AEAD channel", () => {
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

test("8.3 PQC handshake rejects MITM, downgrade, wrong PSK, wrong rootPubHash, wrong cluster, expired and revoked certs", () => {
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

test("8.4 PQC handshake blocks enrollment role escalation MITM, mode confusion, tampered sigI, revoked responder, and state replay", () => {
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

test("9.1 encryptClusterBackup and decryptClusterBackup round-trip and reject wrong passphrases or tampering", () => {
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

test("10.1 buildClusterShareUrl and parseClusterShareLocation support path, subdomain, and legacy room URLs", () => {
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

test("10.2 buildEnrollmentUrl and parseEnrollmentLocation round-trip and reject forged or mismatched links", () => {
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

test("11.1 Cross-verification parity between public/cluster_crypto.js and infra/signal-worker/src/cluster_verify.js", () => {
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
