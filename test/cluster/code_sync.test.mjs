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
  MESH_MSG_TAG_CODE_CRDT,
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
import { mergeRegisterEntries } from "../../public/__phx/cluster/manifest_sync.js";
import {
  CODE_SYNC_PHASES,
  MAX_POSTPONED,
  createInitialCodeSyncFsmState,
  canUseCrdt,
  stepCodeSyncFsm,
  createCodeSyncMailbox,
} from "../../public/__phx/cluster/code_sync_fsm.js";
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

test("20.U1 deriveTagReleaseStatus covers all 12 transition rows, custom tag preview-42, ab-weighted, and manual-pin", () => {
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

test("20.U2 Concurrent-save Lamport tie-break converges across all 6 delivery permutations with zero oscillation", () => {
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

test("20.U3 1-RTT TAG_CODE_DELTA fast path applies with 0 MANIFEST_REQ frames", async () => {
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

test("20.U4 Delta base mismatch falls back to manifest-diff and transfers 0 bytes for renames", async () => {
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

test("20.U5 1.9 MiB chunking, deflate-raw compression, SHA-256 verification, and decompression bomb guard", async () => {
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

  // 2. 1.9 MiB file chunking into ceil(size / 48 KiB) frames <= TC_PLAINTEXT_MAX with SHA-256 verification
  const bigSize = Math.floor(1.9 * 1024 * 1024);
  const bigBytes = new Uint8Array(bigSize);
  for (let i = 0; i < bigSize; i++) bigBytes[i] = (i * 31 + (i >> 8)) & 0xff;
  const expectedChunks = Math.ceil(bigSize / codeSync.SYNC_CHUNK_BYTES);

  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({ nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", files: { "priv/static/big.bin": bigBytes } });
    const b = sim.addNode({ nodeId: "bbbbbbbbbbbbbbbb", role: "web", variant: "blue", files: {} });

    const origHandleB = b.engine.handleIncomingFrame.bind(b.engine);
    let observedMaxWire = 0;
    let chunkCount = 0;
    b.engine.handleIncomingFrame = async (ev) => {
      if (ev.msgType === MESH_MSG_TAG_CODE_FILES_CHUNK) {
        chunkCount += 1;
        if (7 + ev.payload.byteLength > observedMaxWire) observedMaxWire = 7 + ev.payload.byteLength;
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

test("20.U6 Fork/clone baseline, LIVE_UNKNOWN guard, and tag reassignment local diff cache", async () => {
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

test("20.U7 Controller-only ML-DSA-87 TAG_CODE_REBASE_CMD applies across targetTag and rejects forged/replayed/expired vectors", async () => {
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

test("20.U8 Network partition and heal converges with zero flip-flop and rebaseEpoch beats pre-rebase edits", async () => {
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

test("20.U9 Path denylist, size caps, and real POSIX sh symlink guard", () => {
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

test("20.U10 Loop suppression prevents echo storms across 3-node chain A -> B -> C", async () => {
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

test("20.U11 Local debounce coalesces 20 rapid changes into 1 commit, honors maxWaitMs, and flushes immediately", async () => {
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

test("20.U12 Guest scan parser handles ScanIncomplete, racy mtime, cache eviction, denylist, and UTF-8 byte sort", () => {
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

test("20.M1 Frame codec round-trip (0x0A..0x11) and db peer frame drop before parsing on PQC mesh", async () => {
  // 1. Round-trip all 8 opcodes (0x0A..0x11) + malformed rejection
  const opcodes = [
    MESH_MSG_TAG_CODE_ANNOUNCE,
    MESH_MSG_TAG_CODE_DELTA,
    MESH_MSG_TAG_CODE_MANIFEST_REQ,
    MESH_MSG_TAG_CODE_MANIFEST_RES,
    MESH_MSG_TAG_CODE_FILES_REQ,
    MESH_MSG_TAG_CODE_FILES_CHUNK,
    MESH_MSG_TAG_CODE_REBASE_CMD,
    MESH_MSG_TAG_CODE_CRDT,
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
  for (const op of [MESH_MSG_TAG_CODE_ANNOUNCE, MESH_MSG_TAG_CODE_DELTA, MESH_MSG_TAG_CODE_REBASE_CMD, MESH_MSG_TAG_CODE_CRDT]) {
    assert.equal(await mWeb.sendTagCodeFrame(nDb.nodeId, op, 0, new Uint8Array([1])), false);
    assert.equal(await mDb.sendTagCodeFrame(nWeb.nodeId, op, 0, new Uint8Array([1])), false);
  }
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(webReceived, 0);
  assert.equal(dbReceived, 0);
  mWeb.stop();
  mDb.stop();
});

test("20.M2 Cross-module rebase vector parity between cluster_crypto.js and signal-worker cluster_verify.js", () => {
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

test("20.M3 Fairness lane pauses bulk tag frames when bufferedAmount > 256 KiB and lets control frames interleave", async () => {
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
      if (label === "phx-mesh") capturedDcA = dc;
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

test("20.M4 Apply queue coalesces 5 incoming versions during slow apply into at most 2 applies", async () => {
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

test("20.M5 Workspace mutex guarantees non-overlapping execution across apply, commit, restart, and slot-env drain", async () => {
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

test("20.S1 Static security and punctuation audit on Wave 1 & Wave 2 files", () => {
  const files = [
    "public/cluster_code_sync.js",
    "public/__phx/cluster/code_sync_constants.js",
    "public/__phx/cluster/code_sync_paths.js",
    "public/__phx/cluster/code_sync_codec.js",
    "public/__phx/cluster/code_sync_scan.js",
    "public/__phx/cluster/code_sync_rebase.js",
    "public/__phx/cluster/code_sync_fsm.js",
    "public/__phx/cluster/code_sync_engine.js",
    "public/__phx/cluster/manifest_sync.js",
    "public/__phx/cluster/blob_fetch.js",
    "public/__phx/cluster/crdt_buffer_sync.js",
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

test("20.S2 cluster_manager.js code-sync API surface, classifyPostApply, shouldMigrate, and mid-transfer cancellation", async () => {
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

test("20.A1 Pass 1 Security BLOCKER-1 cross-tag isolation, tag-flood cap, and BLOCKER-2 unsigned rebaseEpoch / overflow guard", async () => {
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
        rebaseEpoch: 0,
        digest: "f".repeat(64),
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
        caps: ["crdt2"],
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
          rebaseEpoch: 0,
          digest: "e".repeat(64),
          v: {
            rebaseEpoch: 0,
            codeEpoch: 1,
            updatedByNodeId: webGreen.nodeId,
            codeHash: "e".repeat(64),
          },
          baseCodeHash: null,
          applied: true,
          caps: ["crdt2"],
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
          rebaseEpoch: badRebase,
          digest: "d".repeat(64),
          v: {
            rebaseEpoch: badRebase,
            codeEpoch: 99,
            updatedByNodeId: webGreen.nodeId,
            codeHash: "d".repeat(64),
          },
          baseCodeHash: null,
          applied: true,
          caps: ["crdt2"],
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

test("20.A2 Pass 1 Security HIGH-1 live-tag rebase reject, A-H5 reconnect rebase resend, MEDIUM-1/LOW-1 delta validation", async () => {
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

    // 3. MEDIUM-1 & LOW-1 handleRegisterDelta rejects bad updatedByNodeId and cross-tag control delta
    const badDeltaPayload = new TextEncoder().encode("hijacked");
    const badDigest = await globalThis.crypto.subtle.digest("SHA-256", badDeltaPayload);
    const badHex = Array.from(new Uint8Array(badDigest), (x) => x.toString(16).padStart(2, "0")).join("");
    const postHash = codeSync.computeCodeHash([{ path: "lib/a.ex", size: badDeltaPayload.byteLength, sha256: badHex }]);
    const crossTagCtrlDelta = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: {
        tag: "green",
        rebaseEpoch: 1,
        digest: postHash,
        entries: {
          "lib/a.ex": { lamport: 99, nodeId: ctrlBlue.nodeId, sha256: badHex, size: badDeltaPayload.byteLength, kind: "text" },
        },
      },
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
        rebaseEpoch: 1,
        digest: postHash,
        v: {
          rebaseEpoch: 1,
          codeEpoch: 100,
          updatedByNodeId: "bad node\nid",
          codeHash: postHash,
        },
        baseCodeHash: null,
        applied: true,
        caps: ["crdt2"],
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

test("20.A3 Pass 1 Reliability A-C1 150-file chunked pull, A-C2 lone standby reload preservation, A-H1 undo-revert, HIGH-2 aborted apply, A-H3 >8KiB DELTA fallback", async () => {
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

test("20.A4 Pass 1 Protocol Hardening HIGH-3 prefix collision, HIGH-5 stream caps, MEDIUM-2/3/5/6, LOW-2 weights cap", async () => {
  // 1. HIGH-3 File vs directory prefix collision in validateBatch & mergeRegisterEntries (including non-adjacent "a", "a-b", "a/b")
  const collRes = codeSync.validateBatch([
    { path: "a", size: 1, sha256: "1".repeat(64) },
    { path: "a-b", size: 1, sha256: "2".repeat(64) },
    { path: "a/b", size: 1, sha256: "3".repeat(64) },
  ]);
  assert.equal(collRes.ok, false, "validateBatch must reject file-vs-directory prefix collision");
  assert.equal(collRes.code, "limit:path");

  const regCollRes = mergeRegisterEntries(new Map(), [
    { path: "a", lamport: 1, nodeId: "aaaaaaaaaaaaaaaa", size: 1, sha256: "1".repeat(64), kind: "text" },
    { path: "a-b", lamport: 1, nodeId: "aaaaaaaaaaaaaaaa", size: 1, sha256: "2".repeat(64), kind: "text" },
    { path: "a/b", lamport: 1, nodeId: "aaaaaaaaaaaaaaaa", size: 1, sha256: "3".repeat(64), kind: "text" },
  ]);
  assert.equal(regCollRes.ok, false, "mergeRegisterEntries must reject file-vs-directory prefix collision");
  assert.equal(regCollRes.code, "limit_path");

  // 2. MEDIUM-2 DENY_FILE_RE blocks .seed_complete and *.phx_tmp.*
  assert.equal(codeSync.isSyncablePath(".seed_complete"), false);
  assert.equal(codeSync.isSyncablePath("lib/foo.phx_tmp.1234"), false);
  const scanCmd = codeSync.buildManifestScanCommand([], 2000);
  assert.ok(scanCmd.includes(".seed_complete"));
  assert.ok(scanCmd.includes("*.phx_tmp.*"));
  assert.ok(scanCmd.includes("|| true"));

  // 3. HIGH-5 & MEDIUM-5 Stage B blob_fetch / manifest_sync wire caps (>96 wants, tampered SHA-256, isStarted)
  {
    const replies = [];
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
        readFileBytes: async () => new TextEncoder().encode("abc"),
        applyRemoteCodeBatch: async () => ({ ok: true }),
      },
      heartbeatMs: 0,
    });
    assert.equal(eng.isStarted(), false, "MEDIUM-6 isStarted must be false before start()");
    await eng.start();
    assert.equal(eng.isStarted(), true, "MEDIUM-6 isStarted must be true after start()");

    // Announce crdt2 peer first
    const peerAnn = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: { tag: "blue", rebaseEpoch: 0, digest: codeSync.EMPTY_CODE_HASH, caps: ["crdt2"] },
    });
    await eng.handleIncomingFrame({
      peerId: "bbbbbbbbbbbbbbbb",
      peerRole: "web",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
      streamId: 0,
      payload: peerAnn,
    });
    replies.length = 0;

    // FILES_REQ with > 96 want entries exceeds TC_JSON_MAX in encodeTagCodeFrame AND is rejected by blob_fetch
    const overWants = Array.from({ length: 97 }, (_, i) => ({
      path: `lib/f_${i}.ex`,
      sha256: String(i).padStart(64, "0"),
    }));
    await assert.rejects(
      () =>
        codeSync.encodeTagCodeFrame({
          flags: codeSync.TC_FLAG_FINAL,
          header: { reqId: "req-over", tag: "blue", rebaseEpoch: 0, wants: overWants },
        }),
      /exceeds/i,
      "FILES_REQ JSON header > 8 KiB must be rejected by frame codec"
    );
    const overCompact = Array.from({ length: 97 }, () => ({ p: 1 }));
    const overReqBytes = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: { reqId: "req-over", tag: "blue", rebaseEpoch: 0, wants: overCompact },
    });
    await eng.handleIncomingFrame({
      peerId: "bbbbbbbbbbbbbbbb",
      peerRole: "web",
      peerVariant: "blue",
      msgType: MESH_MSG_TAG_CODE_FILES_REQ,
      streamId: 0,
      payload: overReqBytes,
    });
    assert.equal(
      replies.filter((r) => r.msgType === MESH_MSG_TAG_CODE_FILES_CHUNK).length,
      0,
      "FILES_REQ with > 96 wants must be rejected with 0 chunks served"
    );

    // Tampered FILES_CHUNK SHA-256 must fail with BLOB_HASH_MISMATCH
    const targetEntries = { "lib/y.ex": { lamport: 1, nodeId: "aaaaaaaaaaaaaaaa", sha256: hFile, size: 3, kind: "text" } };
    const targetCodeHash = codeSync.computeCodeHash([{ path: "lib/y.ex", size: 3, sha256: hFile }]);
    const clientEng = codeSync.createCodeSyncEngine({
      clusterId: clusterRoot.clusterId,
      selfNodeId: "bbbbbbbbbbbbbbbb",
      selfRole: "web",
      selfVariant: "blue",
      routingPolicy: { mode: "blue-green", activeVariant: "blue" },
      transport: {
        sendFrame: async (_peerId, msgType, _streamId, payload) => {
          const f = await codeSync.decodeTagCodeFrame(payload);
          if (msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ) {
            const res = await codeSync.encodeTagCodeFrame({
              flags: codeSync.TC_FLAG_FINAL,
              header: { tag: "blue", rebaseEpoch: 0, digest: targetCodeHash, entries: targetEntries },
            });
            queueMicrotask(() => {
              void clientEng.handleIncomingFrame({
                peerId: "aaaaaaaaaaaaaaaa",
                peerRole: "control",
                peerVariant: "blue",
                msgType: MESH_MSG_TAG_CODE_MANIFEST_RES,
                streamId: 0,
                payload: res,
              });
            });
          } else if (msgType === MESH_MSG_TAG_CODE_FILES_REQ) {
            const tampered = await codeSync.encodeTagCodeFrame({
              flags: codeSync.TC_FLAG_FINAL,
              header: { reqId: f.header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hFile, offset: 0, totalBytes: 3, final: true },
              body: new TextEncoder().encode("XYZ"),
            });
            queueMicrotask(() => {
              void clientEng.handleIncomingFrame({
                peerId: "aaaaaaaaaaaaaaaa",
                peerRole: "control",
                peerVariant: "blue",
                msgType: MESH_MSG_TAG_CODE_FILES_CHUNK,
                streamId: 0,
                payload: tampered,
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
        applyRemoteCodeBatch: async () => ({ ok: true }),
      },
      joinSettleMs: 10,
      heartbeatMs: 0,
    });
    await clientEng.start();
    const annFrame = await codeSync.encodeTagCodeFrame({
      flags: codeSync.TC_FLAG_FINAL,
      header: {
        tag: "blue",
        rebaseEpoch: 0,
        digest: targetCodeHash,
        maxLamport: 1,
        entryCount: 1,
        v: { rebaseEpoch: 0, codeEpoch: 1, updatedByNodeId: "aaaaaaaaaaaaaaaa", codeHash: targetCodeHash },
        applied: true,
        caps: ["crdt2"],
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
      await waitUntil(() => clientEng.getSnapshot().lastError?.code === "BLOB_HASH_MISMATCH", 2000),
      true,
      "Tampered FILES_CHUNK must fail with BLOB_HASH_MISMATCH"
    );
    eng.destroy();
    clientEng.destroy();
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
        if (label === "phx-mesh") dcA = dc;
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

test("20.F2 Audit Fix Pass 2 regressions: VM_NOT_READY / BOOT_GEN_STALE no-op and postApply failure surfacing", async () => {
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

test("20.F3 Final Delta Pass regressions: NEW-B1 epoch-proof vs execution, NEW-H1 non-controller 0-peer flush, NEW-M1 tag-switch race, NEW-M2 reserved tags, NEW-M3 store sanitize, LOW-2/3", async () => {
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
    const fileShaA = "c".repeat(64);
    const hashA = codeSync.computeCodeHash([{ path: "lib/blue_only.ex", size: 4, sha256: fileShaA }]);
    const hashRapidA = codeSync.computeCodeHash([{ path: "lib/blue_edit.ex", size: 4, sha256: fileShaA }]);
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
          return { entries: [{ path: "lib/blue_only.ex", size: 4, sha256: fileShaA }], codeHash: hashA, skippedOversize: [] };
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
          return { entries: [{ path: "lib/blue_edit.ex", size: 4, sha256: fileShaA }], codeHash: hashRapidA, skippedOversize: [] };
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
      assert.equal(engRapid.getTagCodeState().blue?.codeHash, hashRapidA, "Blue flush must land on blue");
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

test("20.R3 Regression: buildManifestScanCommand writes #K sentinel so cold awk scan hashes files", () => {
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

test("20.R4 Regression: joiner connecting before VM finishes booting defers cleanly and converges on notifyVmReady", async () => {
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

test("20.R5 Regression: new green node joining after two blue nodes edited forks blue latest even if flushLocal fires on boot", async () => {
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

test("20.R6 Regression: emptying a standby pool clears ghost tagCodeState so a later fresh joiner forks live cleanly", async () => {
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

test("20.B1 Stage B per-path concurrent saves, identical machine writes, CRDT open buffers, checkpoint save, and dirtyOpenCount propagation", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol, engineOpts: { probeWaitMs: 25 } });
  try {
    const ctrlBlue = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/shared.ex": "seed\n", "mix.exs": "v1" },
    });
    const g1 = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "green",
      files: {},
    });
    const g2 = sim.addNode({
      nodeId: "cccccccccccccccc",
      role: "web",
      variant: "green",
      files: {},
    });
    await ctrlBlue.engine.start();
    await g1.engine.start();
    await g2.engine.start();
    sim.connectAll();
    assert.equal(
      await waitUntil(() => g1.vm.readText("lib/shared.ex") === "seed\n" && g2.vm.readText("lib/shared.ex") === "seed\n"),
      true
    );

    // 1. Concurrent DIFFERENT-file saves during partition BOTH survive on heal
    sim.partition([g1.nodeId], [g2.nodeId]);
    g1.vm.writeFile("lib/from_g1.ex", "defmodule G1, do: 1\n");
    await g1.engine.flushLocal({ rescan: true });
    g2.vm.writeFile("lib/from_g2.ex", "defmodule G2, do: 2\n");
    await g2.engine.flushLocal({ rescan: true });

    sim.healAll();
    assert.equal(
      await waitUntil(
        () =>
          g1.vm.readText("lib/from_g1.ex") === "defmodule G1, do: 1\n" &&
          g1.vm.readText("lib/from_g2.ex") === "defmodule G2, do: 2\n" &&
          g2.vm.readText("lib/from_g1.ex") === "defmodule G1, do: 1\n" &&
          g2.vm.readText("lib/from_g2.ex") === "defmodule G2, do: 2\n"
      ),
      true,
      "Concurrent different-file saves must both survive with zero clobbering"
    );

    // 2. Identical machine writes on both peers converge with 0 FILES_REQ blob transfers
    sim.partition([g1.nodeId], [g2.nodeId]);
    const pgPatch = "defmodule Demo.MixProject, do: :pg17\n";
    g1.vm.writeFile("mix.exs", pgPatch);
    await g1.engine.flushLocal({ rescan: true });
    g2.vm.writeFile("mix.exs", pgPatch);
    await g2.engine.flushLocal({ rescan: true });
    sim.frameLog.length = 0;
    sim.healAll();
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(
      sim.frameLog.filter((f) => f.msgType === MESH_MSG_TAG_CODE_FILES_REQ).length,
      0,
      "Identical machine writes must converge with 0 blob transfers"
    );

    // 3. CRDT open buffer lifecycle, 0x11 live keystrokes, dirtyOpenCount in 0x0a ANNOUNCE to controller outside pool,
    //    and save-as-checkpoint preserving peer's in-flight keystrokes without destroying live Y.Doc
    const bufG1 = await g1.engine.openCrdtBuffer({ path: "lib/shared.ex", rawBytes: "seed\n" });
    const bufG2 = await g2.engine.openCrdtBuffer({ path: "lib/shared.ex", rawBytes: "seed\n" });
    assert.ok(bufG1 && bufG2, "Both same-pool peers must open live CRDT buffers");
    assert.equal(bufG1.docKey, bufG2.docKey);
    const liveDocG2 = bufG2.ydoc;

    // Live keystroke on g1 syncs to g2 over 0x11 AND propagates dirtyOpenCount to ctrlBlue outside green pool!
    bufG1.ydoc.transact(() => bufG1.ytext.insert(4, "_live"), "local-g1");
    assert.equal(await waitUntil(() => bufG2.getText() === "seed_live\n"), true);
    assert.equal(bufG1.isDirty(), true);
    assert.equal(bufG2.isDirty(), true);
    assert.equal(
      await waitUntil(() => ctrlBlue.engine.getDirtyOpenCount("green") >= 1),
      true,
      "Controller outside green pool must observe green dirtyOpenCount via 0x0a ANNOUNCE"
    );
    assert.ok(ctrlBlue.engine.getSnapshot().dirtyOpenCountByTag.green >= 1);

    // Partition briefly while g2 types in-flight keystrokes, then g1 saves checkpoint "seed_live\n"
    sim.partition([g1.nodeId], [g2.nodeId]);
    bufG2.ydoc.transact(() => bufG2.ytext.insert(bufG2.ytext.length, "wip_g2"), "local-g2");
    g1.vm.writeFile("lib/shared.ex", "seed_live\n");
    const cpRes = await g1.engine.checkpointCrdtSave({ path: "lib/shared.ex", rawBytes: "seed_live\n", docKey: bufG1.docKey });
    assert.equal(cpRes.ok, true);
    assert.equal(bufG1.isDirty(), false);

    sim.healAll();
    assert.equal(
      await waitUntil(() => g2.vm.readText("lib/shared.ex") === "seed_live\n"),
      true,
      "g2 must write committed checkpoint bytes to disk"
    );
    assert.equal(g2.engine.getOpenCrdtBuffer("lib/shared.ex").ydoc, liveDocG2, "Same-doc checkpoint must NOT rebuild live Y.Doc");
    assert.ok(bufG2.getText().includes("wip_g2"), "In-flight keystrokes on g2 must survive peer checkpoint save");
    assert.equal(bufG2.isDirty(), true);

    // Rename & close buffer
    assert.equal(g1.engine.renameCrdtBuffer("lib/shared.ex", "lib/shared_v2.ex"), true);
    assert.equal(await waitUntil(() => g2.engine.getOpenCrdtBuffer("lib/shared_v2.ex")?.docKey === bufG1.docKey), true);
    assert.equal(g1.engine.closeCrdtBuffer("lib/shared_v2.ex"), true);
    assert.equal(g2.engine.closeCrdtBuffer("lib/shared_v2.ex"), true);
    assert.equal(g1.engine.getDirtyOpenCount(), 0);
  } finally {
    sim.destroyAll();
  }
});

test("20.B2 flushLocal attaches docKey for open CRDT buffers (including CRLF), preserves live Y.Doc with 0 conflicts, and getCodeSyncPeers includes verified cert label", async () => {
  // Part 1: flushLocal attaches docKey + committedNormalizedSha before checkpointCrdtSave runs
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol, engineOpts: { probeWaitMs: 25 } });
  try {
    const conflictsB = [];
    const appliedBatchesB = [];
    const b1 = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/home_live.ex": "defmodule HomeLive, do: :v1\n" },
    });
    const b2 = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "blue",
      files: { "lib/home_live.ex": "defmodule HomeLive, do: :v1\n" },
      extraOpts: {
        onCrdtExternalConflict: (p, info) => conflictsB.push({ path: p, info }),
      },
    });
    b2.vm.setApplyHook((batch) => appliedBatchesB.push(batch));

    await b1.engine.start();
    await b2.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => b1.engine.isCrdtReady() && b2.engine.isCrdtReady() && b1.engine.getLocalCodeHash() === b2.engine.getLocalCodeHash()), true);

    const buf1 = await b1.engine.openCrdtBuffer({ path: "lib/home_live.ex", rawBytes: "defmodule HomeLive, do: :v1\n" });
    const buf2 = await b2.engine.openCrdtBuffer({ path: "lib/home_live.ex", rawBytes: "defmodule HomeLive, do: :v1\n" });
    assert.equal(buf1.docKey, buf2.docKey);
    const liveDoc2 = buf2.ydoc;

    // Live edit on b1 -> synced to b2 -> b1 writes disk and flushes BEFORE checkpointCrdtSave()
    buf1.ydoc.transact(() => buf1.ytext.insert(buf1.getText().indexOf(":v1") + 3, "2"), "local-b1");
    assert.equal(await waitUntil(() => buf2.getText() === "defmodule HomeLive, do: :v12\n"), true);
    b1.vm.writeFile("lib/home_live.ex", "defmodule HomeLive, do: :v12\n");
    await b1.engine.flushLocal({ rescan: true });

    assert.equal(await waitUntil(() => b2.vm.readText("lib/home_live.ex") === "defmodule HomeLive, do: :v12\n"), true);
    assert.equal(buf1.isDirty(), false, "flushLocal must checkpoint local open CRDT buffer");
    assert.equal(buf2.isDirty(), false, "Sibling open CRDT buffer must checkpoint cleanly");
    assert.equal(b2.engine.getOpenCrdtBuffer("lib/home_live.ex").ydoc, liveDoc2, "Live Y.Doc must be preserved");
    assert.equal(conflictsB.length, 0, "Same-doc flushLocal save must trigger 0 external conflicts");
    assert.equal(appliedBatchesB[appliedBatchesB.length - 1].files[0].docKey, buf1.docKey);
    assert.ok(appliedBatchesB[appliedBatchesB.length - 1].files[0].committedNormalizedSha);
    assert.deepEqual(appliedBatchesB[appliedBatchesB.length - 1].crdtCheckpointedPaths, ["lib/home_live.ex"]);

    // CRLF disk write matching LF CRDT buffer also attaches docKey cleanly
    buf1.ydoc.transact(() => buf1.ytext.insert(buf1.getText().indexOf(":v12") + 4, "3"), "local-b1");
    assert.equal(await waitUntil(() => buf2.getText() === "defmodule HomeLive, do: :v123\n"), true);
    b1.vm.writeFile("lib/home_live.ex", "defmodule HomeLive, do: :v123\r\n");
    await b1.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => b2.vm.readText("lib/home_live.ex") === "defmodule HomeLive, do: :v123\r\n"), true);
    assert.equal(appliedBatchesB[appliedBatchesB.length - 1].files[0].docKey, buf1.docKey);
    assert.equal(conflictsB.length, 0);

    // Genuine external disk write (different content from open buffer) must NOT attach docKey
    b1.vm.writeFile("lib/home_live.ex", "defmodule HomeLive, do: :external_agent\n");
    await b1.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => b2.vm.readText("lib/home_live.ex") === "defmodule HomeLive, do: :external_agent\n"), true);
    assert.equal(appliedBatchesB[appliedBatchesB.length - 1].files[0].docKey, null);
  } finally {
    sim.destroyAll();
  }

  // Part 2: Real PQC mesh getCodeSyncPeers() includes authenticated ML-DSA-87 cert label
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
    label: "blue-primary-tab",
    role: "control",
    variant: "blue",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });
  const certB = cryptoCore.signNodeCertificate(rSec, rPub, {
    nodePubKeyBytes: cryptoCore.base64UrlToBytes(nB.nodePubKeyB64),
    label: "blue-sibling-tab",
    role: "web",
    variant: "blue",
    allowedPorts: [4000, 4369],
    issuedAt: NOW,
    notBefore: NOW,
    expiresAt: NOW + 3_600_000,
    revocationEpoch: 1,
  });

  let mA;
  let mB;
  mA = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    deferBeamBootstrap: true,
    now: () => NOW + 1000,
    sendNodeSignal: (_t, payload) => void mB.handleNodeSignal(nA.nodeId, payload),
  });
  mB = createClusterMesh({
    RTCPeerConnectionImpl: Pc,
    deferBeamBootstrap: true,
    now: () => NOW + 1000,
    sendNodeSignal: (_t, payload) => void mA.handleNodeSignal(nB.nodeId, payload),
  });
  mA.start({ clusterId: root.clusterId, nodeId: nA.nodeId, role: "control", nodeCert: certA, nodeSecretKeyB64: nA.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  mB.start({ clusterId: root.clusterId, nodeId: nB.nodeId, role: "web", nodeCert: certB, nodeSecretKeyB64: nB.nodeSecretKeyB64, rootPubHash: root.rootPubHash });
  const topo = [{ nodeId: nA.nodeId, role: "control" }, { nodeId: nB.nodeId, role: "web" }];
  mA.syncTopology(topo);
  mB.syncTopology(topo);
  assert.equal(await waitUntil(() => mA.getCodeSyncPeers().length === 1 && mB.getCodeSyncPeers().length === 1), true);
  assert.equal(mA.getCodeSyncPeers()[0].label, "blue-sibling-tab", "getCodeSyncPeers must expose verified cert label");
  assert.equal(mB.getCodeSyncPeers()[0].label, "blue-primary-tab", "getCodeSyncPeers must expose verified cert label");
  mA.stop();
  mB.stop();
});

test("20.FSM1 Exhaustive BFS model check of code_sync_fsm invariants, generation fencing, deadlock freedom, and FIFO mailbox", () => {
  const abstractKey = (s) =>
    `${s.phase}|${s.hasVm ? 1 : 0}|${s.joinSettled ? 1 : 0}|${s.waitingLiveUnknown ? 1 : 0}|${s.dirtyDiskPending ? 1 : 0}|${s.pendingTagSwitch ? 1 : 0}`;
  const postponePhases = new Set(["no_vm", "join_settling", "waiting_live", "pulling", "applying", "committing", "tag_switching"]);
  const completionTypes = ["fetch_done", "fetch_failed", "apply_done", "apply_requeue", "apply_failed", "commit_done", "commit_failed", "tag_switch_done"];

  const makeEventsForState = (s) => [
    { type: "start", hasVm: false },
    { type: "start", hasVm: true },
    { type: "stop" },
    { type: "vm_ready" },
    { type: "vm_not_ready" },
    { type: "join_settled", opGen: s.opGen, outcome: "converged" },
    { type: "join_settled", opGen: s.opGen, outcome: "need_sync" },
    { type: "join_settled", opGen: s.opGen, outcome: "waiting_live" },
    { type: "live_unknown" },
    { type: "need_sync" },
    { type: "fetch_done", opGen: s.opGen, skipped: false },
    { type: "fetch_done", opGen: s.opGen, skipped: true },
    { type: "fetch_failed", opGen: s.opGen, noCandidates: false },
    { type: "fetch_failed", opGen: s.opGen, noCandidates: true },
    { type: "apply_done", opGen: s.opGen },
    { type: "apply_done", opGen: s.opGen, postApplyError: { code: "post_apply_failed", detail: "err" } },
    { type: "apply_requeue", opGen: s.opGen },
    { type: "apply_failed", opGen: s.opGen, aborted: false, vmNotReady: false },
    { type: "apply_failed", opGen: s.opGen, aborted: true },
    { type: "apply_failed", opGen: s.opGen, vmNotReady: true },
    { type: "local_dirty", rescan: true },
    { type: "editor_save", payload: { path: "lib/a.ex" } },
    { type: "commit_done", opGen: s.opGen, needSync: false },
    { type: "commit_done", opGen: s.opGen, needSync: true },
    { type: "commit_failed", opGen: s.opGen, vmNotReady: false },
    { type: "commit_failed", opGen: s.opGen, vmNotReady: true },
    { type: "tag_changed", targetTag: "green", flushFirst: false },
    { type: "tag_changed", targetTag: "green", flushFirst: true },
    { type: "tag_switch_done", opGen: s.opGen },
    { type: "rebase_verified", needSync: false },
    { type: "rebase_verified", needSync: true },
    { type: "rebase_verified", awaitingManifest: true },
    { type: "retry", needSync: false, waitingLive: false },
    { type: "retry", needSync: true, waitingLive: false },
    { type: "retry", needSync: false, waitingLive: true },
  ];

  const init = createInitialCodeSyncFsmState();
  const visited = new Map([[abstractKey(init), init]]);
  const edges = new Map();
  const bfsQueue = [init];
  const seenPhases = new Set([init.phase]);

  while (bfsQueue.length > 0) {
    const s = bfsQueue.shift();
    const k = abstractKey(s);
    const outKeys = new Set();
    edges.set(k, outKeys);

    // Structural invariant 1 (S3): canUseCrdt matches exact predicate and converged/committing require ready flags
    assert.equal(CODE_SYNC_PHASES.includes(s.phase), true);
    const expectedCrdt = (s.phase === "converged" || s.phase === "committing") && s.hasVm && s.joinSettled && !s.waitingLiveUnknown;
    assert.equal(canUseCrdt(s), expectedCrdt);
    if (s.phase === "converged" || s.phase === "committing") {
      assert.equal(s.hasVm && s.joinSettled && !s.waitingLiveUnknown, true, `Unsafe CRDT state ${k}`);
    }

    // Structural invariant 2 (Postpone): local_dirty and editor_save postponed in all busy/unready phases
    if (postponePhases.has(s.phase)) {
      for (const evType of ["local_dirty", "editor_save"]) {
        const res = stepCodeSyncFsm(s, { type: evType });
        assert.equal(res.postpone, true, `${evType} must postpone in ${s.phase}`);
        assert.equal(res.effects.length, 0);
        assert.equal(res.state, s);
      }
    }

    // Structural invariant 3 (Generation Fencing): stale opGen completions are pure no-ops
    for (const cType of completionTypes) {
      for (const badGen of [s.opGen - 1, s.opGen + 1]) {
        const stale = stepCodeSyncFsm(s, { type: cType, opGen: badGen });
        assert.equal(stale.state, s, `Stale ${cType}(${badGen}) must be no-op in ${k}`);
        assert.equal(stale.effects.length, 0);
        assert.equal(stale.postpone, false);
      }
    }

    // tag_changed always increments tagEpoch and opGen
    const tc = stepCodeSyncFsm(s, { type: "tag_changed", targetTag: "canary", flushFirst: false });
    assert.equal(tc.state.tagEpoch, s.tagEpoch + 1);
    assert.equal(tc.state.opGen, s.opGen + 1);

    // stop transitions cleanly to stopped from every reachable state
    const stopped = stepCodeSyncFsm(s, { type: "stop" });
    assert.equal(stopped.state.phase, "stopped");
    assert.equal(stopped.state.opGen, s.opGen + 1);

    for (const ev of makeEventsForState(s)) {
      const res = stepCodeSyncFsm(s, ev);
      const nk = abstractKey(res.state);
      outKeys.add(nk);
      seenPhases.add(res.state.phase);
      if (!visited.has(nk)) {
        visited.set(nk, res.state);
        bfsQueue.push(res.state);
      }
    }
  }

  // Every declared phase is reachable and zero deadlocks exist (every reachable state can reach converged)
  assert.equal(seenPhases.size, CODE_SYNC_PHASES.length, "All 10 FSM phases must be reachable");
  const revAdj = new Map();
  for (const k of visited.keys()) revAdj.set(k, []);
  for (const [from, tos] of edges.entries()) for (const to of tos) revAdj.get(to).push(from);
  const canReachConverged = new Set();
  const revQ = [];
  for (const [k, s] of visited.entries()) {
    if (s.phase === "converged") { canReachConverged.add(k); revQ.push(k); }
  }
  while (revQ.length > 0) {
    const cur = revQ.shift();
    for (const prev of revAdj.get(cur) || []) {
      if (!canReachConverged.has(prev)) { canReachConverged.add(prev); revQ.push(prev); }
    }
  }
  assert.equal(canReachConverged.size, visited.size, "Every reachable FSM state must have a path to converged");

  // Mailbox FIFO replay, MAX_POSTPONED cap, and stop cleanup
  const committedOrder = [];
  const mb = createCodeSyncMailbox({
    runEffect: (eff) => {
      if (eff.type === "start_commit") committedOrder.push({ kind: eff.kind, seq: eff.payload?.seq, opGen: eff.opGen });
    },
  });
  mb.dispatch({ type: "start", hasVm: true });
  mb.dispatch({ type: "local_dirty", payload: { seq: 1 } });
  mb.dispatch({ type: "editor_save", payload: { seq: 2 } });
  mb.dispatch({ type: "local_dirty", payload: { seq: 3 } });
  // Coalesced local_dirty + preserved editor_save
  assert.equal(mb.getPostponedCount(), 2);
  mb.dispatch({ type: "join_settled", opGen: mb.getState().opGen, outcome: "converged" });
  // First postponed event starts committing immediately; remaining 1 re-postpones cleanly without looping
  assert.equal(mb.getState().phase, "committing");
  assert.equal(mb.getPostponedCount(), 1);
  assert.equal(committedOrder.length, 1);
  assert.equal(committedOrder[0].seq, 3);
  mb.dispatch({ type: "commit_done", opGen: committedOrder[0].opGen });
  assert.equal(committedOrder.length, 2);
  assert.equal(committedOrder[1].seq, 2);
  mb.dispatch({ type: "commit_done", opGen: committedOrder[1].opGen });
  assert.equal(mb.getState().phase, "converged");
  assert.equal(mb.getPostponedCount(), 0);

  // Postpone cap bounded at MAX_POSTPONED and cleared on stop
  mb.dispatch({ type: "need_sync" });
  for (let i = 0; i < MAX_POSTPONED + 20; i++) mb.dispatch({ type: "editor_save", payload: { seq: i } });
  assert.equal(mb.getPostponedCount(), MAX_POSTPONED);
  mb.dispatch({ type: "stop" });
  assert.equal(mb.getState().phase, "stopped");
  assert.equal(mb.getPostponedCount(), 0);
});

test("20.F5.S1 Regression S1 gated scanManifest with concurrent remote delta preserves local write and converges both paths", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/a.ex": "a-old\n", "lib/c.ex": "c-old\n" },
    });
    const b = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "blue",
      files: { "lib/a.ex": "a-old\n", "lib/c.ex": "c-old\n" },
    });
    await a.engine.start();
    await b.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => a.engine.isCrdtReady() && b.engine.isCrdtReady()), true);

    // Gate scanManifest on B so A's delta for lib/c.ex merges on B mid-scan
    const origScanB = b.vm.adapter.scanManifest;
    let releaseScanB = null;
    let scanEnteredResolve = null;
    const scanEntered = new Promise((r) => { scanEnteredResolve = r; });
    let gateOnce = true;
    b.vm.adapter.scanManifest = async (opts) => {
      if (gateOnce) {
        gateOnce = false;
        scanEnteredResolve();
        await new Promise((r) => { releaseScanB = r; });
      }
      return origScanB(opts);
    };

    // B writes lib/a.ex and enters gated scanManifest
    b.vm.writeFile("lib/a.ex", "a-new-from-B\n");
    const flushBP = b.engine.flushLocal({ rescan: true });
    await scanEntered;

    // While B is paused inside scanManifest, A writes lib/c.ex and delivers TAG_CODE_DELTA to B
    a.vm.writeFile("lib/c.ex", "c-new-from-A\n");
    await a.engine.flushLocal({ rescan: true });
    assert.equal(
      await waitUntil(() => b.engine.getTagCodeState().blue?.codeHash === a.engine.getLocalCodeHash()),
      true,
      "A delta for lib/c.ex must merge into B register while B is scanning"
    );

    // Release B scanManifest gate -> B must commit lib/a.ex AND pull lib/c.ex without clobbering lib/a.ex
    releaseScanB();
    await flushBP;

    assert.equal(
      await waitUntil(
        () =>
          b.vm.readText("lib/a.ex") === "a-new-from-B\n" &&
          b.vm.readText("lib/c.ex") === "c-new-from-A\n" &&
          a.vm.readText("lib/a.ex") === "a-new-from-B\n" &&
          a.vm.readText("lib/c.ex") === "c-new-from-A\n" &&
          a.engine.getLocalCodeHash() === b.engine.getLocalCodeHash()
      ),
      true,
      "Both A and B must preserve lib/a.ex from B and lib/c.ex from A with zero overwrite"
    );
  } finally {
    sim.destroyAll();
  }
});

test("20.F5.S2S5 Regression S2-engine existingDocKey passthrough and S5-engine extra keystroke after save before flushLocal", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol, engineOpts: { probeWaitMs: 25 } });
  try {
    const conflictsB = [];
    const appliedB = [];
    const a = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/live.ex": "v1\n", "lib/pass.ex": "seed\n" },
    });
    const b = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "blue",
      files: { "lib/live.ex": "v1\n", "lib/pass.ex": "seed\n" },
      extraOpts: { onCrdtExternalConflict: (p, info) => conflictsB.push({ p, info }) },
    });
    b.vm.setApplyHook((batch) => appliedB.push(batch));
    await a.engine.start();
    await b.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => a.engine.isCrdtReady() && b.engine.isCrdtReady()), true);

    // S2-engine check: existingDocKey is forwarded through openCrdtBuffer
    const passSha = a.engine.getLocalManifest().find((e) => e.path === "lib/pass.ex").sha256;
    const explicitKey = JSON.stringify([1, "blue", 0, "lib/orig_pass.ex", passSha]);
    const wrongTagKey = JSON.stringify([1, "green", 0, "lib/pass.ex", passSha]);
    assert.equal(
      await a.engine.openCrdtBuffer({ path: "lib/pass.ex", rawBytes: "seed\n", existingDocKey: wrongTagKey }),
      null,
      "Wrong-tag existingDocKey must reach crdtSync and be rejected"
    );
    const passBuf = await a.engine.openCrdtBuffer({
      path: "lib/pass.ex",
      rawBytes: "seed\n",
      existingDocKey: explicitKey,
    });
    assert.ok(passBuf, "openCrdtBuffer with explicit existingDocKey must succeed when converged");
    assert.equal(passBuf.docKey, explicitKey, "existingDocKey must be forwarded to crdtSync.openBuffer");

    // S5-engine check: user saves snapshot v2 to disk, then types 1 extra keystroke before flushLocal
    const bufA = await a.engine.openCrdtBuffer({ path: "lib/live.ex", rawBytes: "v1\n" });
    const bufB = await b.engine.openCrdtBuffer({ path: "lib/live.ex", rawBytes: "v1\n" });
    assert.equal(bufA.docKey, bufB.docKey);
    const liveDocB = bufB.ydoc;

    bufA.ydoc.transact(() => bufA.ytext.insert(2, "_saved"), "local-a");
    assert.equal(await waitUntil(() => bufB.getText() === "v1_saved\n"), true);
    // Write saved snapshot to disk
    a.vm.writeFile("lib/live.ex", "v1_saved\n");
    // Extra keystroke arrives BEFORE 150ms flushLocal fires
    bufA.ydoc.transact(() => bufA.ytext.insert(bufA.ytext.length, "extra"), "local-a");
    assert.equal(await waitUntil(() => bufB.getText() === "v1_saved\nextra"), true);

    await a.engine.flushLocal({ rescan: true });
    assert.equal(await waitUntil(() => b.vm.readText("lib/live.ex") === "v1_saved\n"), true);
    assert.equal(appliedB.at(-1).files[0].docKey, bufA.docKey, "flushLocal must still attach docKey after extra keystroke");
    assert.equal(conflictsB.length, 0, "Extra keystroke between save and flushLocal must cause 0 external conflicts");
    assert.equal(b.engine.getOpenCrdtBuffer("lib/live.ex").ydoc, liveDocB, "Live Y.Doc must be preserved");
    assert.equal(bufB.getText(), "v1_saved\nextra");
    assert.equal(bufA.isDirty(), true, "Unsaved extra keystroke must keep buffer dirty");
    assert.equal(bufB.isDirty(), true);
  } finally {
    sim.destroyAll();
  }
});

test("20.F5.S3 Regression S3 openCrdtBuffer returns null outside converged and fires onCrdtConvergenceReady on convergence", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol });
  try {
    const a = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/app.ex": "live-v2\n" },
    });
    let readyEvents = [];
    const g = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "green",
      files: { "lib/app.ex": "stale-v1\n" },
      extraOpts: {
        joinSettleMs: 120,
        onCrdtConvergenceReady: (info) => readyEvents.push(info),
      },
    });

    // Gate VM ready AND gate applyRemoteCodeBatch to inspect every non-converged phase
    let vmReady = false;
    const origScanG = g.vm.adapter.scanManifest;
    g.vm.adapter.scanManifest = async (opts) => {
      if (!vmReady) {
        const err = new Error("VM_NOT_READY");
        err.code = "VM_NOT_READY";
        throw err;
      }
      return origScanG(opts);
    };
    let releaseApply = null;
    let applyEnteredResolve = null;
    const applyEntered = new Promise((r) => { applyEnteredResolve = r; });
    g.vm.setApplyHook(async () => {
      applyEnteredResolve();
      await new Promise((r) => { releaseApply = r; });
    });

    // 1. stopped phase
    assert.equal(g.engine.isCrdtReady(), false);
    assert.equal(await g.engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "stale-v1\n" }), null);

    // 2. no_vm phase
    await g.engine.start();
    assert.equal(g.engine.getFsmState().phase, "no_vm");
    assert.equal(g.engine.isCrdtReady(), false);
    assert.equal(await g.engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "stale-v1\n" }), null);

    // 3. join_settling phase (VM ready, 0 peers yet -> unsettled)
    vmReady = true;
    await g.engine.notifyVmReady();
    assert.equal(g.engine.getFsmState().phase, "join_settling");
    assert.equal(g.engine.isCrdtReady(), false);
    assert.equal(await g.engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "stale-v1\n" }), null);

    // 4. waiting_live phase (standby peer connects without blue live peer)
    const g2 = sim.addNode({
      nodeId: "cccccccccccccccc",
      role: "web",
      variant: "green",
      files: {},
      extraOpts: { joinSettleMs: 15 },
    });
    await g2.engine.start();
    sim.partition([a.nodeId], [g.nodeId, g2.nodeId]);
    sim.connectAll();
    assert.equal(await waitUntil(() => g.engine.getFsmState().phase === "waiting_live"), true);
    assert.equal(g.engine.isCrdtReady(), false);
    assert.equal(await g.engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "stale-v1\n" }), null);
    assert.equal(readyEvents.length, 0);

    // 5. applying phase (blue heals and starts syncing live-v2 to g)
    await a.engine.start();
    sim.healAll();
    await applyEntered;
    assert.equal(g.engine.getFsmState().phase, "applying");
    assert.equal(g.engine.isCrdtReady(), false);
    assert.equal(await g.engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "stale-v1\n" }), null);
    assert.equal(readyEvents.length, 0);

    // 6. Release apply -> transitions to converged, fires onCrdtConvergenceReady, and openCrdtBuffer succeeds
    releaseApply();
    assert.equal(await waitUntil(() => g.engine.getFsmState().phase === "converged" && readyEvents.length === 1), true);
    assert.equal(g.engine.isCrdtReady(), true);
    const liveBuf = await g.engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "live-v2\n" });
    assert.ok(liveBuf, "openCrdtBuffer must succeed once converged");
    assert.equal(liveBuf.getText(), "live-v2\n");
  } finally {
    sim.destroyAll();
  }
});

test("20.F5.S7 Regression S7 concurrent checkpointCrdtSave and applyRemoteCodeBatch serialize cleanly with zero lost state", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({ routingPolicy: pol, engineOpts: { probeWaitMs: 25 } });
  try {
    const a = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/shared.ex": "shared-v1\n", "lib/remote.ex": "remote-v1\n" },
    });
    const b = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "blue",
      files: { "lib/shared.ex": "shared-v1\n", "lib/remote.ex": "remote-v1\n" },
    });

    // Install strict mutex tracker on B to verify non-overlapping apply and checkpointCrdtSave
    let chain = Promise.resolve();
    let active = 0;
    let maxConcurrent = 0;
    const opsOrder = [];
    b.vm.adapter.runExclusive = (kind, fn) => {
      const run = chain.then(async () => {
        active += 1;
        if (active > maxConcurrent) maxConcurrent = active;
        opsOrder.push(`begin_${kind}`);
        try { return await fn(); }
        finally { opsOrder.push(`end_${kind}`); active -= 1; }
      });
      chain = run.catch(() => {});
      return run;
    };

    await a.engine.start();
    await b.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => a.engine.isCrdtReady() && b.engine.isCrdtReady()), true);

    const bufB = await b.engine.openCrdtBuffer({ path: "lib/shared.ex", rawBytes: "shared-v1\n" });
    assert.ok(bufB);

    // Gate applyRemoteCodeBatch on B while A updates lib/remote.ex
    let releaseApply = null;
    let applyEnteredResolve = null;
    const applyEntered = new Promise((r) => { applyEnteredResolve = r; });
    b.vm.setApplyHook(async () => {
      applyEnteredResolve();
      await new Promise((r) => { releaseApply = r; });
    });

    a.vm.writeFile("lib/remote.ex", "remote-v2\n");
    await a.engine.flushLocal({ rescan: true });
    await applyEntered;
    assert.equal(b.engine.getFsmState().phase, "applying");

    // Trigger checkpointCrdtSave concurrently while applyRemoteCodeBatch is active
    b.vm.writeFile("lib/shared.ex", "shared-saved-on-B\n");
    const cpPromise = b.engine.checkpointCrdtSave({
      path: "lib/shared.ex",
      rawBytes: "shared-saved-on-B\n",
      docKey: bufB.docKey,
    });
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(maxConcurrent, 1, "checkpointCrdtSave must never overlap applyRemoteCodeBatch");

    releaseApply();
    const cpRes = await cpPromise;
    assert.equal(cpRes.ok, true);
    assert.equal(maxConcurrent, 1, "Workspace mutex must remain strictly serialized");
    assert.equal(
      await waitUntil(
        () =>
          b.vm.readText("lib/remote.ex") === "remote-v2\n" &&
          b.vm.readText("lib/shared.ex") === "shared-saved-on-B\n" &&
          a.vm.readText("lib/remote.ex") === "remote-v2\n" &&
          a.vm.readText("lib/shared.ex") === "shared-saved-on-B\n" &&
          a.engine.getLocalCodeHash() === b.engine.getLocalCodeHash()
      ),
      true,
      "Both remote apply and concurrent checkpointCrdtSave must converge with zero lost state"
    );
  } finally {
    sim.destroyAll();
  }
});

test("20.F5.S8 Regression S8 noteLocalChange during waiting_live is postponed and flushes automatically on convergence", async () => {
  const pol = { mode: "blue-green", activeVariant: "blue" };
  const sim = createSimulatedCodeSyncCluster({
    routingPolicy: pol,
    engineOpts: { joinSettleMs: 15, localDebounceMs: 15, localMaxWaitMs: 30 },
  });
  try {
    const g1 = sim.addNode({
      nodeId: "bbbbbbbbbbbbbbbb",
      role: "web",
      variant: "green",
      files: { "lib/base.ex": "live-base\n" },
    });
    const g2 = sim.addNode({
      nodeId: "cccccccccccccccc",
      role: "web",
      variant: "green",
      files: { "lib/base.ex": "live-base\n" },
    });
    await g1.engine.start();
    await g2.engine.start();
    sim.connectAll();
    assert.equal(await waitUntil(() => g1.engine.getFsmState().phase === "waiting_live"), true);

    // Local write + noteLocalChange during waiting_live; let debounce fire while still waiting_live
    g1.vm.writeFile("lib/staged_while_waiting.ex", "defmodule Staged, do: :ok\n");
    g1.engine.noteLocalChange(["lib/staged_while_waiting.ex"]);
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(g1.engine.getFsmState().phase, "waiting_live");
    assert.equal(g1.engine.getTagCodeState().green, undefined, "Must not commit while waiting_live");

    // Live blue peer joins -> g1 forks live-base, converges, and automatically flushes postponed local change
    const blue = sim.addNode({
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      files: { "lib/base.ex": "live-base\n" },
    });
    await blue.engine.start();
    sim.connectAll();

    assert.equal(
      await waitUntil(
        () =>
          g1.engine.getFsmState().phase === "converged" &&
          g2.vm.readText("lib/staged_while_waiting.ex") === "defmodule Staged, do: :ok\n" &&
          g1.engine.getTagReleaseStatus().green?.status === "Staged" &&
          blue.engine.getTagReleaseStatus().green?.status === "Staged"
      ),
      true,
      "Postponed local_dirty from waiting_live must flush automatically once converged"
    );
  } finally {
    sim.destroyAll();
  }
});
