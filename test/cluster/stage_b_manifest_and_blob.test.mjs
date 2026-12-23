import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  EMPTY_CODE_HASH,
  MAX_SYNC_FILES,
  MAX_SYNC_FILE_BYTES,
  MAX_SYNC_TOTAL_BYTES,
  SYNC_CHUNK_BYTES,
  TC_FLAG_FINAL,
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_MANIFEST_RES,
  MESH_MSG_TAG_CODE_FILES_REQ,
  MESH_MSG_TAG_CODE_FILES_CHUNK,
} from "../../public/__phx/cluster/code_sync_constants.js";
import { sha256HexSync } from "../../public/__phx/cluster/code_sync_paths.js";
import { encodeTagCodeFrame, decodeTagCodeFrame } from "../../public/__phx/cluster/code_sync_codec.js";
import {
  CRDT2_CAP,
  JOIN_SETTLE_MS,
  compareRegisterEntry,
  mergeRegisterEntries,
  computeManifestDigest,
  validateRegisterEntry,
  canSendStageBFrame,
  createManifestSync,
} from "../../public/__phx/cluster/manifest_sync.js";
import {
  MAX_BLOB_FRAME_BYTES,
  createBlobFetch,
} from "../../public/__phx/cluster/blob_fetch.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const BANNED_PUNCT_RE = /[\u2013\u2014\u00b7\uff1a]/;

function hashText(str) {
  return sha256HexSync(str);
}

function makeBytes(len, seed = 7) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) out[i] = (i * 31 + seed) & 0xff;
  return out;
}

function makeFakeClock(startMs = 1_000_000) {
  let cur = startMs;
  let nextId = 1;
  const timers = new Map();
  return {
    now: () => cur,
    setTimeoutFn: (fn, ms) => {
      const id = nextId++;
      timers.set(id, { fn, at: cur + Math.max(0, ms) });
      return id;
    },
    clearTimeoutFn: (id) => timers.delete(id),
    advance(ms) {
      cur += ms;
      while (true) {
        let readyId = null;
        let readyAt = Infinity;
        for (const [id, t] of timers.entries()) {
          if (t.at <= cur && t.at < readyAt) {
            readyAt = t.at;
            readyId = id;
          }
        }
        if (readyId === null) break;
        const t = timers.get(readyId);
        timers.delete(readyId);
        t.fn();
      }
    },
    pendingCount: () => timers.size,
  };
}

// ============================================================================
// Part 1 Pure Per-Path Lamport Register Helpers
// ============================================================================

test("validateRegisterEntry enforces paths, hashes, nodeIds, sizes, lamport, and metadata", () => {
  const h = hashText("hello");
  const okLive = validateRegisterEntry("lib/app.ex", {
    lamport: 3,
    nodeId: "node-1",
    sha256: h,
    size: 5,
    kind: "text",
    docKey: "blue|0|lib/app.ex|" + h + "|v1",
    committedNormalizedSha: h,
  });
  assert.equal(okLive.ok, true);
  assert.equal(okLive.entry.kind, "text");
  assert.equal(okLive.entry.docKey, "blue|0|lib/app.ex|" + h + "|v1");

  const okDel = validateRegisterEntry("lib/old.ex", { lamport: 0, nodeId: "node-1", deleted: true });
  assert.equal(okDel.ok, true);
  assert.deepEqual(okDel.entry, { lamport: 0, nodeId: "node-1", deleted: true });

  // Bad paths rejected via isSyncablePath
  for (const badPath of ["", "../etc/passwd", "/abs.ex", ".env", ".git/config", "_build/dev/a", "deps/x/a.ex", "mnt/x"]) {
    const res = validateRegisterEntry(badPath, { lamport: 1, nodeId: "node-1", sha256: h, size: 5, kind: "text" });
    assert.equal(res.ok, false, `Expected reject for ${badPath}`);
    assert.equal(res.code, "limit_path");
  }

  // Bad hashes, nodeIds, lamports, sizes, kinds, docKey
  assert.equal(validateRegisterEntry("a.ex", { lamport: -1, nodeId: "n1", sha256: h, size: 1, kind: "text" }).ok, false);
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1.5, nodeId: "n1", sha256: h, size: 1, kind: "text" }).ok, false);
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "bad/id", sha256: h, size: 1, kind: "text" }).ok, false);
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "n1", sha256: h.toUpperCase(), size: 1, kind: "text" }).ok, false);
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "n1", sha256: h, size: MAX_SYNC_FILE_BYTES + 1, kind: "binary" }).code, "limit_file");
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "n1", sha256: h, size: -5, kind: "text" }).code, "limit_file");
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "n1", sha256: h, size: 1, kind: "exec" }).ok, false);
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "n1", sha256: h, size: 1, kind: "text", docKey: "bad\nkey" }).ok, false);
  assert.equal(validateRegisterEntry("a.ex", { lamport: 1, nodeId: "n1", sha256: h, size: 1, kind: "text", committedNormalizedSha: "nope" }).ok, false);
});

test("compareRegisterEntry orders by higher lamport then higher nodeId then add-wins", () => {
  const h1 = hashText("v1");
  const h2 = hashText("v2");
  const a = { lamport: 2, nodeId: "node-a", sha256: h1, size: 2, kind: "text" };
  const b = { lamport: 3, nodeId: "node-0", sha256: h2, size: 2, kind: "text" };
  assert.equal(compareRegisterEntry(b, a) > 0, true);
  assert.equal(compareRegisterEntry(a, b) < 0, true);

  // Equal lamport breaks tie on lexicographically higher nodeId
  const tieLo = { lamport: 5, nodeId: "node-a", sha256: h2, size: 2, kind: "text" };
  const tieHi = { lamport: 5, nodeId: "node-z", sha256: h1, size: 2, kind: "text" };
  assert.equal(compareRegisterEntry(tieHi, tieLo) > 0, true);
  assert.equal(compareRegisterEntry(tieLo, tieHi) < 0, true);

  // Equal lamport and nodeId uses add-wins over tombstone
  const live = { lamport: 5, nodeId: "node-a", sha256: h1, size: 2, kind: "text" };
  const del = { lamport: 5, nodeId: "node-a", deleted: true };
  assert.equal(compareRegisterEntry(live, del) > 0, true);
  assert.equal(compareRegisterEntry(del, live) < 0, true);
});

test("mergeRegisterEntries preserves concurrent different-file saves and converges identical machine writes", () => {
  const hA = hashText("defmodule A do end");
  const hB = hashText("defmodule B do end");
  const hMix = hashText("defmodule MixProject do end");

  const regA = new Map([
    ["lib/a.ex", { lamport: 1, nodeId: "node-a", sha256: hA, size: 18, kind: "text" }],
    ["mix.exs", { lamport: 2, nodeId: "node-a", sha256: hMix, size: 27, kind: "text" }],
  ]);
  const regB = new Map([
    ["lib/b.ex", { lamport: 1, nodeId: "node-b", sha256: hB, size: 18, kind: "text" }],
    ["mix.exs", { lamport: 2, nodeId: "node-b", sha256: hMix, size: 27, kind: "text" }],
  ]);

  const mAB = mergeRegisterEntries(regA, regB);
  const mBA = mergeRegisterEntries(regB, regA);
  assert.equal(mAB.ok, true);
  assert.equal(mBA.ok, true);
  assert.equal(mAB.digest, mBA.digest);

  // Both peers keep both lib/a.ex and lib/b.ex
  assert.equal(mAB.register.get("lib/a.ex").sha256, hA);
  assert.equal(mAB.register.get("lib/b.ex").sha256, hB);
  assert.equal(mBA.register.get("lib/a.ex").sha256, hA);
  assert.equal(mBA.register.get("lib/b.ex").sha256, hB);

  // Identical machine writes on mix.exs converge on metadata without flagging contentChanged
  assert.equal(mAB.register.get("mix.exs").nodeId, "node-b");
  assert.deepEqual(mAB.changedPaths, ["lib/b.ex", "mix.exs"]);
  assert.deepEqual(mAB.contentChangedPaths, ["lib/b.ex"]);

  // Tombstones excluded from digest and all-tombstone register matches EMPTY_CODE_HASH
  const emptyMerge = mergeRegisterEntries(new Map(), [
    { path: "lib/gone.ex", lamport: 1, nodeId: "node-a", deleted: true },
  ]);
  assert.equal(emptyMerge.ok, true);
  assert.equal(emptyMerge.digest, EMPTY_CODE_HASH);
  assert.equal(computeManifestDigest(emptyMerge.register), EMPTY_CODE_HASH);
});

test("mergeRegisterEntries enforces MAX_SYNC_FILES, MAX_SYNC_FILE_BYTES, MAX_SYNC_TOTAL_BYTES, and prefix collision", () => {
  const h = hashText("x");

  // Exactly 2000 files OK, 2001st rejected atomically
  const base2000 = new Map();
  for (let i = 0; i < MAX_SYNC_FILES; i++) {
    base2000.set(`f/file_${i}.ex`, { lamport: 1, nodeId: "n1", sha256: h, size: 1, kind: "text" });
  }
  assert.equal(mergeRegisterEntries(base2000, new Map()).ok, true);
  const overFiles = mergeRegisterEntries(base2000, {
    "f/extra.ex": { lamport: 2, nodeId: "n1", sha256: h, size: 1, kind: "text" },
  });
  assert.equal(overFiles.ok, false);
  assert.equal(overFiles.code, "limit_files");
  assert.equal(base2000.size, MAX_SYNC_FILES);

  // Exactly 32 MiB OK (16 * 2 MiB), +1 byte rejected
  const base32M = new Map();
  for (let i = 0; i < 16; i++) {
    base32M.set(`big/b_${i}.bin`, { lamport: 1, nodeId: "n1", sha256: h, size: MAX_SYNC_FILE_BYTES, kind: "binary" });
  }
  const ok32 = mergeRegisterEntries(base32M, new Map());
  assert.equal(ok32.ok, true);
  assert.equal(ok32.totalBytes, MAX_SYNC_TOTAL_BYTES);
  const overTotal = mergeRegisterEntries(base32M, {
    "big/one_byte.txt": { lamport: 2, nodeId: "n1", sha256: h, size: 1, kind: "text" },
  });
  assert.equal(overTotal.ok, false);
  assert.equal(overTotal.code, "limit_total");

  // Path prefix collision rejected
  const prefixRes = mergeRegisterEntries(
    { "lib/foo": { lamport: 1, nodeId: "n1", sha256: h, size: 1, kind: "text" } },
    { "lib/foo/bar.ex": { lamport: 2, nodeId: "n1", sha256: h, size: 1, kind: "text" } }
  );
  assert.equal(prefixRes.ok, false);
  assert.equal(prefixRes.code, "limit_path");
});

test("canSendStageBFrame enforces role ACL and crdt2 cap gate", () => {
  assert.equal(canSendStageBFrame({ msgType: MESH_MSG_TAG_CODE_ANNOUNCE, peerCaps: [], peerRole: "db" }), false);
  assert.equal(canSendStageBFrame({ msgType: MESH_MSG_TAG_CODE_DELTA, peerCaps: [CRDT2_CAP], peerRole: "db" }), false);
  assert.equal(canSendStageBFrame({ msgType: MESH_MSG_TAG_CODE_ANNOUNCE, peerCaps: ["proto1"], peerRole: "web" }), true);
  assert.equal(canSendStageBFrame({ msgType: MESH_MSG_TAG_CODE_DELTA, peerCaps: ["deflate-raw", "delta1", "proto1"], peerRole: "web" }), false);
  assert.equal(canSendStageBFrame({ msgType: MESH_MSG_TAG_CODE_MANIFEST_REQ, peerCaps: undefined, peerRole: "control" }), false);
  assert.equal(canSendStageBFrame({ msgType: MESH_MSG_TAG_CODE_DELTA, peerCaps: [CRDT2_CAP], peerRole: "worker" }), true);
  assert.equal(canSendStageBFrame({ msgType: 0x11, peerCaps: new Set([CRDT2_CAP]), peerRole: "web" }), true);
  assert.equal(canSendStageBFrame({ msgType: 0x11, peerCaps: new Set(["proto1"]), peerRole: "web" }), false);
});

// ============================================================================
// Part 2 createManifestSync Protocol, Security & Lifecycle Tests
// ============================================================================

test("createManifestSync two-peer announce, chunked manifest sync, concurrent commits, and missing blobs", async () => {
  const policy = { mode: "blue-green", activeVariant: "blue", nodeSlots: { "node-a": "blue", "node-b": "blue" } };
  const framesA = [];
  const framesB = [];
  const mergedOnA = [];
  const mergedOnB = [];

  const syncA = createManifestSync({
    localNodeId: "node-a",
    getRoutingPolicy: () => policy,
    getLocalTag: () => "blue",
    getVerifiedRebaseEpoch: () => 0,
    sendFrame: (peerId, msgType, frame) => framesA.push({ peerId, msgType, frame }),
    onEntriesMerged: (ev) => mergedOnA.push(ev),
  });
  const syncB = createManifestSync({
    localNodeId: "node-b",
    getRoutingPolicy: () => policy,
    getLocalTag: () => "blue",
    getVerifiedRebaseEpoch: () => 0,
    sendFrame: (peerId, msgType, frame) => framesB.push({ peerId, msgType, frame }),
    onEntriesMerged: (ev) => mergedOnB.push(ev),
  });

  // Seed node-a with 450 files so MANIFEST_RES spans multiple <= 48 KiB chunks
  const initialEntries = new Map();
  const hInit = hashText("seed");
  for (let i = 0; i < 450; i++) {
    initialEntries.set(`lib/mod_${String(i).padStart(3, "0")}.ex`, {
      lamport: 1,
      nodeId: "node-a",
      sha256: hInit,
      size: 4,
      kind: "text",
    });
  }
  const setRes = syncA.setLocalState({ tag: "blue", rebaseEpoch: 0, entries: initialEntries });
  assert.equal(setRes.ok, true);

  // Round-trip ANNOUNCE wire envelope through code_sync_codec to confirm Stage A compatibility
  const annHeaderA = syncA.buildAnnounceHeader();
  assert.deepEqual(annHeaderA.caps, [CRDT2_CAP]);
  const wireAnn = await encodeTagCodeFrame({ flags: TC_FLAG_FINAL, header: annHeaderA });
  const decodedAnn = await decodeTagCodeFrame(wireAnn);
  assert.deepEqual(decodedAnn.header.caps, [CRDT2_CAP]);

  // Exchange announces so B emits MANIFEST_REQ upon seeing newer digest
  await syncA.handleAnnounce("node-b", "web", "blue", { header: syncB.buildAnnounceHeader() });
  const annResB = await syncB.handleAnnounce("node-a", "web", "blue", decodedAnn);
  assert.equal(annResB.ok, true);
  assert.equal(syncB.isPeerCrdt2("node-a"), true);
  assert.equal(framesB.length, 1);
  assert.equal(framesB[0].msgType, MESH_MSG_TAG_CODE_MANIFEST_REQ);

  // A serves multi-chunk MANIFEST_RES (each chunk <= 48 KiB), B reassembles
  const reqResA = await syncA.handleManifestReq("node-b", "web", "blue", framesB[0].frame);
  assert.equal(reqResA.ok, true);
  assert.ok(reqResA.chunksSent >= 2, `Expected multi-chunk manifest, got ${reqResA.chunksSent}`);
  const resFrames = framesA.filter((f) => f.msgType === MESH_MSG_TAG_CODE_MANIFEST_RES);
  assert.equal(resFrames.length, reqResA.chunksSent);
  for (const rf of resFrames) {
    assert.ok(rf.frame.body.byteLength <= SYNC_CHUNK_BYTES);
    const r = syncB.handleManifestRes("node-a", "web", "blue", rf.frame);
    assert.equal(r.ok, true);
  }
  assert.equal(syncB.getRegister("blue").size, 450);
  assert.equal(mergedOnB.length, 1);

  // Concurrent different-file saves on A and B both survive
  framesA.length = 0;
  framesB.length = 0;
  const hOnlyA = hashText("from A");
  const hOnlyB = hashText("from B");
  const cA = await syncA.commitLocalChanges(
    [{ path: "lib/only_a.ex", sha256: hOnlyA, size: 6, kind: "text" }],
    { docKey: "dk-a", committedNormalizedSha: hOnlyA }
  );
  const cB = await syncB.commitLocalChanges(
    [{ path: "lib/only_b.ex", sha256: hOnlyB, size: 6, kind: "text" }],
    { docKey: "dk-b", committedNormalizedSha: hOnlyB }
  );
  assert.equal(cA.ok, true);
  assert.equal(cB.ok, true);
  assert.equal(framesA[0].msgType, MESH_MSG_TAG_CODE_DELTA);
  assert.equal(framesB[0].msgType, MESH_MSG_TAG_CODE_DELTA);

  assert.equal(syncB.handleRegisterDelta("node-a", "web", "blue", framesA[0].frame).ok, true);
  assert.equal(syncA.handleRegisterDelta("node-b", "web", "blue", framesB[0].frame).ok, true);

  const finalA = syncA.getRegister("blue");
  const finalB = syncB.getRegister("blue");
  assert.equal(finalA.get("lib/only_a.ex").sha256, hOnlyA);
  assert.equal(finalA.get("lib/only_a.ex").docKey, "dk-a");
  assert.equal(finalA.get("lib/only_b.ex").sha256, hOnlyB);
  assert.equal(finalB.get("lib/only_a.ex").sha256, hOnlyA);
  assert.equal(finalB.get("lib/only_b.ex").sha256, hOnlyB);
  assert.equal(computeManifestDigest(finalA), computeManifestDigest(finalB));

  // Missing blobs deduplicates hInit across 450 files and excludes already-held hashes
  const missing = syncB.getMissingBlobs(new Set([hInit, hOnlyB]), "blue");
  assert.deepEqual(missing, [{ path: "lib/only_a.ex", sha256: hOnlyA, size: 6, kind: "text" }]);

  // commitLocalChanges enforces limits atomically without mutating register or sending deltas
  framesA.length = 0;
  const badCommitPath = await syncA.commitLocalChanges([{ path: ".env", sha256: hOnlyA, size: 6, kind: "text" }]);
  assert.equal(badCommitPath.ok, false);
  assert.equal(badCommitPath.code, "limit_path");
  const badCommitSize = await syncA.commitLocalChanges([{ path: "lib/huge.bin", sha256: hOnlyA, size: MAX_SYNC_FILE_BYTES + 1, kind: "binary" }]);
  assert.equal(badCommitSize.ok, false);
  assert.equal(badCommitSize.code, "limit_file");
  assert.equal(framesA.length, 0);
  assert.equal(syncA.getRegister("blue").has("lib/huge.bin"), false);

  syncA.destroy();
  syncB.destroy();
});

test("createManifestSync enforces role ACL, cross-tag isolation, strict rebaseEpoch equality, and crdt2 version gate", async () => {
  const verifiedEpochs = new Map([["blue", 2], ["green", 1]]);
  const policy = {
    mode: "blue-green",
    activeVariant: "blue",
    nodeSlots: { "node-a": "blue", "node-b": "blue", "node-g": "green", "node-old": "blue", "node-db": "blue" },
  };
  const sent = [];
  const mismatches = [];
  const sync = createManifestSync({
    localNodeId: "node-a",
    getRoutingPolicy: () => policy,
    getLocalTag: () => "blue",
    getVerifiedRebaseEpoch: (tag) => verifiedEpochs.get(tag) ?? 0,
    sendFrame: (peerId, msgType, frame) => sent.push({ peerId, msgType, frame }),
    onProtocolMismatch: (info) => mismatches.push(info),
  });

  const h = hashText("payload");
  const goodDelta = {
    header: {
      tag: "blue",
      rebaseEpoch: 2,
      entries: { "lib/ok.ex": { lamport: 1, nodeId: "node-b", sha256: h, size: 7, kind: "text" } },
    },
  };

  // 1. db role dropped everywhere before processing
  assert.equal((await sync.handleAnnounce("node-db", "db", "blue", { header: { tag: "blue", rebaseEpoch: 2, digest: EMPTY_CODE_HASH, caps: [CRDT2_CAP] } })).reason, "role_denied");
  assert.equal((await sync.handleManifestReq("node-db", "db", "blue", { header: { tag: "blue", rebaseEpoch: 2 } })).reason, "role_denied");
  assert.equal(sync.handleManifestRes("node-db", "db", "blue", goodDelta).reason, "role_denied");
  assert.equal(sync.handleRegisterDelta("node-db", "db", "blue", goodDelta).reason, "role_denied");
  assert.equal(await sync.sendAnnounce("node-db", "db"), false);
  assert.equal(sent.length, 0);

  // 2. Stage A proto1 peer triggers onProtocolMismatch and NEVER receives non-ANNOUNCE frames
  const oldAnn = await sync.handleAnnounce("node-old", "web", "blue", {
    header: { tag: "blue", rebaseEpoch: 2, codeHash: EMPTY_CODE_HASH, caps: ["deflate-raw", "delta1", "proto1"] },
  });
  assert.equal(oldAnn.reason, "protocol_mismatch");
  assert.equal(sync.isPeerCrdt2("node-old"), false);
  assert.equal(mismatches.length, 1);
  assert.equal(mismatches[0].peerId, "node-old");
  assert.equal(sent.length, 0);

  // Committing locally must NEVER emit delta to node-old
  assert.equal((await sync.commitLocalChanges([{ path: "lib/local.ex", sha256: h, size: 7, kind: "text" }])).ok, true);
  assert.equal(sent.filter((s) => s.peerId === "node-old").length, 0);
  // ANNOUNCE 0x0a IS allowed to Stage A peer so Stage A displays reload banner
  assert.equal(await sync.sendAnnounce("node-old", "web"), true);
  assert.equal(sent[sent.length - 1].msgType, MESH_MSG_TAG_CODE_ANNOUNCE);
  sent.length = 0;

  // Non-ANNOUNCE inbound from non-crdt2 peer rejected
  assert.equal((await sync.handleManifestReq("node-old", "web", "blue", { header: { tag: "blue", rebaseEpoch: 2 } })).reason, "protocol_mismatch");
  assert.equal(sync.handleRegisterDelta("node-old", "web", "blue", goodDelta).reason, "protocol_mismatch");
  assert.equal(sent.length, 0);

  // 3. Register verified crdt2 peer node-b on blue and node-g on green
  assert.equal((await sync.handleAnnounce("node-b", "web", "blue", {
    header: { tag: "blue", rebaseEpoch: 2, digest: EMPTY_CODE_HASH, caps: [CRDT2_CAP] },
  })).ok, true);
  assert.equal((await sync.handleAnnounce("node-g", "web", "green", {
    header: { tag: "green", rebaseEpoch: 1, digest: EMPTY_CODE_HASH, caps: [CRDT2_CAP] },
  })).ok, true);

  // Cross-tag spoof from node-g claiming blue (even passing peerVariant blue!) rejected against routingPolicy
  assert.equal((await sync.handleAnnounce("node-g", "web", "blue", {
    header: { tag: "blue", rebaseEpoch: 2, digest: EMPTY_CODE_HASH, caps: [CRDT2_CAP] },
  })).reason, "cross_tag_denied");
  assert.equal(sync.handleRegisterDelta("node-g", "web", "blue", goodDelta).reason, "cross_tag_denied");
  assert.equal(sync.handleRegisterDelta("node-g", "web", "green", {
    header: { tag: "green", rebaseEpoch: 1, entries: { "lib/g.ex": { lamport: 1, nodeId: "node-g", sha256: h, size: 7, kind: "text" } } },
  }).reason, "wrong_local_tag");

  // 4. STRICT rebaseEpoch equality (reject < 2 AND > 2, accept === 2)
  assert.equal(sync.handleRegisterDelta("node-b", "web", "blue", { header: { ...goodDelta.header, rebaseEpoch: 1 } }).reason, "epoch_mismatch");
  assert.equal(sync.handleRegisterDelta("node-b", "web", "blue", { header: { ...goodDelta.header, rebaseEpoch: 3 } }).reason, "epoch_mismatch");
  assert.equal((await sync.handleManifestReq("node-b", "web", "blue", { header: { tag: "blue", rebaseEpoch: 1 } })).reason, "epoch_mismatch");
  assert.equal((await sync.handleManifestReq("node-b", "web", "blue", { header: { tag: "blue", rebaseEpoch: 3 } })).reason, "epoch_mismatch");
  assert.equal(sync.handleRegisterDelta("node-b", "web", "blue", goodDelta).ok, true);
  assert.equal(sync.getRegister("blue").has("lib/ok.ex"), true);

  // 5. applyVerifiedRebase advances epoch strictly and rejects old epoch frames immediately
  assert.equal(sync.applyVerifiedRebase({ tag: "blue", rebaseEpoch: 2, entries: new Map() }).reason, "stale_rebase_epoch");
  assert.equal(sync.applyVerifiedRebase({ tag: "blue", rebaseEpoch: 3, entries: null }).reason, "LIVE_UNKNOWN");
  const reb = sync.applyVerifiedRebase({
    tag: "blue",
    rebaseEpoch: 3,
    entries: { "lib/rebased.ex": { lamport: 1, nodeId: "ctrl-1", sha256: h, size: 7, kind: "text" } },
  });
  assert.equal(reb.ok, true);
  assert.equal(sync.getRegister("blue").has("lib/ok.ex"), false);
  assert.equal(sync.getRegister("blue").has("lib/rebased.ex"), true);
  assert.equal(sync.handleRegisterDelta("node-b", "web", "blue", goodDelta).reason, "epoch_mismatch");

  sync.destroy();
});

test("createManifestSync preserves reload disk-hash guard, LIVE_UNKNOWN guard, and joinSettleMs = 3000", async () => {
  const clock = makeFakeClock();
  const policy = { mode: "blue-green", activeVariant: "blue", nodeSlots: { "node-g": "green", "node-live": "blue" } };
  const standby = createManifestSync({
    localNodeId: "node-g",
    getRoutingPolicy: () => policy,
    getLocalTag: () => "green",
    getVerifiedRebaseEpoch: () => 0,
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  // Standby starts with LIVE_UNKNOWN true when live tag state is unknown
  assert.equal(JOIN_SETTLE_MS, 3000);
  assert.equal(standby.isLiveUnknown(), true);

  // Reload disk-hash guard refuses persisted state when local diskDigest differs
  const h1 = hashText("persisted");
  const persisted = { "lib/staged.ex": { lamport: 2, nodeId: "node-g", sha256: h1, size: 9, kind: "text" } };
  const expectedDigest = computeManifestDigest(persisted);
  const badAdopt = standby.setLocalState({
    tag: "green",
    rebaseEpoch: 0,
    entries: persisted,
    diskDigest: hashText("different-disk"),
  });
  assert.equal(badAdopt.ok, false);
  assert.equal(badAdopt.adopted, false);
  assert.equal(badAdopt.reason, "disk_digest_mismatch");
  assert.equal(standby.getRegister("green").size, 0);

  // Join settle waits full 3000ms and still keeps LIVE_UNKNOWN when no live peer announces
  standby.beginJoinSettle({ expectedPeerIds: ["node-live"] });
  assert.equal(standby.isJoinSettled(), false);
  clock.advance(2999);
  assert.equal(standby.isJoinSettled(), false);
  clock.advance(1);
  assert.equal(standby.isJoinSettled(), true);
  assert.equal(standby.isLiveUnknown(), true);

  // Once verified live crdt2 peer announces, LIVE_UNKNOWN clears
  const liveAnn = await standby.handleAnnounce("node-live", "web", "blue", {
    header: { tag: "blue", rebaseEpoch: 0, digest: expectedDigest, caps: [CRDT2_CAP] },
  });
  assert.equal(liveAnn.ok, true);
  assert.equal(standby.isLiveUnknown(), false);

  // Matching diskDigest adopts persisted state cleanly
  const okAdopt = standby.setLocalState({
    tag: "green",
    rebaseEpoch: 0,
    entries: persisted,
    diskDigest: expectedDigest,
  });
  assert.equal(okAdopt.ok, true);
  assert.equal(okAdopt.adopted, true);
  assert.equal(standby.getRegister("green").get("lib/staged.ex").sha256, h1);

  standby.destroy();
  assert.equal(clock.pendingCount(), 0);
});

// ============================================================================
// Part 3 createBlobFetch Tests
// ============================================================================

test("createBlobFetch transfers multi-chunk and empty blobs with sequential headers and SHA-256 verification", async () => {
  const payload = makeBytes(120 * 1024, 13);
  const payloadHash = sha256HexSync(payload);
  const emptyBytes = new Uint8Array(0);
  const emptyHash = EMPTY_CODE_HASH;
  const store = new Map([
    [payloadHash, payload],
    [emptyHash, emptyBytes],
  ]);

  const observedChunks = [];
  let server;
  let client;

  server = createBlobFetch({
    readLocalFileByHash: async (sha) => store.get(sha) ?? null,
    sendFrame: async (peerId, msgType, frame) => {
      assert.equal(msgType, MESH_MSG_TAG_CODE_FILES_CHUNK);
      observedChunks.push(frame);
      await client.handleBlobChunk("peer-srv", "web", "blue", frame);
    },
    verifyPeerAllowed: ({ peerId, tag, rebaseEpoch }) => peerId === "peer-cli" && tag === "blue" && rebaseEpoch === 2,
  });

  client = createBlobFetch({
    sendFrame: async (peerId, msgType, frame) => {
      assert.equal(msgType, MESH_MSG_TAG_CODE_FILES_REQ);
      await server.handleBlobReq("peer-cli", "web", "blue", frame);
    },
    verifyPeerAllowed: ({ peerId, tag, rebaseEpoch }) => peerId === "peer-srv" && tag === "blue" && rebaseEpoch === 2,
  });

  const got = await client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 2,
    wants: [
      { path: "priv/static/app.bin", sha256: payloadHash, size: payload.byteLength },
      { path: "lib/empty.ex", sha256: emptyHash, size: 0 },
    ],
  });

  assert.deepEqual(got.get(payloadHash), payload);
  assert.deepEqual(got.get(emptyHash), emptyBytes);
  assert.equal(client.getInFlightCount(), 0);

  // Verify 120 KiB split into 3 sequential chunks <= 48 KiB + 1 empty chunk
  const binChunks = observedChunks.filter((c) => c.header.sha256 === payloadHash);
  assert.equal(binChunks.length, 3);
  assert.deepEqual(
    binChunks.map((c) => ({ offset: c.header.offset, len: c.body.byteLength, total: c.header.totalBytes, final: c.header.final })),
    [
      { offset: 0, len: SYNC_CHUNK_BYTES, total: payload.byteLength, final: false },
      { offset: SYNC_CHUNK_BYTES, len: SYNC_CHUNK_BYTES, total: payload.byteLength, final: false },
      { offset: SYNC_CHUNK_BYTES * 2, len: payload.byteLength - SYNC_CHUNK_BYTES * 2, total: payload.byteLength, final: true },
    ]
  );

  // Constructor guards on chunkBytes > 128 KiB and maxFileBytes > 2 MiB
  assert.throws(() => createBlobFetch({ chunkBytes: MAX_BLOB_FRAME_BYTES + 1 }), RangeError);
  assert.throws(() => createBlobFetch({ chunkBytes: 0 }), RangeError);
  assert.throws(() => createBlobFetch({ maxFileBytes: MAX_SYNC_FILE_BYTES + 1 }), RangeError);

  server.destroy();
  client.destroy();
});

test("createBlobFetch enforces read-boundary isSyncablePath, role/tag/epoch gates, and maxFileBytes on serve side", async () => {
  const secretBytes = makeBytes(32, 9);
  const secretHash = sha256HexSync(secretBytes);
  const bigBytes = makeBytes(MAX_SYNC_FILE_BYTES + 1, 3);
  const bigHash = sha256HexSync(bigBytes);
  let readCalls = 0;
  const sent = [];

  const server = createBlobFetch({
    readLocalFileByHash: async (sha) => {
      readCalls += 1;
      if (sha === secretHash) return secretBytes;
      if (sha === bigHash) return bigBytes;
      return null;
    },
    sendFrame: async (peerId, msgType, frame) => sent.push({ peerId, msgType, frame }),
    verifyPeerAllowed: ({ peerId, tag, rebaseEpoch }) => peerId === "peer-ok" && tag === "blue" && rebaseEpoch === 1,
  });

  // 1. db role dropped before verifyPeerAllowed or read
  assert.equal((await server.handleBlobReq("peer-ok", "db", "blue", {
    header: { reqId: "r1", tag: "blue", rebaseEpoch: 1, wants: [{ path: "lib/a.ex", sha256: secretHash }] },
  })).reason, "role_denied");
  assert.equal(readCalls, 0);
  assert.equal(sent.length, 0);

  // 2. Wrong epoch (< 1 or > 1) or wrong tag denied before read
  assert.equal((await server.handleBlobReq("peer-ok", "web", "blue", {
    header: { reqId: "r2", tag: "blue", rebaseEpoch: 0, wants: [{ path: "lib/a.ex", sha256: secretHash }] },
  })).reason, "peer_denied");
  assert.equal((await server.handleBlobReq("peer-ok", "web", "blue", {
    header: { reqId: "r3", tag: "blue", rebaseEpoch: 2, wants: [{ path: "lib/a.ex", sha256: secretHash }] },
  })).reason, "peer_denied");
  assert.equal(readCalls, 0);

  // 3. Non-syncable paths NEVER invoke readLocalFileByHash
  for (const badPath of ["../etc/passwd", ".env", ".git/config", "_build/dev/secret"]) {
    sent.length = 0;
    const res = await server.handleBlobReq("peer-ok", "web", "blue", {
      header: { reqId: "r-bad", tag: "blue", rebaseEpoch: 1, wants: [{ path: badPath, sha256: secretHash }] },
    });
    assert.equal(res.ok, true);
    assert.equal(res.servedCount, 0);
    assert.equal(readCalls, 0, `readLocalFileByHash must NOT be called for ${badPath}`);
    assert.equal(sent[0].frame.header.error, "PATH_DENIED");
  }

  // 4. Oversize blob (> 2 MiB) refused with TOO_LARGE
  sent.length = 0;
  await server.handleBlobReq("peer-ok", "web", "blue", {
    header: { reqId: "r-big", tag: "blue", rebaseEpoch: 1, wants: [{ path: "priv/big.bin", sha256: bigHash }] },
  });
  assert.equal(readCalls, 1);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].frame.header.error, "TOO_LARGE");

  // 5. Resolved non-syncable path from readLocalFileByHash and local hash mutation rejected
  const serverExtra = createBlobFetch({
    readLocalFileByHash: async (sha) =>
      sha === secretHash ? { path: ".env.local", bytes: secretBytes } : makeBytes(32, 99),
    sendFrame: async (peerId, msgType, frame) => sent.push({ peerId, msgType, frame }),
    verifyPeerAllowed: () => true,
  });
  sent.length = 0;
  await serverExtra.handleBlobReq("peer-ok", "web", "blue", {
    header: { reqId: "r-res", tag: "blue", rebaseEpoch: 1, wants: [{ path: "lib/safe.ex", sha256: secretHash }] },
  });
  assert.equal(sent[0].frame.header.error, "PATH_DENIED");
  sent.length = 0;
  await serverExtra.handleBlobReq("peer-ok", "web", "blue", {
    header: { reqId: "r-mut", tag: "blue", rebaseEpoch: 1, wants: [{ path: "lib/safe.ex", sha256: bigHash }] },
  });
  assert.equal(sent[0].frame.header.error, "HASH_MISMATCH");

  serverExtra.destroy();
  server.destroy();
});

test("createBlobFetch deduplicates in-flight sha256 requests and rejects tampered chunks and oversize totalBytes", async () => {
  const bytesA = makeBytes(70 * 1024, 5);
  const hashA = sha256HexSync(bytesA);
  const bytesB = makeBytes(16 * 1024, 11);
  const hashB = sha256HexSync(bytesB);

  const wireReqs = [];
  const client = createBlobFetch({
    sendFrame: async (peerId, msgType, frame) => {
      wireReqs.push(frame);
    },
    verifyPeerAllowed: ({ peerId, tag, rebaseEpoch }) => peerId === "peer-srv" && tag === "blue" && rebaseEpoch === 0,
  });

  // Start two concurrent fetches sharing hashA plus one unique hashB
  const p1 = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [
      { path: "lib/a1.ex", sha256: hashA, size: bytesA.byteLength },
      { path: "lib/a2.ex", sha256: hashA, size: bytesA.byteLength },
    ],
  });
  const p2 = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [
      { path: "lib/a_dup.ex", sha256: hashA, size: bytesA.byteLength },
      { path: "lib/b.ex", sha256: hashB, size: bytesB.byteLength },
    ],
  });

  // Yield once for async checkPeer + sendFrame
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(wireReqs.length, 2);
  assert.deepEqual(wireReqs[0].header.wants.map((w) => w.sha256), [hashA]);
  assert.deepEqual(wireReqs[1].header.wants.map((w) => w.sha256), [hashB]);
  assert.equal(client.getInFlightCount(), 2);

  // Deliver chunks for hashA and hashB
  const reqIdA = wireReqs[0].header.reqId;
  const reqIdB = wireReqs[1].header.reqId;
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: reqIdA, tag: "blue", rebaseEpoch: 0, sha256: hashA, offset: 0, totalBytes: bytesA.byteLength, final: false },
    body: bytesA.subarray(0, SYNC_CHUNK_BYTES),
  });
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: reqIdA, tag: "blue", rebaseEpoch: 0, sha256: hashA, offset: SYNC_CHUNK_BYTES, totalBytes: bytesA.byteLength, final: true },
    body: bytesA.subarray(SYNC_CHUNK_BYTES),
  });
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: reqIdB, tag: "blue", rebaseEpoch: 0, sha256: hashB, offset: 0, totalBytes: bytesB.byteLength, final: true },
    body: bytesB,
  });

  const [res1, res2] = await Promise.all([p1, p2]);
  assert.deepEqual(res1.get(hashA), bytesA);
  assert.deepEqual(res2.get(hashA), bytesA);
  assert.deepEqual(res2.get(hashB), bytesB);
  assert.notEqual(res1.get(hashA), res2.get(hashA));

  // Tampered chunk fails mandatory crypto.subtle SHA-256 check
  wireReqs.length = 0;
  const pTamper = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/corrupt.ex", sha256: hashB, size: bytesB.byteLength }],
  });
  await Promise.resolve();
  await Promise.resolve();
  const corrupt = bytesB.slice();
  corrupt[100] ^= 0xff;
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hashB, offset: 0, totalBytes: corrupt.byteLength, final: true },
    body: corrupt,
  });
  await assert.rejects(pTamper, /BLOB_HASH_MISMATCH/);

  // Forged totalBytes > maxFileBytes rejected immediately
  wireReqs.length = 0;
  const pOver = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/over.ex", sha256: hashB }],
  });
  await Promise.resolve();
  await Promise.resolve();
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hashB, offset: 0, totalBytes: MAX_SYNC_FILE_BYTES + 1, final: false },
    body: bytesB,
  });
  await assert.rejects(pOver, /BLOB_LIMIT_EXCEEDED/);

  // Oversize frame (> 128 KiB), invalid offset, and truncated final chunk all rejected
  wireReqs.length = 0;
  const pBigFrame = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/bigframe.bin", sha256: hashA }],
  });
  await Promise.resolve();
  await Promise.resolve();
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hashA, offset: 0, totalBytes: MAX_BLOB_FRAME_BYTES + 1, final: true },
    body: new Uint8Array(MAX_BLOB_FRAME_BYTES + 1),
  });
  await assert.rejects(pBigFrame, /BLOB_FRAME_TOO_LARGE/);

  wireReqs.length = 0;
  const pBadOff = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/badoff.ex", sha256: hashB, size: bytesB.byteLength }],
  });
  await Promise.resolve();
  await Promise.resolve();
  // Spoofed peer chunk ignored without aborting real transfer
  const spoofRes = await client.handleBlobChunk("peer-rogue", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hashB, offset: 0, totalBytes: bytesB.byteLength, final: true },
    body: bytesB,
  });
  assert.equal(spoofRes.ok, false);
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hashB, offset: 10, totalBytes: bytesB.byteLength, final: false },
    body: bytesB.subarray(10),
  });
  await assert.rejects(pBadOff, /BLOB_OFFSET_INVALID/);

  wireReqs.length = 0;
  const pTrunc = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/trunc.ex", sha256: hashB, size: bytesB.byteLength }],
  });
  await Promise.resolve();
  await Promise.resolve();
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hashB, offset: 0, totalBytes: bytesB.byteLength, final: true },
    body: bytesB.subarray(0, 100),
  });
  await assert.rejects(pTrunc, /BLOB_TRUNCATED/);

  client.destroy();
});

test("createBlobFetch handles timeout, AbortSignal with shared waiter, and destroy cleanup", async () => {
  const clock = makeFakeClock();
  const data = makeBytes(1024, 21);
  const hash = sha256HexSync(data);
  const wireReqs = [];

  const client = createBlobFetch({
    sendFrame: async (peerId, msgType, frame) => wireReqs.push(frame),
    verifyPeerAllowed: () => true,
    timeoutMs: 5000,
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  // 1. Timeout rejects cleanly
  const pTimeout = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/slow.ex", sha256: hash, size: data.byteLength }],
  });
  await Promise.resolve();
  await Promise.resolve();
  clock.advance(5000);
  await assert.rejects(pTimeout, /BLOB_TIMEOUT/);
  assert.equal(client.getInFlightCount(), 0);

  // 2. AbortController on one waiter preserves shared fetch for second waiter
  wireReqs.length = 0;
  const ac = new AbortController();
  const pAborted = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/shared.ex", sha256: hash, size: data.byteLength }],
    signal: ac.signal,
  });
  const pKeeper = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/shared.ex", sha256: hash, size: data.byteLength }],
  });
  await Promise.resolve();
  await Promise.resolve();
  ac.abort();
  await assert.rejects(pAborted, /BLOB_FETCH_ABORTED/);
  assert.equal(client.getInFlightCount(), 1);
  await client.handleBlobChunk("peer-srv", "web", "blue", {
    header: { reqId: wireReqs[0].header.reqId, tag: "blue", rebaseEpoch: 0, sha256: hash, offset: 0, totalBytes: data.byteLength, final: true },
    body: data,
  });
  const kept = await pKeeper;
  assert.deepEqual(kept.get(hash), data);

  // 2b. Aborting the sole waiter cancels the in-flight entry cleanly
  const acSole = new AbortController();
  const pSole = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/sole.ex", sha256: hash, size: data.byteLength }],
    signal: acSole.signal,
  });
  await Promise.resolve();
  await Promise.resolve();
  acSole.abort();
  await assert.rejects(pSole, /BLOB_FETCH_ABORTED/);
  assert.equal(client.getInFlightCount(), 0);

  // 3. destroy rejects all in-flight fetches and clears timers
  const pDestroy = client.fetchBlobs({
    peerId: "peer-srv",
    tag: "blue",
    rebaseEpoch: 0,
    wants: [{ path: "lib/d.ex", sha256: hash, size: data.byteLength }],
  });
  await Promise.resolve();
  await Promise.resolve();
  client.destroy();
  await assert.rejects(pDestroy, /BLOB_FETCH_DESTROYED/);
  assert.equal(client.getInFlightCount(), 0);
  assert.equal(clock.pendingCount(), 0);
});

// ============================================================================
// Part 4 Static LOC Ceiling and Zero Banned Punctuation Audit
// ============================================================================

test("Static audit verifies LOC targets and zero banned punctuation in manifest_sync.js and blob_fetch.js", () => {
  const targets = [
    ["public/__phx/cluster/manifest_sync.js", 360],
    ["public/__phx/cluster/blob_fetch.js", 320],
  ];
  for (const [rel, maxTarget] of targets) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const lines = src.split("\n");
    const loc = lines.length - (src.endsWith("\n") ? 1 : 0);
    assert.ok(loc <= 650, `${rel} exceeded 650 hard ceiling (${loc} LOC)`);
    assert.ok(loc <= maxTarget, `${rel} exceeded target ${maxTarget} LOC (${loc} LOC)`);
    assert.equal(BANNED_PUNCT_RE.test(src), false, `Banned punctuation found in ${rel}`);
    for (const line of lines) {
      const trimmed = line.trim();
      if (trimmed.startsWith("//")) {
        assert.equal(trimmed.includes(":"), false, `Prose colon found in comment of ${rel}`);
      }
    }
    const strings = src.match(/(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)/g) || [];
    for (const lit of strings) {
      assert.equal(lit.includes(":"), false, `Colon found in string literal ${lit} of ${rel}`);
    }
  }
});
