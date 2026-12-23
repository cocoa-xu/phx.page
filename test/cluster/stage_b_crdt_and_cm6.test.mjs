import test from "node:test";
import assert from "node:assert/strict";
import * as Y from "../../public/vendor/yjs.min.mjs";
import * as CM from "../../public/vendor/cm6.min.mjs";
import { utf8Enc, sha256HexSync } from "../../public/__phx/cluster/code_sync_paths.js";
import {
  MESH_MSG_TAG_CODE_CRDT,
  normalizeCrlf,
  buildDocKey,
  parseDocKey,
  buildBaseSeedUpdate,
  validateIncomingYjsUpdate,
  encodeCrdtFrame,
  decodeCrdtFrame,
  createCrdtBufferSync,
} from "../../public/__phx/cluster/crdt_buffer_sync.js";
import {
  loadYjsAndCm6,
  createHistoryCompartment,
  isRemoteYjsTransaction,
  isRemoteYjsUpdate,
  bindEditorToYjsBuffer,
} from "../../public/__phx/ide/editor/cm6_yjs_binding.js";

function extractViewPlugins(ext, out = []) {
  if (!ext) return out;
  if (Array.isArray(ext)) {
    for (const item of ext) extractViewPlugins(item, out);
  } else if (typeof ext.create === "function") {
    out.push(ext);
  }
  return out;
}

/**
 * Faithful headless CM6 view harness mirroring real EditorView plugin mount
 * and teardown on Compartment.reconfigure without needing JSDOM.
 */
function createHeadlessCmView({ doc, extensions, historyCompartment = null, onUpdate = null }) {
  const view = {
    state: CM.EditorState.create({ doc, extensions }),
    plugins: [],
    destroyed: false,
    _compPlugins: [],
    dispatch(spec) {
      const tr = spec && spec.state && spec.startState && spec.changes ? spec : view.state.update(spec);
      const prevState = view.state;
      const prevCompVal = historyCompartment ? historyCompartment.get(prevState) : null;
      view.state = tr.state;
      const nextCompVal = historyCompartment ? historyCompartment.get(view.state) : null;

      if (historyCompartment && prevCompVal !== nextCompVal) {
        for (const p of view._compPlugins) {
          if (typeof p.destroy === "function") p.destroy();
        }
        view._compPlugins = [];
        for (const vp of extractViewPlugins(nextCompVal)) {
          view._compPlugins.push(vp.create(view));
        }
      }

      const update = {
        view,
        state: tr.state,
        startState: prevState,
        changes: tr.changes,
        docChanged: tr.docChanged,
        selectionSet: Boolean(tr.selection),
        transactions: [tr],
      };
      for (const p of [...view.plugins, ...view._compPlugins]) {
        if (typeof p.update === "function") p.update(update);
      }
      if (onUpdate) onUpdate(update);
    },
    destroy() {
      if (view.destroyed) return;
      view.destroyed = true;
      for (const p of [...view.plugins, ...view._compPlugins]) {
        if (typeof p.destroy === "function") p.destroy();
      }
      view.plugins = [];
      view._compPlugins = [];
    },
  };
  return view;
}

function createMockMeshNetwork({ initialNowMs = 1000 } = {}) {
  let clockMs = initialNowMs;
  const nodes = new Map();
  let dropPredicate = null;
  let backpressurePredicate = null;
  const sentLog = [];

  function addNode(nodeId, { role = "web", tag = "blue", caps = ["crdt2"], rebaseEpochs = { blue: 0, green: 0 }, syncOpts = {} } = {}) {
    const abuses = [];
    const rebounds = [];
    const conflicts = [];
    const renames = [];
    const dirtyEvents = [];
    const peerMeta = { nodeId, role, effectiveTag: tag, caps };
    const verifiedMap = new Map(Object.entries(rebaseEpochs));

    const sync = createCrdtBufferSync({
      selfNodeId: nodeId,
      selfRole: role,
      verifiedRebaseEpochByTag: verifiedMap,
      now: () => clockMs,
      probeWaitMs: 30,
      reconcileIntervalMs: 0,
      getPeers: () => Array.from(nodes.values()).filter((n) => n.nodeId !== nodeId).map((n) => n.peerMeta),
      sendFrame: (toId, msgType, payload) => {
        sentLog.push({ from: nodeId, to: toId, msgType, byteLength: payload.byteLength });
        if (backpressurePredicate && backpressurePredicate(nodeId, toId, msgType, payload)) {
          return false;
        }
        if (dropPredicate && dropPredicate(nodeId, toId, msgType, payload)) {
          return true;
        }
        const target = nodes.get(toId);
        if (!target) return false;
        target.sync.handleIncomingFrame(nodeId, msgType, payload);
        return true;
      },
      onPeerAbuse: (peerId, reason) => abuses.push({ peerId, reason }),
      onBufferRebound: (p, buf) => rebounds.push({ path: p, docKey: buf.docKey, buf }),
      onExternalConflict: (p, info) => conflicts.push({ path: p, info }),
      onRemoteRename: (info) => renames.push(info),
      onDirtyChange: (p, info) => dirtyEvents.push({ path: p, ...info }),
      ...syncOpts,
    });

    const rec = { nodeId, peerMeta, verifiedMap, sync, abuses, rebounds, conflicts, renames, dirtyEvents };
    nodes.set(nodeId, rec);
    return rec;
  }

  return {
    addNode,
    sentLog,
    getNow: () => clockMs,
    advanceMs: (ms) => { clockMs += ms; },
    setDropPredicate: (fn) => { dropPredicate = fn; },
    setBackpressurePredicate: (fn) => { backpressurePredicate = fn; },
    destroyAll: () => {
      for (const n of nodes.values()) n.sync.destroy();
      nodes.clear();
    },
  };
}

test("docKey roundtrip, CRLF normalization, non-UTF-8 rejection, and concurrent clientID=0 zero-duplication merge", async () => {
  assert.equal(MESH_MSG_TAG_CODE_CRDT, 0x11);
  assert.equal(normalizeCrlf("a\r\nb\rc\n"), "a\nb\nc\n");

  const sha = sha256HexSync("hello\n");
  const dk = buildDocKey({ tag: "blue", rebaseEpoch: 3, genesisPath: "lib/demo.ex", genesisSha: sha });
  assert.deepEqual(parseDocKey(dk), {
    tag: "blue",
    rebaseEpoch: 3,
    genesisPath: "lib/demo.ex",
    genesisSha: sha,
    seedVersion: 1,
  });
  assert.equal(parseDocKey("not-json"), null);
  assert.equal(parseDocKey(JSON.stringify([2, "blue", 0, "lib/a.ex", sha])), null);
  assert.throws(() => buildDocKey({ tag: "blue", rebaseEpoch: 0, genesisPath: "../bad.ex", genesisSha: sha }));

  const net = createMockMeshNetwork();
  const a = net.addNode("node-a");
  const b = net.addNode("node-b");

  // Non-UTF-8 binary file is rejected and never creates a Y.Doc
  const binRes = await a.sync.openBuffer({
    path: "priv/static/logo.png",
    tag: "blue",
    rebaseEpoch: 0,
    rawBytes: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe]),
  });
  assert.equal(binRes.ok, false);
  assert.equal(binRes.reason, "non-utf8-binary");
  assert.equal(a.sync.getOpenBuffer("priv/static/logo.png"), null);

  // Partition network while both peers open the exact same CRLF file concurrently
  net.setDropPredicate(() => true);
  const rawCrlf = utf8Enc.encode("defmodule A do\r\n  def x, do: 1\r\nend\r\n");
  const openA = await a.sync.openBuffer({ path: "lib/a.ex", tag: "blue", rebaseEpoch: 0, rawBytes: rawCrlf });
  const openB = await b.sync.openBuffer({ path: "lib/a.ex", tag: "blue", rebaseEpoch: 0, rawBytes: rawCrlf });
  assert.equal(openA.ok, true);
  assert.equal(openB.ok, true);
  assert.equal(openA.docKey, openB.docKey);
  assert.equal(openA.buffer.dirty, false);
  assert.equal(openB.buffer.dirty, false);
  assert.equal(openA.buffer.getText().includes("\r"), false);
  assert.ok(openA.doc.clientID >= 1 && openB.doc.clientID >= 1);

  // Concurrent edits during partition
  openA.doc.transact(() => openA.yText.insert(0, "# Top A\n"), "local-a");
  openB.doc.transact(() => openB.yText.insert(openB.yText.length, "# End B\n"), "local-b");
  assert.equal(a.sync.getDirtyOpenCount("blue"), 1);
  assert.equal(b.sync.getDirtyOpenCount("blue"), 1);

  // Partition heals and peer connects -> StateVector sync merges with ZERO duplicated base text
  net.setDropPredicate(null);
  a.sync.onPeerConnected("node-b");

  const expected = "# Top A\ndefmodule A do\n  def x, do: 1\nend\n# End B\n";
  assert.equal(openA.buffer.getText(), expected);
  assert.equal(openB.buffer.getText(), expected);
  assert.equal(openA.buffer.getText().split("defmodule A do").length - 1, 1);

  net.destroyAll();
});

test("pre-apply clientID=0 tamper validation rejects forged updates BEFORE mutating liveDoc", async () => {
  const baseText = "IO.puts(:ok)\n";
  const seedLen = baseText.length;
  const seedBytes = buildBaseSeedUpdate(baseText);

  // Legitimate split seed item + delete passes allowSeedStructs=true
  const honest = new Y.Doc();
  honest.clientID = 55;
  Y.applyUpdate(honest, seedBytes, "base-seed");
  honest.getText("content").insert(7, "!");
  honest.getText("content").delete(0, 2);
  const fullHonest = Y.encodeStateAsUpdate(honest);
  assert.equal(
    validateIncomingYjsUpdate(fullHonest, {
      seedUtf16Length: seedLen,
      allowSeedStructs: true,
      expectedSeedText: baseText,
    }).ok,
    true
  );

  // Incremental clientID=0 struct rejected unconditionally
  const forgedExtend = new Y.Doc();
  forgedExtend.clientID = 0;
  forgedExtend.getText("content").insert(0, baseText);
  let extendDelta = null;
  forgedExtend.on("update", (u) => { extendDelta = u; });
  forgedExtend.getText("content").insert(seedLen, "# EVIL\n");

  assert.equal(validateIncomingYjsUpdate(extendDelta, { seedUtf16Length: seedLen, allowSeedStructs: false }).ok, false);
  assert.equal(
    validateIncomingYjsUpdate(extendDelta, { seedUtf16Length: seedLen, allowSeedStructs: true, expectedSeedText: baseText }).reason,
    "client0-clock-exceeds-seed-length"
  );

  // Forged Y.Map under clientID=0
  const forgedMap = new Y.Doc();
  forgedMap.clientID = 0;
  forgedMap.getMap("evil").set("x", 1);
  assert.equal(
    validateIncomingYjsUpdate(Y.encodeStateAsUpdate(forgedMap), { seedUtf16Length: seedLen, allowSeedStructs: true }).ok,
    false
  );

  // Forged ContentAny embed under clientID=0
  const forgedEmbed = new Y.Doc();
  forgedEmbed.clientID = 0;
  forgedEmbed.getText("content").insertEmbed(0, { bad: true });
  assert.equal(
    validateIncomingYjsUpdate(Y.encodeStateAsUpdate(forgedEmbed), { seedUtf16Length: seedLen, allowSeedStructs: true }).reason,
    "client0-non-seed-content-type"
  );

  // Tampered seed text within clock bounds
  const forgedText = new Y.Doc();
  forgedText.clientID = 0;
  forgedText.getText("content").insert(0, "TAMPERED_TXT!");
  assert.equal(
    validateIncomingYjsUpdate(Y.encodeStateAsUpdate(forgedText), {
      seedUtf16Length: seedLen,
      allowSeedStructs: true,
      expectedSeedText: baseText,
    }).reason,
    "client0-seed-text-mismatch"
  );

  // End-to-end ingress check verifies victim liveDoc is NOT mutated on rejected frames
  const net = createMockMeshNetwork();
  const victim = net.addNode("victim");
  net.addNode("attacker");
  const opened = await victim.sync.openBuffer({ path: "lib/app.ex", tag: "blue", rebaseEpoch: 0, rawBytes: baseText });
  const beforeBytes = Buffer.from(Y.encodeStateAsUpdate(opened.doc));

  const badYUpdate = encodeCrdtFrame(
    { kind: "y_update", tag: "blue", rebaseEpoch: 0, path: "lib/app.ex", docKey: opened.docKey },
    extendDelta
  );
  assert.equal(victim.sync.handleIncomingFrame("attacker", MESH_MSG_TAG_CODE_CRDT, badYUpdate), false);

  const unsolicitedSvRes = encodeCrdtFrame(
    { kind: "sv_res", tag: "blue", rebaseEpoch: 0, path: "lib/app.ex", docKey: opened.docKey, reqId: "fake" },
    Y.encodeStateAsUpdate(forgedText)
  );
  assert.equal(victim.sync.handleIncomingFrame("attacker", MESH_MSG_TAG_CODE_CRDT, unsolicitedSvRes), false);

  assert.equal(opened.buffer.getText(), baseText);
  assert.deepEqual(Buffer.from(Y.encodeStateAsUpdate(opened.doc)), beforeBytes);
  assert.equal(victim.abuses.length, 2);
  assert.equal(victim.abuses[0].reason, "forged-client0-in-incremental-update");
  assert.equal(victim.abuses[1].reason, "unsolicited-sv-res");

  honest.destroy();
  forgedExtend.destroy();
  forgedMap.destroy();
  forgedEmbed.destroy();
  forgedText.destroy();
  net.destroyAll();
});

test("late opener buf_probe joins active docKey even across prior checkpoint saves and syncs unsaved edits", async () => {
  const net = createMockMeshNetwork();
  const a = net.addNode("node-a");
  const b = net.addNode("node-b");

  // Peer A opens v1, edits to v2, saves checkpoint v2, then keeps typing unsaved v3
  const openA = await a.sync.openBuffer({ path: "lib/live.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "v1\n" });
  openA.doc.transact(() => openA.yText.insert(2, "_v2"), "local-a");
  assert.equal(openA.buffer.getText(), "v1_v2\n");
  const v2Sha = sha256HexSync("v1_v2\n");
  const cpA = a.sync.checkpointSave("lib/live.ex", {
    committedSha256: v2Sha,
    committedNormalizedSha: v2Sha,
    docKey: openA.docKey,
  });
  assert.equal(cpA.status, "checkpointed");
  assert.equal(openA.buffer.dirty, false);

  openA.doc.transact(() => openA.yText.insert(openA.yText.length, "unsaved_typing"), "local-a");
  assert.equal(openA.buffer.dirty, true);

  // Late opener Peer B reads v2 from disk -> buf_probe discovers Peer A's active v1 docKey!
  const openB = await b.sync.openBuffer({ path: "lib/live.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "v1_v2\n" });
  assert.equal(openB.ok, true);
  assert.equal(openB.docKey, openA.docKey);
  assert.equal(openB.buffer.getText(), "v1_v2\nunsaved_typing");
  assert.equal(openB.buffer.dirty, true);

  net.destroyAll();
});

test("save-as-checkpoint preserves live Y.Doc, in-flight keystrokes, delete-only dirty tracking, and external conflict rules", async () => {
  const net = createMockMeshNetwork();
  const a = net.addNode("node-a");
  const b = net.addNode("node-b");

  const openA = await a.sync.openBuffer({ path: "lib/home.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "hello world\n" });
  const openB = await b.sync.openBuffer({ path: "lib/home.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "hello world\n" });
  const docRefB = openB.doc;

  // Delete-only edit test on Peer A (StateVector does NOT change, sha256 dirty DOES!)
  const svBeforeDel = Buffer.from(Y.encodeStateVector(openA.doc));
  openA.doc.transact(() => openA.yText.delete(5, 6), "local-a");
  assert.equal(Buffer.from(Y.encodeStateVector(openA.doc)).equals(svBeforeDel), true);
  assert.equal(openA.buffer.getText(), "hello\n");
  assert.equal(openA.buffer.dirty, true);
  assert.equal(a.sync.getDirtyOpenCount("blue"), 1);

  // Peer A saves checkpoint "hello\n" while Peer B concurrently types an in-flight suffix (temporarily partitioned)
  const committedSha = sha256HexSync("hello\n");
  net.setDropPredicate(() => true);
  openB.doc.transact(() => openB.yText.insert(openB.yText.length, "peer_b_wip"), "local-b");
  net.setDropPredicate(null);

  const resA = a.sync.checkpointSave("lib/home.ex", {
    committedSha256: committedSha,
    committedNormalizedSha: committedSha,
    docKey: openA.docKey,
  });
  const resB = b.sync.checkpointSave("lib/home.ex", {
    committedSha256: committedSha,
    committedNormalizedSha: committedSha,
    docKey: openA.docKey,
  });

  assert.equal(resA.status, "checkpointed");
  assert.equal(resA.dirty, false);
  assert.equal(resB.status, "checkpointed");
  assert.equal(resB.dirty, true);
  assert.equal(b.sync.getOpenBuffer("lib/home.ex").doc, docRefB, "Same-doc checkpoint MUST NOT destroy live Y.Doc");
  assert.equal(openB.buffer.getText(), "hello\npeer_b_wip");

  // External commit (no docKey) on clean Peer A rebinds cleanly; on dirty Peer B triggers onExternalConflict!
  const extText = "external_ai_write\n";
  const extSha = sha256HexSync(extText);
  const extA = a.sync.checkpointSave("lib/home.ex", { committedSha256: extSha, committedNormalizedSha: extSha, rawBytes: extText });
  const extB = b.sync.checkpointSave("lib/home.ex", { committedSha256: extSha, committedNormalizedSha: extSha, rawBytes: extText });

  assert.equal(extA.status, "rebound");
  assert.equal(a.rebounds.length, 1);
  assert.equal(a.sync.getOpenBuffer("lib/home.ex").getText(), extText);
  assert.equal(a.sync.getOpenBuffer("lib/home.ex").dirty, false);

  assert.equal(extB.status, "conflict");
  assert.equal(b.conflicts.length, 1);
  assert.equal(b.sync.getOpenBuffer("lib/home.ex").getText(), "hello\npeer_b_wip");

  net.destroyAll();
});

test("split docKey convergence via 10s reconcile tick and checkpoint commit, backpressure resync, and rename", async () => {
  const net = createMockMeshNetwork();
  const a = net.addNode("node-a");
  const b = net.addNode("node-b");

  // Force two distinct docKeys on same path during a partition
  net.setDropPredicate(() => true);
  const textA = "alpha_v1\n";
  const textB = "beta_v2\n";
  const shaA = sha256HexSync(textA);
  const shaB = sha256HexSync(textB);
  const dkA = buildDocKey({ tag: "blue", rebaseEpoch: 0, genesisPath: "lib/split.ex", genesisSha: shaA });
  const dkB = buildDocKey({ tag: "blue", rebaseEpoch: 0, genesisPath: "lib/split.ex", genesisSha: shaB });
  const [lowNode, lowText, highNode, highText] = dkA < dkB ? [a, textA, b, textB] : [b, textB, a, textA];

  const openLow = await lowNode.sync.openBuffer({ path: "lib/split.ex", tag: "blue", rebaseEpoch: 0, rawBytes: lowText });
  const openHigh = await highNode.sync.openBuffer({ path: "lib/split.ex", tag: "blue", rebaseEpoch: 0, rawBytes: highText });
  assert.notEqual(openLow.docKey, openHigh.docKey);
  assert.ok(openLow.docKey < openHigh.docKey);

  // Partition heals -> 10s reconcile tick converges clean highNode onto canonical lower docKey
  net.setDropPredicate(null);
  lowNode.sync.runReconcileTick();

  assert.equal(highNode.rebounds.length, 1);
  assert.equal(highNode.sync.getOpenBuffer("lib/split.ex").docKey, openLow.docKey);
  assert.equal(highNode.sync.getOpenBuffer("lib/split.ex").getText(), lowText);

  // Drop one y_update via backpressure (sendFrame returns false once) -> auto-heals via StateVector sync
  let failOnce = true;
  net.setBackpressurePredicate((_from, _to, _t, payload) => {
    const f = decodeCrdtFrame(payload);
    if (failOnce && f.ok && f.header.kind === "y_update") {
      failOnce = false;
      return true;
    }
    return false;
  });
  lowNode.sync.getOpenBuffer("lib/split.ex").doc.transact((tr) => {
    tr.doc.getText("content").insert(0, "healed_");
  }, "local");
  net.setBackpressurePredicate(null);
  assert.equal(highNode.sync.getOpenBuffer("lib/split.ex").getText(), `healed_${lowText}`);

  // Rename keeps exact docKey and live Y.Doc across both peers
  const liveDocBefore = highNode.sync.getOpenBuffer("lib/split.ex").doc;
  const docKeyBefore = lowNode.sync.getOpenBuffer("lib/split.ex").docKey;
  assert.equal(lowNode.sync.renameBuffer("lib/split.ex", "lib/renamed.ex"), true);
  assert.equal(lowNode.sync.getOpenBuffer("lib/split.ex"), null);
  assert.equal(highNode.sync.getOpenBuffer("lib/split.ex"), null);
  assert.equal(highNode.renames.length, 1);
  assert.equal(highNode.sync.getOpenBuffer("lib/renamed.ex").doc, liveDocBefore);
  assert.equal(highNode.sync.getOpenBuffer("lib/renamed.ex").docKey, docKeyBefore);

  // Subsequent edits continue syncing under the renamed path
  lowNode.sync.getOpenBuffer("lib/renamed.ex").doc.transact((tr) => {
    tr.doc.getText("content").insert(tr.doc.getText("content").length, "after_rename");
  }, "local");
  assert.equal(highNode.sync.getOpenBuffer("lib/renamed.ex").getText(), `healed_${lowText}after_rename`);

  // Silent dropped y_update (same docKey, network silently drops packet) auto-heals on 10s reconcile tick
  net.setDropPredicate((_from, _to, _t, payload) => {
    const f = decodeCrdtFrame(payload);
    return f.ok && f.header.kind === "y_update";
  });
  lowNode.sync.getOpenBuffer("lib/renamed.ex").doc.transact((tr) => {
    tr.doc.getText("content").insert(0, "reconciled_");
  }, "local");
  assert.notEqual(
    highNode.sync.getOpenBuffer("lib/renamed.ex").getText(),
    lowNode.sync.getOpenBuffer("lib/renamed.ex").getText()
  );
  net.setDropPredicate(null);
  lowNode.sync.runReconcileTick();
  assert.equal(
    highNode.sync.getOpenBuffer("lib/renamed.ex").getText(),
    lowNode.sync.getOpenBuffer("lib/renamed.ex").getText()
  );

  // Split docKey via checkpoint commit on clean buffer rebinds cleanly; dirty split on reconcile triggers onExternalConflict
  net.setDropPredicate(() => true);
  const splitClean = await highNode.sync.openBuffer({ path: "lib/c2.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "zzz_high\n" });
  const splitWinner = await lowNode.sync.openBuffer({ path: "lib/c2.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "aaa_low\n" });
  net.setDropPredicate(null);
  const cpSplit = highNode.sync.checkpointSave("lib/c2.ex", {
    committedSha256: sha256HexSync("aaa_low\n"),
    committedNormalizedSha: sha256HexSync("aaa_low\n"),
    docKey: splitWinner.docKey,
    seedUtf16Length: "aaa_low\n".length,
    peerId: lowNode.nodeId,
  });
  assert.equal(cpSplit.status, "rebound");
  assert.equal(highNode.sync.getOpenBuffer("lib/c2.ex").docKey, splitWinner.docKey);
  assert.equal(highNode.sync.getOpenBuffer("lib/c2.ex").getText(), "aaa_low\n");
  assert.notEqual(splitClean.docKey, splitWinner.docKey);

  // Dirty split docKey on 10s reconcile tick NEVER drops local edits and fires onExternalConflict
  net.setDropPredicate(() => true);
  const s1 = "111_one\n";
  const s2 = "222_two\n";
  const k1 = buildDocKey({ tag: "blue", rebaseEpoch: 0, genesisPath: "lib/dirty_split.ex", genesisSha: sha256HexSync(s1) });
  const k2 = buildDocKey({ tag: "blue", rebaseEpoch: 0, genesisPath: "lib/dirty_split.ex", genesisSha: sha256HexSync(s2) });
  const [winN, winTxt, loseN, loseTxt] = k1 < k2 ? [a, s1, b, s2] : [b, s2, a, s1];
  await winN.sync.openBuffer({ path: "lib/dirty_split.ex", tag: "blue", rebaseEpoch: 0, rawBytes: winTxt });
  const loseOpen = await loseN.sync.openBuffer({ path: "lib/dirty_split.ex", tag: "blue", rebaseEpoch: 0, rawBytes: loseTxt });
  loseOpen.doc.transact(() => loseOpen.yText.insert(0, "UNSAVED_"), "local");
  const conflictsBefore = loseN.conflicts.length;
  net.setDropPredicate(null);
  winN.sync.runReconcileTick();
  assert.equal(loseN.conflicts.length, conflictsBefore + 1);
  assert.equal(loseN.conflicts.at(-1).info.kind, "split_doc_key");
  assert.equal(loseN.sync.getOpenBuffer("lib/dirty_split.ex").getText(), `UNSAVED_${loseTxt}`);

  net.destroyAll();
});

test("security ACLs (db/non-crdt2/cross-tag/epoch/path) and per-peer byte/buffer budgets with solicited exemption", async () => {
  const net = createMockMeshNetwork();
  const a = net.addNode("node-a", { role: "web", tag: "blue", caps: ["crdt2"], rebaseEpochs: { blue: 2, green: 0 } });
  const peerOk = net.addNode("node-b", { role: "web", tag: "blue", caps: ["crdt2"], rebaseEpochs: { blue: 2, green: 0 } });
  net.addNode("node-db", { role: "db", tag: "blue", caps: ["crdt2"], rebaseEpochs: { blue: 2 } });
  net.addNode("node-old", { role: "web", tag: "blue", caps: ["proto1"], rebaseEpochs: { blue: 2 } });
  net.addNode("node-green", { role: "web", tag: "green", caps: ["crdt2"], rebaseEpochs: { blue: 2, green: 0 } });

  const opened = await a.sync.openBuffer({ path: "lib/sec.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "ok\n" });
  const dk = opened.docKey;

  // Outbound frames NEVER go to db, non-crdt2, or different-tag peers
  net.sentLog.length = 0;
  opened.doc.transact(() => opened.yText.insert(0, "x"), "local");
  assert.deepEqual(
    net.sentLog.filter((m) => m.from === "node-a").map((m) => m.to),
    ["node-b"]
  );

  // Inbound frames from db or non-crdt2 are silently dropped BEFORE decoding
  const dummyFrame = encodeCrdtFrame({ kind: "y_update", tag: "blue", rebaseEpoch: 2, path: "lib/sec.ex", docKey: dk }, new Uint8Array([1, 2]));
  assert.equal(a.sync.handleIncomingFrame("node-db", MESH_MSG_TAG_CODE_CRDT, dummyFrame), false);
  assert.equal(a.sync.handleIncomingFrame("node-old", MESH_MSG_TAG_CODE_CRDT, dummyFrame), false);
  assert.equal(a.abuses.length, 0);

  // Cross-tag mismatch rejected
  const crossTagFrame = encodeCrdtFrame({ kind: "y_update", tag: "blue", rebaseEpoch: 2, path: "lib/sec.ex", docKey: dk }, new Uint8Array([1]));
  assert.equal(a.sync.handleIncomingFrame("node-green", MESH_MSG_TAG_CODE_CRDT, crossTagFrame), false);
  assert.equal(a.abuses.at(-1).reason, "cross-tag-mismatch");

  // Strict rebaseEpoch equality (rejects both stale 1 and future 3)
  const staleEpoch = encodeCrdtFrame({ kind: "y_update", tag: "blue", rebaseEpoch: 1, path: "lib/sec.ex", docKey: dk }, new Uint8Array([1]));
  const futureEpoch = encodeCrdtFrame({ kind: "y_update", tag: "blue", rebaseEpoch: 3, path: "lib/sec.ex", docKey: dk }, new Uint8Array([1]));
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, staleEpoch), false);
  assert.equal(a.abuses.at(-1).reason, "rebase-epoch-mismatch");
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, futureEpoch), false);
  assert.equal(a.abuses.at(-1).reason, "rebase-epoch-mismatch");

  // Invalid path rejected at ingress
  const badPath = encodeCrdtFrame({ kind: "buf_probe", tag: "blue", rebaseEpoch: 2, path: ".git/config", reqId: "r1" });
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, badPath), false);
  assert.equal(a.abuses.at(-1).reason, "invalid-path");

  // Unsolicited burst > 512 KiB rejected without throwing
  const overBurst = encodeCrdtFrame(
    { kind: "y_update", tag: "blue", rebaseEpoch: 2, path: "lib/sec.ex", docKey: dk },
    new Uint8Array(600 * 1024)
  );
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, overBurst), false);
  assert.equal(a.abuses.at(-1).reason, "unsolicited-burst-exceeded");

  // Update > 2 MiB rejected cleanly without throwing or OOMing
  const over2Mib = encodeCrdtFrame(
    { kind: "y_update", tag: "blue", rebaseEpoch: 2, path: "lib/sec.ex", docKey: dk },
    new Uint8Array(2 * 1024 * 1024 + 64)
  );
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, over2Mib), false);
  assert.equal(a.abuses.at(-1).reason, "update-exceeds-buffer-cap");

  // Tampered seedUtf16Length on buf_probe_res and replaying a consumed solicited sv_res reqId are both rejected
  const fakeProbeNet = createMockMeshNetwork();
  const hostN = fakeProbeNet.addNode("host", { rebaseEpochs: { blue: 0 } });
  const badProbePeer = fakeProbeNet.addNode("liar", { rebaseEpochs: { blue: 0 } });
  const goodOpen = await badProbePeer.sync.openBuffer({ path: "lib/lie.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "exact" });
  const realHandle = badProbePeer.sync.handleIncomingFrame;
  let capturedSvResPayload = null;
  badProbePeer.sync.handleIncomingFrame = (fromId, msgType, payload) => {
    const f = decodeCrdtFrame(payload);
    if (f.ok && f.header.kind === "buf_probe") {
      const lieFrame = encodeCrdtFrame({
        kind: "buf_probe_res",
        tag: "blue",
        rebaseEpoch: 0,
        path: "lib/lie.ex",
        reqId: f.header.reqId,
        found: true,
        docKey: goodOpen.docKey,
        seedUtf16Length: 9999,
      });
      hostN.sync.handleIncomingFrame("liar", MESH_MSG_TAG_CODE_CRDT, lieFrame);
      return true;
    }
    if (f.ok && f.header.kind === "sv_req") {
      capturedSvResPayload = encodeCrdtFrame(
        { kind: "sv_res", tag: "blue", rebaseEpoch: 0, path: "lib/lie.ex", docKey: goodOpen.docKey, reqId: f.header.reqId, seedUtf16Length: 5 },
        Y.encodeStateAsUpdate(goodOpen.doc)
      );
      hostN.sync.handleIncomingFrame("liar", MESH_MSG_TAG_CODE_CRDT, capturedSvResPayload);
      return true;
    }
    return realHandle(fromId, msgType, payload);
  };
  await hostN.sync.openBuffer({ path: "lib/lie.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "exact" });
  assert.equal(hostN.abuses.some((x) => x.reason === "buf-probe-seed-length-mismatch"), true);
  assert.ok(capturedSvResPayload instanceof Uint8Array);
  // Replaying the already-consumed solicited sv_res reqId MUST be rejected
  assert.equal(hostN.sync.handleIncomingFrame("liar", MESH_MSG_TAG_CODE_CRDT, capturedSvResPayload), false);
  assert.equal(hostN.abuses.at(-1).reason, "unsolicited-sv-res");
  fakeProbeNet.destroyAll();

  // Sustained 64 KiB/s token bucket enforcement and refill
  const chunk200k = new Uint8Array(200 * 1024);
  const f1 = encodeCrdtFrame({ kind: "buf_reconcile", tag: "blue", rebaseEpoch: 2, path: "lib/sec.ex", docKey: dk, seedUtf16Length: 3, contentSha256: sha256HexSync("xok\n") }, chunk200k);
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, f1), true);
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, f1), true);
  // 400 KiB consumed out of 512 KiB burst -> third 200 KiB immediately exceeds bucket
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, f1), false);
  assert.equal(a.abuses.at(-1).reason, "rate-limit-exceeded");
  // Advance 2 seconds (+128 KiB refilled -> ~240 KiB available) -> succeeds!
  net.advanceMs(2000);
  assert.equal(a.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, f1), true);

  // Solicited full-state sv_res > 512 KiB and <= 2 MiB is exempted from 512 KiB unsolicited burst
  const bigBase = "A".repeat(700 * 1024);
  const bigA = await a.sync.openBuffer({ path: "lib/big.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "short" });
  bigA.doc.transact(() => bigA.yText.insert(5, bigBase), "local-big");
  // The unsolicited 700 KiB y_update broadcast WAS rightly rejected by peerOk's 512 KiB burst guard
  assert.equal(peerOk.abuses.at(-1).reason, "unsolicited-burst-exceeded");
  const abusesBeforeSolicited = peerOk.abuses.length;
  // Now peerOk opens lib/big.ex via buf_probe + solicited sv_res (> 700 KiB) -> exempted up to 2 MiB!
  const bigB = await peerOk.sync.openBuffer({ path: "lib/big.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "different_disk_checkpoint" });
  assert.equal(bigB.ok, true);
  assert.equal(bigB.buffer.getText().length, 5 + 700 * 1024);
  assert.equal(peerOk.abuses.length, abusesBeforeSolicited);

  // Max 16 concurrent open CRDT buffers per tag (we already have 2 open on blue)
  for (let i = 0; i < 14; i++) {
    const r = await a.sync.openBuffer({ path: `lib/f_${i}.ex`, tag: "blue", rebaseEpoch: 2, rawBytes: `f${i}` });
    assert.equal(r.ok, true);
  }
  const over16 = await a.sync.openBuffer({ path: "lib/f_overflow.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "no" });
  assert.equal(over16.ok, false);
  assert.equal(over16.reason, "max-buffers-per-tag");
  // Closing one frees a slot
  assert.equal(a.sync.closeBuffer("lib/f_0.ex"), true);
  const retry16 = await a.sync.openBuffer({ path: "lib/f_overflow.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "yes" });
  assert.equal(retry16.ok, true);

  net.destroyAll();
});

test("cm6_yjs_binding swaps history Compartment cleanly, isolates local undo/dirty, and unbinds with zero leaked listeners", async () => {
  const loaded = await loadYjsAndCm6();
  assert.equal(loaded.Y.Doc, Y.Doc);
  assert.equal(loaded.cm.Compartment, CM.Compartment);

  const net = createMockMeshNetwork();
  const a = net.addNode("node-a");
  const b = net.addNode("node-b");

  const openA = await a.sync.openBuffer({ path: "lib/ed.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "line1\nline2\n" });
  const openB = await b.sync.openBuffer({ path: "lib/ed.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "line1\nline2\n" });

  const histCompA = createHistoryCompartment(CM);
  const histCompB = createHistoryCompartment(CM);
  assert.ok(histCompA instanceof CM.Compartment);

  const localEditedA = new Set();
  const localDirtyCallsA = [];
  const viewA = createHeadlessCmView({
    doc: "line1\nline2\n",
    extensions: [histCompA.initialExtension],
    historyCompartment: histCompA,
    onUpdate: (u) => {
      if (u.docChanged && !isRemoteYjsUpdate(u, CM)) {
        localEditedA.add("lib/ed.ex");
      }
    },
  });
  // Place cursor at index 5 before binding to verify EditorState selection survives binding when already synced
  viewA.dispatch({ selection: { anchor: 5 } });

  const localEditedB = new Set();
  const viewB = createHeadlessCmView({
    doc: "stale_initial_doc",
    extensions: [histCompB.initialExtension],
    historyCompartment: histCompB,
    onUpdate: (u) => {
      if (u.docChanged && !isRemoteYjsUpdate(u, CM)) {
        localEditedB.add("lib/ed.ex");
      }
    },
  });

  const bindA = bindEditorToYjsBuffer({
    Y,
    cm: CM,
    view: viewA,
    historyCompartment: histCompA,
    yText: openA.yText,
    captureTimeout: 0,
    onLocalDirtyChange: (info) => localDirtyCallsA.push(info),
  });
  // Cursor preserved at 5 on already-synced viewA
  assert.equal(viewA.state.selection.main.head, 5);
  assert.equal(bindA.undoManager.trackedOrigins.has(null), false);

  const bindB = bindEditorToYjsBuffer({
    Y,
    cm: CM,
    view: viewB,
    historyCompartment: histCompB,
    yText: openB.yText,
    captureTimeout: 0,
  });
  // Initial doc alignment on viewB happened with ySyncAnnotation so localEditedB stayed EMPTY!
  assert.equal(viewB.state.doc.toString(), "line1\nline2\n");
  assert.equal(localEditedB.size, 0);

  // Peer A types locally -> triggers localDirtyCallsA and syncs to Peer B without marking localEditedB dirty
  viewA.dispatch({ changes: { from: 5, insert: "_A" } });
  assert.equal(openA.buffer.getText(), "line1_A\nline2\n");
  assert.equal(openB.buffer.getText(), "line1_A\nline2\n");
  assert.equal(viewB.state.doc.toString(), "line1_A\nline2\n");
  assert.equal(localDirtyCallsA.length, 1);
  assert.equal(localDirtyCallsA[0].isUndoRedo, false);
  assert.equal(localEditedA.has("lib/ed.ex"), true);
  assert.equal(localEditedB.size, 0, "Remote ySyncAnnotation updates must NEVER mark localEditedPaths dirty");

  // Peer B types locally -> syncs to Peer A without firing localDirtyCallsA
  const dirtyCountBeforeB = localDirtyCallsA.length;
  viewB.dispatch({ changes: { from: viewB.state.doc.length - 1, insert: "_B" } });
  assert.equal(viewA.state.doc.toString(), "line1_A\nline2_B\n");
  assert.equal(localDirtyCallsA.length, dirtyCountBeforeB);
  assert.equal(localEditedB.has("lib/ed.ex"), true);

  // Verify isRemoteYjsTransaction helper directly
  let sawRemoteTr = false;
  const probeView = createHeadlessCmView({
    doc: "x",
    extensions: [],
    onUpdate: (u) => {
      if (isRemoteYjsTransaction(u.transactions[0], CM)) sawRemoteTr = true;
    },
  });
  probeView.dispatch({ changes: { from: 0, insert: "y" }, annotations: [CM.ySyncAnnotation.of(true)] });
  assert.equal(sawRemoteTr, true);
  probeView.destroy();

  // Peer A invokes Undo (Mod-z) -> undoes ONLY "_A", keeps Peer B's "_B", fires onLocalDirtyChange(isUndoRedo=true), and syncs to Peer B!
  CM.yUndoManagerKeymap[0].run(viewA);
  assert.equal(viewA.state.doc.toString(), "line1\nline2_B\n");
  assert.equal(viewB.state.doc.toString(), "line1\nline2_B\n");
  assert.equal(localDirtyCallsA.at(-1).isUndoRedo, true);

  // Unbind restores solo history() + historyKeymap and leaks ZERO observers on yText or Y.Doc
  const updateListenersBeforeUnbind = openA.doc._observers.get("update")?.size || 0;
  bindA.unbind();
  bindA.unbind(); // idempotent
  assert.equal(bindA.isBound(), false);
  assert.equal(openA.yText._eH.l.length, 0, "yText must have zero leaked observers after unbind");
  const updateListenersAfterUnbind = openA.doc._observers.get("update")?.size || 0;
  assert.ok(updateListenersAfterUnbind < updateListenersBeforeUnbind, "doc update listener must be removed on unbind");

  // After unbind, editing viewA uses solo CM6 history and does NOT mutate yText or fire onLocalDirtyChange
  const callsAfterUnbind = localDirtyCallsA.length;
  viewA.dispatch({ changes: { from: 0, insert: "solo_" } });
  assert.equal(viewA.state.doc.toString(), "solo_line1\nline2_B\n");
  assert.equal(openA.buffer.getText(), "line1\nline2_B\n");
  assert.equal(localDirtyCallsA.length, callsAfterUnbind);

  bindB.unbind();
  viewA.destroy();
  viewB.destroy();
  net.destroyAll();
});
