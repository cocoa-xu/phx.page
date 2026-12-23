import test from "node:test";
import assert from "node:assert/strict";
import * as Y from "../../public/vendor/yjs.min.mjs";
import * as CM from "../../public/vendor/cm6.min.mjs";
import { utf8Enc, sha256HexSync } from "../../public/__phx/cluster/code_sync_paths.js";
import { bytesToBase64Url } from "../../public/__phx/shared/bytes.js";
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
import {
  REMOTE_CURSOR_PALETTE,
  sanitizeCursorLabel,
  normalizeColorIndex,
  createRemoteCursorSupport,
} from "../../public/__phx/ide/editor/cm6_cursor_overlay.js";
import { getCmPrimitives } from "../../public/__phx/ide/editor/cm6_theme_and_state.js";
import { createPaneCrdtLifecycle } from "../../public/__phx/ide/editor/cm6_dock_pane.js";
import { filePanelId } from "../../public/__phx/ide/editor/editor_helpers.js";

function extractViewPlugins(ext, out = [], seen = new Set()) {
  if (!ext || seen.has(ext)) return out;
  if (typeof ext === "object") seen.add(ext);
  if (Array.isArray(ext)) {
    for (const item of ext) extractViewPlugins(item, out, seen);
  } else if (ext instanceof CM.ViewPlugin) {
    out.push(ext);
  } else if (ext.extension) {
    extractViewPlugins(ext.extension, out, seen);
  } else if (ext.inner) {
    extractViewPlugins(ext.inner, out, seen);
  }
  return out;
}

/**
 * Faithful headless CM6 view harness mirroring real EditorView plugin mount,
 * updateListener facet dispatch, focus changes, and teardown on Compartment.reconfigure.
 */
function createHeadlessCmView({ doc, extensions, historyCompartment = null, onUpdate = null, hasFocus = false }) {
  const fireUpdate = (update) => {
    for (const p of [...view.plugins, ...view._compPlugins]) {
      if (typeof p.update === "function") p.update(update);
    }
    for (const fn of view.state.facet(CM.EditorView.updateListener)) {
      fn(update);
    }
    if (onUpdate) onUpdate(update);
  };
  const view = {
    state: CM.EditorState.create({ doc, extensions }),
    hasFocus: Boolean(hasFocus),
    plugins: [],
    destroyed: false,
    _compPlugins: [],
    setFocus(nextFocus) {
      const next = Boolean(nextFocus);
      if (next === view.hasFocus) return;
      view.hasFocus = next;
      fireUpdate({
        view,
        state: view.state,
        startState: view.state,
        changes: view.state.changes([]),
        docChanged: false,
        selectionSet: false,
        focusChanged: true,
        transactions: [],
      });
    },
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

      fireUpdate({
        view,
        state: tr.state,
        startState: prevState,
        changes: tr.changes,
        docChanged: tr.docChanged,
        selectionSet: Boolean(tr.selection),
        focusChanged: false,
        transactions: [tr],
      });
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

  function addNode(nodeId, { role = "web", tag = "blue", label = undefined, caps = ["crdt2"], rebaseEpochs = { blue: 0, green: 0 }, syncOpts = {} } = {}) {
    const abuses = [];
    const rebounds = [];
    const conflicts = [];
    const renames = [];
    const dirtyEvents = [];
    const cursorEvents = [];
    const peerMeta = { nodeId, role, effectiveTag: tag, caps, ...(label !== undefined ? { label } : {}) };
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
      onRemoteCursorsChange: (p, cursors) => cursorEvents.push({ path: p, cursors: cursors.map((c) => ({ ...c })) }),
      ...syncOpts,
    });

    const rec = { nodeId, peerMeta, verifiedMap, sync, abuses, rebounds, conflicts, renames, dirtyEvents, cursorEvents };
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

  // S6: Dirty split docKey on 10s reconcile tick NEVER drops local edits and NEVER emits bogus remoteContent:null conflict;
  // clean peer converges onto dirty peer's docKey on the dirty peer's reconcile tick!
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
  assert.equal(loseN.conflicts.length, conflictsBefore, "S6: dirty split_doc_key must NOT emit bogus remoteContent:null conflict");
  assert.equal(loseN.sync.getOpenBuffer("lib/dirty_split.ex").getText(), `UNSAVED_${loseTxt}`);
  // Clean winN converges onto dirty loseN on loseN's next reconcile tick
  loseN.sync.runReconcileTick();
  assert.equal(winN.sync.getOpenBuffer("lib/dirty_split.ex").docKey, loseOpen.docKey);
  assert.equal(winN.sync.getOpenBuffer("lib/dirty_split.ex").getText(), `UNSAVED_${loseTxt}`);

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

function createFakeDomDocument() {
  return {
    createElement(tag) {
      const attrs = new Map();
      const el = {
        tagName: String(tag).toUpperCase(),
        className: "",
        textContent: "",
        children: [],
        attrs,
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
        appendChild(child) { this.children.push(child); return child; },
      };
      return el;
    },
  };
}

function collectDecorations(decoSet) {
  const items = [];
  if (!decoSet) return items;
  const iter = decoSet.iter();
  while (iter.value) {
    items.push({ from: iter.from, to: iter.to, spec: iter.value.spec });
    iter.next();
  }
  return items;
}

test("remote cursors round-trip across peers with zero drift across concurrent typing, throttling, and late-join hydration", async () => {
  const net = createMockMeshNetwork();
  const n1 = net.addNode("node-1", { label: "node-1" });
  const n2 = net.addNode("node-2", { label: "node-2" });

  const open1 = await n1.sync.openBuffer({ path: "lib/app.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "hello world\nsecond line\n" });
  const open2 = await n2.sync.openBuffer({ path: "lib/app.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "hello world\nsecond line\n" });

  // node-1 selects "world" (6..11)
  assert.equal(n1.sync.publishCursor("lib/app.ex", { anchor: 6, head: 11, focused: true }), true);
  const cursorsOn2 = n2.sync.getRemoteCursors("lib/app.ex");
  assert.equal(cursorsOn2.length, 1);
  assert.equal(cursorsOn2[0].peerId, "node-1");
  assert.equal(cursorsOn2[0].label, "node-1");
  assert.equal(cursorsOn2[0].anchor, 6);
  assert.equal(cursorsOn2[0].head, 11);
  assert.ok(Number.isInteger(cursorsOn2[0].colorIndex) && cursorsOn2[0].colorIndex >= 0 && cursorsOn2[0].colorIndex < 8);
  assert.equal(n2.cursorEvents.at(-1).path, "lib/app.ex");
  assert.deepEqual(n2.cursorEvents.at(-1).cursors, cursorsOn2);

  // node-2 inserts "PREFIX " (7 chars) BEFORE node-1's selection -> RelativePosition shifts cleanly to 13..18 without drift!
  open2.doc.transact(() => open2.yText.insert(0, "PREFIX "), "local-2");
  const shifted = n2.sync.getRemoteCursors("lib/app.ex");
  assert.equal(shifted.length, 1);
  assert.equal(shifted[0].anchor, 13);
  assert.equal(shifted[0].head, 18);
  assert.equal(open2.buffer.getText().slice(shifted[0].anchor, shifted[0].head), "world");
  assert.equal(n2.cursorEvents.at(-1).cursors[0].anchor, 13);
  assert.equal(n2.cursorEvents.at(-1).cursors[0].head, 18);

  // Outbound ~60ms throttle coalesces rapid cursor dragging without flooding the mesh
  const sentBeforeDrag = net.sentLog.length;
  net.advanceMs(100);
  n1.sync.publishCursor("lib/app.ex", { anchor: 1, head: 1, focused: true }); // immediate send
  n1.sync.publishCursor("lib/app.ex", { anchor: 2, head: 2, focused: true }); // throttled
  n1.sync.publishCursor("lib/app.ex", { anchor: 3, head: 3, focused: true }); // coalesced
  assert.equal(net.sentLog.length - sentBeforeDrag, 1, "Rapid cursor drags within 60ms must be throttled");
  assert.equal(n2.sync.getRemoteCursors("lib/app.ex")[0].head, 1);
  // Advance past 60ms and publish again -> sends immediately
  net.advanceMs(70);
  n1.sync.publishCursor("lib/app.ex", { anchor: 4, head: 4, focused: true });
  assert.equal(n2.sync.getRemoteCursors("lib/app.ex")[0].head, 4);

  // Late-opening peer node-3 receives node-1's active cursor via sv_req automatically
  const n3 = net.addNode("node-3", { label: "node-3" });
  const open3 = await n3.sync.openBuffer({ path: "lib/app.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "hello world\nsecond line\n" });
  assert.equal(open3.ok, true);
  const cursorsOn3 = n3.sync.getRemoteCursors("lib/app.ex");
  assert.equal(cursorsOn3.length, 1);
  assert.equal(cursorsOn3[0].peerId, "node-1");
  assert.equal(cursorsOn3[0].head, 4);

  // Blur bypasses throttle and immediately clears remote cursor everywhere
  n1.sync.publishCursor("lib/app.ex", { anchor: 0, head: 0, focused: false });
  assert.deepEqual(n2.sync.getRemoteCursors("lib/app.ex"), []);
  assert.deepEqual(n3.sync.getRemoteCursors("lib/app.ex"), []);
  assert.equal(open1.buffer.getText(), open2.buffer.getText());

  net.destroyAll();
});

test("remote cursor spoof resistance ignores forged label/color, sanitizes peer metadata, and rejects oversized or malformed relPos", async () => {
  const net = createMockMeshNetwork();
  const victim = net.addNode("node-2", { label: "node-2" });
  const maliciousLabel = "\x00\x1b[31mnode-1-auth-name-that-is-way-too-long-for-pill\n\r";
  const attacker = net.addNode("node-1", { label: maliciousLabel });

  const openV = await victim.sync.openBuffer({ path: "lib/sec.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "abcdef\n" });
  const openA = await attacker.sync.openBuffer({ path: "lib/sec.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "abcdef\n" });

  const validRelB64 = bytesToBase64Url(Y.encodeRelativePosition(Y.createRelativePositionFromTypeIndex(openA.yText, 3)));
  const spoofFrame = encodeCrdtFrame({
    kind: "buf_cursor",
    tag: "blue",
    rebaseEpoch: 0,
    path: "lib/sec.ex",
    docKey: openV.docKey,
    anchorB64: validRelB64,
    headB64: validRelB64,
    focused: true,
    label: "<img src=x onerror=alert(1)>SPOOFED",
    color: "#ff0000; background:url(javascript:alert(1))",
    colorIndex: 999,
  });
  assert.equal(victim.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, spoofFrame), true);
  const cursors = victim.sync.getRemoteCursors("lib/sec.ex");
  assert.equal(cursors.length, 1);
  assert.equal(cursors[0].label.includes("SPOOFED"), false, "Must NEVER trust peer-supplied label");
  assert.equal(cursors[0].label.includes("\x00"), false, "Must strip control chars from peer metadata label");
  assert.equal(cursors[0].label.includes("\x1b"), false);
  assert.equal(cursors[0].label.includes("\n"), false);
  assert.ok(cursors[0].label.length <= 32, "Must clamp label to <= 32 chars");
  assert.equal(cursors[0].label, "[31mnode-1-auth-name-that-is-way");
  assert.ok(cursors[0].colorIndex >= 0 && cursors[0].colorIndex < 8, "Color index must come deterministically from peerId in 0..7");

  // Oversized relative position (> 128 bytes) rejected cleanly without mutating active cursor
  const hugeB64 = bytesToBase64Url(new Uint8Array(129).fill(7));
  const overFrame = encodeCrdtFrame({
    kind: "buf_cursor",
    tag: "blue",
    rebaseEpoch: 0,
    path: "lib/sec.ex",
    docKey: openV.docKey,
    anchorB64: hugeB64,
    headB64: validRelB64,
    focused: true,
  });
  assert.equal(victim.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, overFrame), false);
  assert.equal(victim.abuses.at(-1).reason, "invalid-cursor-position");

  // Malformed base64url and non-boolean focused rejected cleanly
  const badB64 = encodeCrdtFrame({
    kind: "buf_cursor",
    tag: "blue",
    rebaseEpoch: 0,
    path: "lib/sec.ex",
    docKey: openV.docKey,
    anchorB64: "!!!not-base64!!!",
    headB64: validRelB64,
    focused: true,
  });
  assert.equal(victim.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, badB64), false);
  assert.equal(victim.abuses.at(-1).reason, "invalid-cursor-position");

  const badFocused = encodeCrdtFrame({
    kind: "buf_cursor",
    tag: "blue",
    rebaseEpoch: 0,
    path: "lib/sec.ex",
    docKey: openV.docKey,
    anchorB64: validRelB64,
    headB64: validRelB64,
    focused: "yes",
  });
  assert.equal(victim.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, badFocused), false);
  assert.equal(victim.abuses.at(-1).reason, "invalid-cursor-frame");

  // Relative position pointing to a different Y.Text root key is never resolved onto buf.yText
  const otherText = openA.doc.getText("other_root");
  otherText.insert(0, "zzz");
  const wrongRootB64 = bytesToBase64Url(Y.encodeRelativePosition(Y.createRelativePositionFromTypeIndex(otherText, 1)));
  const wrongRootFrame = encodeCrdtFrame({
    kind: "buf_cursor",
    tag: "blue",
    rebaseEpoch: 0,
    path: "lib/sec.ex",
    docKey: openV.docKey,
    anchorB64: wrongRootB64,
    headB64: wrongRootB64,
    focused: true,
  });
  assert.equal(victim.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, wrongRootFrame), true);
  assert.deepEqual(victim.sync.getRemoteCursors("lib/sec.ex"), []);

  net.destroyAll();
});

test("remote cursor ACL isolation (cross-tag, db role, rebaseEpoch) and auto-clear on blur, close, disconnect, tag switch, and 15s staleness", async () => {
  const net = createMockMeshNetwork();
  const n1 = net.addNode("node-1", { label: "node-1", tag: "blue", rebaseEpochs: { blue: 2, green: 0 } });
  const n2 = net.addNode("node-2", { label: "node-2", tag: "blue", rebaseEpochs: { blue: 2, green: 0 } });
  const nDb = net.addNode("node-db", { label: "db-1", role: "db", tag: "blue", rebaseEpochs: { blue: 2 } });
  const nGreen = net.addNode("node-green", { label: "green-1", tag: "green", rebaseEpochs: { blue: 2, green: 0 } });

  const open1 = await n1.sync.openBuffer({ path: "lib/acl.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "line1\nline2\n" });
  const open2 = await n2.sync.openBuffer({ path: "lib/acl.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "line1\nline2\n" });
  const rel0 = bytesToBase64Url(Y.encodeRelativePosition(Y.createRelativePositionFromTypeIndex(open1.yText, 2)));

  // db role and cross-tag peer cannot inject buf_cursor
  const dbCursor = encodeCrdtFrame({ kind: "buf_cursor", tag: "blue", rebaseEpoch: 2, path: "lib/acl.ex", docKey: open2.docKey, anchorB64: rel0, headB64: rel0, focused: true });
  assert.equal(n2.sync.handleIncomingFrame("node-db", MESH_MSG_TAG_CODE_CRDT, dbCursor), false);
  assert.equal(n2.sync.handleIncomingFrame("node-green", MESH_MSG_TAG_CODE_CRDT, dbCursor), false);
  assert.equal(n2.abuses.at(-1).reason, "cross-tag-mismatch");

  // Stale rebaseEpoch rejected
  const staleEpoch = encodeCrdtFrame({ kind: "buf_cursor", tag: "blue", rebaseEpoch: 1, path: "lib/acl.ex", docKey: open2.docKey, anchorB64: rel0, headB64: rel0, focused: true });
  assert.equal(n2.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, staleEpoch), false);
  assert.equal(n2.abuses.at(-1).reason, "rebase-epoch-mismatch");
  assert.deepEqual(n2.sync.getRemoteCursors("lib/acl.ex"), []);

  // Outbound publishCursor NEVER sends to db or green peers
  net.sentLog.length = 0;
  assert.equal(n1.sync.publishCursor("lib/acl.ex", { anchor: 2, head: 4, focused: true }), true);
  assert.deepEqual(net.sentLog.filter((m) => m.from === "node-1").map((m) => m.to), ["node-2"]);
  assert.equal(n2.sync.getRemoteCursors("lib/acl.ex").length, 1);
  assert.equal(nDb.sync.getRemoteCursors("lib/acl.ex").length, 0);
  assert.equal(nGreen.sync.getRemoteCursors("lib/acl.ex").length, 0);

  // Auto-clear #1: peer disconnect immediately clears remote cursor
  n2.sync.onPeerDisconnected("node-1");
  assert.deepEqual(n2.sync.getRemoteCursors("lib/acl.ex"), []);
  assert.deepEqual(n2.cursorEvents.at(-1).cursors, []);

  // Auto-clear #2: buffer close on sender broadcasts focused=false to peer
  net.advanceMs(100);
  n1.sync.publishCursor("lib/acl.ex", { anchor: 1, head: 3, focused: true });
  assert.equal(n2.sync.getRemoteCursors("lib/acl.ex").length, 1);
  assert.equal(n1.sync.closeBuffer("lib/acl.ex"), true);
  assert.deepEqual(n2.sync.getRemoteCursors("lib/acl.ex"), []);

  // Reopen node-1 and test Auto-clear #3: tag switch (peer changes effectiveTag to green)
  await n1.sync.openBuffer({ path: "lib/acl.ex", tag: "blue", rebaseEpoch: 2, rawBytes: "line1\nline2\n" });
  net.advanceMs(100);
  n1.sync.publishCursor("lib/acl.ex", { anchor: 0, head: 2, focused: true });
  assert.equal(n2.sync.getRemoteCursors("lib/acl.ex").length, 1);
  n1.peerMeta.effectiveTag = "green";
  n2.sync.runReconcileTick();
  assert.deepEqual(n2.sync.getRemoteCursors("lib/acl.ex"), []);
  assert.deepEqual(n2.cursorEvents.at(-1).cursors, []);

  // Switch back to blue and test Auto-clear #4: 15s staleness expiry
  n1.peerMeta.effectiveTag = "blue";
  net.advanceMs(100);
  n1.sync.publishCursor("lib/acl.ex", { anchor: 3, head: 3, focused: true });
  assert.equal(n2.sync.getRemoteCursors("lib/acl.ex").length, 1);
  net.advanceMs(14_999);
  n2.sync.runReconcileTick();
  assert.equal(n2.sync.getRemoteCursors("lib/acl.ex").length, 1, "Cursor stays alive before 15s TTL");
  net.advanceMs(2);
  n2.sync.runReconcileTick();
  assert.deepEqual(n2.sync.getRemoteCursors("lib/acl.ex"), [], "Cursor expires after 15s staleness TTL");
  assert.deepEqual(n2.cursorEvents.at(-1).cursors, []);

  net.destroyAll();
});

test("cm6_cursor_overlay renders safe DOM caret + node-label + selection + line-1 flip, and integrates with binding and dock lifecycle", async () => {
  assert.equal(REMOTE_CURSOR_PALETTE.length, 8);
  assert.equal(sanitizeCursorLabel("\x00\x07node-1\n"), "node-1");
  assert.equal(normalizeColorIndex(-1), 7);
  assert.equal(normalizeColorIndex(9), 1);

  const support = createRemoteCursorSupport(CM);
  const primitives = getCmPrimitives(CM);
  assert.ok(primitives.ideDarkTheme);

  const fakeDoc = createFakeDomDocument();
  const fakeView = { dom: { ownerDocument: fakeDoc } };

  // Test RemoteCaretWidget.eq and safe DOM rendering (textContent only, line-1 flip class)
  const w1 = new support.RemoteCaretWidget("node-1", 2, true);
  const w2 = new support.RemoteCaretWidget("node-1", 2, true);
  const w3 = new support.RemoteCaretWidget("node-1", 2, false);
  assert.equal(w1.eq(w2), true);
  assert.equal(w1.eq(w3), false);

  const domLine1 = w1.toDOM(fakeView);
  assert.equal(domLine1.tagName, "SPAN");
  assert.equal(domLine1.className, "cm-phx-remote-caret cm-phx-peer-c2 is-first-line");
  assert.equal(domLine1.getAttribute("aria-hidden"), "true");
  assert.equal(domLine1.children.length, 1);
  assert.equal(domLine1.children[0].className, "cm-phx-remote-label");
  assert.equal(domLine1.children[0].textContent, "node-1");

  const domLine2 = w3.toDOM(fakeView);
  assert.equal(domLine2.className, "cm-phx-remote-caret cm-phx-peer-c2");
  assert.equal(domLine2.className.includes("is-first-line"), false);

  // Verify untrusted HTML characters stay inert in textContent
  const xssWidget = new support.RemoteCaretWidget("<script>alert(1)</script>", 0, false);
  const xssDom = xssWidget.toDOM(fakeView);
  assert.equal(xssDom.children[0].textContent, "<script>alert(1)</script>");

  // End-to-end 2-editor live cursor + selection + unbind cleanup test
  const net = createMockMeshNetwork();
  const n1 = net.addNode("node-1", { label: "node-1" });
  const n2 = net.addNode("node-2", { label: "node-2" });
  const open1 = await n1.sync.openBuffer({ path: "lib/live.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "first line\nsecond line\n" });
  const open2 = await n2.sync.openBuffer({ path: "lib/live.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "first line\nsecond line\n" });

  const hist1 = createHistoryCompartment(CM);
  const hist2 = createHistoryCompartment(CM);
  const view1 = createHeadlessCmView({ doc: "first line\nsecond line\n", extensions: [hist1.initialExtension], historyCompartment: hist1, hasFocus: true });
  const view2 = createHeadlessCmView({ doc: "first line\nsecond line\n", extensions: [hist2.initialExtension], historyCompartment: hist2, hasFocus: false });

  const emittedFrom1 = [];
  const bind1 = bindEditorToYjsBuffer({
    Y,
    cm: CM,
    view: view1,
    historyCompartment: hist1,
    yText: open1.yText,
    cursorThrottleMs: 0,
    onLocalCursorChange: (pos) => {
      emittedFrom1.push(pos);
      n1.sync.publishCursor("lib/live.ex", pos);
    },
  });

  // Wire node-2 via createPaneCrdtLifecycle to verify dock pane cursor hydration and updateRemoteCursors
  const dockPanes = new Map();
  const panelId = filePanelId("lib/live.ex");
  const pane2 = {
    panelId,
    path: "lib/live.ex",
    view: view2,
    historyCompartment: hist2,
    langCompartment: new CM.Compartment(),
    lspCompartment: new CM.Compartment(),
    yjsBinding: null,
    crdtBindSeq: 0,
    crdtBindPromise: null,
  };
  dockPanes.set(panelId, pane2);
  const docs = new Map([["lib/live.ex", { content: "first line\nsecond line\n", savedContent: "first line\nsecond line\n", dirty: false }]]);
  const crdtCtrl = createPaneCrdtLifecycle({
    cm: CM,
    tm: null,
    primitives,
    docs,
    localEditedPaths: new Set(),
    dockPanes,
    getLspFactory: () => null,
    getDocText: (p) => docs.get(p)?.content || "",
    savePath: async () => {},
    updateDirtyVisuals: () => {},
    forEachPane: (fn) => dockPanes.forEach(fn),
    onSaveMetric: () => {},
    getCacheGen: () => 1,
    isDestroyed: () => false,
  });
  crdtCtrl.setBridge({
    Y,
    cm: CM,
    openBuffer: async () => ({ docKey: open2.docKey, yText: open2.yText }),
    publishCursor: (p, pos) => n2.sync.publishCursor(p, pos),
    getRemoteCursors: (p) => n2.sync.getRemoteCursors(p),
  });
  await pane2.crdtBindPromise;
  assert.ok(pane2.yjsBinding?.isBound());

  // Initial focused cursor from view1 (offset 0 on line 1) was hydrated onto view2 with .is-first-line!
  let decos2 = collectDecorations(view2.state.field(support.remoteCursorsField, false));
  assert.equal(decos2.length, 1, "Caret only (no selection mark when anchor === head)");
  assert.equal(decos2[0].from, 0);
  assert.equal(decos2[0].spec.widget.label, "node-1");
  assert.equal(decos2[0].spec.widget.isFirstLine, true);

  // Move view1 selection onto line 2 ("second": anchor=17, head=11 backwards selection!) and forward via crdtCtrl.updateRemoteCursors
  net.advanceMs(100);
  view1.dispatch({ selection: { anchor: 17, head: 11 } });
  assert.equal(crdtCtrl.updateRemoteCursors("lib/live.ex", n2.sync.getRemoteCursors("lib/live.ex")), true);

  decos2 = collectDecorations(view2.state.field(support.remoteCursorsField, false));
  const mark2 = decos2.find((d) => d.spec.class?.includes("cm-phx-remote-sel"));
  const caret2 = decos2.find((d) => d.spec.widget instanceof support.RemoteCaretWidget);
  assert.ok(mark2, "Selection mark must render when anchor !== head");
  assert.equal(mark2.from, 11);
  assert.equal(mark2.to, 17);
  assert.ok(caret2, "Caret widget must render at head");
  assert.equal(caret2.from, 11);
  assert.equal(caret2.spec.widget.isFirstLine, false, "Line 2 caret must NOT have is-first-line");
  assert.equal(caret2.spec.widget.label, "node-1");

  // Out-of-bounds cursor offsets are clamped safely without throwing
  assert.equal(crdtCtrl.updateRemoteCursors("lib/live.ex", [{ peerId: "node-x", label: "node-x", colorIndex: 3, anchor: -50, head: 9999 }]), true);
  const clamped = collectDecorations(view2.state.field(support.remoteCursorsField, false));
  const clampedMark = clamped.find((d) => d.spec.class?.includes("cm-phx-remote-sel"));
  assert.equal(clampedMark.from, 0);
  assert.equal(clampedMark.to, view2.state.doc.length);

  // Blurring view1 immediately emits focused=false and clears node-1 cursor on node-2
  view1.setFocus(false);
  assert.deepEqual(emittedFrom1.at(-1), { anchor: 0, head: 0, focused: false });
  assert.deepEqual(n2.sync.getRemoteCursors("lib/live.ex"), []);

  // Unbinding view2 removes remoteCursorsField cleanly from EditorState
  crdtCtrl.unbindPane(pane2);
  assert.equal(view2.state.field(support.remoteCursorsField, false), undefined, "unbind() must remove remoteCursorsField");

  // Unbinding view1 emits focused=false and stops emitting on subsequent solo selection edits
  view1.setFocus(true);
  const beforeUnbind = emittedFrom1.length;
  bind1.unbind();
  assert.deepEqual(emittedFrom1.at(-1), { anchor: 0, head: 0, focused: false });
  const afterUnbind = emittedFrom1.length;
  assert.equal(afterUnbind, beforeUnbind + 1);
  view1.dispatch({ selection: { anchor: 2 } });
  assert.equal(emittedFrom1.length, afterUnbind, "No cursor updates emitted after unbind()");

  view1.destroy();
  view2.destroy();
  net.destroyAll();
});

test("Fable 5.2 S3-hook (canAnswerPeers) and S4 (unknown seedUtf16Length fallback + hydrating 2s timeout retry and fallback)", async () => {
  // 1. S3-hook: canAnswerPeers=false suppresses buf_probe_res, sv_res, and buf_reconcile
  const netS3 = createMockMeshNetwork();
  let readyA = false;
  const nA = netS3.addNode("node-a", { syncOpts: { canAnswerPeers: () => readyA } });
  const nB = netS3.addNode("node-b");

  const openA = await nA.sync.openBuffer({ path: "lib/s3.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "from_a\n" });
  assert.equal(openA.buffer.phase, "live");
  netS3.sentLog.length = 0;
  nA.sync.runReconcileTick();
  assert.equal(netS3.sentLog.length, 0, "canAnswerPeers()=false must suppress outbound buf_reconcile");

  const probeFrame = encodeCrdtFrame({ kind: "buf_probe", tag: "blue", rebaseEpoch: 0, path: "lib/s3.ex", reqId: "p1" });
  assert.equal(nA.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, probeFrame), false);
  const svReqFrame = encodeCrdtFrame(
    { kind: "sv_req", tag: "blue", rebaseEpoch: 0, path: "lib/s3.ex", docKey: openA.docKey, reqId: "s1", seedUtf16Length: 7 },
    new Uint8Array(0)
  );
  assert.equal(nA.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, svReqFrame), false);
  assert.equal(netS3.sentLog.length, 0, "canAnswerPeers()=false must not answer buf_probe or sv_req");

  // Once canAnswerPeers() flips true, probe, sv_req, and reconcile all answer cleanly
  readyA = true;
  assert.equal(nA.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, probeFrame), true);
  assert.equal(nA.sync.handleIncomingFrame("node-b", MESH_MSG_TAG_CODE_CRDT, svReqFrame), true);
  netS3.sentLog.length = 0;
  nA.sync.runReconcileTick();
  assert.equal(netS3.sentLog.length, 1, "canAnswerPeers()=true must emit buf_reconcile for live buffers");
  netS3.destroyAll();

  // 2. S4 part A: checkpointSave with foreign docKey and NO seedUtf16Length NEVER creates seedUtf16Length:0 blank buffer
  const netS4 = createMockMeshNetwork();
  const committer = netS4.addNode("committer");
  const receiver = netS4.addNode("receiver");

  netS4.setDropPredicate(() => true);
  const openCom = await committer.sync.openBuffer({ path: "lib/s4.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "genesis_v0_text\n" });
  openCom.doc.transact(() => openCom.yText.insert(openCom.yText.length, "edited_v1\n"), "local");
  const committedText = openCom.buffer.getText();
  const committedSha = sha256HexSync(committedText);

  const openRec = await receiver.sync.openBuffer({ path: "lib/s4.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "stale_local_disk\n" });
  assert.notEqual(openRec.docKey, openCom.docKey);
  netS4.setDropPredicate(null);

  // Production code_sync_scan.js calls checkpointSave with foreign docKey and NO seedUtf16Length!
  const cp = receiver.sync.checkpointSave("lib/s4.ex", {
    committedSha256: committedSha,
    committedNormalizedSha: committedSha,
    docKey: openCom.docKey,
    rawBytes: utf8Enc.encode(committedText),
    peerId: "committer",
  });
  assert.equal(cp.status, "rebound");
  const recBuf = receiver.sync.getOpenBuffer("lib/s4.ex");
  assert.equal(recBuf.phase, "live", "S4: must fall through to live local-seeded buffer instead of unhydrated seedUtf16Length:0");
  assert.equal(recBuf.getText(), committedText, "S4: editor must immediately show committed text and NEVER stay blank");
  assert.equal(recBuf.seedUtf16Length, committedText.length);
  assert.equal(receiver.abuses.length, 0, "S4: honest committer must NEVER be abuse-flagged");
  netS4.destroyAll();

  // 3. S4 part B: hydrating buffer (joined via buf_probe with verified seedUtf16Length while sv_res drops)
  // retries sv_req once after 2000ms and falls back cleanly to a fresh local-seeded live docKey if retry fails
  const timers = [];
  const fakeTimers = {
    setTimeoutFn: (fn, ms) => { const t = { fn, ms, cleared: false }; timers.push(t); return t; },
    clearTimeoutFn: (t) => { if (t) t.cleared = true; },
  };
  const netHyd = createMockMeshNetwork();
  const host = netHyd.addNode("host");
  const joiner = netHyd.addNode("joiner", {
    syncOpts: { hydrationTimeoutMs: 2000, ...fakeTimers },
  });

  const hostOpen = await host.sync.openBuffer({ path: "lib/hyd.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "host_genesis\n" });
  hostOpen.doc.transact(() => hostOpen.yText.insert(hostOpen.yText.length, "live_edit\n"), "local");

  // Drop ONLY sv_res so buf_probe succeeds with verified seedUtf16Length, leaving joiner in phase="hydrating"
  netHyd.setDropPredicate((_from, _to, _t, payload) => {
    const f = decodeCrdtFrame(payload);
    return f.ok && f.header.kind === "sv_res";
  });
  const joinOpen = await joiner.sync.openBuffer({ path: "lib/hyd.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "local_disk_v2\n" });
  assert.equal(joinOpen.ok, true);
  assert.equal(joinOpen.buffer.phase, "hydrating");
  assert.equal(joinOpen.buffer.getText(), "");

  // Hydrating buffer must NOT flip to live on local mutation or answer buf_probe
  const hydTimer1 = timers.find((t) => !t.cleared && t.ms === 2000);
  assert.ok(hydTimer1, "Hydrating buffer must arm 2000ms timeout");

  // First timeout fires -> retries sv_req once (still dropped), arms 2nd 2000ms timer
  const svReqsBefore = netHyd.sentLog.length;
  hydTimer1.fn();
  assert.ok(netHyd.sentLog.length > svReqsBefore, "1st hydration timeout must retry sv_req");
  assert.equal(joiner.sync.getOpenBuffer("lib/hyd.ex").phase, "hydrating");
  const hydTimer2 = timers.filter((t) => !t.cleared && t.ms === 2000).at(-1);
  assert.ok(hydTimer2 && hydTimer2 !== hydTimer1, "2nd hydration timeout must be armed after retry");

  // Second timeout fires -> falls back cleanly to fresh local-seeded live docKey with fallbackText!
  const reboundsBefore = joiner.rebounds.length;
  hydTimer2.fn();
  const recovered = joiner.sync.getOpenBuffer("lib/hyd.ex");
  assert.equal(recovered.phase, "live", "2nd timeout must fall back to live local-seeded doc");
  assert.equal(recovered.getText(), "local_disk_v2\n", "Fallback buffer must preserve local disk text");
  assert.notEqual(recovered.docKey, hostOpen.docKey);
  assert.equal(joiner.rebounds.length, reboundsBefore + 1, "Fallback must trigger onBufferRebound");

  // Also test successful hydration on 1st retry when sv_res heals before 1st timeout
  timers.length = 0;
  const hostOpen2 = await host.sync.openBuffer({ path: "lib/hyd2.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "host2_seed\n" });
  hostOpen2.doc.transact(() => hostOpen2.yText.insert(hostOpen2.yText.length, "extra\n"), "local");
  const joinOpen2 = await joiner.sync.openBuffer({ path: "lib/hyd2.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "disk2_v2\n" });
  assert.equal(joinOpen2.buffer.phase, "hydrating");
  netHyd.setDropPredicate(null);
  const retryTimer = timers.find((t) => !t.cleared && t.ms === 2000);
  assert.ok(retryTimer);
  retryTimer.fn();
  assert.equal(joiner.sync.getOpenBuffer("lib/hyd2.ex").phase, "live");
  assert.equal(joiner.sync.getOpenBuffer("lib/hyd2.ex").getText(), "host2_seed\nextra\n");

  netHyd.destroyAll();
});

test("Fable 5.2 C1 (local docChanged recomputes line-1 flip), C2 (rebindCleanBuffer broadcasts blur on old docKey), C3 (onPeerDisconnected prunes peerBuckets)", async () => {
  // C1: Local tr.docChanged without setRemoteCursorsEffect recomputes isFirstLine
  const support = createRemoteCursorSupport(CM);
  const view = createHeadlessCmView({
    doc: "line one\nline two\n",
    extensions: [support.extension],
  });
  // Place remote caret on line 1 (offset 4) and a second remote cursor with selection on line 2 (anchor 14, head 11)
  view.dispatch({
    effects: support.setRemoteCursorsEffect.of([
      { peerId: "peer-1", label: "peer-1", colorIndex: 0, anchor: 4, head: 4 },
      { peerId: "peer-2", label: "peer-2", colorIndex: 1, anchor: 14, head: 11 },
    ]),
  });
  let decos = collectDecorations(view.state.field(support.remoteCursorsField));
  let c1 = decos.find((d) => d.spec.widget?.label === "peer-1");
  let c2 = decos.find((d) => d.spec.widget?.label === "peer-2");
  assert.equal(c1.spec.widget.isFirstLine, true);
  assert.equal(c2.spec.widget.isFirstLine, false);

  // Local edit inserts a newline at offset 0 -> peer-1 moves from line 1 to line 2!
  view.dispatch({ changes: { from: 0, insert: "\n" } });
  decos = collectDecorations(view.state.field(support.remoteCursorsField));
  c1 = decos.find((d) => d.spec.widget?.label === "peer-1");
  c2 = decos.find((d) => d.spec.widget?.label === "peer-2");
  let sel2 = decos.find((d) => d.spec.class?.includes("cm-phx-remote-sel"));
  assert.equal(c1.spec.widget.isFirstLine, false, "C1: inserting newline above line 1 must flip isFirstLine true -> false");
  assert.equal(c2.spec.widget.isFirstLine, false);
  assert.ok(sel2 && sel2.to > sel2.from, "Selection mark must be preserved across decoration rebuild");

  // Delete first two lines ("\nline one\n") -> peer-2 moves onto line 1!
  view.dispatch({ changes: { from: 0, to: 10, insert: "" } });
  decos = collectDecorations(view.state.field(support.remoteCursorsField));
  c2 = decos.find((d) => d.spec.widget?.label === "peer-2");
  assert.equal(c2.spec.widget.isFirstLine, true, "C1: deleting line above peer-2 must flip isFirstLine false -> true");
  view.destroy();

  // C2: rebindCleanBuffer broadcasts focused=false on OLD docKey BEFORE destroying old doc
  const net = createMockMeshNetwork();
  const n1 = net.addNode("node-1", { label: "node-1" });
  const n2 = net.addNode("node-2", { label: "node-2" });
  const open1 = await n1.sync.openBuffer({ path: "lib/c2.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "old_text\n" });
  const open2 = await n2.sync.openBuffer({ path: "lib/c2.ex", tag: "blue", rebaseEpoch: 0, rawBytes: "old_text\n" });
  assert.equal(open1.docKey, open2.docKey);
  assert.equal(n1.sync.publishCursor("lib/c2.ex", { anchor: 2, head: 4, focused: true }), true);
  assert.equal(n2.sync.getRemoteCursors("lib/c2.ex").length, 1);

  // Clean n1 rebinds to a new docKey while n2 stays on the old docKey -> n2 must immediately lose n1's ghost caret!
  const newText = "external_new_text\n";
  const newSha = sha256HexSync(newText);
  const rebindRes = n1.sync.checkpointSave("lib/c2.ex", { committedSha256: newSha, committedNormalizedSha: newSha, rawBytes: newText });
  assert.equal(rebindRes.status, "rebound");
  assert.deepEqual(n2.sync.getRemoteCursors("lib/c2.ex"), [], "C2: rebindCleanBuffer must broadcast focused=false on old docKey");

  // C3: onPeerDisconnected prunes peerBuckets (verified behaviorally without advancing clock)
  const dk2 = open2.docKey;
  const chunk200k = new Uint8Array(200 * 1024);
  const recFrame = encodeCrdtFrame(
    { kind: "buf_reconcile", tag: "blue", rebaseEpoch: 0, path: "lib/c2.ex", docKey: dk2, seedUtf16Length: "old_text\n".length, contentSha256: sha256HexSync("old_text\n") },
    chunk200k
  );
  assert.equal(n2.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, recFrame), true);
  assert.equal(n2.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, recFrame), true);
  assert.equal(n2.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, recFrame), false);
  assert.equal(n2.abuses.at(-1).reason, "rate-limit-exceeded");
  // Disconnect without advancing clock -> peerBuckets.delete("node-1") frees the depleted bucket
  n2.sync.onPeerDisconnected("node-1");
  assert.equal(n2.sync.handleIncomingFrame("node-1", MESH_MSG_TAG_CODE_CRDT, recFrame), true, "C3: disconnected peer must have its peerBuckets entry pruned");

  net.destroyAll();
});
