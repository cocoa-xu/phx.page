import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

// Capture any console.error emitted during dynamic ESM import of BOTH vendor bundles
// so a duplicate Yjs runtime ("Yjs was already imported") fails immediately.
const importErrors = [];
const origConsoleError = console.error;
console.error = (...args) => {
  importErrors.push(args.map(String).join(" "));
  origConsoleError(...args);
};

const Y = await import("../../public/vendor/yjs.min.mjs");
const CM = await import("../../public/vendor/cm6.min.mjs");

console.error = origConsoleError;

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function normalizeLf(str) {
  return String(str).replace(/\r\n/g, "\n");
}

function createLiveDoc() {
  const doc = new Y.Doc();
  // Y.Doc generates random uint32 clientIDs; guard against the 2^-32 chance of 0
  // because clientID = 0 is strictly reserved for deterministic base seeding.
  if (doc.clientID === 0) {
    doc.clientID = 1;
  }
  return doc;
}

function buildDeterministicSeedUpdate(normalizedText, rootKey = "content") {
  // CRITICAL Yjs 13.6.33 behavior: new Y.Doc({ clientID: 0 }) ignores clientID in opts.
  // clientID MUST be assigned directly before mutating the throwaway seed doc.
  const seedDoc = new Y.Doc();
  seedDoc.clientID = 0;
  if (normalizedText.length > 0) {
    seedDoc.getText(rootKey).insert(0, normalizedText);
  }
  const seedBytes = Y.encodeStateAsUpdate(seedDoc);
  seedDoc.destroy();
  return seedBytes;
}

/**
 * Pre-apply clientID = 0 tamper guard using Y.decodeUpdate(updateBytes).
 * Runs BEFORE Y.applyUpdate so malformed or forged updates never mutate liveDoc.
 */
function validateIncomingCrdtUpdate(
  updateBytes,
  { seedUtf16Length, allowSeedStructs = false, expectedSeedText = null, rootKey = "content" }
) {
  if (!(updateBytes instanceof Uint8Array) || updateBytes.byteLength === 0) {
    return { ok: false, reason: "empty-or-invalid-update-bytes" };
  }
  let decoded;
  try {
    decoded = Y.decodeUpdate(updateBytes);
  } catch (err) {
    return { ok: false, reason: `decode-error:${err?.message || err}` };
  }

  for (const s of decoded.structs) {
    if (s.id.client !== 0) continue;

    if (!allowSeedStructs) {
      return { ok: false, reason: "forged-client0-in-incremental-update" };
    }
    if (s.id.clock < 0 || s.id.clock + s.length > seedUtf16Length) {
      return { ok: false, reason: "client0-clock-exceeds-seed-length" };
    }
    if (s instanceof Y.Skip) {
      return { ok: false, reason: "client0-skip-struct-forbidden" };
    }
    if (s instanceof Y.GC) {
      continue;
    }
    if (s instanceof Y.Item) {
      if (s.parentSub !== null) {
        return { ok: false, reason: "client0-non-text-parentSub" };
      }
      if (typeof s.parent === "string" && s.parent !== rootKey) {
        return { ok: false, reason: `client0-wrong-root-key:${s.parent}` };
      }
      const isValidContent =
        s.content instanceof Y.ContentString || s.content instanceof Y.ContentDeleted;
      if (!isValidContent) {
        return { ok: false, reason: "client0-non-seed-content-type" };
      }
      if (expectedSeedText !== null && s.content instanceof Y.ContentString) {
        const expectedSlice = expectedSeedText.slice(s.id.clock, s.id.clock + s.length);
        if (s.content.str !== expectedSlice) {
          return { ok: false, reason: "client0-seed-text-mismatch" };
        }
      }
      continue;
    }
    return { ok: false, reason: "client0-unknown-struct" };
  }

  return { ok: true, decoded };
}

/**
 * Minimal headless CM6 view harness that runs real CM.EditorState and real
 * ViewPlugins from y-codemirror.next (ySync + yUndoManager) without JSDOM.
 */
function createHeadlessCmView({ doc, extensions, viewPlugins = [], onUpdate = null }) {
  const view = {
    state: CM.EditorState.create({ doc, extensions }),
    plugins: [],
    dispatch(spec) {
      const tr =
        spec && spec.state && spec.startState && spec.changes
          ? spec
          : view.state.update(spec);
      const prevState = view.state;
      view.state = tr.state;
      const update = {
        view,
        state: tr.state,
        startState: prevState,
        changes: tr.changes,
        docChanged: tr.docChanged,
        selectionSet: Boolean(tr.selection),
        transactions: [tr],
      };
      for (const p of view.plugins) {
        if (typeof p.update === "function") p.update(update);
      }
      if (onUpdate) onUpdate(update);
    },
    destroy() {
      for (const p of view.plugins) {
        if (typeof p.destroy === "function") p.destroy();
      }
      view.plugins = [];
    },
  };
  for (const vp of viewPlugins) {
    if (vp && typeof vp.create === "function") {
      view.plugins.push(vp.create(view));
    }
  }
  return view;
}

test("5a: vendor bundles share ONE Yjs runtime with zero warnings and pin exact y-codemirror.next exports + yCollab origins", () => {
  // 1. Zero duplicate-import console.error warnings
  assert.deepEqual(
    importErrors,
    [],
    `Expected zero console.error warnings importing yjs.min.mjs + cm6.min.mjs, got: ${importErrors.join("; ")}`
  );

  // 2. Verify cm6.min.mjs externalizes yjs -> ./yjs.min.mjs and does NOT bundle yjs
  const cm6Src = fs.readFileSync(path.join(ROOT, "public/vendor/cm6.min.mjs"), "utf8");
  assert.match(cm6Src, /from\s*["']\.\/yjs\.min\.mjs["']/);
  assert.equal(cm6Src.includes("__ $YJS$ __"), false, "cm6.min.mjs must not bundle a second Yjs copy");

  // 3. Pin ALL 9 real exports of y-codemirror.next@0.3.6 re-exported from cm6.min.mjs
  const expectedExports = [
    ["yCollab", "function"],
    ["yUndoManagerKeymap", "object"],
    ["ySyncAnnotation", "object"],
    ["ySyncFacet", "object"],
    ["YSyncConfig", "function"],
    ["ySync", "object"],
    ["YRange", "function"],
    ["yRemoteSelections", "object"],
    ["yRemoteSelectionsTheme", "object"],
  ];
  for (const [name, kind] of expectedExports) {
    assert.equal(typeof CM[name], kind, `cm6.min.mjs must export ${name} (${kind})`);
  }
  assert.ok(Array.isArray(CM.yUndoManagerKeymap) && CM.yUndoManagerKeymap.length === 3);
  assert.equal(CM.yUndoManagerKeymap[0].key, "Mod-z");

  // 4. Pin cross-bundle instanceof identity (single Yjs runtime)
  const doc = createLiveDoc();
  const yText = doc.getText("content");
  const defaultCollabExts = CM.yCollab(yText, null);
  const defaultState = CM.EditorState.create({ doc: "", extensions: defaultCollabExts });
  const defaultSyncConf = defaultState.facet(CM.ySyncFacet);
  assert.ok(defaultSyncConf instanceof CM.YSyncConfig);
  assert.ok(defaultSyncConf.toYPos(0) instanceof Y.RelativePosition);

  // 5. Pin the Y.UndoManager default trackedOrigins gotcha:
  //    Default new Y.UndoManager(yText) tracks `null` (so origin-less applyUpdate leaks into undo!).
  //    Passing `{ trackedOrigins: new Set() }` excludes `null`, and yUndoManager plugin
  //    automatically calls `undoManager.addTrackedOrigin(syncConf)` on mount!
  const defaultUm = new Y.UndoManager(yText);
  assert.equal(defaultUm.trackedOrigins.has(null), true, "default Y.UndoManager tracks null origin");
  defaultUm.destroy();

  const undoManager = new Y.UndoManager(yText, { trackedOrigins: new Set(), captureTimeout: 0 });
  assert.equal(undoManager.trackedOrigins.has(null), false, "explicit empty Set excludes null");
  assert.equal(undoManager.trackedOrigins.has(undoManager), true, "UndoManager always tracks itself");

  // 6. Test History Compartment dynamic swap + exact local/remote/undo transaction origins & annotations
  const historyComp = new CM.Compartment();
  const collabExts = CM.yCollab(yText, null, { undoManager });
  const cmUpdates = [];
  const yUpdates = [];
  doc.on("update", (update, origin, _doc, tr) => {
    yUpdates.push({ update, origin, local: tr.local });
  });

  // Start in non-CRDT mode (history() + historyKeymap), then swap Compartment to yCollab
  const view = createHeadlessCmView({
    doc: "",
    extensions: [historyComp.of([CM.history(), CM.keymap.of(CM.historyKeymap)])],
    onUpdate: (u) => cmUpdates.push(u),
  });

  view.dispatch({
    effects: historyComp.reconfigure([collabExts, CM.keymap.of(CM.yUndoManagerKeymap)]),
  });
  // Mount the ViewPlugins from yCollab (ySync = collabExts[1], yUndoManager = collabExts[3])
  for (const vp of [collabExts[1], collabExts[3]]) {
    view.plugins.push(vp.create(view));
  }

  const syncConf = view.state.facet(CM.ySyncFacet);
  assert.ok(syncConf instanceof CM.YSyncConfig);
  assert.equal(
    undoManager.trackedOrigins.has(syncConf),
    true,
    "yUndoManager ViewPlugin must register syncConf (YSyncConfig instance) as tracked origin"
  );

  // 6a. Local CM6 edit -> NO ySyncAnnotation on CM6 tr; Yjs origin === syncConf, tr.local === true
  cmUpdates.length = 0;
  yUpdates.length = 0;
  view.dispatch({ changes: { from: 0, insert: "local" } });
  assert.equal(yText.toString(), "local");
  assert.equal(cmUpdates.length, 1);
  assert.equal(
    cmUpdates[0].transactions[0].annotation(CM.ySyncAnnotation),
    undefined,
    "Local CM6 edits must NOT carry ySyncAnnotation"
  );
  assert.equal(yUpdates.length, 1);
  assert.equal(yUpdates[0].origin, syncConf, "Local yCollab Yjs transaction origin MUST be the YSyncConfig facet instance");
  assert.equal(yUpdates[0].local, true);

  // 6b. Remote peer Yjs update -> ySyncAnnotation === syncConf on CM6 tr; Yjs tr.local === false
  const remoteDoc = createLiveDoc();
  Y.applyUpdate(remoteDoc, Y.encodeStateAsUpdate(doc), "sync");
  let remoteUpdateBytes = null;
  remoteDoc.on("update", (u) => {
    remoteUpdateBytes = u;
  });
  remoteDoc.getText("content").insert(5, "_remote");

  cmUpdates.length = 0;
  yUpdates.length = 0;
  Y.applyUpdate(doc, remoteUpdateBytes, "remote-peer");
  assert.equal(view.state.doc.toString(), "local_remote");
  assert.equal(yUpdates.length, 1);
  assert.equal(yUpdates[0].origin, "remote-peer");
  assert.equal(yUpdates[0].local, false);
  assert.equal(cmUpdates.length, 1);
  assert.equal(
    cmUpdates[0].transactions[0].annotation(CM.ySyncAnnotation),
    syncConf,
    "Remote Yjs updates MUST mark CM6 transaction with ySyncAnnotation.of(syncConf)"
  );

  // 6c. Local Undo via yUndoManagerKeymap -> Yjs origin === undoManager, tr.local === true,
  //     AND ySync observer dispatches back into CM6 with ySyncAnnotation === syncConf!
  cmUpdates.length = 0;
  yUpdates.length = 0;
  CM.yUndoManagerKeymap[0].run(view);
  assert.equal(yText.toString(), "_remote");
  assert.equal(view.state.doc.toString(), "_remote");
  assert.equal(yUpdates.length, 1);
  assert.equal(yUpdates[0].origin, undoManager, "Local Undo Yjs transaction origin is the Y.UndoManager instance");
  assert.equal(yUpdates[0].local, true, "Local Undo Yjs transaction has tr.local === true");
  assert.equal(
    cmUpdates.some((u) => u.transactions[0].annotation(CM.ySyncAnnotation) === syncConf),
    true,
    "Local Undo re-enters CM6 via ySync observer with ySyncAnnotation === syncConf (Stage B must track local dirty/broadcast via Yjs tr.local, not CM6 ySyncAnnotation alone)"
  );

  view.destroy();
  assert.equal(
    undoManager.trackedOrigins.has(syncConf),
    false,
    "Destroying yUndoManager plugin unregisters syncConf"
  );
  undoManager.destroy();
  doc.destroy();
  remoteDoc.destroy();
});

test("5b: throwaway clientID=0 seed merges concurrent independent edits with ZERO duplicate base content", () => {
  // Pin critical Yjs 13.6.33 finding: constructor ignores { clientID: 0 }
  const probeDoc = new Y.Doc({ clientID: 0 });
  assert.notEqual(
    probeDoc.clientID,
    0,
    "Yjs Doc constructor ignores { clientID: 0 }; Stage B MUST assign seedDoc.clientID = 0 explicitly"
  );
  probeDoc.destroy();

  const baseText = "defmodule Demo do\n  def greet, do: :hello\nend\n";
  const seedBytes = buildDeterministicSeedUpdate(baseText);

  // Two independent peers open the same untouched file concurrently (e.g. during a brief partition)
  const docA = createLiveDoc();
  const docB = createLiveDoc();
  if (docA.clientID === docB.clientID) docB.clientID = docA.clientID + 1;
  assert.ok(docA.clientID >= 1 && docB.clientID >= 1 && docA.clientID !== docB.clientID);

  Y.applyUpdate(docA, seedBytes, "base-seed");
  Y.applyUpdate(docB, seedBytes, "base-seed");

  assert.equal(docA.getText("content").toString(), baseText);
  assert.equal(docB.getText("content").toString(), baseText);
  assert.equal(Y.decodeStateVector(Y.encodeStateVector(docA)).get(0), baseText.length);
  assert.equal(Y.decodeStateVector(Y.encodeStateVector(docB)).get(0), baseText.length);

  // Independent concurrent edits BEFORE any network sync
  docA.transact(() => {
    docA.getText("content").insert(0, "# Header from A\n");
  }, "local-a");
  docB.transact(() => {
    const t = docB.getText("content");
    t.insert(t.length, "# Footer from B\n");
  }, "local-b");

  // Bidirectional StateVector diff sync
  const diffAtoB = Y.encodeStateAsUpdate(docA, Y.encodeStateVector(docB));
  const diffBtoA = Y.encodeStateAsUpdate(docB, Y.encodeStateVector(docA));

  // Neither diff re-transmits any clientID=0 structs because both already have clock=baseText.length
  assert.equal(
    Y.decodeUpdate(diffAtoB).structs.some((s) => s.id.client === 0),
    false,
    "diffAtoB must carry zero clientID=0 structs"
  );
  assert.equal(
    Y.decodeUpdate(diffBtoA).structs.some((s) => s.id.client === 0),
    false,
    "diffBtoA must carry zero clientID=0 structs"
  );

  Y.applyUpdate(docB, diffAtoB, "remote-peer");
  Y.applyUpdate(docA, diffBtoA, "remote-peer");

  const expectedMerged = `# Header from A\n${baseText}# Footer from B\n`;
  assert.equal(docA.getText("content").toString(), expectedMerged);
  assert.equal(docB.getText("content").toString(), expectedMerged);
  assert.equal(
    docA.getText("content").toString().split("defmodule Demo do").length - 1,
    1,
    "Base content must appear exactly ONCE (zero duplication)"
  );

  // Also verify empty file (seedUtf16Length === 0) concurrent edits converge cleanly
  const emptySeed = buildDeterministicSeedUpdate("");
  const emptyA = createLiveDoc();
  const emptyB = createLiveDoc();
  if (emptyA.clientID === emptyB.clientID) emptyB.clientID = emptyA.clientID + 1;
  Y.applyUpdate(emptyA, emptySeed, "base-seed");
  Y.applyUpdate(emptyB, emptySeed, "base-seed");
  emptyA.getText("content").insert(0, "AAA");
  emptyB.getText("content").insert(0, "BBB");
  const d1 = Y.encodeStateAsUpdate(emptyA, Y.encodeStateVector(emptyB));
  const d2 = Y.encodeStateAsUpdate(emptyB, Y.encodeStateVector(emptyA));
  Y.applyUpdate(emptyB, d1, "remote-peer");
  Y.applyUpdate(emptyA, d2, "remote-peer");
  assert.equal(emptyA.getText("content").toString(), emptyB.getText("content").toString());
  assert.equal(emptyA.getText("content").toString().length, 6);

  docA.destroy();
  docB.destroy();
  emptyA.destroy();
  emptyB.destroy();
});

test("5c: pre-apply clientID=0 tamper validation via Y.decodeUpdate rejects forged updates BEFORE mutating liveDoc", () => {
  const baseText = "IO.puts(:ok)\n";
  const seedUtf16Length = baseText.length;
  const seedBytes = buildDeterministicSeedUpdate(baseText);

  const victim = createLiveDoc();
  const honestPeer = createLiveDoc();
  if (victim.clientID === honestPeer.clientID) honestPeer.clientID = victim.clientID + 1;
  Y.applyUpdate(victim, seedBytes, "base-seed");
  Y.applyUpdate(honestPeer, seedBytes, "base-seed");

  // 1. Normal peer update (including BOTH inserting text AND deleting from the clientID=0 seed)
  //    MUST pass incremental validation (allowSeedStructs: false) because deleting seed items
  //    writes to DeleteSet (ds.clients.get(0)), NOT to structs under client 0!
  let honestUpdate = null;
  honestPeer.on("update", (u) => {
    honestUpdate = u;
  });
  honestPeer.transact(() => {
    const t = honestPeer.getText("content");
    t.delete(8, 3); // deletes ":ok" from clientID=0 seed
    t.insert(8, ":hi"); // inserts under honestPeer.clientID >= 1
  }, "local-honest");

  const honestCheck = validateIncomingCrdtUpdate(honestUpdate, {
    seedUtf16Length,
    allowSeedStructs: false,
  });
  assert.equal(honestCheck.ok, true, `Honest peer update should pass, got: ${honestCheck.reason}`);
  assert.equal(
    honestCheck.decoded.ds.clients.has(0),
    true,
    "Deleting seed chars records client 0 in DeleteSet (NOT structs)"
  );
  Y.applyUpdate(victim, honestUpdate, "remote-peer");
  assert.equal(victim.getText("content").toString(), "IO.puts(:hi)\n");

  // 2. Legitimate late-joiner full-state sync (includes client 0 Items + GC structs <= seedUtf16Length)
  const lateJoinFullState = Y.encodeStateAsUpdate(honestPeer);
  const lateCheck = validateIncomingCrdtUpdate(lateJoinFullState, {
    seedUtf16Length,
    allowSeedStructs: true,
    expectedSeedText: baseText,
  });
  assert.equal(lateCheck.ok, true, `Legitimate late-join full state should pass, got: ${lateCheck.reason}`);
  const lateJoiner = createLiveDoc();
  Y.applyUpdate(lateJoiner, lateJoinFullState, "remote-full");
  assert.equal(lateJoiner.getText("content").toString(), "IO.puts(:hi)\n");

  // Snapshot victim state BEFORE attacks to prove ZERO mutation on rejected frames
  const victimTextBefore = victim.getText("content").toString();
  const victimStateBefore = Buffer.from(Y.encodeStateAsUpdate(victim));

  // 3. Attack A: Forged update extending clientID=0 BEYOND seedUtf16Length
  const attackerExtend = new Y.Doc();
  attackerExtend.clientID = 0;
  attackerExtend.getText("content").insert(0, baseText);
  let forgedExtendUpdate = null;
  attackerExtend.on("update", (u) => {
    forgedExtendUpdate = u;
  });
  attackerExtend.getText("content").insert(seedUtf16Length, "# PWNED\n");
  const decodedExtend = Y.decodeUpdate(forgedExtendUpdate);
  assert.ok(
    decodedExtend.structs.some((s) => s.id.client === 0 && s.id.clock + s.length > seedUtf16Length),
    "Test fixture must genuinely produce a clientID=0 struct extending beyond seedUtf16Length"
  );

  const resExtendInc = validateIncomingCrdtUpdate(forgedExtendUpdate, {
    seedUtf16Length,
    allowSeedStructs: false,
  });
  const resExtendFull = validateIncomingCrdtUpdate(forgedExtendUpdate, {
    seedUtf16Length,
    allowSeedStructs: true,
    expectedSeedText: baseText,
  });
  assert.equal(resExtendInc.ok, false);
  assert.equal(resExtendFull.ok, false);
  assert.equal(resExtendFull.reason, "client0-clock-exceeds-seed-length");

  // 4. Attack B: Forged non-seed struct (Y.Map on another root key) under clientID=0 within clock <= seedUtf16Length
  const attackerNonSeed = new Y.Doc();
  attackerNonSeed.clientID = 0;
  attackerNonSeed.getMap("evil").set("k", "v");
  const forgedNonSeedUpdate = Y.encodeStateAsUpdate(attackerNonSeed);

  const resNonSeedInc = validateIncomingCrdtUpdate(forgedNonSeedUpdate, {
    seedUtf16Length,
    allowSeedStructs: false,
  });
  const resNonSeedFull = validateIncomingCrdtUpdate(forgedNonSeedUpdate, {
    seedUtf16Length,
    allowSeedStructs: true,
    expectedSeedText: baseText,
  });
  assert.equal(resNonSeedInc.ok, false);
  assert.equal(resNonSeedFull.ok, false);

  // 5. Attack C: Forged ContentFormat / embed non-seed op on "content" under clientID=0 within clock <= seedUtf16Length
  const attackerEmbed = new Y.Doc();
  attackerEmbed.clientID = 0;
  attackerEmbed.getText("content").insertEmbed(0, { evil: true });
  const forgedEmbedUpdate = Y.encodeStateAsUpdate(attackerEmbed);

  const resEmbedFull = validateIncomingCrdtUpdate(forgedEmbedUpdate, {
    seedUtf16Length,
    allowSeedStructs: true,
    expectedSeedText: baseText,
  });
  assert.equal(resEmbedFull.ok, false);
  assert.equal(resEmbedFull.reason, "client0-non-seed-content-type");

  // 6. Attack D: Tampered seed text at clock 0..seedUtf16Length under clientID=0
  const attackerTamper = new Y.Doc();
  attackerTamper.clientID = 0;
  attackerTamper.getText("content").insert(0, "EVIL_PAYLOAD!");
  const forgedTamperUpdate = Y.encodeStateAsUpdate(attackerTamper);

  const resTamperInc = validateIncomingCrdtUpdate(forgedTamperUpdate, {
    seedUtf16Length,
    allowSeedStructs: false,
  });
  const resTamperFull = validateIncomingCrdtUpdate(forgedTamperUpdate, {
    seedUtf16Length,
    allowSeedStructs: true,
    expectedSeedText: baseText,
  });
  assert.equal(resTamperInc.ok, false);
  assert.equal(resTamperFull.ok, false);
  assert.equal(resTamperFull.reason, "client0-seed-text-mismatch");

  // 7. Attack E: Malformed/truncated update bytes rejected before applyUpdate
  const resMalformed = validateIncomingCrdtUpdate(new Uint8Array([0xff, 0xff, 0xff]), {
    seedUtf16Length,
    allowSeedStructs: true,
  });
  assert.equal(resMalformed.ok, false);
  assert.match(resMalformed.reason, /^decode-error:/);

  // Verify victim was NEVER mutated (none of the rejected updates were applied)
  assert.equal(victim.getText("content").toString(), victimTextBefore);
  assert.equal(victim.share.has("evil"), false);
  assert.deepEqual(Buffer.from(Y.encodeStateAsUpdate(victim)), victimStateBefore);

  victim.destroy();
  honestPeer.destroy();
  lateJoiner.destroy();
  attackerExtend.destroy();
  attackerNonSeed.destroy();
  attackerEmbed.destroy();
  attackerTamper.destroy();
});

test("5d: delete-only edit does NOT advance StateVector, while sha256(yText) detects dirty accurately", () => {
  const baseText = "hello world\n";
  const doc = createLiveDoc();
  Y.applyUpdate(doc, buildDeterministicSeedUpdate(baseText), "base-seed");
  const yText = doc.getText("content");
  const um = new Y.UndoManager(yText, { trackedOrigins: new Set(["local"]), captureTimeout: 0 });

  const lastCommittedNormalizedSha = sha256Hex(yText.toString());
  const svBefore = Buffer.from(Y.encodeStateVector(doc));

  // Perform a delete-only edit (no insertions at all)
  doc.transact(() => {
    yText.delete(5, 6); // removes " world"
  }, "local");

  const svAfter = Buffer.from(Y.encodeStateVector(doc));
  assert.equal(yText.toString(), "hello\n");

  // PROVE: Y.encodeStateVector DOES NOT CHANGE on a delete-only edit!
  assert.equal(
    svAfter.equals(svBefore),
    true,
    "Delete-only edit lives in DeleteSet and MUST NOT advance encodeStateVector"
  );

  // PROVE: sha256(yText.toString()) !== lastCommittedNormalizedSha DOES detect delete-only edit as dirty!
  assert.notEqual(
    sha256Hex(yText.toString()),
    lastCommittedNormalizedSha,
    "sha256(yText.toString()) must reliably mark delete-only edit as dirty"
  );

  // Undoing the deletion returns buffer to clean
  um.undo();
  assert.equal(yText.toString(), baseText);
  assert.equal(sha256Hex(yText.toString()), lastCommittedNormalizedSha);

  um.destroy();
  doc.destroy();
});

test("5e: CRLF -> LF normalization + Y.UndoManager local-only isolation across synced CM6 peers", () => {
  const rawCrlf = "line1\r\nline2\r\n";
  const normalizedBase = normalizeLf(rawCrlf);
  assert.equal(rawCrlf.length, 14);
  assert.equal(normalizedBase.length, 12);
  assert.equal(normalizedBase.includes("\r"), false);

  // Prove CM6 normalizes CRLF -> LF internally so un-normalized seed length would mismatch CM6 doc length
  const cmProbeState = CM.EditorState.create({ doc: rawCrlf });
  assert.equal(cmProbeState.doc.toString(), normalizedBase);
  assert.equal(cmProbeState.doc.length, normalizedBase.length);

  const seedBytes = buildDeterministicSeedUpdate(normalizedBase);

  function createPeer(label) {
    const doc = createLiveDoc();
    Y.applyUpdate(doc, seedBytes, "base-seed");
    const yText = doc.getText("content");
    const undoManager = new Y.UndoManager(yText, {
      trackedOrigins: new Set(),
      captureTimeout: 0,
    });
    const collabExts = CM.yCollab(yText, null, { undoManager });
    const outboundUpdates = [];
    doc.on("update", (u, _origin, _doc, tr) => {
      if (tr.local) outboundUpdates.push(u);
    });
    const view = createHeadlessCmView({
      doc: yText.toString(),
      extensions: [collabExts, CM.keymap.of(CM.yUndoManagerKeymap)],
      viewPlugins: [collabExts[1], collabExts[3]],
    });
    return { label, doc, yText, undoManager, view, outboundUpdates };
  }

  const peerA = createPeer("A");
  const peerB = createPeer("B");
  if (peerA.doc.clientID === peerB.doc.clientID) {
    peerB.doc.clientID = peerA.doc.clientID + 1;
  }

  // Applying "base-seed" must NOT populate either peer's undo stack
  assert.equal(peerA.undoManager.canUndo(), false);
  assert.equal(peerB.undoManager.canUndo(), false);

  // Peer A types "alpha" at end of line1 (index 5)
  peerA.view.dispatch({ changes: { from: 5, insert: "alpha" } });
  // Peer B types "beta" at end of line2 (index 11)
  peerB.view.dispatch({ changes: { from: 11, insert: "beta" } });

  assert.equal(peerA.yText.toString(), "line1alpha\nline2\n");
  assert.equal(peerB.yText.toString(), "line1\nline2beta\n");

  // Sync Peer A <-> Peer B
  for (const u of peerA.outboundUpdates.splice(0)) {
    Y.applyUpdate(peerB.doc, u, "remote-peer");
  }
  for (const u of peerB.outboundUpdates.splice(0)) {
    Y.applyUpdate(peerA.doc, u, "remote-peer");
  }

  assert.equal(peerA.yText.toString(), "line1alpha\nline2beta\n");
  assert.equal(peerB.yText.toString(), "line1alpha\nline2beta\n");
  assert.equal(peerA.view.state.doc.toString(), "line1alpha\nline2beta\n");
  assert.equal(peerB.view.state.doc.toString(), "line1alpha\nline2beta\n");

  // Even if a remote edit were applied with omitted origin (null), trackedOrigins: new Set() keeps it isolated
  const peerC = createLiveDoc();
  if (peerC.clientID === peerA.doc.clientID) peerC.clientID = peerA.doc.clientID + 2;
  Y.applyUpdate(peerC, Y.encodeStateAsUpdate(peerA.doc), "sync");
  let nullOriginUpdate = null;
  peerC.on("update", (u) => {
    nullOriginUpdate = u;
  });
  peerC.getText("content").insert(peerC.getText("content").length, "!");
  Y.applyUpdate(peerA.doc, nullOriginUpdate); // intentionally omit origin (null)
  Y.applyUpdate(peerB.doc, nullOriginUpdate, "remote-peer");
  assert.equal(peerA.yText.toString(), "line1alpha\nline2beta\n!");
  assert.equal(peerA.undoManager.undoStack.length, 1, "Remote updates (even null origin) MUST NOT enter Peer A undoStack");

  // Peer A triggers Undo via real yUndoManagerKeymap (Mod-z) -> ONLY "alpha" is undone; Peer B's "beta" stays intact!
  CM.yUndoManagerKeymap[0].run(peerA.view);
  assert.equal(peerA.outboundUpdates.length, 1, "Local undo must emit an outbound local Yjs update");
  for (const u of peerA.outboundUpdates.splice(0)) {
    Y.applyUpdate(peerB.doc, u, "remote-peer");
  }

  assert.equal(peerA.yText.toString(), "line1\nline2beta\n!");
  assert.equal(peerA.view.state.doc.toString(), "line1\nline2beta\n!");
  assert.equal(peerB.yText.toString(), "line1\nline2beta\n!");
  assert.equal(peerB.view.state.doc.toString(), "line1\nline2beta\n!");

  // Peer A triggers Redo via real yUndoManagerKeymap (Mod-Shift-z) -> restores "alpha" cleanly
  CM.yUndoManagerKeymap[2].run(peerA.view);
  for (const u of peerA.outboundUpdates.splice(0)) {
    Y.applyUpdate(peerB.doc, u, "remote-peer");
  }
  assert.equal(peerA.yText.toString(), "line1alpha\nline2beta\n!");
  assert.equal(peerB.yText.toString(), "line1alpha\nline2beta\n!");

  // Verify CRLF paste into CM6 is normalized to LF in Y.Text (no \r ever enters Y.Text)
  peerA.view.dispatch({ changes: { from: 0, insert: "hdr\r\n" } });
  assert.equal(peerA.yText.toString().includes("\r"), false);
  assert.equal(peerA.yText.toString(), peerA.view.state.doc.toString());
  assert.equal(peerA.yText.toString().startsWith("hdr\nline1alpha\n"), true);

  peerA.view.destroy();
  peerB.view.destroy();
  peerA.undoManager.destroy();
  peerB.undoManager.destroy();
  peerA.doc.destroy();
  peerB.doc.destroy();
  peerC.destroy();
});
