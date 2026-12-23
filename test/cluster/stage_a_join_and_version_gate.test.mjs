import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

import {
  pickAutoEnrollmentVariant,
  pickAutoEnrollmentLabel,
} from "../../public/__phx/cluster/policy_controller.js";
import { createClusterConsole } from "../../public/cluster_console.js";
import * as codeSync from "../../public/cluster_code_sync.js";
import {
  MESH_MSG_TAG_CODE_ANNOUNCE,
  MESH_MSG_TAG_CODE_DELTA,
  MESH_MSG_TAG_CODE_MANIFEST_REQ,
  MESH_MSG_TAG_CODE_CRDT,
} from "../../public/cluster_mesh.js";
import {
  ROOT,
  createSimulatedCodeSyncCluster,
  waitUntil,
} from "../helpers/cluster_fixtures.mjs";

function createInteractiveMockDoc() {
  const makeEl = (tag, ns = null) => {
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
      get firstChild() { return children[0] || null; },
      get className() { return Array.from(classes).join(" "); },
      set className(val) {
        classes.clear();
        for (const c of String(val || "").split(/\s+/).filter(Boolean)) classes.add(c);
      },
      classList: {
        add: (...cs) => cs.forEach((c) => c && classes.add(c)),
        remove: (...cs) => cs.forEach((c) => classes.delete(c)),
        toggle: (c, force) => {
          const next = force === undefined ? !classes.has(c) : Boolean(force);
          if (next) classes.add(c);
          else classes.delete(c);
          return next;
        },
        contains: (c) => classes.has(c),
      },
      setAttribute: (k, v) => attrs.set(String(k), String(v)),
      getAttribute: (k) => (attrs.has(String(k)) ? attrs.get(String(k)) : null),
      removeAttribute: (k) => attrs.delete(String(k)),
      appendChild: (ch) => { if (ch) { ch.parentNode = el; children.push(ch); } return ch; },
      append: (...nodes) => { for (const ch of nodes) if (ch && typeof ch === "object") el.appendChild(ch); },
      removeChild: (ch) => {
        const i = children.indexOf(ch);
        if (i >= 0) { children.splice(i, 1); ch.parentNode = null; }
        return ch;
      },
      addEventListener: (t, fn) => {
        if (!listeners.has(t)) listeners.set(t, []);
        listeners.get(t).push(fn);
      },
      removeEventListener: (t, fn) => {
        const arr = listeners.get(t);
        if (!arr) return;
        const i = arr.indexOf(fn);
        if (i >= 0) arr.splice(i, 1);
      },
      dispatchEvent: (ev) => { for (const fn of [...(listeners.get(ev.type) || [])]) fn(ev); },
      click: () => el.dispatchEvent({ type: "click", target: el, preventDefault() {}, stopPropagation() {} }),
      focus: () => {},
      select: () => {},
      contains: (other) => other === el || children.some((c) => c.contains?.(other) || c === other),
    };
    return el;
  };
  return {
    body: makeEl("body"),
    createElement: (tag) => makeEl(tag, null),
    createElementNS: (ns, tag) => makeEl(tag, ns),
    addEventListener: () => {},
    removeEventListener: () => {},
    contains: () => true,
  };
}

function findAll(root, pred, out = []) {
  if (!root) return out;
  if (pred(root)) out.push(root);
  for (const c of root.children || []) findAll(c, pred, out);
  return out;
}

test("Stage A.1 pickAutoEnrollmentVariant active/standby rules and preferred slot override", () => {
  const blueActivePolicy = { payload: { mode: "blue-green", activeVariant: "blue", nodeSlots: {} } };
  const greenActivePolicy = { payload: { mode: "blue-green", activeVariant: "green", nodeSlots: {} } };

  // Non-web roles always receive primary regardless of preferred option
  assert.equal(pickAutoEnrollmentVariant("worker", { routingPolicy: blueActivePolicy }, {}), "primary");
  assert.equal(
    pickAutoEnrollmentVariant("db", { routingPolicy: greenActivePolicy }, {}, { preferred: "active" }),
    "primary"
  );

  // Blue active auto-selection progression across 1st, 2nd, 3rd, and 4th tabs
  const rec0 = { clusterId: "c1", routingPolicy: blueActivePolicy, knownNodes: {} };
  assert.equal(pickAutoEnrollmentVariant("web", rec0), "blue", "0 nodes must fill activeSlot");

  const rec1 = {
    clusterId: "c1",
    routingPolicy: blueActivePolicy,
    knownNodes: { n1: { nodeId: "n1", role: "control", variant: "blue", label: "node-1" } },
  };
  assert.equal(
    pickAutoEnrollmentVariant("control", rec1),
    "green",
    "1 active and 0 standby must stage standbySlot"
  );

  const rec2 = {
    clusterId: "c1",
    routingPolicy: blueActivePolicy,
    knownNodes: {
      n1: { nodeId: "n1", role: "control", variant: "blue", label: "node-1" },
      n2: { nodeId: "n2", role: "control", variant: "green", label: "node-2" },
    },
  };
  assert.equal(
    pickAutoEnrollmentVariant("control", rec2),
    "blue",
    "3rd tab with 1 active and 1 standby must scale activeSlot instead of piling into standby"
  );

  const rec3 = {
    clusterId: "c1",
    routingPolicy: blueActivePolicy,
    knownNodes: {
      n1: { nodeId: "n1", role: "control", variant: "blue", label: "node-1" },
      n2: { nodeId: "n2", role: "control", variant: "green", label: "node-2" },
      n3: { nodeId: "n3", role: "web", variant: "blue", label: "node-3" },
    },
  };
  assert.equal(pickAutoEnrollmentVariant("web", rec3), "blue", "4th tab keeps scaling activeSlot");

  const recOnlyStandby = {
    clusterId: "c1",
    routingPolicy: blueActivePolicy,
    knownNodes: { n2: { nodeId: "n2", role: "web", variant: "green", label: "node-2" } },
  };
  assert.equal(
    pickAutoEnrollmentVariant("web", recOnlyStandby),
    "blue",
    "0 active and 1 standby must restore activeSlot"
  );

  // Revoked standby node must not count as occupying standbySlot
  const recRevokedStandby = {
    clusterId: "c1",
    routingPolicy: blueActivePolicy,
    knownNodes: {
      n1: { nodeId: "n1", role: "control", variant: "blue", label: "node-1" },
      n2: { nodeId: "n2", role: "web", variant: "green", label: "node-2" },
    },
    revocationList: { payload: { revokedNodeIds: ["n2"] } },
  };
  assert.equal(
    pickAutoEnrollmentVariant("web", recRevokedStandby),
    "green",
    "Revoked standby node leaves standby empty so next tab stages standbySlot"
  );

  // Dynamic nodeSlots override is respected in counts
  const recNodeSlots = {
    clusterId: "c1",
    routingPolicy: {
      payload: { mode: "blue-green", activeVariant: "blue", nodeSlots: { n2: "green" } },
    },
    knownNodes: {
      n1: { nodeId: "n1", role: "control", variant: "blue", label: "node-1" },
      n2: { nodeId: "n2", role: "web", variant: "blue", label: "node-2" },
    },
  };
  assert.equal(
    pickAutoEnrollmentVariant("web", recNodeSlots),
    "blue",
    "nodeSlots reassignment into green counts as occupying standbySlot"
  );

  // Green active mirrors strictly in activeSlot / standbySlot terms
  const recGreen1 = {
    clusterId: "c2",
    routingPolicy: greenActivePolicy,
    knownNodes: { n1: { nodeId: "n1", role: "control", variant: "green", label: "node-1" } },
  };
  assert.equal(pickAutoEnrollmentVariant("control", recGreen1), "blue");
  const recGreen2 = {
    clusterId: "c2",
    routingPolicy: greenActivePolicy,
    knownNodes: {
      n1: { nodeId: "n1", role: "control", variant: "green", label: "node-1" },
      n2: { nodeId: "n2", role: "control", variant: "blue", label: "node-2" },
    },
  };
  assert.equal(pickAutoEnrollmentVariant("control", recGreen2), "green");

  // Explicit preferred options honor active, standby, and direct slot names
  assert.equal(pickAutoEnrollmentVariant("control", rec1, {}, { preferred: "active" }), "blue");
  assert.equal(pickAutoEnrollmentVariant("control", rec2, {}, { preferred: "standby" }), "green");
  assert.equal(pickAutoEnrollmentVariant("control", rec1, {}, { preferred: "blue" }), "blue");
  assert.equal(pickAutoEnrollmentVariant("control", rec2, {}, { preferred: "green" }), "green");
  assert.equal(pickAutoEnrollmentVariant("control", recGreen1, {}, { preferred: "active" }), "green");
  assert.equal(pickAutoEnrollmentVariant("control", recGreen2, {}, { preferred: "standby" }), "blue");
  assert.equal(pickAutoEnrollmentVariant("control", recGreen1, {}, { preferred: "green" }), "green");
  assert.equal(pickAutoEnrollmentVariant("control", recGreen2, {}, { preferred: "blue" }), "blue");
  assert.equal(pickAutoEnrollmentLabel("control", rec2), "node-3");
});

test("Stage A.2 console_nodes_tab renders inline active/standby selector, dynamic Join as Node N copy, and passes selected variant", async () => {
  const doc = createInteractiveMockDoc();
  const modalEl = doc.createElement("div");
  const rootEl = doc.createElement("div");
  const topbarBtn = doc.createElement("button");
  const topbarDot = doc.createElement("span");
  const topbarLabel = doc.createElement("span");

  const joinCalls = [];
  const bgBlueActive = { payload: { mode: "blue-green", activeVariant: "blue", nodeSlots: {} } };
  const bgGreenActive = { payload: { mode: "blue-green", activeVariant: "green", nodeSlots: {} } };

  let st = {
    clusters: [],
    activeClusterId: "cluster_alpha_1111111111",
    activeCluster: {
      clusterId: "cluster_alpha_1111111111",
      name: "Alpha Cluster",
      isController: true,
      isEphemeral: false,
      nodeId: "aaaaaaaaaaaaaaaa",
      role: "control",
      variant: "blue",
      label: "node-1",
      shareUrl: "https://aaaaaaaaaaaaaaaaaaaaaaaaaa.phx.direct/#k=testkey1234567890",
      knownNodes: {
        aaaaaaaaaaaaaaaa: { nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", label: "node-1" },
      },
    },
    connectionState: "offline",
    approvalMode: "open",
    nodes: [],
    routingPolicy: bgBlueActive,
    pendingEnrollments: [],
    activeInvite: null,
    mesh: null,
    vaultStatus: {
      mode: "encrypted_idb",
      locked: false,
      needsUnlock: false,
      vaultChangedInAnotherTab: false,
      hasEncryptedVault: true,
    },
  };

  const stubMgr = {
    getState: () => st,
    async joinLocalClusterAsMember(cid, opts) {
      joinCalls.push({ cid, opts });
      return {
        clusterId: cid,
        nodeId: "cccccccccccccccc",
        label: "node-x",
        variant: opts.variant || "blue",
      };
    },
  };

  const ui = createClusterConsole({
    modalEl,
    rootEl,
    manager: stubMgr,
    topbarBtnEl: topbarBtn,
    topbarDotEl: topbarDot,
    topbarLabelEl: topbarLabel,
    doc,
  });
  ui.open();
  ui.updateState(st);

  const localJoinStrip = findAll(rootEl, (n) => n.classList?.contains("cc-local-join-strip"))[0];
  const localJoinTitle = findAll(localJoinStrip, (n) => n.classList?.contains("cc-local-join-title"))[0];
  const segButtons = findAll(localJoinStrip, (n) => n.classList?.contains("mp-seg-btn"));
  const joinBtn = findAll(localJoinStrip, (n) => n.classList?.contains("cc-join-node2-btn"))[0];

  assert.equal(localJoinStrip.classList.contains("hidden"), false);
  assert.equal(segButtons.length, 2, "Local join strip must render active/standby segmented pill");
  const [btnActive, btnStandby] = segButtons;

  // 1 active blue node -> default selection is Green (Standby), dynamic copy Node 2
  assert.equal(btnActive.textContent, "Blue (Live)");
  assert.equal(btnStandby.textContent, "Green (Standby)");
  assert.equal(btnActive.classList.contains("active"), false);
  assert.equal(btnStandby.classList.contains("active"), true);
  assert.equal(btnStandby.getAttribute("aria-checked"), "true");
  assert.equal(localJoinTitle.textContent, 'Join "Alpha Cluster" as Node 2');
  assert.equal(joinBtn.textContent, "Join as Node 2");

  // Zero banned punctuation in rendered local join copy
  const banned = /[\u2014\u2013\u00B7\uFF1A:]/;
  for (const el of [localJoinTitle, btnActive, btnStandby, joinBtn]) {
    assert.equal(banned.test(el.textContent), false, `Unexpected banned punctuation in "${el.textContent}"`);
  }

  // Joining without toggling uses default standby variant ("green")
  joinBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(joinCalls.length, 1);
  assert.equal(joinCalls[0].opts.variant, "green");

  // 3rd tab (1 blue + 1 green) -> default flips to Blue (Live) and copy updates to Join as Node 3
  st = {
    ...st,
    activeCluster: {
      ...st.activeCluster,
      knownNodes: {
        aaaaaaaaaaaaaaaa: { nodeId: "aaaaaaaaaaaaaaaa", role: "control", variant: "blue", label: "node-1" },
        bbbbbbbbbbbbbbbb: { nodeId: "bbbbbbbbbbbbbbbb", role: "control", variant: "green", label: "node-2" },
      },
    },
  };
  ui.updateState(st);
  assert.equal(localJoinTitle.textContent, 'Join "Alpha Cluster" as Node 3');
  assert.equal(joinBtn.textContent, "Join as Node 3");
  assert.equal(btnActive.classList.contains("active"), true, "3rd tab must default to Blue (Live)");
  assert.equal(btnStandby.classList.contains("active"), false);

  joinBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(joinCalls.length, 2);
  assert.equal(joinCalls[1].opts.variant, "blue");

  // Explicitly toggle to Green (Standby) on 3rd tab -> overrides default and passes "green"
  btnStandby.click();
  assert.equal(btnStandby.classList.contains("active"), true);
  assert.equal(btnActive.classList.contains("active"), false);
  joinBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(joinCalls.length, 3);
  assert.equal(joinCalls[2].opts.variant, "green");

  // Switching to a Green-active cluster resets toggle and flips labels to Green (Live) / Blue (Standby)
  st = {
    ...st,
    activeClusterId: "cluster_beta_22222222222",
    routingPolicy: bgGreenActive,
    activeCluster: {
      clusterId: "cluster_beta_22222222222",
      name: "Beta Cluster",
      isController: true,
      isEphemeral: false,
      nodeId: "dddddddddddddddd",
      role: "control",
      variant: "green",
      label: "node-1",
      shareUrl: "https://bbbbbbbbbbbbbbbbbbbbbbbbbb.phx.direct/#k=testkey1234567890",
      knownNodes: {
        dddddddddddddddd: { nodeId: "dddddddddddddddd", role: "control", variant: "green", label: "node-1" },
      },
    },
  };
  ui.updateState(st);
  assert.equal(btnActive.textContent, "Green (Live)");
  assert.equal(btnStandby.textContent, "Blue (Standby)");
  assert.equal(btnStandby.classList.contains("active"), true, "1 green active node must default to Blue (Standby)");
  assert.equal(joinBtn.textContent, "Join as Node 2");

  // Toggle to Green (Live) -> passes "green"
  btnActive.click();
  joinBtn.click();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(joinCalls.length, 4);
  assert.equal(joinCalls[3].opts.variant, "green");

  ui.destroy();
});

test("Stage A.3 Stage B manifest_sync advertises crdt2 while preserving deflate-raw compression", async () => {
  const sentFrames = [];
  const engine = codeSync.createCodeSyncEngine({
    clusterId: "cluster_caps_1234567890123",
    selfNodeId: "aaaaaaaaaaaaaaaa",
    selfRole: "control",
    selfVariant: "blue",
    joinSettleMs: 10,
    heartbeatMs: 0,
    transport: {
      async sendFrame(peerId, msgType, streamId, payload) {
        sentFrames.push({ peerId, msgType, streamId, payload });
        return true;
      },
      async broadcastFrame(msgType, payload) {
        sentFrames.push({ peerId: "*", msgType, streamId: 0, payload });
        return [];
      },
      getPeers: () => [],
      getTopologyPeerCount: () => 0,
    },
    vm: {
      async scanManifest() {
        return {
          entries: [{ path: "lib/demo.ex", size: 12, sha256: "a".repeat(64) }],
          codeHash: codeSync.computeCodeHash([{ path: "lib/demo.ex", size: 12, sha256: "a".repeat(64) }]),
        };
      },
      async readFileBytes() {
        return new TextEncoder().encode("defmodule A\n");
      },
      async applyRemoteCodeBatch() {
        return { ok: true };
      },
    },
  });

  await engine.start();
  const announceFrame = sentFrames.find((f) => f.msgType === MESH_MSG_TAG_CODE_ANNOUNCE);
  assert.ok(announceFrame, "Engine must broadcast an initial ANNOUNCE frame");
  const decoded = await codeSync.decodeTagCodeFrame(announceFrame.payload);
  assert.deepEqual(
    decoded.header.caps,
    ["crdt2"],
    "Stage B ANNOUNCE must advertise crdt2 capability"
  );
  assert.equal(engine.getProtocolMismatch(), null);
  assert.equal(engine.getSnapshot().protocolMismatch, null);
  engine.destroy();

  // Verify deflate-raw compression remains active end-to-end between two Stage B crdt2 nodes
  let compressCalls = 0;
  let decompressCalls = 0;
  const sim = createSimulatedCodeSyncCluster({
    engineOpts: {
      compress: async (bytes) => {
        compressCalls += 1;
        return new Uint8Array(zlib.deflateRawSync(bytes));
      },
      decompress: async (bytes) => {
        decompressCalls += 1;
        return new Uint8Array(zlib.inflateRawSync(bytes));
      },
    },
  });
  const bigBody = "hello-stage-b-compression-".repeat(3000);
  const n1 = sim.addNode({
    nodeId: "1111111111111111",
    role: "control",
    variant: "blue",
    files: { "lib/big.ex": "seed" },
  });
  const n2 = sim.addNode({
    nodeId: "2222222222222222",
    role: "web",
    variant: "blue",
    files: { "lib/big.ex": "seed" },
  });
  await n1.engine.start();
  await n2.engine.start();
  sim.connectAll();
  assert.equal(await waitUntil(() => Boolean(n1.engine.getTagCodeState().blue)), true);
  assert.equal(await waitUntil(() => Boolean(n2.engine.getTagCodeState().blue)), true);

  n1.vm.writeFile("lib/big.ex", bigBody);
  n1.engine.noteLocalChange("lib/big.ex");
  await n1.engine.flushLocal();

  assert.equal(await waitUntil(() => n2.vm.readText("lib/big.ex") === bigBody), true);
  assert.ok(compressCalls > 0 && decompressCalls > 0, "deflate-raw compression must remain active");
  sim.destroyAll();
});

test("Stage A.4 Stage B manifest_sync crdt2 version gate intercepts proto1-only peers and blocks non-ANNOUNCE frames", async () => {
  const sentFrames = [];
  const mismatchEvents = [];
  const snapshots = [];
  const logs = [];
  const appSha = "b".repeat(64);
  const appEntries = [{ path: "lib/app.ex", size: 5, sha256: appSha }];
  const appHash = codeSync.computeCodeHash(appEntries);

  const engine = codeSync.createCodeSyncEngine({
    clusterId: "cluster_gate_1234567890123",
    selfNodeId: "1111111111111111",
    selfRole: "control",
    selfVariant: "blue",
    joinSettleMs: 10,
    heartbeatMs: 0,
    onProtocolMismatch: (info) => mismatchEvents.push(info),
    onStateChange: (snap) => snapshots.push(snap),
    onLog: (line) => logs.push(line),
    transport: {
      async sendFrame(peerId, msgType, streamId, payload) {
        sentFrames.push({ peerId, msgType, streamId, payload });
        return true;
      },
      async broadcastFrame(msgType, payload) {
        sentFrames.push({ peerId: "*", msgType, streamId: 0, payload });
        return [];
      },
      getPeers: () => [
        { nodeId: "2222222222222222", role: "web", variant: "blue" },
        { nodeId: "3333333333333333", role: "web", variant: "green" },
        { nodeId: "4444444444444444", role: "web", variant: "blue" },
      ],
      getTopologyPeerCount: () => 3,
    },
    vm: {
      async scanManifest() {
        return { entries: appEntries, codeHash: appHash };
      },
      async readFileBytes() {
        return new TextEncoder().encode("hello");
      },
      async applyRemoteCodeBatch() {
        return { ok: true };
      },
    },
  });

  await engine.start();
  assert.equal(await waitUntil(() => Boolean(engine.getTagCodeState().blue)), true);
  const initialHash = engine.getLocalCodeHash();
  const expectedMsg = "Cluster peer is running an incompatible sync version, reload that tab";

  // 1. db role peer sending proto1 must still be dropped before decoding per role ACL
  const dbProto1Frame = await codeSync.encodeTagCodeFrame({
    flags: codeSync.TC_FLAG_FINAL,
    header: { caps: ["deflate-raw", "delta1", "proto1"] },
  });
  await engine.handleIncomingFrame({
    peerId: "5555555555555555",
    peerRole: "db",
    peerVariant: "primary",
    msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
    streamId: 0,
    payload: dbProto1Frame,
  });
  assert.equal(engine.getProtocolMismatch(), null, "db role frames must be dropped before version gate");
  assert.equal(mismatchEvents.length, 0);

  // 2. Stage A proto1-only peer without crdt2 triggers protocol mismatch
  const stageAFrame = await codeSync.encodeTagCodeFrame({
    flags: codeSync.TC_FLAG_FINAL,
    header: {
      tag: "blue",
      rebaseEpoch: 0,
      codeHash: "f".repeat(64),
      caps: ["deflate-raw", "delta1", "proto1"],
    },
  });
  await engine.handleIncomingFrame({
    peerId: "2222222222222222",
    peerRole: "web",
    peerVariant: "blue",
    msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
    streamId: 0,
    payload: stageAFrame,
  });

  assert.deepEqual(engine.getProtocolMismatch(), {
    peerId: "2222222222222222",
    peerCaps: ["deflate-raw", "delta1", "proto1"],
    message: expectedMsg,
  });
  assert.deepEqual(engine.getSnapshot().protocolMismatch, mismatchEvents[0]);
  assert.equal(mismatchEvents.length, 1);
  assert.equal(logs.filter((l) => l.includes("Protocol mismatch")).length, 1);

  // 3. Repeat proto1 ANNOUNCE logs once, never mutates tagCodeState, and NEVER sends non-ANNOUNCE frames
  await engine.handleIncomingFrame({
    peerId: "2222222222222222",
    peerRole: "web",
    peerVariant: "blue",
    msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
    streamId: 0,
    payload: stageAFrame,
  });
  assert.equal(logs.filter((l) => l.includes("Protocol mismatch")).length, 1);
  assert.equal(mismatchEvents.length, 1);
  assert.equal(engine.getTagCodeState().blue?.codeHash, initialHash);
  assert.equal(
    sentFrames.some((f) => f.peerId === "2222222222222222" && f.msgType !== MESH_MSG_TAG_CODE_ANNOUNCE),
    false,
    "Stage B must NEVER send non-ANNOUNCE frames (0x0b..0x11) to proto1-only peer"
  );

  // 4. Cross-tag proto1 peer is ALSO caught before tag/epoch drop checks
  const stageACrossTag = await codeSync.encodeTagCodeFrame({
    flags: codeSync.TC_FLAG_FINAL,
    header: { tag: "wrong-tag", rebaseEpoch: 42, caps: ["proto1"] },
  });
  await engine.handleIncomingFrame({
    peerId: "3333333333333333",
    peerRole: "web",
    peerVariant: "green",
    msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
    streamId: 0,
    payload: stageACrossTag,
  });
  assert.equal(mismatchEvents.length, 2);
  assert.equal(mismatchEvents[1].peerId, "3333333333333333");

  // 5. Local CRDT open/edit and checkpoint NEVER send 0x0b..0x11 to proto1 peer
  sentFrames.length = 0;
  const buf = await engine.openCrdtBuffer({ path: "lib/app.ex", rawBytes: "hello" });
  assert.ok(buf);
  buf.ydoc.transact(() => buf.ytext.insert(5, "!"), "local");
  await engine.checkpointCrdtSave({ path: "lib/app.ex", rawBytes: "hello!" });
  const badOutbound = sentFrames.filter(
    (f) =>
      f.peerId === "2222222222222222" &&
      (f.msgType === MESH_MSG_TAG_CODE_DELTA ||
        f.msgType === MESH_MSG_TAG_CODE_MANIFEST_REQ ||
        f.msgType === MESH_MSG_TAG_CODE_CRDT)
  );
  assert.equal(badOutbound.length, 0, "Non-ANNOUNCE Stage B frames must never be sent to proto1 peer");

  // 6. Dual-mode peer advertising both proto1 and crdt2 does NOT trigger mismatch
  const dualModeFrame = await codeSync.encodeTagCodeFrame({
    flags: codeSync.TC_FLAG_FINAL,
    header: {
      tag: "blue",
      rebaseEpoch: 0,
      digest: engine.getLocalCodeHash(),
      codeHash: engine.getLocalCodeHash(),
      v: {
        rebaseEpoch: 0,
        codeEpoch: 1,
        updatedByNodeId: "4444444444444444",
        codeHash: engine.getLocalCodeHash(),
      },
      applied: true,
      caps: ["deflate-raw", "delta1", "proto1", "crdt2"],
    },
  });
  await engine.handleIncomingFrame({
    peerId: "4444444444444444",
    peerRole: "web",
    peerVariant: "blue",
    msgType: MESH_MSG_TAG_CODE_ANNOUNCE,
    streamId: 0,
    payload: dualModeFrame,
  });
  assert.equal(mismatchEvents.length, 2, "Dual-mode proto1 + crdt2 peer must not trigger version mismatch");

  engine.destroy();
});

test("Stage A.5 Owned Stage A/B cluster sync files remain <= 650 LOC with zero banned punctuation", () => {
  const ownedFiles = [
    "public/__phx/cluster/policy_controller.js",
    "public/__phx/cluster/console_nodes_tab.js",
    "public/__phx/cluster/manifest_sync.js",
    "public/__phx/cluster/blob_fetch.js",
    "public/__phx/cluster/crdt_buffer_sync.js",
    "public/__phx/cluster/code_sync_rebase.js",
    "public/__phx/cluster/code_sync_codec.js",
    "public/__phx/cluster/code_sync_scan.js",
    "public/__phx/cluster/code_sync_engine.js",
  ];
  const bannedPunct = /[\u2014\u2013\u00B7\uFF1A]/;
  for (const rel of ownedFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const lines = src.split("\n").length;
    assert.ok(lines <= 650, `${rel} exceeded 650 LOC ceiling (${lines} lines)`);
    assert.equal(bannedPunct.test(src), false, `Banned punctuation found in ${rel}`);
  }
});
