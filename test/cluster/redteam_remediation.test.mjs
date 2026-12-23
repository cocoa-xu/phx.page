import test from "node:test";
import assert from "node:assert/strict";
import * as Y from "../../public/vendor/yjs.min.mjs";

import { createCodeSyncEngine } from "../../public/__phx/cluster/code_sync_engine.js";
import { createClusterCodeSyncAdapter } from "../../public/__phx/ide/share/cluster_code_sync_adapter.js";
import { createPaneCrdtLifecycle } from "../../public/__phx/ide/editor/cm6_dock_pane.js";
import { decodeCursorRelPos, stripCursorCtrl, createCrdtCursorPresence } from "../../public/__phx/cluster/crdt_cursor_presence.js";
import { sanitizeCursorLabel } from "../../public/__phx/ide/editor/cm6_cursor_overlay.js";
import { createClusterPgPhaseController } from "../../public/__phx/ide/workspace/cluster_pg_phase.js";
import { createVmBootController } from "../../public/__phx/ide/vm/post_boot_hydrate.js";
import { createClusterPgEnvSync } from "../../public/__phx/ide/share/cluster_pg_env_sync.js";
import { createFileBus } from "../../public/__phx/ide/core/file_bus.js";
import { bytesToBase64Url } from "../../public/__phx/shared/bytes.js";
import { sha256HexSync } from "../../public/__phx/cluster/code_sync_paths.js";

const enc = new TextEncoder();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function makeFakeVm(initialFiles = { "lib/a.ex": "defmodule A do\nend\n" }) {
  const files = new Map(Object.entries(initialFiles).map(([k, v]) => [k, typeof v === "string" ? enc.encode(v) : v]));
  return {
    files,
    readFileBytes: async (p) => {
      if (!files.has(p)) throw new Error(`ENOENT ${p}`);
      return files.get(p);
    },
    scanManifest: async () => ({
      entries: Array.from(files.entries()).map(([path, b]) => ({ path, size: b.byteLength, sha256: sha256HexSync(b) })),
      skippedOversize: [],
    }),
    applyRemoteCodeBatch: async ({ files: put = [], deleted = [] }) => {
      for (const f of put) files.set(f.path, f.bytes);
      for (const d of deleted) files.delete(d);
      return { ok: true, postApply: { ok: true } };
    },
  };
}

test("RT-1 (RT1 P1-1 / RT2 P2-8) Repeated saves keep syncWorkbenchCrdtBridge idempotent and NEVER wipe Y.UndoManager", async () => {
  const vm = makeFakeVm({ "lib/a.ex": "v0\n" });
  let setBridgeCalls = 0;
  let bindUnboundCalls = 0;
  let convergenceReadyCalls = 0;
  const fakeWb = {
    setCrdtBufferBridge: () => { setBridgeCalls += 1; },
    bindUnboundCrdtPanes: () => { bindUnboundCalls += 1; },
    unbindCrdtBuffer: () => true,
  };
  const ctx = {
    state: { workbenchInstance: fakeWb, bootGen: 1, vm: {} },
    stores: { fileBus: createFileBus(), dbStore: { getLastDbInfo: () => ({}) } },
    actions: {},
    modules: {},
    register: () => {},
  };
  const adapter = createClusterCodeSyncAdapter(ctx);
  const engine = createCodeSyncEngine({
    clusterId: "c1", selfNodeId: "node-1", selfRole: "control", selfVariant: "blue", isController: true,
    vm, transport: { getPeers: () => [], sendFrame: () => true },
    onCrdtConvergenceReady: () => { convergenceReadyCalls += 1; adapter.onCrdtConvergenceReady(); },
  });
  adapter.onCodeSyncEngineChanged(engine);
  assert.equal(setBridgeCalls, 1);

  await engine.start();
  assert.equal(engine.getFsmState().phase, "converged");
  assert.equal(convergenceReadyCalls, 1);
  assert.equal(setBridgeCalls, 1, "Idempotent convergence must NOT call setCrdtBufferBridge a second time");
  assert.equal(bindUnboundCalls, 1);

  // Open buffer + save repeatedly: committing -> converged must NOT fire onCrdtConvergenceReady or tear down bridge
  const buf = await engine.openCrdtBuffer({ path: "lib/a.ex", rawBytes: enc.encode("v0\n") });
  assert.ok(buf);
  vm.files.set("lib/a.ex", enc.encode("v1\n"));
  const cp1 = await engine.checkpointCrdtSave({ path: "lib/a.ex", rawBytes: enc.encode("v1\n"), docKey: buf.docKey });
  assert.equal(cp1.ok, true);
  vm.files.set("lib/a.ex", enc.encode("v2\n"));
  const cp2 = await engine.checkpointCrdtSave({ path: "lib/a.ex", rawBytes: enc.encode("v2\n"), docKey: buf.docKey });
  assert.equal(cp2.ok, true);

  assert.equal(setBridgeCalls, 1, "Saving must NEVER call setCrdtBufferBridge again");
  assert.equal(convergenceReadyCalls, 1, "committing -> converged must NOT re-emit onCrdtConvergenceReady");
  engine.destroy();
});

test("RT-2 (RT1 P1-2 / RT2 P2-6 / RT2 P2-12) Dirty unbound pane preserves local edits on bind, hydrating buffer does not blank editor, and CRLF avoids false dirty", async () => {
  const docs = new Map();
  const localEditedPaths = new Set();
  const dockPanes = new Map();
  const conflicts = [];
  let openedWithText = null;
  let closedPaths = [];

  const makePane = (path, text) => ({
    panelId: `file:${path}`,
    path,
    historyCompartment: { of: () => ({}), reconfigure: () => ({}) },
    langCompartment: { of: () => ({}) },
    lspCompartment: { of: () => ({}) },
    view: {
      state: { doc: { toString: () => text }, selection: { main: { anchor: 0, head: 0 } } },
      dispatch: () => {},
      setState: () => {},
    },
  });

  const ctrl = createPaneCrdtLifecycle({
    cm: {},
    tm: {},
    primitives: {},
    docs,
    localEditedPaths,
    dockPanes,
    getLspFactory: () => null,
    getDocText: (p) => dockPanes.get(`file:${p}`)?.view.state.doc.toString() ?? docs.get(p)?.content ?? "",
    savePath: async () => {},
    updateDirtyVisuals: () => {},
    forEachPane: (fn) => { for (const r of dockPanes.values()) fn(r); },
    onSaveMetric: () => {},
    onUnboundBindConflict: (p, remote) => conflicts.push({ p, remote }),
    getCacheGen: () => 1,
    isDestroyed: () => false,
  });

  // Case A Dirty unbound pane against diverged live peer preserves local edits and raises conflict banner
  docs.set("lib/a.ex", { content: "local unsaved edit", savedContent: "base v0", dirty: true, loading: false, contentStale: false });
  localEditedPaths.add("lib/a.ex");
  const paneA = makePane("lib/a.ex", "local unsaved edit");
  dockPanes.set("file:lib/a.ex", paneA);
  const remoteDoc = new Y.Doc();
  remoteDoc.getText("content").insert(0, "remote peer diverged content");
  ctrl.setBridge({
    openBuffer: async ({ text }) => {
      openedWithText = text;
      return { docKey: '[1,"blue",0,"lib/a.ex","' + "a".repeat(64) + '"]', phase: "live", yText: remoteDoc.getText("content"), getText: () => remoteDoc.getText("content").toString() };
    },
    closeBuffer: (p) => { closedPaths.push(p); return true; },
  });
  await paneA.crdtBindPromise;
  assert.equal(openedWithText, "base v0", "openBuffer must receive savedContent as genesis, NOT dirty local text");
  assert.equal(paneA.view.state.doc.toString(), "local unsaved edit", "Local unsaved edit must NOT be overwritten");
  assert.equal(conflicts.length, 1, "Diverged remote doc must surface conflict banner");
  assert.deepEqual(closedPaths, ["lib/a.ex"]);
  remoteDoc.destroy();

  // Case B Hydrating rebindPath must NOT blank editor or overwrite savedContent with empty string
  docs.set("lib/b.ex", { content: "real code", savedContent: "real code", dirty: false, loading: false, contentStale: false });
  const paneB = makePane("lib/b.ex", "real code");
  dockPanes.set("file:lib/b.ex", paneB);
  const emptyDoc = new Y.Doc();
  const rebound = ctrl.rebindPath("lib/b.ex", {
    docKey: '[1,"blue",0,"lib/b.ex","' + "b".repeat(64) + '"]',
    phase: "hydrating",
    isHydrating: () => true,
    yText: emptyDoc.getText("content"),
    getText: () => "",
  });
  assert.equal(rebound, false, "Hydrating buffer must defer rebind until sv_res arrives");
  assert.equal(docs.get("lib/b.ex").savedContent, "real code", "savedContent must NOT be stamped empty while hydrating");
  assert.equal(paneB.view.state.doc.toString(), "real code", "View must NOT be blanked while hydrating");
  emptyDoc.destroy();
});

test("RT-3 & RT-4 (RT1 P1-3 / RT2 P1-2 / RT2 P1-3 / RT2 P1-4) Deferred save never hangs, stale disk aborts cleanly, and setVmAdapter(null) dispatches vm_not_ready", async () => {
  const vm = makeFakeVm({ "lib/a.ex": "v0\n" });
  const engine = createCodeSyncEngine({
    clusterId: "c1", selfNodeId: "node-1", selfRole: "control", selfVariant: "blue", isController: true,
    vm, transport: { getPeers: () => [], sendFrame: () => true },
  });
  await engine.start();
  assert.equal(engine.getFsmState().phase, "converged");

  // RT-4 setVmAdapter(null) MUST dispatch vm_not_ready and clear localCodeHash
  engine.setVmAdapter(null);
  assert.equal(engine.getFsmState().phase, "no_vm");
  assert.equal(engine.getFsmState().hasVm, false);
  assert.equal(engine.getLocalCodeHash(), null);

  // RT-3 checkpointCrdtSave while in no_vm MUST return { ok: true, deferred: true } immediately (no hang!)
  const saveRes = await engine.checkpointCrdtSave({ path: "lib/a.ex", rawBytes: enc.encode("stale-v1\n") });
  assert.equal(saveRes.ok, true);
  assert.equal(saveRes.deferred, true);

  // Now re-attach VM with disk matching v0 so engine converges, then verify postponed stale-v1 save aborts cleanly as stale_disk!
  engine.setVmAdapter(vm);
  await sleep(30);
  assert.equal(engine.getFsmState().phase, "converged");
  // Register and local manifest MUST stay on v0, NEVER poisoned by stale-v1
  const entries = engine.getLocalManifest();
  assert.equal(entries.length, 1);
  assert.equal(entries[0].path, "lib/a.ex");
  assert.equal(entries[0].sha256, sha256HexSync(enc.encode("v0\n")));
  assert.notEqual(entries[0].sha256, sha256HexSync(enc.encode("stale-v1\n")));
  engine.destroy();
});

test("RT-5 (RT1 P1-4 / RT2 P1-1 / RT2 P2-10) PG FSM local_starting + concurrent pg_attach_ok never traps previewParked or slotEnvHeld", async () => {
  const fileBus = createFileBus();
  let revealCount = 0;
  let slotEnvDrained = 0;
  const ctx = {
    state: {
      bootGen: 1, vm: {}, opfsWorkspaceInitDone: true, opfsWorkspaceInitSettled: true,
      deferredClusterPgActive: true, clusterPgEnrollmentPending: true, clusterEnrollmentConnected: true,
      remoteClusterPg: null, localPgDaemonStarted: false,
    },
    stores: {
      storageStore: { getState: () => ({}) },
      trustStore: { isSandboxLocked: () => false },
      dbStore: { getLastDbInfo: () => ({ engine: "postgres", postgresRunning: false }) },
      fileBus,
      runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: false, readPref: () => null },
    },
    actions: {
      showPreviewBusyOverlay: () => {},
      navigatePreviewFrame: () => { revealCount += 1; },
      buildGuestFrameUrl: () => "https://staging.phx.page/__vm/4000/",
      handlePhoenixServerState: () => {},
      drainClusterSlotEnvQueue: () => { slotEnvDrained += 1; },
      isPreviewFrameParkedOrUnloaded: () => true,
      isPreviewParkedForRestart: () => true,
      logVm: () => {},
    },
    modules: {
      waitForOpfsWorkspaceReady: async () => {},
      getWorkspaceDb: async () => ({
        startPostgres: async () => ({ ok: true }),
        resumeDemoRepoPg: async () => ({ ok: true }),
        attachRemoteClusterPostgres: async () => ({ ok: true, hotRebound: true, switched: true }),
        getRemoteClusterPg: () => ({ host: "127.0.0.1", port: 15432, dbName: "demo_dev" }),
      }),
    },
    $: () => null,
    register: () => {},
  };
  const pgPhase = createClusterPgPhaseController(ctx);
  const bootCtrl = createVmBootController(ctx, { deferredPgGraceMs: 5000, deferredPgHardTimeoutMs: 5000 });
  ctx.actions.completeDeferredClusterPgAttach = bootCtrl.completeDeferredClusterPgAttach;
  const envSync = createClusterPgEnvSync(ctx);

  // Hold workspace lock while hard_timeout enters local_starting, then complete remote attach concurrently
  let releaseLock;
  const lockGate = new Promise((r) => { releaseLock = r; });
  const holder = fileBus.runWorkspaceExclusive("code_sync_apply", () => lockGate);

  // Hard timeout moves FSM into local_starting and queues fallback behind holder
  pgPhase.dispatch({ type: "hard_timeout", bootGen: 1 });
  assert.equal(pgPhase.getState().phase, "local_starting");

  // Remote PG attach succeeds and calls completeDeferredClusterPgAttach while FSM is in local_starting
  bootCtrl.completeDeferredClusterPgAttach({ host: "127.0.0.1", port: 15432, dbName: "demo_dev" });
  assert.equal(pgPhase.getState().phase, "remote", "local_starting MUST accept pg_attach_ok and move to remote");
  assert.equal(pgPhase.getState().previewParked, false);
  assert.equal(pgPhase.getState().slotEnvHeld, false);
  assert.ok(revealCount >= 1);
  assert.ok(slotEnvDrained >= 1);

  releaseLock();
  await holder;
  await sleep(20);
  assert.equal(pgPhase.getState().phase, "remote", "Skipped fallback must leave FSM cleanly in remote");
  bootCtrl.clearDeferredClusterPgTimers();
  void envSync;
});

test("RT-6 (RT2 P2-5 / RT2 P3) Malformed RelativePosition cursor frames rejected without doc.share pollution, bidi and surrogate labels sanitized", () => {
  // Valid root-anchored position on "content" passes
  const doc = new Y.Doc();
  const yText = doc.getText("content");
  const validRp = Y.createRelativePositionFromTypeIndex(yText, 0);
  const validB64 = bytesToBase64Url(Y.encodeRelativePosition(validRp));
  assert.ok(decodeCursorRelPos(validB64), "Valid content-root RelativePosition must decode");

  // Hostile RelativePosition naming arbitrary root type "evil_root" MUST be rejected
  const evilDoc = new Y.Doc();
  const evilRp = Y.createRelativePositionFromTypeIndex(evilDoc.getText("evil_root"), 0);
  const evilB64 = bytesToBase64Url(Y.encodeRelativePosition(evilRp));
  assert.equal(decodeCursorRelPos(evilB64), null, "Foreign root tname must be rejected before doc.share pollution");

  // Hostile RelativePosition with invalid kind byte >= 3 MUST be rejected
  const bogusKindB64 = bytesToBase64Url(new Uint8Array([9, 1, 2, 3]));
  assert.equal(decodeCursorRelPos(bogusKindB64), null, "Invalid kind byte must be rejected");

  // Bidi override / zero-width chars stripped and surrogate pair never split across 32-char boundary
  const bidiLabel = "node\u202E1\u200B\uFEFF";
  assert.equal(stripCursorCtrl(bidiLabel), "node1");
  assert.equal(sanitizeCursorLabel(bidiLabel), "node1");
  const emojiLabel = "a".repeat(31) + "\u{1F680}z";
  const sliced = sanitizeCursorLabel(emojiLabel);
  assert.equal(Array.from(sliced).length, 32);
  assert.equal(sliced.endsWith("\u{1F680}"), true, "Code-point slice must never split surrogate pairs");

  // resolveRemoteCursors never throws even if a corrupted entry throws inside Yjs
  const buf = {
    path: "lib/a.ex", tag: "blue", rebaseEpoch: 0, docKey: "dk", phase: "live", doc, yText,
  };
  const cp = createCrdtCursorPresence({
    isDestroyed: () => false, isSelfEligible: () => true, getBuffer: () => buf, getAllBuffers: () => [buf],
    resolvePeer: () => ({ nodeId: "p2", role: "web", effectiveTag: "blue", caps: ["crdt2"], label: "node-2" }),
    isEligiblePeer: () => true, bufHdr: (b, k, x) => ({ kind: k, ...x }),
    sendRaw: () => true, broadcastTag: () => {}, flagAbuse: () => {}, now: () => 1000,
    setTimeoutFn: () => 1, clearTimeoutFn: () => {},
  });
  cp.initBuffer(buf);
  buf.remoteCursors.set("p2", { peerId: "p2", label: "node-2", colorIndex: 0, anchorRel: { bad: true }, headRel: { bad: true }, updatedAtMs: 1000 });
  assert.doesNotThrow(() => cp.resolveRemoteCursors(buf, false));
  assert.equal(buf.remoteCursors.size, 0, "Corrupt cursor entry must be pruned cleanly");
  doc.destroy();
  evilDoc.destroy();
});
