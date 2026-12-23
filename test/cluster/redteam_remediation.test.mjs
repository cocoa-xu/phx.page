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

test("RT-7 Temporary-storage control node shares PG 17 cleanly while joinedAsLocalMember OPFS tab never hijacks PG", () => {
  const sharedCalls = [];
  const makeEnvCtx = ({ opfsMountedInVm, opfsHeldByOtherTab }) => ({
    state: {
      bootGen: 1, vm: {}, opfsWorkspaceInitDone: true, joinPrefersPgPreboot: false, activeBootJoinPrefersPg: false,
      clusterManagerInstance: { setLocalPgProvider: (info) => sharedCalls.push(info) },
    },
    stores: {
      storageStore: { getState: () => ({ opfsMountedInVm, opfsHeldByOtherTab }) },
      dbStore: { getLastDbInfo: () => ({ engine: "postgres", postgresRunning: true, remoteClusterPg: null, dbName: "example_task_board_dev" }) },
      fileBus: createFileBus(),
    },
    actions: { logVm: () => {} },
    modules: {},
  });

  // Tab 1 (Temp memory 4C/1G orange dot, cluster creator control node) MUST share its PG 17!
  const tempCtrl = createClusterPgEnvSync(makeEnvCtx({ opfsMountedInVm: false, opfsHeldByOtherTab: true }));
  tempCtrl.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-1", role: "control", joinedAsLocalMember: false, startedAsClusterHost: true },
    joinedAsLocalMember: false,
    startedAsClusterHost: true,
    nodes: [{ nodeId: "node-1", role: "control" }, { nodeId: "node-2", role: "control" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  assert.deepEqual(sharedCalls, [{ active: true, dbName: "example_task_board_dev" }]);

  // Temp sole control node with only web peers MUST also share its PG 17 even after reload!
  sharedCalls.length = 0;
  const tempSoleCtrl = createClusterPgEnvSync(makeEnvCtx({ opfsMountedInVm: false, opfsHeldByOtherTab: true }));
  tempSoleCtrl.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-1", role: "control" },
    nodes: [{ nodeId: "node-1", role: "control" }, { nodeId: "node-2", role: "web" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  assert.deepEqual(sharedCalls, [{ active: true, dbName: "example_task_board_dev" }]);

  // Temp control node that unlocked an existing permanent cluster as the sole online node (liveNodeCount === 1)
  // and is later joined by a second control node (Join as Node 2) MUST still share its PG 17!
  sharedCalls.length = 0;
  const tempUnlockedHost = createClusterPgEnvSync(makeEnvCtx({ opfsMountedInVm: false, opfsHeldByOtherTab: true }));
  tempUnlockedHost.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-1", role: "control" },
    nodes: [{ nodeId: "node-1", role: "control" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  assert.equal(sharedCalls.length, 0);
  tempUnlockedHost.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-1", role: "control" },
    nodes: [{ nodeId: "node-1", role: "control" }, { nodeId: "node-2", role: "control" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  assert.deepEqual(sharedCalls, [{ active: true, dbName: "example_task_board_dev" }]);

  // Tab 2 (OPFS 4C/1G, joined via Join as Node 2) MUST NOT hijack cluster PG while Tab 1 is online!
  sharedCalls.length = 0;
  const opfsJoiner = createClusterPgEnvSync(makeEnvCtx({ opfsMountedInVm: true, opfsHeldByOtherTab: false }));
  opfsJoiner.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-2", role: "control", joinedAsLocalMember: true },
    joinedAsLocalMember: true,
    nodes: [{ nodeId: "node-1" }, { nodeId: "node-2" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  assert.equal(sharedCalls.length, 0, "Joining local member tab must NOT advertise its own local OPFS PG");

  // If Tab 1 later leaves and Tab 2 becomes the sole survivor (2 -> 1), then invites Tab 3 (1 -> 2),
  // Tab 2 seamlessly promotes to incumbent PG host and shares its local PG 17 with Tab 3!
  opfsJoiner.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-2", role: "control", joinedAsLocalMember: true },
    joinedAsLocalMember: true,
    nodes: [{ nodeId: "node-2", role: "control" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  opfsJoiner.syncClusterPgWithCurrentState({
    connectionState: "connected",
    activeCluster: { clusterId: "c1", nodeId: "node-2", role: "control", joinedAsLocalMember: true },
    joinedAsLocalMember: true,
    nodes: [{ nodeId: "node-2", role: "control" }, { nodeId: "node-3", role: "control" }],
    mesh: { pg: { providing: false, remote: null, providers: [] } },
  });
  assert.deepEqual(sharedCalls, [{ active: true, dbName: "example_task_board_dev" }]);
});

test("RT-8 Stale .opfs_deps/.mix_sha NEVER forces 55s mix compile when restored mix.exs/mix.lock match booted PG 17 snapshot", async () => {
  const { execFileSync } = await import("node:child_process");
  const fs = await import("node:fs");
  const os = await import("node:os");
  const path = await import("node:path");
  const { buildOpfsSeedOrRestoreSh } = await import("../../public/__phx/ide/workspace/opfs_seed_sh.js");

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "phx-mixsha-"));
  try {
    const ws = path.join(tmp, "ws_app");
    const proj = path.join(tmp, "proj");
    fs.mkdirSync(ws, { recursive: true });
    fs.mkdirSync(path.join(proj, ".opfs_deps"), { recursive: true });
    fs.writeFileSync(path.join(ws, "mix.exs"), "defmodule Demo.MixProject do end\n");
    fs.writeFileSync(path.join(ws, "mix.lock"), "%{\"postgrex\" => {:hex, :postgrex, \"0.20.0\"}}\n");
    fs.writeFileSync(path.join(proj, "mix.exs"), "defmodule Demo.MixProject do end\n");
    fs.writeFileSync(path.join(proj, "mix.lock"), "%{\"postgrex\" => {:hex, :postgrex, \"0.20.0\"}}\n");
    fs.writeFileSync(path.join(proj, ".seed_complete"), "");
    // Plant stale .mix_sha from an earlier session / SQLite switch
    fs.writeFileSync(path.join(proj, ".opfs_deps", ".mix_sha"), "0".repeat(64) + "\n");

    const script =
      'realpath() { while [ "$#" -gt 1 ]; do shift; done; printf "%s\\n" "$1"; }\n' +
      buildOpfsSeedOrRestoreSh({
        projDir: proj,
        sqlitePath: path.join(tmp, "demo_dev.db"),
        engine: "postgres",
        bootedEngine: "postgres",
        stoppedPhoenixBeforeRestore: false,
        dbDeletedFlag: "0",
        isNonDefaultTemplate: false,
        isNonPhoenixRepo: false,
      }).replaceAll("WORKSPACE_APP='/workspace/app'", `WORKSPACE_APP='${ws}'`);

    const stdout = execFileSync("sh", ["-c", script], { encoding: "utf8" });
    assert.ok(stdout.includes("MODE=RESTORED"), stdout);
    assert.ok(stdout.includes("MIX_CHANGED=0"), `Expected MIX_CHANGED=0 on snapshot-matched PG workspace, got:\n${stdout}`);
    assert.ok(stdout.includes("MIX_FILES_CHANGED=0"), stdout);
    // Verify stale .mix_sha was self-healed
    const healed = fs.readFileSync(path.join(proj, ".opfs_deps", ".mix_sha"), "utf8").trim();
    assert.notEqual(healed, "0".repeat(64), "Stale .mix_sha must be self-healed to current mix sha");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("RT-9 detachRemoteClusterPostgres hot-rebinds local PG 17 with migrations enabled and zero Phoenix restart", async () => {
  const { createClusterPgBridge } = await import("../../public/__phx/ide/workspace/cluster_pg_bridge.js");
  const calls = [];
  const bridge = createClusterPgBridge({
    state: {
      remoteClusterPg: { host: "127.0.0.1", port: 15432, dbName: "demo_dev", providerNodeId: "n1", providerRole: "control" },
      preRemotePgBackup: null,
      clusterCustomEnv: {},
      clusterEffectiveSlot: "green",
      activeProject: { dbEngine: "postgres", dbDeleted: false, pgDbName: "demo_dev" },
      manualPostgresMode: false,
      localPgDaemonStarted: false,
      clusterPgFsm: { getState: () => ({ bootGen: 1 }), dispatch: (ev) => calls.push(["fsm", ev.type]) },
    },
    assertNotDisposed: () => {},
    getDbName: () => "demo_dev",
    writePhxEnvFile: async () => calls.push(["writeEnv"]),
    startPostgresInternal: async (opts) => { calls.push(["startPg", opts]); },
    resumeDemoRepoPg: async (dbName, opts) => { calls.push(["resumePg", dbName, opts]); return { ok: true }; },
    restartPhoenixInternal: async () => { calls.push(["restartPhoenix"]); return { ok: true }; },
    inspectDatabaseInternal: async () => ({ engine: "postgres", postgresRunning: true, dbName: "demo_dev" }),
    runExec: async () => ({ exitCode: 0, stdout: "" }),
  });

  const res = await bridge._detachRemoteClusterPostgresInternal({ revertToLocal: true });
  assert.equal(res.ok, true);
  assert.equal(res.detached, true);
  assert.equal(res.hotRebound, true);
  assert.ok(!calls.some((c) => c[0] === "restartPhoenix"), "Must NOT restart Phoenix when hot-rebind succeeds");
  const resumeCall = calls.find((c) => c[0] === "resumePg");
  assert.deepEqual(resumeCall, ["resumePg", "demo_dev", { host: "127.0.0.1", port: 5432, runMigrations: true, slot: "green" }]);
});
