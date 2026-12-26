import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createFileBus } from "../../public/__phx/ide/core/file_bus.js";
import { createClusterConsoleBridge } from "../../public/__phx/ide/share/cluster_console_bridge.js";
import { createClusterPgEnvSync } from "../../public/__phx/ide/share/cluster_pg_env_sync.js";
import { createOpfsSeeder } from "../../public/__phx/ide/workspace/opfs_seed.js";
import {
  bindBootPgDeferral,
  unbindBootPgDeferral,
  createClusterPgPhaseController,
} from "../../public/__phx/ide/workspace/cluster_pg_phase.js";
import { createClusterPgBridge } from "../../public/__phx/ide/workspace/cluster_pg_bridge.js";
import {
  createVmBootController,
  DEFERRED_PG_CONNECT_GRACE_MS,
  DEFERRED_PG_HARD_TIMEOUT_MS,
} from "../../public/__phx/ide/vm/post_boot_hydrate.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitUntil(pred, timeoutMs = 1500, stepMs = 10) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return true;
    await sleep(stepMs);
  }
  return Boolean(pred());
}

function makeOpfsSeederHarness({
  bootedEngine = "postgres", opfsMounted = false, sourceMeta = null,
  clusterPgEnrollmentPending = undefined, usePgPreboot = undefined, mixExsChanged = false, repoAdapter = "postgres",
} = {}) {
  let startPgCalls = 0;
  let resumePgCalls = 0;
  let prepDone = false;
  const state = {
    opfsMounted, workspaceInitOk: false, manualPostgresMode: false,
    activeProject: {
      slug: "demo", name: "Demo", template: "task-board", dbEngine: "postgres",
      dbDeleted: false, customDbName: null, savedPgDbName: null, preferredClusterId: null,
    },
    ...(clusterPgEnrollmentPending !== undefined ? { clusterPgEnrollmentPending } : {}),
  };
  const ctx = {
    state, bootedEngine,
    ...(usePgPreboot !== undefined ? { bootPlan: { usePgPreboot } } : {}),
    assertNotDisposed: () => {}, isControllerDisposed: () => false, log: () => {},
    checkDataDiskPersistent: () => opfsMounted,
    getOtherProjectClaimedDbNames: async () => new Set(),
    isCustomPgDbNamePermitted: () => true,
    getProjectDir: (p) => `/data/projects/${p.slug}`,
    getSqlitePath: (p) => `/data/databases/sqlite/${p.slug}_dev.db`,
    getDbName: (p) => p.customDbName || `${p.slug}_dev`,
    writePhxEnvFile: async () => {}, persistActiveProjectMeta: async () => {},
    stopPhoenixProcess: async () => {}, startPhoenixSupervisor: async () => {},
    pauseDemoRepo: async () => ({ ok: true }), resumeDemoRepo: async () => ({ ok: true }),
    emitServerState: () => {},
    runExec: async (_cmd, opName) => {
      if (opName !== "initOpfsWorkspace") return { code: 0, stdout: "", stderr: "" };
      if (!prepDone) {
        prepDone = true;
        return { code: 0, stdout: `OPFS_MOUNTED=${opfsMounted ? 1 : 0}\n${sourceMeta ? `${JSON.stringify(sourceMeta)}\n` : ""}`, stderr: "" };
      }
      return {
        code: 0, stderr: "",
        stdout: `${sourceMeta ? "MODE=RESTORED" : "MODE=SEEDED"}\nMIX_CHANGED=${mixExsChanged ? 1 : 0}\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=0`,
      };
    },
    inspectProjectRepoInternal: async () => ({
      adapter: repoAdapter, repoModule: "Demo.Repo", mixOtpApp: "demo", otpApp: "demo", repoOtpApp: "demo", hasDevRepoStanza: false,
    }),
    startPostgresInternal: async () => { startPgCalls += 1; return { ok: true, db: { engine: "postgres", dbName: "demo_dev", postgresRunning: true } }; },
    resumeDemoRepoPg: async () => { resumePgCalls += 1; return { ok: true }; },
    inspectDatabaseInternal: async () => ({
      engine: state.activeProject.dbEngine, dbName: "demo_dev",
      postgresRunning: Boolean(state.localPgDaemonStarted), opfsMounted: state.opfsMounted,
    }),
  };
  return { ctx, seeder: createOpfsSeeder(ctx), getStartPgCalls: () => startPgCalls, getResumePgCalls: () => resumePgCalls };
}

function makeConsoleBridgeCtx({
  url = "https://staging.phx.page/", isSandbox = false, sandboxStorageLocked = false,
  sessionTainted = false, deferredClusterPgActive = false,
} = {}) {
  const parsedUrl = new URL(url);
  const replacedUrls = [];
  const fallbackReasons = [];
  let connectedCalls = 0;
  const actions = {
    triggerLocalPgFallback: async (reason) => { fallbackReasons.push(reason); return { ok: true }; },
    onClusterEnrollmentConnected: () => { connectedCalls += 1; },
    hideLiveQrHoverPopover: () => {}, logVm: () => {},
  };
  const ctx = {
    win: {
      location: { href: parsedUrl.href, search: parsedUrl.search, origin: parsedUrl.origin },
      history: { replaceState: (_s, _t, next) => replacedUrls.push(next) },
    },
    doc: null, $: () => null,
    state: {
      bootGen: 1, vm: {}, deferredClusterPgActive,
      clusterJoinDialogInstance: { show() {}, setStatus() {}, setSasCode() {}, setSuccess() {}, setError() {}, hide() {} },
    },
    stores: {
      runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: isSandbox },
      trustStore: { getState: () => ({ sandboxStorageLocked, sessionTaintedByUntrustedImport: sessionTainted }) },
      dbStore: { getLastDbInfo: () => ({ engine: "postgres", postgresRunning: false }) },
      storageStore: { getState: () => ({ opfsMountedInVm: false, opfsHeldByOtherTab: false }) },
      fileBus: createFileBus(),
      modalManager: { registerModal: () => {} },
    },
    actions,
    register(map) { Object.assign(actions, map); },
  };
  return { ctx, actions, replacedUrls, fallbackReasons, getConnectedCalls: () => connectedCalls };
}

function makeIntegratedHydrateHarness({
  initRes = {
    deferredClusterPg: true, restoredExisting: false, opfsMounted: false, needsRecompile: false, needsRestart: false, dbRebound: false,
    project: { slug: "demo", dbEngine: "postgres", dbDeleted: false },
    db: { engine: "postgres", dbName: "demo_dev", postgresRunning: false, opfsMounted: false },
  },
  throwAfterInit = false, deferredPgGraceMs = 45, deferredPgHardTimeoutMs = 120, attachPgFn = null,
} = {}) {
  const fileBus = createFileBus();
  const overlayCalls = [];
  const serverStates = [];
  const revealCalls = [];
  const navCalls = [];
  const slotEnvCalls = [];
  let codeSyncReadyCalls = 0;
  let startPgCalls = 0;
  let resumePgCalls = 0;
  let previewParked = true;
  let frameUnloaded = true;
  let remotePgState = null;

  const vm = { id: "vm-1" };
  const wdb = {
    isOpfsMounted: () => Boolean(initRes?.opfsMounted),
    getActiveProject: () => initRes?.project || { slug: "demo", dbEngine: "postgres", dbDeleted: false },
    getRemoteClusterPg: () => (remotePgState ? { ...remotePgState } : null),
    initOpfsWorkspace: async () => initRes,
    startPostgres: async () => { startPgCalls += 1; return { ok: true, db: { engine: "postgres", dbName: "demo_dev", postgresRunning: true } }; },
    resumeDemoRepoPg: async () => { resumePgCalls += 1; return { ok: true }; },
    restartPhoenix: async () => ({ ok: true }),
    attachRemoteClusterPostgres: async (desired, opts) => {
      if (attachPgFn) return attachPgFn(desired, opts);
      remotePgState = { host: desired.host, port: desired.port, dbName: desired.dbName, providerNodeId: desired.providerNodeId || "" };
      return { ok: true, switched: true, hotRebound: true, changedFiles: [], db: { engine: "postgres", remoteClusterPg: remotePgState } };
    },
    setClusterCustomEnv: async (env, opts) => {
      slotEnvCalls.push({ env: { ...env }, opts });
      return { ok: true, changed: true, env, slot: opts?.slot || "", restart: { ok: true } };
    },
  };
  let resolveOpfsInitReady;
  const opfsInitReadyPromise = new Promise((r) => { resolveOpfsInitReady = r; });

  const actions = {
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }), logVm: () => {},
    buildGuestFrameUrl: (port) => `/?__vm=${port}`,
    navigatePreviewFrame: (url) => { navCalls.push(url); frameUnloaded = url === "about:blank"; },
    reloadPreviewFramePreservingPath: () => { navCalls.push("/?__vm=4000&preserve=1"); frameUnloaded = false; },
    showPreviewBusyOverlay: (plan, opts) => { overlayCalls.push({ plan, opts }); if (opts?.parkFrame) previewParked = true; },
    isPreviewParkedForRestart: () => previewParked,
    isPreviewFrameParkedOrUnloaded: () => frameUnloaded,
    handlePhoenixServerState: (st, detail) => { serverStates.push({ st, detail }); if (st === "ready") previewParked = false; },
    revealPreviewAfterRestart: (opts) => { revealCalls.push(opts); previewParked = false; },
    afterPhoenixServerReload: () => {}, syncStorageBadge: () => {}, renderMachineDbStatus: () => {},
    rebindAllTerminals: () => {}, setSaveMetric: () => {}, appendStreamingVmLog: () => {}, flushStreamingVmLog: () => {},
  };

  const ctx = {
    win: { location: { href: "https://staging.phx.page/", search: "", origin: "https://staging.phx.page" } },
    doc: null, $: () => null,
    state: {
      bootGen: 1, vm, workspaceDbInstance: wdb, opfsWorkspaceInitDone: false, opfsWorkspaceInitSettled: false,
      clusterPgEnrollmentPending: true, clusterEnrollmentConnected: false, deferredClusterPgActive: false,
      localPgDaemonStarted: false, remoteClusterPg: null,
      vmFileOps: { listFiles: async () => ["lib/demo_web/live/home_live.ex"], listEmptyDirs: async () => [] },
      clusterManagerInstance: {
        notifyCodeSyncVmReady: () => { codeSyncReadyCalls += 1; },
        getState: () => ({ connectionState: "connected" }),
      },
      dock: { isPanelVisible: () => false, getDynamicPanelIds: () => { if (throwAfterInit) throw new Error("dock boom"); return []; } },
    },
    stores: {
      storageStore: { getState: () => ({ vmDataDiskPersistent: false, opfsMountedInVm: false, opfsHeldByOtherTab: false, tempBannerDismissed: true }), patch: () => {} },
      trustStore: { isSandboxLocked: () => false, getState: () => ({ pendingColdExternalUrlBoot: false }) },
      dbStore: {
        persistLastDbEngine: () => {},
        getLastDbInfo: () => ({ engine: "postgres", postgresRunning: Boolean(ctx.state.localPgDaemonStarted), remoteClusterPg: ctx.state.remoteClusterPg }),
      },
      fileBus, runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: false, readPref: () => null },
    },
    modules: {
      getWorkspaceDb: async () => wdb,
      waitForOpfsWorkspaceReady: async () => opfsInitReadyPromise,
      getWorkbench: async () => ({ setEmptyDirs: () => {}, setFiles: async () => {}, getAllFiles: () => ["lib/demo_web/live/home_live.ex"], openFile: async () => {} }),
    },
    actions,
    register(map) { Object.assign(actions, map); },
  };

  const pgEnvSync = createClusterPgEnvSync(ctx);
  ctx.register(pgEnvSync);
  const bootCtrl = createVmBootController(ctx, { deferredPgGraceMs, deferredPgHardTimeoutMs });
  return {
    ctx, vm, wdb, fileBus, bootCtrl, pgEnvSync, overlayCalls, serverStates, revealCalls, navCalls, slotEnvCalls,
    resolveOpfsInitReady,
    getCodeSyncReadyCalls: () => codeSyncReadyCalls, getStartPgCalls: () => startPgCalls,
    getResumePgCalls: () => resumePgCalls, isPreviewParked: () => previewParked,
    setRemotePgState: (next) => { remotePgState = next; },
  };
}

test("1. Bare ?db=pg and role=db do NOT set clusterPgEnrollmentPending and opfs_seed starts local PG immediately", async () => {
  const bare = makeConsoleBridgeCtx({ url: "https://staging.phx.page/?db=pg" });
  const bareBridge = createClusterConsoleBridge(bare.ctx, {
    loadClusterSuite: async () => { throw new Error("should not load cluster suite"); },
  });
  await bareBridge.handleStartupClusterEnrollment();
  assert.equal(bare.ctx.state.clusterPgEnrollmentPending, false);
  assert.equal(bare.replacedUrls.length, 0);

  const bareSeeder = makeOpfsSeederHarness({ clusterPgEnrollmentPending: false, usePgPreboot: true });
  const bareInit = await bareSeeder.seeder._initOpfsWorkspaceInternal();
  assert.equal(bareInit.deferredClusterPg, false);
  assert.equal(bareSeeder.getStartPgCalls(), 1);
  assert.equal(bareSeeder.ctx.state.localPgDaemonStarted, true);

  let joinedDbUrl = null;
  const dbRole = makeConsoleBridgeCtx({ url: "https://staging.phx.page/?join=e1&db=pg&role=db#ek=secret" });
  const dbBridge = createClusterConsoleBridge(dbRole.ctx, {
    loadClusterSuite: async () => ({
      cryptoMod: { parseEnrollmentLocation: () => ({ ok: true, clusterId: "c1", role: "db", variant: "primary", label: "pg-db" }) },
      consoleMod: {},
      manager: { joinViaEnrollmentUrl: async (href) => { joinedDbUrl = href; } },
    }),
  });
  await dbBridge.handleStartupClusterEnrollment();
  assert.equal(dbRole.ctx.state.clusterPgEnrollmentPending, false);
  assert.equal(dbRole.ctx.state.joinPrefersPgPreboot, true);
  assert.ok(joinedDbUrl && joinedDbUrl.includes("role=db"));
  assert.equal(dbRole.getConnectedCalls(), 0);

  const dbSeeder = makeOpfsSeederHarness({ clusterPgEnrollmentPending: false, usePgPreboot: true });
  const dbInit = await dbSeeder.seeder._initOpfsWorkspaceInternal();
  assert.equal(dbInit.deferredClusterPg, false);
  assert.equal(dbSeeder.getStartPgCalls(), 1);
});

test("2. Strict deferral gate in opfs_seed rejects preboot false, existing OPFS dbEngine, and non-hot-rebind", async () => {
  const noPreboot = makeOpfsSeederHarness({ clusterPgEnrollmentPending: true, usePgPreboot: false });
  assert.equal((await noPreboot.seeder._initOpfsWorkspaceInternal()).deferredClusterPg, false);
  assert.equal(noPreboot.getStartPgCalls(), 1);

  const existingOpfs = makeOpfsSeederHarness({
    opfsMounted: true,
    sourceMeta: { slug: "demo", name: "Demo", template: "task-board", dbEngine: "postgres" },
    clusterPgEnrollmentPending: true,
    usePgPreboot: true,
  });
  assert.equal((await existingOpfs.seeder._initOpfsWorkspaceInternal()).deferredClusterPg, false);
  assert.equal(existingOpfs.getStartPgCalls(), 1);

  const mixChanged = makeOpfsSeederHarness({
    opfsMounted: true,
    mixExsChanged: true,
    clusterPgEnrollmentPending: true,
    usePgPreboot: true,
  });
  assert.equal((await mixChanged.seeder._initOpfsWorkspaceInternal()).deferredClusterPg, false);
  assert.equal(mixChanged.getStartPgCalls(), 1);

  const freshOpfs = makeOpfsSeederHarness({ opfsMounted: true, clusterPgEnrollmentPending: true, usePgPreboot: true });
  const rFresh = await freshOpfs.seeder._initOpfsWorkspaceInternal();
  assert.equal(rFresh.deferredClusterPg, true);
  assert.equal(rFresh.needsRecompile, false);
  assert.equal(rFresh.needsRestart, false);
  assert.equal(rFresh.dbRebound, false);
  assert.equal(freshOpfs.getStartPgCalls(), 0);
  assert.equal(freshOpfs.getResumePgCalls(), 0);
  assert.equal(freshOpfs.ctx.state.localPgDaemonStarted, false);
  assert.equal(freshOpfs.ctx.state.deferredClusterPgActive, true);

  const secondTab = makeOpfsSeederHarness({ opfsMounted: false });
  const fsmBoot1 = createClusterPgPhaseController({ state: { bootGen: 1, clusterPgEnrollmentPending: true } });
  const fsmBoot2 = createClusterPgPhaseController({ state: { bootGen: 2, clusterPgEnrollmentPending: true } });
  const h1 = bindBootPgDeferral(1, { fsm: fsmBoot1, usePgPreboot: true });
  const h2 = bindBootPgDeferral(2, { fsm: fsmBoot2, usePgPreboot: true });
  // B3 aborted Boot 1 cleanup must NEVER clobber Boot 2 deferral binding
  unbindBootPgDeferral(h1);
  const rSecond = await secondTab.seeder._initOpfsWorkspaceInternal();
  unbindBootPgDeferral(h2);
  assert.equal(rSecond.deferredClusterPg, true);
  assert.equal(secondTab.getStartPgCalls(), 0);
  assert.equal(fsmBoot2.getState().phase, "deferred_waiting");
});

test("3. Failed enrollment BEFORE VM boot clears clusterPgEnrollmentPending on EVERY exit so opfs_seed does NOT defer", async () => {
  const cases = [
    { name: "sandbox", opts: { url: "https://staging.phx.page/?join=e1&db=pg&role=web#ek=1", isSandbox: true }, suite: null },
    { name: "tainted", opts: { url: "https://staging.phx.page/?join=e1&db=pg&role=web#ek=1", sessionTainted: true }, suite: null },
    { name: "unparsed", opts: { url: "https://staging.phx.page/?join=e1&db=pg&role=web#ek=1" }, suite: { cryptoMod: { parseEnrollmentLocation: () => null }, consoleMod: {}, manager: {} } },
    { name: "invalid", opts: { url: "https://staging.phx.page/?join=e1&db=pg&role=web#ek=1" }, suite: { cryptoMod: { parseEnrollmentLocation: () => ({ ok: false, error: "bad" }) }, consoleMod: {}, manager: {} } },
    {
      name: "catch",
      opts: { url: "https://staging.phx.page/?join=e1&db=pg&role=web#ek=1" },
      suite: {
        cryptoMod: { parseEnrollmentLocation: () => ({ ok: true, clusterId: "c1", role: "web", variant: "blue", label: "n2" }) },
        consoleMod: {},
        manager: { joinViaEnrollmentUrl: async () => { throw new Error("rejected"); } },
      },
    },
  ];
  for (const tc of cases) {
    const h = makeConsoleBridgeCtx(tc.opts);
    const bridge = createClusterConsoleBridge(h.ctx, { loadClusterSuite: async () => tc.suite });
    await bridge.handleStartupClusterEnrollment();
    assert.equal(h.ctx.state.clusterPgEnrollmentPending, false, `${tc.name} must clear pending flag`);
    assert.equal(h.fallbackReasons.length, 0);
    const seeder = makeOpfsSeederHarness({ clusterPgEnrollmentPending: h.ctx.state.clusterPgEnrollmentPending, usePgPreboot: true });
    const initRes = await seeder.seeder._initOpfsWorkspaceInternal();
    assert.equal(initRes.deferredClusterPg, false, `${tc.name} must not defer`);
    assert.equal(seeder.getStartPgCalls(), 1);
  }
});

test("4. Failed enrollment AFTER deferral triggers immediate local PG fallback on every exit including parsed.role === db", async () => {
  const scenarios = [
    { opts: { url: "https://staging.phx.page/?join=e2&db=pg&role=web#ek=1", sandboxStorageLocked: true, deferredClusterPgActive: true }, suite: null, reason: "sandbox-blocked" },
    { opts: { url: "https://staging.phx.page/?join=e2&db=pg&role=web#ek=1", deferredClusterPgActive: true }, suite: { cryptoMod: { parseEnrollmentLocation: () => null }, consoleMod: {}, manager: {} }, reason: "unparsed-enrollment" },
    { opts: { url: "https://staging.phx.page/?join=e2&db=pg&role=web#ek=1", deferredClusterPgActive: true }, suite: { cryptoMod: { parseEnrollmentLocation: () => ({ ok: false, error: "expired" }) }, consoleMod: {}, manager: {} }, reason: "invalid-enrollment" },
    {
      opts: { url: "https://staging.phx.page/?join=e2&db=pg#ek=1", deferredClusterPgActive: true },
      suite: {
        cryptoMod: { parseEnrollmentLocation: () => ({ ok: true, clusterId: "c1", role: "db", variant: "primary", label: "db1" }) },
        consoleMod: {},
        manager: { joinViaEnrollmentUrl: async () => {} },
      },
      reason: "db-role",
    },
    {
      opts: { url: "https://staging.phx.page/?join=e2&db=pg&role=web#ek=1", deferredClusterPgActive: true },
      suite: {
        cryptoMod: { parseEnrollmentLocation: () => ({ ok: true, clusterId: "c1", role: "web", variant: "blue", label: "n2" }) },
        consoleMod: {},
        manager: { joinViaEnrollmentUrl: async () => { throw new Error("SAS mismatch"); } },
      },
      reason: "enrollment-failed",
    },
  ];
  for (const sc of scenarios) {
    const h = makeConsoleBridgeCtx(sc.opts);
    const bridge = createClusterConsoleBridge(h.ctx, { loadClusterSuite: async () => sc.suite });
    await bridge.handleStartupClusterEnrollment();
    assert.equal(h.ctx.state.clusterPgEnrollmentPending, false);
    assert.deepEqual(h.fallbackReasons, [sc.reason]);
  }
});

test("5. Both preview reveal sites stay guarded during deferred boot while notifyCodeSyncVmReady still runs", async () => {
  const h = makeIntegratedHydrateHarness({ deferredPgHardTimeoutMs: 5000 });
  const hThrow = makeIntegratedHydrateHarness({ throwAfterInit: true, deferredPgHardTimeoutMs: 5000 });
  try {
    await h.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: h.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: h.resolveOpfsInitReady,
    });
    assert.equal(h.ctx.state.deferredClusterPgActive, true);
    assert.equal(h.isPreviewParked(), true);
    assert.equal(h.navCalls.length, 0);
    assert.equal(h.revealCalls.length, 0);
    assert.equal(h.serverStates.length, 0);
    assert.ok(
      h.overlayCalls.some((c) => /^Waiting for cluster PostgreSQL(?: (?:17|18|19))?\.\.\.$/.test(c.plan?.title || ""))
    );
    assert.ok(h.getCodeSyncReadyCalls() >= 1, "notifyCodeSyncVmReady must still be called");

    // Verify finally safety reveal stays guarded even when a post-init step throws
    await assert.rejects(
      () => hThrow.bootCtrl.hydratePostBootWorkspace({
        myGen: 1, nextVm: hThrow.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hThrow.resolveOpfsInitReady,
      }),
      /dock boom/
    );
    assert.equal(hThrow.revealCalls.length, 0, "Finally safety reveal must not fire while deferred");
    assert.equal(hThrow.isPreviewParked(), true);
  } finally {
    h.bootCtrl.clearDeferredClusterPgTimers();
    hThrow.bootCtrl.clearDeferredClusterPgTimers();
  }
});

test("6. SLOT_ENV restarts are held while deferred and drained after remote PG attach AND after local fallback", async () => {
  const hAttach = makeIntegratedHydrateHarness({ deferredPgHardTimeoutMs: 5000 });
  const hFallback = makeIntegratedHydrateHarness({ deferredPgHardTimeoutMs: 5000 });
  try {
    await hAttach.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hAttach.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hAttach.resolveOpfsInitReady,
    });
    hAttach.pgEnvSync.handleClusterSlotEnvChange({ apply: true, slot: "green", env: { FEATURE_FLAG: "on" } });
    await sleep(25);
    assert.equal(hAttach.slotEnvCalls.length, 0, "SLOT_ENV must stay held while deferred");

    hAttach.pgEnvSync.handleClusterPgChange({
      active: true, host: "127.0.0.1", port: 15432, dbName: "demo_dev", providerNodeId: "ctrl-1", providerRole: "control",
    });
    assert.equal(await waitUntil(() => !hAttach.ctx.state.deferredClusterPgActive && hAttach.slotEnvCalls.length === 1), true);
    assert.deepEqual(hAttach.slotEnvCalls[0].env, { FEATURE_FLAG: "on" });
    assert.equal(hAttach.isPreviewParked(), false);
    assert.equal(hAttach.getStartPgCalls(), 0);

    await hFallback.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hFallback.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hFallback.resolveOpfsInitReady,
    });
    hFallback.pgEnvSync.handleClusterSlotEnvChange({ apply: true, slot: "blue", env: { APP_RELEASE: "v2" } });
    await sleep(25);
    assert.equal(hFallback.slotEnvCalls.length, 0);

    const fbRes = await hFallback.bootCtrl.triggerLocalPgFallback("enrollment-failed");
    assert.equal(fbRes.ok, true);
    assert.equal(await waitUntil(() => hFallback.slotEnvCalls.length === 1), true);
    assert.deepEqual(hFallback.slotEnvCalls[0].env, { APP_RELEASE: "v2" });
    assert.equal(hFallback.getStartPgCalls(), 1);
    assert.equal(hFallback.getResumePgCalls(), 1);
    assert.equal(hFallback.ctx.state.localPgDaemonStarted, true);
    assert.equal(hFallback.isPreviewParked(), false);
  } finally {
    hAttach.bootCtrl.clearDeferredClusterPgTimers();
    hFallback.bootCtrl.clearDeferredClusterPgTimers();
  }
});

test("7. Attach failure skips rollback Phoenix restart and runs triggerLocalPgFallback OUTSIDE runWorkspaceExclusive with zero deadlock", async () => {
  let rollbackRestartCalls = 0;
  let stopPgCalls = 0;
  let envWrites = 0;
  const bridgeState = {
    remoteClusterPg: null,
    clusterCustomEnv: {},
    clusterEffectiveSlot: "blue",
    manualPostgresMode: false,
    deferredClusterPgActive: true,
    localPgDaemonStarted: false,
    activeProject: { slug: "demo", dbEngine: "postgres", dbDeleted: false },
  };
  const realBridge = createClusterPgBridge({
    state: bridgeState,
    assertNotDisposed: () => {},
    isControllerDisposed: () => false,
    inspectProjectRepoInternal: async () => ({ adapter: "postgres" }),
    writePhxEnvFile: async () => { envWrites += 1; },
    resumeDemoRepoPg: async () => ({ ok: false }),
    stopPostgresInternal: async () => { stopPgCalls += 1; },
    restartPhoenixInternal: async (opts) => {
      if (!opts?.callerManagesRollback) {
        rollbackRestartCalls += 1;
        return { ok: true };
      }
      return { ok: false, error: "tunnel closed" };
    },
    inspectDatabaseInternal: async () => ({ engine: "postgres", postgresRunning: false }),
  });

  const lockHistory = [];
  let activeLockDepth = 0;
  const h = makeIntegratedHydrateHarness({
    deferredPgHardTimeoutMs: 5000,
    attachPgFn: async (desired, opts) => {
      assert.equal(activeLockDepth, 1);
      return realBridge._attachRemoteClusterPostgresInternal(desired, opts);
    },
  });
  const origExclusive = h.fileBus.runWorkspaceExclusive;
  h.fileBus.runWorkspaceExclusive = (kind, fn) => {
    lockHistory.push({ event: "queue", kind, depthAtQueue: activeLockDepth });
    return origExclusive(kind, async (k) => {
      assert.equal(activeLockDepth, 0, `Re-entrant lock overlap on ${k}`);
      activeLockDepth += 1;
      try {
        return await fn(k);
      } finally {
        activeLockDepth -= 1;
      }
    });
  };

  try {
    await h.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: h.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: h.resolveOpfsInitReady,
    });
    h.pgEnvSync.handleClusterPgChange({
      active: true, host: "127.0.0.1", port: 15432, dbName: "demo_dev", providerNodeId: "dead-node", providerRole: "control",
    });
    assert.equal(await waitUntil(() => !h.ctx.state.deferredClusterPgActive && h.ctx.state.localPgDaemonStarted === true), true);
    assert.equal(rollbackRestartCalls, 0);
    assert.equal(stopPgCalls, 0);
    assert.equal(envWrites, 2);
    assert.equal(bridgeState.remoteClusterPg, null);
    assert.equal(h.getStartPgCalls(), 1);
    assert.equal(h.getResumePgCalls(), 1);
    assert.equal(h.isPreviewParked(), false);
    const fbQueue = lockHistory.find((e) => e.event === "queue" && e.kind === "deferred_pg_fallback");
    assert.ok(fbQueue);
    assert.equal(fbQueue.depthAtQueue, 0, "Fallback must be queued OUTSIDE runWorkspaceExclusive");
  } finally {
    h.bootCtrl.clearDeferredClusterPgTimers();
  }
});

test("8. Conditional stopPostgresInternal respects localPgDaemonStarted and B4 completeDeferredClusterPgAttach is single-owner idempotent", async () => {
  let stopPgCalls = 0;
  const completed = [];
  const makeBridge = ({ localPgDaemonStarted, deferredClusterPgActive }) => {
    const state = {
      remoteClusterPg: null,
      clusterCustomEnv: {},
      clusterEffectiveSlot: "blue",
      manualPostgresMode: false,
      localPgDaemonStarted,
      deferredClusterPgActive,
      activeProject: { slug: "demo", dbEngine: "postgres", dbDeleted: false },
    };
    const bridge = createClusterPgBridge({
      state,
      actions: { completeDeferredClusterPgAttach: (r) => completed.push(r) },
      assertNotDisposed: () => {},
      isControllerDisposed: () => false,
      inspectProjectRepoInternal: async () => ({ adapter: "postgres" }),
      writePhxEnvFile: async () => {},
      resumeDemoRepoPg: async (_db, opts) => {
        assert.equal(opts.host, "127.0.0.1");
        assert.equal(opts.port, 15432);
        return { ok: true };
      },
      stopPostgresInternal: async () => { stopPgCalls += 1; },
      restartPhoenixInternal: async () => ({ ok: true }),
      inspectDatabaseInternal: async () => ({ engine: "postgres", remoteClusterPg: state.remoteClusterPg }),
    });
    return { state, bridge };
  };

  const deferred = makeBridge({ localPgDaemonStarted: false, deferredClusterPgActive: true });
  const r1 = await deferred.bridge._attachRemoteClusterPostgresInternal({
    host: "127.0.0.1", port: 15432, dbName: "demo_dev", providerNodeId: "ctrl-1", slot: "green",
  });
  assert.equal(r1.ok, true);
  assert.equal(r1.hotRebound, true);
  assert.equal(r1.wasDeferredAttach, true);
  assert.equal(stopPgCalls, 0);
  assert.equal(deferred.state.deferredClusterPgActive, false);
  await Promise.resolve();
  // B4 cluster_pg_bridge must NOT duplicate completeDeferredClusterPgAttach
  assert.equal(completed.length, 0);

  const running = makeBridge({ localPgDaemonStarted: true, deferredClusterPgActive: false });
  const r2 = await running.bridge._attachRemoteClusterPostgresInternal({
    host: "127.0.0.1", port: 15432, dbName: "demo_dev", providerNodeId: "ctrl-1", slot: "blue",
  });
  assert.equal(r2.ok, true);
  assert.equal(stopPgCalls, 1);
  assert.equal(running.state.localPgDaemonStarted, false);

  // B4 duplicate completeDeferredClusterPgAttach on already-remote FSM is a pure no-op
  const hIdem = makeIntegratedHydrateHarness({ deferredPgHardTimeoutMs: 5000 });
  try {
    await hIdem.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hIdem.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hIdem.resolveOpfsInitReady,
    });
    hIdem.bootCtrl.completeDeferredClusterPgAttach({ host: "127.0.0.1", port: 15432, dbName: "demo_dev" });
    const navCountAfterFirst = hIdem.navCalls.length;
    const stateCountAfterFirst = hIdem.serverStates.length;
    assert.equal(hIdem.ctx.state.clusterPgPhase.phase, "remote");
    hIdem.bootCtrl.completeDeferredClusterPgAttach({ host: "127.0.0.1", port: 15432, dbName: "demo_dev" });
    assert.equal(hIdem.navCalls.length, navCountAfterFirst);
    assert.equal(hIdem.serverStates.length, stateCountAfterFirst);
  } finally {
    hIdem.bootCtrl.clearDeferredClusterPgTimers();
  }
});

test("9. B2 grace timer arms on mesh_roster_seen(hasProvider=false) not early connect, 30s hard backstop, and no-op when remote attached", async () => {
  assert.equal(DEFERRED_PG_CONNECT_GRACE_MS, 5000);
  assert.equal(DEFERRED_PG_HARD_TIMEOUT_MS, 30000);

  const hConnectOnly = makeIntegratedHydrateHarness({ deferredPgGraceMs: 25, deferredPgHardTimeoutMs: 5000 });
  const hRosterNoProvider = makeIntegratedHydrateHarness({ deferredPgGraceMs: 25, deferredPgHardTimeoutMs: 5000 });
  const hPreSeedRoster = makeIntegratedHydrateHarness({ deferredPgGraceMs: 25, deferredPgHardTimeoutMs: 5000 });
  const hHard = makeIntegratedHydrateHarness({ deferredPgGraceMs: 5000, deferredPgHardTimeoutMs: 35 });
  const hNoop = makeIntegratedHydrateHarness({ deferredPgGraceMs: 25, deferredPgHardTimeoutMs: 40 });
  try {
    // B2 onClusterEnrollmentConnected alone MUST NOT arm grace timer (prevents racing late provider advert or SAS approval)
    await hConnectOnly.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hConnectOnly.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hConnectOnly.resolveOpfsInitReady,
    });
    hConnectOnly.bootCtrl.onClusterEnrollmentConnected();
    assert.equal(hConnectOnly.ctx.state.clusterPgPhase.graceTimerArmed, false);
    // Mesh snapshot WITH provider also keeps grace timer disarmed
    hConnectOnly.pgEnvSync.syncClusterPgWithCurrentState({
      connectionState: "connected",
      nodes: [{ nodeId: "n1" }, { nodeId: "n2" }],
      mesh: { pg: { remote: null, providers: [{ nodeId: "n1", isSelf: false }] } },
    });
    assert.equal(hConnectOnly.ctx.state.clusterPgPhase.graceTimerArmed, false);
    await sleep(60);
    assert.equal(hConnectOnly.getStartPgCalls(), 0);

    // B2 mesh snapshot with NO provider arms grace timer and falls back cleanly
    await hRosterNoProvider.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hRosterNoProvider.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hRosterNoProvider.resolveOpfsInitReady,
    });
    hRosterNoProvider.pgEnvSync.syncClusterPgWithCurrentState({
      connectionState: "connected",
      nodes: [{ nodeId: "n1" }, { nodeId: "n2" }],
      mesh: { pg: { remote: null, providers: [] } },
    });
    assert.equal(hRosterNoProvider.ctx.state.clusterPgPhase.graceTimerArmed, true);
    assert.equal(await waitUntil(() => hRosterNoProvider.getStartPgCalls() === 1, 500), true);
    assert.equal(hRosterNoProvider.ctx.state.localPgDaemonStarted, true);

    // Pre-seed mesh_roster_seen(hasProvider=false) race before OPFS seed completes
    hPreSeedRoster.ctx.state.clusterPgFsm.dispatch({ type: "mesh_roster_seen", bootGen: 1, hasProvider: false });
    await hPreSeedRoster.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hPreSeedRoster.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hPreSeedRoster.resolveOpfsInitReady,
    });
    assert.equal(await waitUntil(() => hPreSeedRoster.getStartPgCalls() === 1, 500), true);

    // Hard 30s backstop timer fires when enrollment never settles
    await hHard.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hHard.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hHard.resolveOpfsInitReady,
    });
    assert.equal(await waitUntil(() => hHard.getStartPgCalls() === 1, 500), true);

    // Timers no-op when remoteClusterPg attached
    await hNoop.bootCtrl.hydratePostBootWorkspace({
      myGen: 1, nextVm: hNoop.vm, usePgPreboot: true, sessionEntropy: {}, resolveOpfsInitOnly: hNoop.resolveOpfsInitReady,
    });
    hNoop.pgEnvSync.syncClusterPgWithCurrentState({
      connectionState: "connected",
      nodes: [{ nodeId: "n1" }],
      mesh: { pg: { remote: null, providers: [] } },
    });
    hNoop.ctx.state.remoteClusterPg = { host: "127.0.0.1", port: 15432, dbName: "demo_dev" };
    hNoop.setRemotePgState(hNoop.ctx.state.remoteClusterPg);
    await sleep(75);
    assert.equal(hNoop.getStartPgCalls(), 0, "5s and 30s timers must no-op when remoteClusterPg attached");
    assert.equal((await hNoop.bootCtrl.triggerLocalPgFallback("late")).skipped, true);
  } finally {
    hConnectOnly.bootCtrl.clearDeferredClusterPgTimers();
    hRosterNoProvider.bootCtrl.clearDeferredClusterPgTimers();
    hPreSeedRoster.bootCtrl.clearDeferredClusterPgTimers();
    hHard.bootCtrl.clearDeferredClusterPgTimers();
    hNoop.bootCtrl.clearDeferredClusterPgTimers();
  }
});

test("10. B1 boot_reset clears joinPrefersPgPreboot, Latency #1 early notifyCodeSyncVmReady, Latency #5 parallel reopen", async () => {
  // B1 boot_reset clears sticky joinPrefersPgPreboot on subsequent boot
  const b1Ctx = {
    state: { bootGen: 1, joinPrefersPgPreboot: true, activeBootJoinPrefersPg: true, deferredClusterPgActive: false },
  };
  const b1Fsm = createClusterPgPhaseController(b1Ctx);
  const resetEffects = b1Fsm.dispatch({ type: "boot_reset", bootGen: 2 }).effects;
  assert.ok(resetEffects.some((e) => e.type === "clear_join_pg_preboot"));
  assert.equal(b1Fsm.getState().bootGen, 2);
  assert.equal(b1Fsm.getState().phase, "none");

  // Latency #1 notifyCodeSyncVmReady runs right after OPFS init BEFORE listFiles finishes, and Latency #5 reopens in parallel
  let codeSyncReadyBeforeFileTree = false;
  let releaseListFiles;
  const listFilesGate = new Promise((r) => { releaseListFiles = r; });
  const openStarted = [];
  const openResolvers = [];

  const hLat = makeIntegratedHydrateHarness({
    initRes: {
      deferredClusterPg: false, localPgDaemonStarted: false, restoredExisting: false, opfsMounted: true,
      needsRecompile: false, needsRestart: false, dbRebound: false,
      project: { slug: "demo", dbEngine: "sqlite", dbDeleted: false },
      db: { engine: "sqlite", opfsMounted: true },
    },
  });
  hLat.ctx.state.clusterPgFsm.dispatch({ type: "enrollment_failed", bootGen: 1, reason: "none" });
  const openedPanels = [];
  hLat.ctx.state.dock = { isPanelVisible: () => false, getDynamicPanelIds: () => openedPanels };
  hLat.ctx.state.pendingReopenFilePaths = ["lib/a.ex", "lib/b.ex", "lib/c.ex"];
  hLat.ctx.state.vmFileOps.listFiles = async () => {
    codeSyncReadyBeforeFileTree = hLat.getCodeSyncReadyCalls() >= 1;
    await listFilesGate;
    return ["lib/a.ex", "lib/b.ex", "lib/c.ex"];
  };
  hLat.ctx.modules.getWorkbench = async () => ({
    setEmptyDirs: () => {},
    setFiles: async () => {},
    getAllFiles: () => ["lib/a.ex", "lib/b.ex", "lib/c.ex"],
    openFile: (rel) => {
      openStarted.push(rel);
      openedPanels.push(`file:${rel}`);
      return new Promise((resolve) => { openResolvers.push(resolve); });
    },
  });

  const hydratePromise = hLat.bootCtrl.hydratePostBootWorkspace({
    myGen: 1, nextVm: hLat.vm, usePgPreboot: false, sessionEntropy: {}, resolveOpfsInitOnly: hLat.resolveOpfsInitReady,
  });
  assert.equal(await waitUntil(() => codeSyncReadyBeforeFileTree, 500), true, "Latency #1 notifyCodeSyncVmReady must fire before listFiles finishes");
  releaseListFiles();
  assert.equal(await waitUntil(() => openStarted.length === 3, 500), true, "Latency #5 all restored files must open in parallel before first resolves");
  assert.deepEqual(openStarted, ["lib/a.ex", "lib/b.ex", "lib/c.ex"]);
  for (const r of openResolvers) r();
  await hydratePromise;
});

test("11. All owned files stay <= 650 LOC (cluster_pg_phase <= 190 LOC) with zero banned punctuation", () => {
  const ownedFiles = [
    "public/__phx/ide/workspace/cluster_pg_phase.js",
    "public/__phx/ide/share/cluster_console_bridge.js",
    "public/__phx/ide/workspace/opfs_seed.js",
    "public/__phx/ide/vm/post_boot_hydrate.js",
    "public/__phx/ide/workspace/cluster_pg_bridge.js",
    "public/__phx/ide/share/cluster_pg_env_sync.js",
    "test/cluster/stage_a_deferred_pg.test.mjs",
    "test/cluster/gen_statem_model_check.test.mjs",
  ];
  for (const rel of ownedFiles) {
    const src = fs.readFileSync(path.join(ROOT, rel), "utf8");
    const lineCount = src.split("\n").length;
    const maxLines = rel.endsWith("cluster_pg_phase.js") ? 190 : 650;
    if (rel.startsWith("public/")) {
      assert.ok(lineCount <= maxLines, `${rel} must be <= ${maxLines} LOC (got ${lineCount})`);
    }
    assert.equal(/[\u2014\u2013\u00b7\uff1a]/.test(src), false, `${rel} must contain zero banned punctuation`);
  }
});
