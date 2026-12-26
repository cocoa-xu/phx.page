// Main workspace DB & OPFS lifecycle controller factory wiring all focused
// sub-modules under public/__phx/ide/workspace/.

import { createClusterPgBridge } from "./cluster_pg_bridge.js";
import { createDbMaintenance } from "./db_maintenance.js";
import { switchWorkspaceToSqlite } from "./db_switch_pg_to_sqlite.js";
import { switchWorkspacePostgresVersion } from "./db_switch_pg_version.js";
import { switchWorkspaceToPostgres } from "./db_switch_sqlite_to_pg.js";
import { createWorkspaceEnvAndIo } from "./env_and_io.js";
import { createOpfsDepsCache } from "./opfs_deps_cache.js";
import { createOpfsSeeder } from "./opfs_seed.js";
import { createOpfsSync } from "./opfs_sync.js";
import { createPgDaemon } from "./pg_daemon.js";
import { createPgInspector } from "./pg_inspect.js";
import { createPhoenixRuntime } from "./phoenix_runtime.js";
import { createProjectTemplateApplier } from "./project_apply_template.js";
import { createProjectImporter } from "./project_import.js";
import { createProjectSwitch } from "./project_switch.js";
import { SAFE_SESSION_SECRET_RE } from "./tidewave_mcp.js";
import {
  DEFAULT_MCP_ENDPOINT,
  DEFAULT_PG_MAJOR,
  DEFAULT_PROJECT,
  PROJECTS_ROOT,
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  isAllowedPostgresDbName,
  normalizePgMajor,
  parsePgMajor,
  sanitizePreferredClusterId,
  sanitizeSlug,
  slugToDbName,
  validatePostgresDbName,
} from "./validators.js";

/**
 * Creates the OPFS workspace persistence, database lifecycle, template switching,
 * and Phoenix server restart controller.
 */
export function createWorkspaceDbController({
  execInVm,
  spawnInVm = null,
  readFileBytes = null,
  fetchInVm = null,
  fetchImpl = null,
  syncVm = null,
  isStale = null,
  isDataDiskPersistent = () => true,
  mcpEndpoint = DEFAULT_MCP_ENDPOINT,
  sessionSecretKeyBase = "",
  prebootDbEngine = "sqlite",
  prebootPgMajor = DEFAULT_PG_MAJOR,
  logVm = null,
  onDbChange = null,
  onServerState = null,
} = {}) {
  if (typeof execInVm !== "function") {
    throw new Error("createWorkspaceDbController requires execInVm");
  }

  const bootedEngine = prebootDbEngine === "postgres" ? "postgres" : "sqlite";
  const bootedPgMajor = normalizePgMajor(prebootPgMajor, DEFAULT_PG_MAJOR);

  function checkDataDiskPersistent() {
    if (typeof isDataDiskPersistent === "function") {
      try {
        return Boolean(isDataDiskPersistent());
      } catch {
        return false;
      }
    }
    return Boolean(isDataDiskPersistent);
  }

  const state = {
    activeProject: {
      ...DEFAULT_PROJECT,
      pgMajor: bootedEngine === "postgres" ? bootedPgMajor : null,
      savedPgMajor: null,
      dbDeleted: false,
      customDbName: null,
      savedPgDbName: null,
      preferredClusterId: null,
    },
    bootPgContext: {
      prebootPgMajor: bootedPgMajor,
      requestedPgMajor: null,
    },
    workspaceInitOk: false,
    opfsMounted: checkDataDiskPersistent(),
    manualPostgresMode: false,
    remoteClusterPg: null,
    clusterCustomEnv: {},
    clusterEffectiveSlot: "",
    preRemotePgBackup: null,
    activeSessionSecretKeyBase:
      typeof sessionSecretKeyBase === "string" && SAFE_SESSION_SECRET_RE.test(sessionSecretKeyBase)
        ? sessionSecretKeyBase
        : "",
  };

  let opQueue = Promise.resolve();
  let disposed = false;

  function isControllerDisposed() {
    if (disposed) return true;
    if (typeof isStale === "function") {
      try {
        if (isStale()) return true;
      } catch {
        return true;
      }
    }
    return false;
  }

  function assertNotDisposed(opName = "operation") {
    if (isControllerDisposed()) {
      const err = new Error(`Workspace controller disposed during ${opName}`);
      err.code = "WORKSPACE_DISPOSED";
      throw err;
    }
  }

  function runExclusive(opName, fn) {
    const task = async () => {
      assertNotDisposed(opName);
      return fn();
    };
    const next = opQueue.then(task, task);
    opQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  }

  async function runExec(cmd, opName = "execInVm") {
    assertNotDisposed(opName);
    const res = await execInVm(cmd);
    assertNotDisposed(opName);
    return res;
  }

  async function runSpawn(file, args, opts, opName = "spawnInVm") {
    assertNotDisposed(opName);
    if (typeof spawnInVm !== "function") {
      throw new Error("spawnInVm is not configured");
    }
    const proc = await spawnInVm(file, args, opts);
    assertNotDisposed(opName);
    return proc;
  }

  async function runFetchInVm(url, init, opName = "fetchInVm") {
    assertNotDisposed(opName);
    if (typeof fetchInVm !== "function") {
      throw new Error("fetchInVm is not configured");
    }
    const res = init !== undefined ? await fetchInVm(url, init) : await fetchInVm(url);
    assertNotDisposed(opName);
    return res;
  }

  function log(msg) {
    if (typeof logVm === "function") {
      try {
        logVm(msg);
      } catch {}
    }
  }

  function emitServerState(nextState, detail = "", meta = null) {
    if (isControllerDisposed()) return;
    if (typeof onServerState === "function") {
      try {
        if (meta && typeof meta === "object") {
          onServerState(nextState, detail, meta);
        } else {
          onServerState(nextState, detail);
        }
      } catch {}
    }
  }

  function emitDbChange(info) {
    if (isControllerDisposed()) return;
    if (typeof onDbChange === "function") {
      try {
        onDbChange(info);
      } catch {}
    }
  }

  function getDbName(project = state.activeProject) {
    if (project?.dbEngine === "postgres" && isAllowedPostgresDbName(project.customDbName)) {
      return validatePostgresDbName(project.customDbName);
    }
    return validatePostgresDbName(`${slugToDbName(project.slug)}_dev`);
  }

  function isCustomPgDbNamePermitted(dbName, otherClaimed) {
    if (!isAllowedPostgresDbName(dbName)) return false;
    if (otherClaimed === null) return false;
    return !otherClaimed.has(dbName);
  }

  function getSqlitePath(project = state.activeProject) {
    return `${SQLITE_DIR}/${getDbName(project)}.db`;
  }

  function getProjectDir(project = state.activeProject) {
    return `${PROJECTS_ROOT}/${sanitizeSlug(project.slug)}`;
  }

  const ctx = {
    state,
    bootedEngine,
    bootedPgMajor,
    mcpEndpoint,
    execInVm,
    spawnInVm,
    readFileBytes,
    fetchInVm,
    fetchImpl,
    syncVm,
    checkDataDiskPersistent,
    isControllerDisposed,
    assertNotDisposed,
    runExclusive,
    runExec,
    runSpawn,
    runFetchInVm,
    log,
    emitServerState,
    emitDbChange,
    getDbName,
    isCustomPgDbNamePermitted,
    getSqlitePath,
    getProjectDir,
  };

  const envAndIo = createWorkspaceEnvAndIo(ctx);
  Object.assign(ctx, envAndIo);

  const phoenixRuntime = createPhoenixRuntime(ctx);
  const pgDaemon = createPgDaemon(ctx);
  const pgInspector = createPgInspector(ctx);
  const opfsDepsCache = createOpfsDepsCache(ctx);
  const opfsSync = createOpfsSync(ctx);
  const opfsSeeder = createOpfsSeeder(ctx);
  const projectSwitch = createProjectSwitch(ctx);
  const projectTemplateApplier = createProjectTemplateApplier(ctx);
  const projectImporter = createProjectImporter(ctx);
  const dbMaintenance = createDbMaintenance(ctx);
  const clusterPgBridge = createClusterPgBridge(ctx);

  Object.assign(ctx, {
    resetMcpSession: phoenixRuntime.resetMcpSession,
    postMcpRpc: phoenixRuntime.postMcpRpc,
    evalViaTidewave: phoenixRuntime.evalViaTidewave,
    pauseDemoRepo: phoenixRuntime.pauseDemoRepo,
    resumeDemoRepo: phoenixRuntime.resumeDemoRepo,
    resumeDemoRepoPg: phoenixRuntime.resumeDemoRepoPg,
    setClusterSlotInBeam: phoenixRuntime.setClusterSlotInBeam,
    checkpointSqliteViaRepo: phoenixRuntime.checkpointSqliteViaRepo,
    rotateBeamEntropyAndSecret: phoenixRuntime.rotateBeamEntropyAndSecret,
    stopPhoenixProcess: phoenixRuntime.stopPhoenixProcess,
    startPhoenixSupervisor: phoenixRuntime.startPhoenixSupervisor,
    pollPhoenixReady: phoenixRuntime.pollPhoenixReady,
    pauseAndUnlinkDeletedSqlite: phoenixRuntime.pauseAndUnlinkDeletedSqlite,
    enforceDeletedSqliteAfterBoot: phoenixRuntime.enforceDeletedSqliteAfterBoot,
    restartPhoenixInternal: phoenixRuntime._restartPhoenixInternal,
    startPostgresInternal: pgDaemon._startPostgresInternal,
    stopPostgresInternal: pgDaemon._stopPostgresInternal,
    migratePostgresVersionInternal: pgDaemon._migratePostgresVersionInternal,
    getOtherProjectClaimedDbNames: pgInspector.getOtherProjectClaimedDbNames,
    inspectDatabaseInternal: pgInspector._inspectDatabaseInternal,
    inspectProjectRepoInternal: pgInspector._inspectProjectRepoInternal,
    readOptionalWorkspaceText: pgInspector.readOptionalWorkspaceText,
    persistExtraDepsToOpfs: opfsDepsCache.persistExtraDepsToOpfs,
    syncWorkspaceToOpfsInternal: opfsSync._syncWorkspaceToOpfsInternal,
    cancelPendingSync: opfsSync.cancelPendingSync,
    scheduleSyncToOpfs: opfsSync.scheduleSyncToOpfs,
    restoreWorkspaceFromProjectOpfs: opfsSync.restoreWorkspaceFromProjectOpfs,
    initOpfsWorkspaceInternal: opfsSeeder._initOpfsWorkspaceInternal,
    persistActiveProjectMeta: projectSwitch.persistActiveProjectMeta,
  });

  async function _switchDatabaseEngineInternal(
    targetEngine,
    { pgMajor = null, onOutput = null, onStep = null, rollbackTimeoutMs = 25000 } = {}
  ) {
    assertNotDisposed("switchDatabaseEngine");
    if (targetEngine !== "postgres" && targetEngine !== "sqlite") {
      throw new Error("Target database engine must be postgres or sqlite");
    }
    const emitStep = (msg) => {
      if (typeof onStep === "function" && !isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };
    emitStep("Inspecting project configuration");
    const repoInfo = await pgInspector._inspectProjectRepoInternal();
    if (targetEngine === "postgres") {
      return switchWorkspaceToPostgres(ctx, repoInfo, {
        pgMajor,
        onOutput,
        emitStep,
        rollbackTimeoutMs,
      });
    }
    return switchWorkspaceToSqlite(ctx, repoInfo, { onOutput, emitStep, rollbackTimeoutMs });
  }

  async function _switchPostgresVersionInternal(toMajor, opts = {}) {
    return switchWorkspacePostgresVersion(
      {
        state,
        pgDaemon,
        pgInspector,
        phoenixRuntime,
        projectSwitch,
        envAndIo,
        assertNotDisposed,
        isControllerDisposed,
        getDbName,
        log,
        bootedPgMajor,
      },
      toMajor,
      opts
    );
  }

  function setBootPgContext({ prebootPgMajor: nextPreboot = null, requestedPgMajor: nextRequested = null } = {}) {
    const parsedPreboot = parsePgMajor(nextPreboot);
    const parsedRequested = parsePgMajor(nextRequested);
    if (parsedPreboot !== null) {
      state.bootPgContext.prebootPgMajor = parsedPreboot;
    }
    state.bootPgContext.requestedPgMajor = parsedRequested;
  }

  function initOpfsWorkspace(opts = {}) {
    return runExclusive("initOpfsWorkspace", () => opfsSeeder._initOpfsWorkspaceInternal(opts));
  }

  function syncWorkspaceToOpfs(relPaths = null, opts = {}) {
    return opfsSync.trackInFlightSync(
      runExclusive("syncWorkspaceToOpfs", () => opfsSync._syncWorkspaceToOpfsInternal(relPaths, opts))
    );
  }

  function flushSync() {
    return opfsSync.trackInFlightSync(
      runExclusive("flushSync", () => opfsSync._flushSyncInternal())
    );
  }
  ctx.flushSync = flushSync;

  function startPostgres(opts = {}) {
    return runExclusive("startPostgres", () => pgDaemon._startPostgresInternal(opts));
  }

  function stopPostgres(opts = {}) {
    return runExclusive("stopPostgres", () => pgDaemon._stopPostgresInternal(opts));
  }

  function switchPostgresVersion(toMajor, opts = {}) {
    return runExclusive("switchPostgresVersion", () =>
      _switchPostgresVersionInternal(toMajor, opts)
    );
  }

  function inspectDatabase() {
    return runExclusive("inspectDatabase", () => pgInspector._inspectDatabaseInternal());
  }

  function inspectProjectRepo() {
    return runExclusive("inspectProjectRepo", async () => {
      const info = await pgInspector._inspectProjectRepoInternal();
      return {
        otpApp: info.otpApp,
        repoFile: info.repoFile,
        repoFiles: info.repoFiles,
        repoModule: info.repoModule,
        adapter: info.adapter,
        hasMixExs: info.hasMixExs,
        hasDevExs: info.hasDevExs,
        hasTestExs: info.hasTestExs,
        hasDevRepoStanza: info.hasDevRepoStanza,
        devConfigDbName: info.devConfigDbName,
        devConfigUsesEnv: info.devConfigUsesEnv,
        canAutoSwitch: info.canAutoSwitch,
        reason: info.reason,
      };
    });
  }

  function getDatabaseConfigSnippet(opts = {}) {
    return runExclusive("getDatabaseConfigSnippet", () =>
      pgInspector._getDatabaseConfigSnippetInternal(opts)
    );
  }

  function switchDatabaseEngine(targetEngine, opts = {}) {
    return runExclusive("switchDatabaseEngine", () =>
      _switchDatabaseEngineInternal(targetEngine, opts)
    );
  }

  function downloadDatabase() {
    return runExclusive("downloadDatabase", () => dbMaintenance._downloadDatabaseInternal());
  }

  function resetDatabase(opts = {}) {
    return runExclusive("resetDatabase", () => dbMaintenance._resetDatabaseInternal(opts));
  }

  function deleteDatabase(opts = {}) {
    return runExclusive("deleteDatabase", () => dbMaintenance._deleteDatabaseInternal(opts));
  }

  function setPreferredClusterId(clusterId) {
    return runExclusive("setPreferredClusterId", () =>
      projectSwitch._setPreferredClusterIdInternal(clusterId)
    );
  }

  function setClusterSlot(rawSlot, opts = {}) {
    return runExclusive("setClusterSlot", () =>
      clusterPgBridge._setClusterSlotInternal(rawSlot, opts)
    );
  }

  function setClusterCustomEnv(rawEnv, opts = {}) {
    return runExclusive("setClusterCustomEnv", () =>
      clusterPgBridge._setClusterCustomEnvInternal(rawEnv, opts)
    );
  }

  function attachRemoteClusterPostgres(pgInfo, opts = {}) {
    return runExclusive("attachRemoteClusterPostgres", () =>
      clusterPgBridge._attachRemoteClusterPostgresInternal(pgInfo, opts)
    );
  }

  function detachRemoteClusterPostgres(opts = {}) {
    return runExclusive("detachRemoteClusterPostgres", () =>
      clusterPgBridge._detachRemoteClusterPostgresInternal(opts)
    );
  }

  function applyTemplate(templateId, opts = {}) {
    return runExclusive("applyTemplate", () =>
      projectTemplateApplier._applyTemplateInternal(templateId, opts)
    );
  }

  function switchProject(slug, opts = {}) {
    return runExclusive("switchProject", () => projectSwitch._switchProjectInternal(slug, opts));
  }

  function importExternalProject(opts = {}) {
    return runExclusive("importExternalProject", () =>
      projectImporter._importExternalProjectInternal(opts)
    );
  }

  function checkDepsSatisfied() {
    return runExclusive("checkDepsSatisfied", () => phoenixRuntime._checkDepsSatisfiedInternal());
  }

  function runMigrations(opts = {}) {
    return runExclusive("runMigrations", () => phoenixRuntime._runMigrationsInternal(opts));
  }

  function restartPhoenix(opts = {}) {
    return runExclusive("restartPhoenix", () => phoenixRuntime._restartPhoenixInternal(opts));
  }

  function reseedSessionEntropy(opts = {}) {
    return runExclusive("reseedSessionEntropy", () =>
      phoenixRuntime._reseedSessionEntropyInternal(opts)
    );
  }

  function dispose() {
    disposed = true;
    opfsSync.cancelPendingSync();
    phoenixRuntime.resetMcpSession();
  }

  function destroy() {
    dispose();
  }

  return {
    getActiveProject() {
      return { ...state.activeProject };
    },
    getPreferredClusterId() {
      return sanitizePreferredClusterId(state.activeProject.preferredClusterId);
    },
    setPreferredClusterId,
    isDisposed() {
      return isControllerDisposed();
    },
    hasPendingSync: opfsSync.hasPendingSync,
    isWorkspaceInitOk() {
      return state.workspaceInitOk;
    },
    isOpfsMounted() {
      return state.opfsMounted;
    },
    buildDbEnvExports: envAndIo.buildDbEnvExports,
    buildPhxEnvScript: envAndIo.buildPhxEnvScript,
    setBootPgContext,
    initOpfsWorkspace,
    syncWorkspaceToOpfs,
    scheduleSyncToOpfs: opfsSync.scheduleSyncToOpfs,
    flushSync,
    flushOpfsSync: flushSync,
    cancelPendingSync: opfsSync.cancelPendingSync,
    pauseDemoRepo: phoenixRuntime.pauseDemoRepo,
    resumeDemoRepo: phoenixRuntime.resumeDemoRepo,
    resumeDemoRepoPg: phoenixRuntime.resumeDemoRepoPg,
    setClusterSlotInBeam: phoenixRuntime.setClusterSlotInBeam,
    reseedSessionEntropy,
    listProjects: projectSwitch.listProjects,
    switchProject,
    importExternalProject,
    applyTemplate,
    inspectDatabase,
    inspectProjectRepo,
    getDatabaseConfigSnippet,
    switchDatabaseEngine,
    switchPostgresVersion,
    attachRemoteClusterPostgres,
    detachRemoteClusterPostgres,
    setClusterSlot,
    getClusterSlot: () => state.clusterEffectiveSlot,
    setClusterCustomEnv,
    getClusterCustomEnv: () => ({ ...state.clusterCustomEnv }),
    getRemoteClusterPg: () => (state.remoteClusterPg ? { ...state.remoteClusterPg } : null),
    downloadDatabase,
    resetDatabase,
    deleteDatabase,
    startPostgres,
    stopPostgres,
    checkDepsSatisfied,
    runMigrations,
    restartPhoenix,
    dispose,
    destroy,
  };
}
