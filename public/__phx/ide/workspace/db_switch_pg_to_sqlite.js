// PostgreSQL -> SQLite database engine switch flow with transactional rollback.

import {
  ECTO_SQLITE3_DEP_REQ,
  buildSqliteDevExsSnippet,
  patchDevExsRepoConfig,
  patchRepoExAdapter,
  patchTestExsRepoConfig,
} from "../elixir/config_patcher.js";
import { ensureMixDep } from "../elixir/mix_exs_parser.js";
import { backupMixLock, buildSwitchPatchPlan, restoreMixLock } from "./db_switch_helpers.js";
import {
  buildSafeClearAppBuildSh,
  buildSafeSqliteLinkScript,
  writeWorkspaceTextFileAtomic,
} from "./posix_sync_sh.js";
import {
  PHX_RESTART_FLAG,
  WORKSPACE_APP_DIR,
  detectNifCompilerError,
  isAllowedPostgresDbName,
  parsePgMajor,
  shQuote,
  slugToDbName,
  validatePostgresDbName,
} from "./validators.js";

export async function switchWorkspaceToSqlite(
  ctx,
  repoInfo,
  { onOutput = null, emitStep = () => {}, rollbackTimeoutMs = 25000 } = {}
) {
  const wasRemotePg = Boolean(ctx.state.remoteClusterPg);
  const prevRemote = ctx.state.remoteClusterPg;
  const prevBackup = ctx.state.preRemotePgBackup;
  const activeProject = ctx.state.activeProject;
  const snippetOtpApp = repoInfo.otpApp || "demo";
  const snippetRepoModule = repoInfo.repoModule || "Demo.Repo";
  const defaultProjectPgDbName = validatePostgresDbName(`${slugToDbName(activeProject.slug)}_dev`);
  const configSnippet = buildSqliteDevExsSnippet({
    otpApp: snippetOtpApp,
    repoModule: snippetRepoModule,
    defaultDbFile: `${snippetOtpApp}_dev.db`,
  });

  if (!wasRemotePg && activeProject.dbEngine === "sqlite" && repoInfo.adapter !== "postgres") {
    const preDb = await ctx.inspectDatabaseInternal();
    const wasManualOrRunning = Boolean(ctx.state.manualPostgresMode || preDb.postgresRunning);
    ctx.state.manualPostgresMode = false;
    if (preDb.postgresRunning) {
      await ctx.stopPostgresInternal();
    }
    await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });
    const db = await ctx.inspectDatabaseInternal();
    return {
      ok: true,
      switched: false,
      alreadyActive: !wasManualOrRunning,
      changedFiles: [],
      configSnippet,
      db,
    };
  }

  if (!repoInfo.canAutoSwitch) {
    ctx.state.remoteClusterPg = null;
    ctx.state.preRemotePgBackup = null;
    ctx.state.manualPostgresMode = false;
    await ctx.stopPostgresInternal().catch(() => {});
    await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });
    const db = await ctx.inspectDatabaseInternal();
    return {
      ok: true,
      switched: false,
      manualRequired: true,
      reason: repoInfo.reason,
      changedFiles: [],
      configSnippet,
      db,
    };
  }

  const defaultDbFile = `${repoInfo.otpApp}_dev.db`;
  const repoPatch = patchRepoExAdapter(repoInfo.repoExContent, "sqlite");
  const devPatch = patchDevExsRepoConfig(repoInfo.devExsContent, {
    otpApp: repoInfo.otpApp,
    repoModule: repoInfo.repoModule,
    targetEngine: "sqlite",
    defaultDbFile,
  });
  const testPatch = repoInfo.hasTestExs
    ? patchTestExsRepoConfig(repoInfo.testExsContent, {
        otpApp: repoInfo.otpApp,
        repoModule: repoInfo.repoModule,
        targetEngine: "sqlite",
        dbName: defaultProjectPgDbName,
      })
    : { ok: true, content: "", changed: false };
  const mixPatch = ensureMixDep(repoInfo.mixExsContent, "ecto_sqlite3", ECTO_SQLITE3_DEP_REQ);

  if (!repoPatch.ok || !devPatch.ok || !testPatch.ok || !mixPatch.ok) {
    const reason =
      (!repoPatch.ok && repoPatch.reason) ||
      (!devPatch.ok && devPatch.reason) ||
      (!testPatch.ok && testPatch.reason) ||
      (!mixPatch.ok && mixPatch.reason) ||
      "Automatic SQLite configuration patching is unavailable";
    ctx.state.remoteClusterPg = null;
    ctx.state.preRemotePgBackup = null;
    ctx.state.manualPostgresMode = false;
    await ctx.stopPostgresInternal().catch(() => {});
    await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });
    const db = await ctx.inspectDatabaseInternal();
    return {
      ok: true,
      switched: false,
      manualRequired: true,
      reason,
      changedFiles: [],
      configSnippet,
      db,
    };
  }

  const patchPlan = await buildSwitchPatchPlan(ctx, repoInfo, {
    repoPatch,
    devPatch,
    testPatch,
    mixPatch,
  });
  const changedPaths = patchPlan.map((p) => p.relPath);
  const changedFiles = patchPlan.map((p) => ({ path: p.relPath, content: p.next }));
  const prevProject = { ...ctx.state.activeProject };
  const prevManual = ctx.state.manualPostgresMode;

  let preservedPgDbName = null;
  const candidatePrevPg =
    prevProject.dbEngine === "postgres" && isAllowedPostgresDbName(prevProject.customDbName)
      ? prevProject.customDbName
      : isAllowedPostgresDbName(prevProject.savedPgDbName)
        ? prevProject.savedPgDbName
        : null;
  if (candidatePrevPg) {
    const otherClaimed = await ctx.getOtherProjectClaimedDbNames(prevProject.slug);
    if (ctx.isCustomPgDbNamePermitted(candidatePrevPg, otherClaimed)) {
      preservedPgDbName = candidatePrevPg;
    }
  }

  const preservedPgMajor =
    parsePgMajor(prevProject.pgMajor) ?? parsePgMajor(prevProject.savedPgMajor) ?? null;

  const nextProject = {
    ...ctx.state.activeProject,
    dbEngine: "sqlite",
    pgMajor: null,
    savedPgMajor: preservedPgMajor,
    dbDeleted: false,
    customDbName: null,
    savedPgDbName: preservedPgDbName,
  };
  const nextSqlitePath = ctx.getSqlitePath(nextProject);
  const mixLockBackupPath = `/tmp/phx_mix_lock_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}`;
  let mixLockBackupState = { backedUp: false, absentBefore: false };
  let stoppedPhoenix = false;
  let restarted = false;
  let committed = false;

  ctx.log(`Switching project "${activeProject.slug}" to SQLite...`);

  const sqliteSwitchSteps = [
    "Stop Phoenix server",
    "Compile and migrate database",
    "Start Phoenix server",
  ];

  try {
    ctx.emitServerState("restarting", "Switching project to SQLite", {
      title: "Switching to SQLite",
      steps: sqliteSwitchSteps,
      activeIndex: 0,
    });
    emitStep("Stopping Phoenix server");
    stoppedPhoenix = true;
    await ctx.stopPhoenixProcess();
    await ctx
      .runExec(buildSafeClearAppBuildSh(repoInfo.otpApp), "switchDatabaseEngineClearBuild")
      .catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });

    emitStep("Updating repo.ex and dev.exs");
    mixLockBackupState = await backupMixLock(ctx, mixLockBackupPath);

    for (const item of patchPlan) {
      await writeWorkspaceTextFileAtomic(ctx.runExec, item.relPath, item.next, "switchDatabaseEnginePatch");
    }

    ctx.state.remoteClusterPg = null;
    ctx.state.preRemotePgBackup = null;
    ctx.state.manualPostgresMode = false;
    ctx.state.activeProject = nextProject;
    await ctx.writePhxEnvFile(nextProject, { includePostgres: false });

    const linkRes = await ctx.runExec(
      buildSafeSqliteLinkScript(nextSqlitePath),
      "switchDatabaseEngineSqliteLink"
    );
    if (linkRes.code !== 0) {
      throw new Error(linkRes.stderr || "Failed to prepare SQLite database symlink");
    }

    const depsGetLines = mixPatch.changed
      ? ["mix deps.get", 'echo "PHX_RAN_DEPS_GET=1"']
      : [
          "if [ ! -d deps/ecto_sqlite3 ]; then",
          "  mix deps.get",
          '  echo "PHX_RAN_DEPS_GET=1"',
          "fi",
        ];

    ctx.emitServerState("compiling", "Compiling and migrating database", {
      title: "Switching to SQLite",
      steps: sqliteSwitchSteps,
      activeIndex: 1,
    });
    emitStep(
      mixPatch.changed
        ? "Installing deps, compiling and migrating"
        : "Compiling and migrating database"
    );

    const mixScript = [
      "set -e",
      ctx.buildMixEnvHeader(nextProject, { includePostgres: false }),
      "DB_EXISTED=0",
      `if [ -s ${shQuote(nextSqlitePath)} ]; then`,
      "  DB_EXISTED=1",
      "fi",
      ...depsGetLines,
      'if [ "$DB_EXISTED" = "0" ] && [ -f priv/repo/seeds.exs ]; then',
      "  mix do compile, ecto.create, ecto.migrate, run priv/repo/seeds.exs",
      "else",
      "  mix do compile, ecto.create, ecto.migrate",
      "fi",
    ].join("\n");

    const migRes = await ctx.runStreamingShell(mixScript, { cwd: WORKSPACE_APP_DIR, onOutput });
    if (migRes.code !== 0) {
      const nifHint = detectNifCompilerError(migRes.stderr || migRes.stdout);
      throw new Error(
        nifHint ||
          migRes.stderr?.trim() ||
          migRes.stdout?.trim() ||
          "SQLite compile or migration failed during engine switch"
      );
    }
    const ranDepsGet =
      mixPatch.changed || String(migRes.stdout || "").includes("PHX_RAN_DEPS_GET=1");

    emitStep(preservedPgMajor ? `Stopping PostgreSQL ${preservedPgMajor}` : "Stopping PostgreSQL");
    await ctx.stopPostgresInternal();

    ctx.emitServerState("starting", "Restarting Phoenix server", {
      title: "Switching to SQLite",
      steps: sqliteSwitchSteps,
      activeIndex: 2,
    });
    emitStep("Restarting Phoenix server");
    const restartRes = await ctx.restartPhoenixInternal({
      fetchDeps: false,
      needCompile: false,
      skipStop: true,
      callerManagesRollback: true,
      onOutput,
    });
    if (!restartRes?.ok) {
      const restartErr = new Error(
        restartRes?.nifHint ||
          restartRes?.error ||
          "Failed to restart Phoenix after switching to SQLite"
      );
      restartErr.restart = restartRes;
      throw restartErr;
    }

    restarted = true;
    committed = true;

    const syncPaths = ranDepsGet
      ? Array.from(new Set([...changedPaths, "mix.lock"]))
      : changedPaths;
    if (ctx.state.opfsMounted) {
      try {
        if (ctx.state.workspaceInitOk && syncPaths.length > 0) {
          await ctx.syncWorkspaceToOpfsInternal(syncPaths);
        }
      } catch (syncErr) {
        if (syncErr?.code === "WORKSPACE_DISPOSED") throw syncErr;
        ctx.log(`Post-switch OPFS sync warning (${syncErr?.message || syncErr})`);
        if (syncPaths.length > 0) {
          ctx.scheduleSyncToOpfs(syncPaths);
        }
      }
      try {
        await ctx.persistActiveProjectMeta(nextProject);
      } catch (metaErr) {
        if (metaErr?.code === "WORKSPACE_DISPOSED") throw metaErr;
        ctx.log(`Post-switch metadata persist warning (${metaErr?.message || metaErr})`);
      }
      if (ctx.state.workspaceInitOk) {
        await ctx
          .persistExtraDepsToOpfs({
            copyDeps: ranDepsGet,
            includeAppBuild: true,
            appName: repoInfo.otpApp || "demo",
          })
          .catch((depErr) => {
            if (depErr?.code === "WORKSPACE_DISPOSED") throw depErr;
          });
      }
    }

    let db = null;
    try {
      db = await ctx.inspectDatabaseInternal();
    } catch (inspectErr) {
      if (inspectErr?.code === "WORKSPACE_DISPOSED") throw inspectErr;
      ctx.log(`Post-switch DB inspect warning (${inspectErr?.message || inspectErr})`);
    }
    return {
      ok: true,
      switched: true,
      changedFiles,
      configSnippet,
      db,
      restart: restartRes,
    };
  } catch (err) {
    if (err?.code === "WORKSPACE_DISPOSED") throw err;
    let rollbackReady = { ok: false };
    if (!committed && !ctx.isControllerDisposed()) {
      ctx.log("Rolling back failed SQLite engine switch...");
      for (const item of patchPlan) {
        await writeWorkspaceTextFileAtomic(
          ctx.runExec,
          item.relPath,
          item.original,
          "switchDatabaseEngineRollback"
        ).catch(() => {});
      }
      await restoreMixLock(ctx, mixLockBackupPath, mixLockBackupState);
      await ctx
        .runExec(
          buildSafeClearAppBuildSh(repoInfo.otpApp, { touchSources: true }),
          "switchDatabaseEngineRollbackBuild"
        )
        .catch(() => {});
      ctx.state.remoteClusterPg = prevRemote;
      ctx.state.preRemotePgBackup = prevBackup;
      ctx.state.activeProject = prevProject;
      ctx.state.manualPostgresMode = prevManual;
      await ctx.writePhxEnvFile(prevProject, { includePostgres: prevManual }).catch(() => {});
      if (prevProject.dbEngine === "postgres" && !prevRemote) {
        await ctx
          .startPostgresInternal({
            dbName: ctx.getDbName(prevProject),
            ensureDb: !prevProject.dbDeleted,
            pgMajor: prevProject.pgMajor,
          })
          .catch(() => {});
      }
      if (stoppedPhoenix) {
        await ctx.stopPhoenixProcess().catch(() => {});
        let startedRollbackSup = false;
        try {
          await ctx.startPhoenixSupervisor({ needCompile: true });
          startedRollbackSup = true;
          restarted = true;
        } catch {
          await ctx
            .runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "switchDatabaseEngineRollbackCleanup")
            .catch(() => {});
        }
        if (startedRollbackSup && !ctx.isControllerDisposed()) {
          rollbackReady = await ctx.pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
        }
      }
      await ctx.inspectDatabaseInternal().catch(() => {});
    }
    ctx.emitServerState(
      rollbackReady?.ok ? "ready" : "error",
      rollbackReady?.ok
        ? "Phoenix recovered after engine switch failure"
        : err?.message || "Failed to switch database engine to SQLite"
    );
    throw err;
  } finally {
    if (!ctx.isControllerDisposed()) {
      await ctx
        .runExec(`rm -f -- ${shQuote(mixLockBackupPath)}`, "switchDatabaseEngineMixLockCleanup")
        .catch(() => {});
      if (!restarted && stoppedPhoenix) {
        await ctx
          .runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "switchDatabaseEngineCleanup")
          .catch(() => {});
      }
    }
  }
}
