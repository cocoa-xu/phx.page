// SQLite -> PostgreSQL (17/18/19) database engine migration & transactional switch flow.

import {
  POSTGREX_DEP_REQ,
  buildPostgresDevExsSnippet,
  patchDevExsRepoConfig,
  patchRepoExAdapter,
  patchTestExsRepoConfig,
} from "../elixir/config_patcher.js";
import { ensureMixDep } from "../elixir/mix_exs_parser.js";
import { backupMixLock, buildSwitchPatchPlan, restoreMixLock } from "./db_switch_helpers.js";
import { buildSafeClearAppBuildSh, writeWorkspaceTextFileAtomic } from "./posix_sync_sh.js";
import {
  DEFAULT_PG_MAJOR,
  PHX_RESTART_FLAG,
  POSTGRES_MOUNT_DIR,
  WORKSPACE_APP_DIR,
  detectNifCompilerError,
  isAllowedPostgresDbName,
  normalizePgMajor,
  shQuote,
  slugToDbName,
  validatePostgresDbName,
} from "./validators.js";

export async function switchWorkspaceToPostgres(
  ctx,
  repoInfo,
  { pgMajor = null, onOutput = null, emitStep = () => {}, rollbackTimeoutMs = 25000 } = {}
) {
  const wasRemotePg = Boolean(ctx.state.remoteClusterPg);
  const prevRemote = ctx.state.remoteClusterPg;
  const prevBackup = ctx.state.preRemotePgBackup;
  const activeProject = ctx.state.activeProject;
  const requestedMajor = normalizePgMajor(
    pgMajor ?? activeProject.savedPgMajor ?? activeProject.pgMajor ?? ctx.bootedPgMajor,
    DEFAULT_PG_MAJOR
  );
  const snippetOtpApp = repoInfo.otpApp || "demo";
  const snippetRepoModule = repoInfo.repoModule || "Demo.Repo";
  const defaultProjectPgDbName = validatePostgresDbName(`${slugToDbName(activeProject.slug)}_dev`);
  let targetPgDbName = defaultProjectPgDbName;
  let nextPostgresCustomDbName = null;

  const candidateCustom =
    activeProject.dbEngine === "postgres" && isAllowedPostgresDbName(activeProject.customDbName)
      ? activeProject.customDbName
      : activeProject.dbEngine === "sqlite" && isAllowedPostgresDbName(activeProject.savedPgDbName)
        ? activeProject.savedPgDbName
        : null;
  if (candidateCustom) {
    const otherClaimed = await ctx.getOtherProjectClaimedDbNames(activeProject.slug);
    if (ctx.isCustomPgDbNamePermitted(candidateCustom, otherClaimed)) {
      targetPgDbName = validatePostgresDbName(candidateCustom);
      if (targetPgDbName !== defaultProjectPgDbName) {
        nextPostgresCustomDbName = targetPgDbName;
      }
    }
  }

  const configSnippet = buildPostgresDevExsSnippet({
    otpApp: snippetOtpApp,
    repoModule: snippetRepoModule,
    dbName: targetPgDbName,
  });

  const initialPgLabel = `PostgreSQL ${requestedMajor}`;

  emitStep(`Mounting and starting ${initialPgLabel}`);
  const startRes = await ctx.startPostgresInternal({
    dbName: targetPgDbName,
    ensureDb: false,
    pgMajor: requestedMajor,
  });
  const targetPgMajor = normalizePgMajor(startRes?.pgMajor, requestedMajor);
  const pgLabel = `PostgreSQL ${targetPgMajor}`;
  const pgSwitchSteps = [
    `Start ${pgLabel}`,
    "Stop Phoenix server",
    "Compile and migrate database",
    "Start Phoenix server",
  ];

  if (!wasRemotePg && activeProject.dbEngine === "postgres" && repoInfo.adapter === "postgres") {
    if (!activeProject.dbDeleted) {
      await ctx.startPostgresInternal({
        dbName: targetPgDbName,
        ensureDb: true,
        pgMajor: targetPgMajor,
      });
    }
    ctx.state.manualPostgresMode = false;
    if (ctx.state.activeProject.pgMajor !== targetPgMajor) {
      ctx.state.activeProject = {
        ...ctx.state.activeProject,
        pgMajor: targetPgMajor,
        savedPgMajor: null,
      };
      if (ctx.state.opfsMounted) {
        await ctx.persistActiveProjectMeta(ctx.state.activeProject).catch(() => {});
      }
    }
    await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: false });
    const db = await ctx.inspectDatabaseInternal();
    return {
      ok: true,
      switched: false,
      alreadyActive: true,
      changedFiles: [],
      configSnippet,
      db,
    };
  }

  if (!repoInfo.canAutoSwitch) {
    await ctx.startPostgresInternal({
      dbName: targetPgDbName,
      ensureDb: true,
      pgMajor: targetPgMajor,
    });
    ctx.state.remoteClusterPg = null;
    ctx.state.preRemotePgBackup = null;
    ctx.state.manualPostgresMode = true;
    await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: true });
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

  const repoPatch = patchRepoExAdapter(repoInfo.repoExContent, "postgres");
  const devPatch = patchDevExsRepoConfig(repoInfo.devExsContent, {
    otpApp: repoInfo.otpApp,
    repoModule: repoInfo.repoModule,
    targetEngine: "postgres",
    dbName: targetPgDbName,
  });
  const testPatch = repoInfo.hasTestExs
    ? patchTestExsRepoConfig(repoInfo.testExsContent, {
        otpApp: repoInfo.otpApp,
        repoModule: repoInfo.repoModule,
        targetEngine: "postgres",
        dbName: targetPgDbName,
      })
    : { ok: true, content: "", changed: false };
  const mixPatch = ensureMixDep(repoInfo.mixExsContent, "postgrex", POSTGREX_DEP_REQ);

  if (!repoPatch.ok || !devPatch.ok || !testPatch.ok || !mixPatch.ok) {
    const reason =
      (!repoPatch.ok && repoPatch.reason) ||
      (!devPatch.ok && devPatch.reason) ||
      (!testPatch.ok && testPatch.reason) ||
      (!mixPatch.ok && mixPatch.reason) ||
      "Automatic PostgreSQL configuration patching is unavailable";
    await ctx.startPostgresInternal({
      dbName: targetPgDbName,
      ensureDb: true,
      pgMajor: targetPgMajor,
    });
    ctx.state.remoteClusterPg = null;
    ctx.state.preRemotePgBackup = null;
    ctx.state.manualPostgresMode = true;
    await ctx.writePhxEnvFile(ctx.state.activeProject, { includePostgres: true });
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
  const mixLockBackupPath = `/tmp/phx_mix_lock_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}`;
  let mixLockBackupState = { backedUp: false, absentBefore: false };
  let stoppedPhoenix = false;
  let restarted = false;
  let committed = false;

  ctx.log(`Switching project "${activeProject.slug}" to ${pgLabel} (${targetPgDbName})...`);

  try {
    ctx.emitServerState("restarting", `Switching project to ${pgLabel}`, {
      title: `Switching to ${pgLabel}`,
      steps: pgSwitchSteps,
      activeIndex: 1,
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
    const nextProject = {
      ...ctx.state.activeProject,
      dbEngine: "postgres",
      pgMajor: targetPgMajor,
      savedPgMajor: null,
      dbDeleted: false,
      customDbName: nextPostgresCustomDbName,
      savedPgDbName: null,
    };
    ctx.state.activeProject = nextProject;
    await ctx.writePhxEnvFile(nextProject, { includePostgres: false });

    const depsGetLines = [
      "if [ ! -d deps/postgrex ]; then",
      "  mix deps.get",
      '  echo "PHX_RAN_DEPS_GET=1"',
      "fi",
    ];

    ctx.emitServerState("compiling", "Compiling and migrating database", {
      title: `Switching to ${pgLabel}`,
      steps: pgSwitchSteps,
      activeIndex: 2,
    });
    emitStep(
      mixPatch.changed
        ? "Installing deps, compiling and migrating"
        : "Compiling and migrating database"
    );

    const mixScript = [
      "set -e",
      ctx.buildMixEnvHeader(nextProject, { includePostgres: false }),
      `TARGET_DB=${shQuote(targetPgDbName)}`,
      "DB_EXISTED=0",
      `if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then`,
      `  _has_pg_db="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" -tA 2>/dev/null | tr -d '[:space:]')"`,
      '  if [ "$_has_pg_db" = "1" ]; then',
      "    DB_EXISTED=1",
      "  fi",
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
          "PostgreSQL compile or migration failed during engine switch"
      );
    }
    const ranDepsGet =
      mixPatch.changed || String(migRes.stdout || "").includes("PHX_RAN_DEPS_GET=1");

    ctx.emitServerState("starting", "Restarting Phoenix server", {
      title: `Switching to ${pgLabel}`,
      steps: pgSwitchSteps,
      activeIndex: 3,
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
          `Failed to restart Phoenix after switching to ${pgLabel}`
      );
      restartErr.restart = restartRes;
      throw restartErr;
    }

    restarted = true;
    committed = true;

    const ephemeralPaths =
      wasRemotePg && Array.isArray(prevBackup?.files)
        ? prevBackup.files.map((f) => f.relPath).filter(Boolean)
        : [];
    const syncPaths = Array.from(
      new Set([...changedPaths, ...ephemeralPaths, ...(ranDepsGet ? ["mix.lock"] : [])])
    );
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
      ctx.log("Rolling back failed PostgreSQL engine switch...");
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
      if (
        (!prevRemote && prevProject.dbEngine === "sqlite" && !prevManual) ||
        (prevRemote && prevBackup?.prevProject?.dbEngine === "sqlite")
      ) {
        await ctx.stopPostgresInternal().catch(() => {});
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
        : err?.message || `Failed to switch database engine to ${pgLabel}`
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
