// Switches active local PostgreSQL major version (17, 18, 19) using
// non-destructive logical migration, existing target cluster, or fresh init,
// then rebinds Demo.Repo without restarting BEAM.

import { WORKSPACE_APP_DIR, parsePgMajor, validatePostgresDbName } from "./validators.js";

export async function switchWorkspacePostgresVersion(
  ctx,
  toMajor,
  { mode = "auto", onStep = null, onOutput = null } = {}
) {
  const {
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
  } = ctx;

  assertNotDisposed("switchPostgresVersion");
  if (state.remoteClusterPg) {
    throw new Error(
      "Cannot switch PostgreSQL version while connected to shared cluster PostgreSQL. Disconnect from the cluster first."
    );
  }
  const targetMajor = parsePgMajor(toMajor);
  if (targetMajor === null) {
    throw new Error(`Unsupported PostgreSQL major version (${String(toMajor)}). Expected 17, 18, or 19.`);
  }
  if (state.activeProject.dbEngine !== "postgres" && !state.manualPostgresMode) {
    throw new Error("Switch project database engine to PostgreSQL before changing PostgreSQL version.");
  }

  const emitStep = (msg) => {
    if (typeof onStep === "function" && !isControllerDisposed()) {
      try {
        onStep(String(msg || ""));
      } catch {}
    }
  };

  let fromMajor = parsePgMajor(state.activeProject.pgMajor);
  if (fromMajor === null) {
    const preInspect = await pgInspector._inspectDatabaseInternal().catch(() => null);
    fromMajor =
      parsePgMajor(preInspect?.pgMajor) ??
      parsePgMajor(state.activeProject.savedPgMajor) ??
      ctx.bootedPgMajor;
  }

  const targetDbName = validatePostgresDbName(getDbName(state.activeProject));
  if (fromMajor === targetMajor) {
    await pgDaemon._startPostgresInternal({
      dbName: targetDbName,
      ensureDb: !state.activeProject.dbDeleted,
      skipInspect: true,
      pgMajor: targetMajor,
    });
    if (state.activeProject.pgMajor !== targetMajor) {
      const syncedProject = {
        ...state.activeProject,
        pgMajor: targetMajor,
        savedPgMajor: state.activeProject.dbEngine === "postgres" ? null : targetMajor,
      };
      state.activeProject = syncedProject;
      await projectSwitch.persistActiveProjectMeta(syncedProject).catch(() => {});
    }
    const db = await pgInspector._inspectDatabaseInternal();
    return {
      ok: true,
      fromMajor,
      toMajor: targetMajor,
      mode: "noop",
      migrated: false,
      alreadyActive: true,
      db,
      project: { ...state.activeProject },
    };
  }

  const isPostgresProject = state.activeProject.dbEngine === "postgres";
  if (isPostgresProject) {
    await phoenixRuntime.pauseDemoRepo().catch(() => ({ ok: false }));
  }

  let migRes;
  try {
    migRes = await pgDaemon._migratePostgresVersionInternal({
      fromMajor,
      toMajor: targetMajor,
      mode,
      dbName: targetDbName,
      onStep: emitStep,
    });
  } catch (err) {
    if (isPostgresProject && !isControllerDisposed()) {
      await phoenixRuntime
        .resumeDemoRepoPg(targetDbName, { host: "127.0.0.1", port: 5432, runMigrations: false })
        .catch(() => {});
    }
    throw err;
  }

  const nextProject = {
    ...state.activeProject,
    pgMajor: targetMajor,
    savedPgMajor: isPostgresProject ? null : targetMajor,
    dbDeleted: false,
  };
  state.activeProject = nextProject;
  await projectSwitch.persistActiveProjectMeta(nextProject);
  await envAndIo.writePhxEnvFile(nextProject);

  let rebindOk = false;
  if (isPostgresProject) {
    emitStep(`Reconnecting Demo.Repo to PostgreSQL ${targetMajor}`);
    const rebindRes = await phoenixRuntime
      .resumeDemoRepoPg(targetDbName, {
        host: "127.0.0.1",
        port: 5432,
        runMigrations: migRes.mode === "fresh",
      })
      .catch(() => ({ ok: false }));
    rebindOk = Boolean(rebindRes?.ok);

    if (migRes.mode === "fresh" && !rebindOk && !isControllerDisposed()) {
      emitStep(`Running migrations on PostgreSQL ${targetMajor}`);
      await envAndIo
        .runStreamingShell(
          `set -e\n${envAndIo.buildMixEnvHeader(nextProject)}\nif [ -f mix.exs ]; then mix ecto.migrate; fi`,
          { cwd: WORKSPACE_APP_DIR, onOutput }
        )
        .catch((migErr) => {
          if (migErr?.code === "WORKSPACE_DISPOSED") throw migErr;
          log(`Post-switch fresh migration warning (${migErr?.message || migErr})`);
        });
    }
  }

  const db = await pgInspector._inspectDatabaseInternal();
  return {
    ok: true,
    fromMajor: migRes.fromMajor,
    toMajor: migRes.toMajor,
    mode: migRes.mode,
    migrated: migRes.migrated,
    rebound: rebindOk,
    db,
    project: { ...state.activeProject },
  };
}
