// Transactional starter template application (example-sqlite, blank-sqlite,
// blank-postgres) with verified PG backup (`willOverwritePrevPgDb`),
// symlink-safe workspace preparation, and full OPFS + DB rollback on failure.

import {
  buildPgDropDbSh,
  buildPgEnsureDbSh,
  buildPgRestoreBackupSh,
} from "./pg_daemon.js";
import {
  buildResetDriftedBaseDepsSh,
  buildSafeClearAppBuildSh,
  writeWorkspaceTextFileAtomic,
} from "./posix_sync_sh.js";
import {
  buildBlankApplicationEx,
  buildBlankDevExs,
  buildBlankHomeLiveEx,
  buildBlankMixExs,
  buildBlankRepoEx,
  buildBlankRootHeex,
} from "./project_templates.js";
import {
  DEFAULT_PG_MAJOR,
  PHX_RESTART_FLAG,
  POSTGRES_MOUNT_DIR,
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  normalizePgMajor,
  sanitizeSlug,
  shQuote,
  validatePostgresDbName,
} from "./validators.js";

export function createProjectTemplateApplier(ctx) {
  async function _applyTemplateInternal(
    templateId,
    { projectName = null, slug = null, pgMajor = null, onOutput = null, rollbackTimeoutMs = 45000 } = {}
  ) {
    ctx.assertNotDisposed("applyTemplate");
    if (ctx.state.remoteClusterPg) {
      throw new Error(
        "Cannot switch or replace workspace project while connected to shared cluster PostgreSQL. Disconnect from the cluster first."
      );
    }
    const validTemplates = new Set(["example-sqlite", "blank-sqlite", "blank-postgres"]);
    if (!validTemplates.has(templateId)) {
      throw new Error(
        `Unknown template "${templateId}". Expected example-sqlite, blank-sqlite, or blank-postgres.`
      );
    }

    const prevProject = { ...ctx.state.activeProject };
    const dbEngine = templateId === "blank-postgres" ? "postgres" : "sqlite";
    const nextSlug = slug ? sanitizeSlug(slug) : prevProject.slug;
    const nextName =
      projectName ||
      (templateId === "example-sqlite"
        ? "Task Board"
        : templateId === "blank-postgres"
          ? "Blank Postgres App"
          : "Blank LiveView App");

    const targetPgMajor =
      dbEngine === "postgres"
        ? normalizePgMajor(
            pgMajor ?? prevProject.pgMajor ?? prevProject.savedPgMajor ?? ctx.bootedPgMajor,
            DEFAULT_PG_MAJOR
          )
        : null;

    const nextProject = {
      slug: nextSlug,
      name: String(nextName).slice(0, 80),
      template: templateId,
      dbEngine,
      pgMajor: targetPgMajor,
      savedPgMajor: null,
      dbDeleted: false,
      customDbName: null,
      savedPgDbName: null,
      preferredClusterId: null,
    };

    const dbName = validatePostgresDbName(ctx.getDbName(nextProject));
    const prevDbName = validatePostgresDbName(ctx.getDbName(prevProject));
    const sqlitePath = ctx.getSqlitePath(nextProject);
    const prevSqlitePath = ctx.getSqlitePath(prevProject);
    const prevDbBackupPath = `/tmp/phx_tpl_prev_db_${Date.now()}.db`;
    const prevPgBackupPath = "/tmp/phx_prev_pg_backup.sql";
    const willOverwritePrevPgDb =
      prevProject.dbEngine === "postgres" &&
      !prevProject.dbDeleted &&
      dbEngine === "postgres" &&
      dbName === prevDbName &&
      normalizePgMajor(prevProject.pgMajor, DEFAULT_PG_MAJOR) === targetPgMajor;
    let didDropPrevPgDb = false;
    let fetchDeps = false;
    let committed = false;
    let stoppedPhoenix = false;
    let restarted = false;

    ctx.log(`Applying template "${templateId}" to project "${nextSlug}"...`);

    try {
      if (dbEngine === "postgres") {
        const startRes = await ctx.startPostgresInternal({
          dbName,
          ensureDb: false,
          pgMajor: targetPgMajor,
        });
        if (startRes?.pgMajor) {
          nextProject.pgMajor = normalizePgMajor(startRes.pgMajor, targetPgMajor);
        }
      }

      if (ctx.state.opfsMounted && ctx.state.workspaceInitOk) {
        const snapRes = await ctx.syncWorkspaceToOpfsInternal(null, { throwOnNotReady: true });
        if (snapRes?.skipped) {
          throw new Error(
            snapRes.reason || "Failed to snapshot current project before applying template"
          );
        }
      }
      ctx.cancelPendingSync();

      if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
        await ctx.checkpointSqliteViaRepo().catch(() => {});
      }

      ctx.emitServerState("restarting", `Applying ${templateId} template...`);
      stoppedPhoenix = true;
      await ctx.stopPhoenixProcess();

      if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
        await ctx
          .runExec(
            `
          SRC=${shQuote(prevSqlitePath)}
          if [ ! -f "$SRC" ] && [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
            SRC=${WORKSPACE_APP_DIR}/demo_dev.db
          fi
          if [ -f "$SRC" ]; then
            if command -v sqlite3 >/dev/null 2>&1; then
              sqlite3 "$SRC" ".backup '${prevDbBackupPath}'" 2>/dev/null || {
                sqlite3 "$SRC" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                cp -a "$SRC" ${shQuote(prevDbBackupPath)}
              }
            else
              cp -a "$SRC" ${shQuote(prevDbBackupPath)}
            fi
          fi
        `,
            "applyTemplateBackupPrevDb"
          )
          .catch(() => {});
      }

      if (willOverwritePrevPgDb) {
        const pgBackupRes = await ctx.runExec(
          `
          set -e
          rm -f ${shQuote(prevPgBackupPath)}
          TARGET_DB=${shQuote(prevDbName)}
          BACKUP=${shQuote(prevPgBackupPath)}
          if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/psql ] || [ ! -x ${POSTGRES_MOUNT_DIR}/bin/pg_dump ]; then
            echo "PostgreSQL backup tools unavailable" >&2
            exit 1
          fi
          HAS="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | tr -d '[:space:]')"
          if [ "$HAS" = "1" ]; then
            if ! ${POSTGRES_MOUNT_DIR}/bin/pg_dump -h 127.0.0.1 -U postgres "$TARGET_DB" > "$BACKUP"; then
              rm -f "$BACKUP"
              echo "pg_dump failed while backing up PostgreSQL database" >&2
              exit 1
            fi
            if [ ! -s "$BACKUP" ]; then
              rm -f "$BACKUP"
              echo "pg_dump produced an empty backup file" >&2
              exit 1
            fi
          fi
        `,
          "applyTemplateBackupPrevPg"
        );
        if (pgBackupRes.code !== 0) {
          throw new Error(
            pgBackupRes.stderr?.trim() ||
              pgBackupRes.stdout?.trim() ||
              "Failed to back up existing PostgreSQL database before template switch"
          );
        }
      }

      await ctx.runExec(buildSafeClearAppBuildSh("demo"), "applyTemplate").catch((err) => {
        if (err?.code === "WORKSPACE_DISPOSED") throw err;
      });
      await ctx
        .runExec(buildResetDriftedBaseDepsSh(), "applyTemplateResetDriftedDeps")
        .catch((err) => {
          if (err?.code === "WORKSPACE_DISPOSED") throw err;
        });

      if (templateId === "example-sqlite") {
        const res = await ctx.runExec(
          `
          set -e
          WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
          for _chk in "$WORKSPACE_APP" "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" "$WORKSPACE_APP/priv" "$WORKSPACE_APP/priv/repo" "$WORKSPACE_APP/priv/static"; do
            if [ -L "$_chk" ]; then
              echo "Refusing to traverse symlink during template apply: $_chk" >&2
              exit 1
            fi
          done
          for dir in lib config priv/repo priv/static; do
            if [ -d "/opt/phx/app/$dir" ] && [ ! -L "/opt/phx/app/$dir" ]; then
              if [ -L "$WORKSPACE_APP/$dir" ]; then
                echo "Refusing to overwrite symlink directory: $WORKSPACE_APP/$dir" >&2
                exit 1
              fi
              rm -rf -- "$WORKSPACE_APP/$dir"
              mkdir -p -- "$(dirname "$WORKSPACE_APP/$dir")"
              cp -a -- "/opt/phx/app/$dir" "$WORKSPACE_APP/$dir"
            fi
          done
          for f in mix.exs mix.lock AGENTS.md README.md; do
            if [ -f "/opt/phx/app/$f" ] && [ ! -L "/opt/phx/app/$f" ]; then
              if [ -L "$WORKSPACE_APP/$f" ] || [ -d "$WORKSPACE_APP/$f" ]; then
                echo "Refusing to overwrite symlink or directory: $WORKSPACE_APP/$f" >&2
                exit 1
              fi
              cp -a -- "/opt/phx/app/$f" "$WORKSPACE_APP/$f"
            fi
          done
          mkdir -p ${shQuote(SQLITE_DIR)}
          rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
          rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          if [ -f /opt/phx/app/demo_dev.db ]; then
            cp -a /opt/phx/app/demo_dev.db ${shQuote(sqlitePath)}
          fi
          ln -sfn ${shQuote(sqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
        `,
          "applyTemplate"
        );
        if (res.code !== 0) {
          throw new Error(res.stderr || "Failed to apply example-sqlite template");
        }

        const hasSeeded = await ctx.runExec(
          `[ -f ${shQuote(sqlitePath)} ] && echo YES || echo NO`,
          "applyTemplate"
        );
        if (!hasSeeded.stdout.includes("YES")) {
          const seedRes = await ctx.runStreamingShell(
            `${ctx.buildMixEnvHeader(nextProject)}\nmix ecto.create && mix ecto.migrate && mix run priv/repo/seeds.exs`,
            { onOutput }
          );
          if (seedRes.code !== 0) {
            throw new Error(
              seedRes.stderr || seedRes.stdout || "Failed to initialize SQLite template database"
            );
          }
        }
      } else {
        const tplDir = `/opt/phx/templates/${templateId}`;
        const tplCheck = await ctx.runExec(
          `[ -d ${shQuote(tplDir)} ] && echo YES || echo NO`,
          "applyTemplate"
        );

        if (tplCheck.stdout.includes("YES")) {
          const copyRes = await ctx.runExec(
            `
            set -e
            WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
            TPL_DIR=${shQuote(tplDir)}
            for _chk in "$WORKSPACE_APP" "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config" "$WORKSPACE_APP/priv" "$WORKSPACE_APP/priv/repo" "$WORKSPACE_APP/priv/static"; do
              if [ -L "$_chk" ]; then
                echo "Refusing to traverse symlink during template apply: $_chk" >&2
                exit 1
              fi
            done
            for dir in lib config priv/repo priv/static; do
              if [ -d "$TPL_DIR/$dir" ] && [ ! -L "$TPL_DIR/$dir" ]; then
                if [ -L "$WORKSPACE_APP/$dir" ]; then
                  echo "Refusing to overwrite symlink directory: $WORKSPACE_APP/$dir" >&2
                  exit 1
                fi
                rm -rf -- "$WORKSPACE_APP/$dir"
                mkdir -p -- "$(dirname "$WORKSPACE_APP/$dir")"
                cp -a -- "$TPL_DIR/$dir" "$WORKSPACE_APP/$dir"
              fi
            done
            for f in mix.exs mix.lock AGENTS.md README.md; do
              if [ -f "$TPL_DIR/$f" ] && [ ! -L "$TPL_DIR/$f" ]; then
                if [ -L "$WORKSPACE_APP/$f" ] || [ -d "$WORKSPACE_APP/$f" ]; then
                  echo "Refusing to overwrite symlink or directory: $WORKSPACE_APP/$f" >&2
                  exit 1
                fi
                cp -a -- "$TPL_DIR/$f" "$WORKSPACE_APP/$f"
              fi
            done
          `,
            "applyTemplate"
          );
          if (copyRes.code !== 0) {
            throw new Error(copyRes.stderr || `Failed to copy ${templateId} template`);
          }
        } else {
          const prepRes = await ctx.runExec(
            `
            set -e
            WORKSPACE_APP=${shQuote(WORKSPACE_APP_DIR)}
            for _chk in \
              "$WORKSPACE_APP" \
              "$WORKSPACE_APP/lib" \
              "$WORKSPACE_APP/lib/demo" \
              "$WORKSPACE_APP/lib/demo_web" \
              "$WORKSPACE_APP/lib/demo_web/controllers" \
              "$WORKSPACE_APP/lib/demo_web/components" \
              "$WORKSPACE_APP/lib/demo_web/components/layouts" \
              "$WORKSPACE_APP/priv" \
              "$WORKSPACE_APP/priv/repo" \
              "$WORKSPACE_APP/priv/static" \
              "$WORKSPACE_APP/priv/repo/migrations" \
              "$WORKSPACE_APP/priv/repo/seeds.exs" \
              "$WORKSPACE_APP/mix.exs" \
              "$WORKSPACE_APP/mix.lock" \
              "$WORKSPACE_APP/AGENTS.md" \
              "$WORKSPACE_APP/README.md"; do
              if [ -L "$_chk" ]; then
                echo "Refusing to traverse symlink during blank template apply: $_chk" >&2
                exit 1
              fi
            done
            _keep_tmp="/tmp/phx_blank_keep.$$"
            trap 'rm -rf "$_keep_tmp"' EXIT
            rm -rf "$_keep_tmp"
            mkdir -p "$_keep_tmp"
            for _core in \
              lib/demo/fast_live_debugger_module_api.ex \
              lib/demo_web.ex \
              lib/demo_web/endpoint.ex \
              lib/demo_web/fast_dev_checks.ex \
              lib/demo_web/router.ex \
              lib/demo_web/controllers/error_html.ex \
              lib/demo_web/controllers/error_json.ex \
              lib/demo_web/components/layouts.ex \
              lib/demo_web/components/task_components.ex \
              lib/demo_web/components/layouts/app.html.heex; do
              if [ -f "/opt/phx/app/$_core" ] && [ ! -L "/opt/phx/app/$_core" ]; then
                mkdir -p "$_keep_tmp/$(dirname "$_core")"
                cp -a "/opt/phx/app/$_core" "$_keep_tmp/$_core"
              elif [ -f "$WORKSPACE_APP/$_core" ] && [ ! -L "$WORKSPACE_APP/$_core" ]; then
                mkdir -p "$_keep_tmp/$(dirname "$_core")"
                cp -a "$WORKSPACE_APP/$_core" "$_keep_tmp/$_core"
              fi
            done
            rm -rf -- "$WORKSPACE_APP/lib" \
                   "$WORKSPACE_APP/priv/repo/migrations" \
                   "$WORKSPACE_APP/priv/repo/seeds.exs"
            mkdir -p -- "$WORKSPACE_APP/lib/demo" \
                     "$WORKSPACE_APP/lib/demo_web/live" \
                     "$WORKSPACE_APP/lib/demo_web/controllers" \
                     "$WORKSPACE_APP/lib/demo_web/components/layouts" \
                     "$WORKSPACE_APP/priv/repo/migrations"
            if [ -d "$_keep_tmp/lib" ]; then
              cp -a "$_keep_tmp/lib/." "$WORKSPACE_APP/lib/"
            fi
            rm -rf "$_keep_tmp"
            trap - EXIT
          `,
            "applyTemplate"
          );
          if (prepRes.code !== 0) {
            throw new Error(prepRes.stderr || "Failed to prepare blank template workspace");
          }

          await writeWorkspaceTextFileAtomic(ctx.runExec, "mix.exs", buildBlankMixExs({ dbEngine }), "applyTemplate");
          await writeWorkspaceTextFileAtomic(ctx.runExec, "config/dev.exs", buildBlankDevExs({ dbEngine, dbName }), "applyTemplate");
          await writeWorkspaceTextFileAtomic(ctx.runExec, "lib/demo/repo.ex", buildBlankRepoEx({ dbEngine }), "applyTemplate");
          await writeWorkspaceTextFileAtomic(ctx.runExec, "lib/demo/application.ex", buildBlankApplicationEx(), "applyTemplate");
          await writeWorkspaceTextFileAtomic(ctx.runExec, "lib/demo_web/components/layouts/root.html.heex", buildBlankRootHeex(nextName), "applyTemplate");
          await writeWorkspaceTextFileAtomic(ctx.runExec, "lib/demo_web/live/home_live.ex", buildBlankHomeLiveEx({ dbEngine, projectName: nextName }), "applyTemplate");
        }

        if (dbEngine === "sqlite") {
          const linkRes = await ctx.runExec(
            `
            set -e
            mkdir -p ${shQuote(SQLITE_DIR)}
            rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn ${shQuote(sqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "applyTemplate"
          );
          if (linkRes.code !== 0) {
            throw new Error(linkRes.stderr || "Failed to link SQLite template database");
          }
          const migRes = await ctx.runStreamingShell(
            `${ctx.buildMixEnvHeader(nextProject)}\nmix ecto.create && mix ecto.migrate`,
            { onOutput }
          );
          if (migRes.code !== 0) {
            throw new Error(migRes.stderr || migRes.stdout || "SQLite template migration failed");
          }
        } else {
          if (dbEngine === "postgres" && dbName === prevDbName) {
            didDropPrevPgDb = true;
          }
          const pgRecreate = await ctx.runExec(
            `set -e\n${buildPgDropDbSh(dbName)}\n${buildPgEnsureDbSh(dbName)}`,
            "applyTemplateRecreatePostgresDb"
          );
          if (pgRecreate.code !== 0) {
            throw new Error(
              pgRecreate.stderr || "Failed to drop/recreate PostgreSQL template database"
            );
          }

          const hasPostgrex = await ctx.runExec(
            `[ -d ${WORKSPACE_APP_DIR}/deps/postgrex ] && echo YES || echo NO`,
            "applyTemplate"
          );
          fetchDeps = !hasPostgrex.stdout.includes("YES");
          if (!fetchDeps) {
            const pgCompileRes = await ctx.runStreamingShell(
              `${ctx.buildMixEnvHeader(nextProject)}\nmix compile && mix ecto.migrate`,
              { onOutput }
            );
            if (pgCompileRes.code !== 0) {
              throw new Error(
                pgCompileRes.stderr ||
                  pgCompileRes.stdout ||
                  "PostgreSQL template compile/migrate failed"
              );
            }
          }
        }
      }

      ctx.state.activeProject = nextProject;
      await ctx.writePhxEnvFile(nextProject);
      const restartRes = await ctx.restartPhoenixInternal({
        fetchDeps,
        onOutput,
        runMigrations: dbEngine === "postgres" && fetchDeps,
        needCompile: true,
        skipStop: true,
        callerManagesRollback: true,
      });
      if (!restartRes?.ok) {
        const restartErr = new Error(
          restartRes?.nifHint || restartRes?.error || "Failed to compile or start template"
        );
        restartErr.restart = restartRes;
        throw restartErr;
      }

      restarted = true;
      ctx.state.manualPostgresMode = false;
      await ctx.persistActiveProjectMeta(nextProject);
      if (ctx.state.opfsMounted) {
        await ctx.syncWorkspaceToOpfsInternal(null, { forceFullSync: true });
        const nextProjDir = ctx.getProjectDir(nextProject);
        await ctx.runExec(
          `rm -rf ${shQuote(`${nextProjDir}/.opfs_deps`)} ${shQuote(`${nextProjDir}/.opfs_build`)}`,
          "applyTemplateClearStaleOpfsDeps"
        );
        await ctx.persistExtraDepsToOpfs({
          copyDeps: dbEngine === "postgres" || fetchDeps,
          force: true,
          includeAppBuild: true,
          appName: "demo",
        });
      }
      ctx.state.workspaceInitOk = true;
      committed = true;
      const db = await ctx.inspectDatabaseInternal();

      return {
        ok: true,
        project: { ...ctx.state.activeProject },
        db,
        restart: restartRes,
      };
    } catch (err) {
      let rollbackReady = { ok: false };
      let rollbackFailed = false;
      let rollbackErrorMsg = "";
      if (!committed) {
        ctx.state.activeProject = prevProject;
        if (!ctx.isControllerDisposed()) {
          if (stoppedPhoenix) {
            ctx.log(`Rolling back failed template switch to "${prevProject.slug}"...`);
            await ctx.stopPhoenixProcess().catch(() => {});
            if (ctx.state.opfsMounted) {
              try {
                await ctx.restoreWorkspaceFromProjectOpfs(prevProject, prevDbBackupPath);
              } catch (rbErr) {
                if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
                ctx.state.workspaceInitOk = false;
                rollbackFailed = true;
                rollbackErrorMsg = rbErr?.message || String(rbErr);
                ctx.log(`Template rollback restore failed (${rollbackErrorMsg})`);
              }
            } else if (prevProject.dbEngine === "sqlite" && !prevProject.dbDeleted) {
              await ctx
                .runExec(
                  `
                set -e
                SQLITE_DB=${shQuote(prevSqlitePath)}
                DB_BACKUP=${shQuote(prevDbBackupPath)}
                if [ -f "$DB_BACKUP" ]; then
                  mkdir -p ${shQuote(SQLITE_DIR)}
                  rm -f "$SQLITE_DB-wal" "$SQLITE_DB-shm" "$SQLITE_DB-journal"
                  cp -a "$DB_BACKUP" "$SQLITE_DB"
                  rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
                  ln -sfn "$SQLITE_DB" ${WORKSPACE_APP_DIR}/demo_dev.db
                fi
              `,
                  "applyTemplateRollbackTempSqlite"
                )
                .catch(() => {});
            }
            if (prevProject.dbEngine === "sqlite" && prevProject.dbDeleted) {
              await ctx
                .runExec(
                  `
                rm -f ${shQuote(prevSqlitePath)} ${shQuote(prevSqlitePath + "-wal")} ${shQuote(prevSqlitePath + "-shm")} ${shQuote(prevSqlitePath + "-journal")}
                rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
              `,
                  "applyTemplateRollbackDeletedDbPreClean"
                )
                .catch(() => {});
            }
            await ctx.persistActiveProjectMeta(prevProject).catch(() => {});
            await ctx.writePhxEnvFile(prevProject).catch(() => {});
            if (prevProject.dbEngine === "postgres") {
              await ctx
                .startPostgresInternal({
                  dbName: prevDbName,
                  ensureDb: !prevProject.dbDeleted,
                  pgMajor: prevProject.pgMajor,
                })
                .catch(() => {});
              if (!prevProject.dbDeleted && didDropPrevPgDb) {
                const pgRestoreRes = await ctx
                  .runExec(
                    buildPgRestoreBackupSh(
                      prevDbName,
                      prevPgBackupPath,
                      "PostgreSQL psql unavailable for rollback restore"
                    ),
                    "applyTemplateRollbackPg"
                  )
                  .catch((rbErr) => {
                    if (rbErr?.code === "WORKSPACE_DISPOSED") throw rbErr;
                    return { code: 1, stdout: "", stderr: rbErr?.message || String(rbErr) };
                  });
                if (pgRestoreRes.code !== 0) {
                  rollbackFailed = true;
                  const pgErr =
                    pgRestoreRes.stderr?.trim() ||
                    pgRestoreRes.stdout?.trim() ||
                    `exit ${pgRestoreRes.code}`;
                  if (!rollbackErrorMsg) {
                    rollbackErrorMsg = `PostgreSQL rollback restore failed (${pgErr})`;
                  }
                  ctx.log(`PostgreSQL rollback restore failed (${pgErr})`);
                }
              } else if (prevProject.dbDeleted && didDropPrevPgDb) {
                await ctx
                  .runExec(buildPgDropDbSh(prevDbName), "applyTemplateRollbackDeletedPgClean")
                  .catch(() => {});
              }
            }
            let startedRollbackSup = false;
            try {
              await ctx.startPhoenixSupervisor({ needCompile: true });
              startedRollbackSup = true;
              restarted = true;
            } catch {
              await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "applyTemplateCleanup").catch(() => {});
            }
            if (startedRollbackSup && !ctx.isControllerDisposed()) {
              rollbackReady = await ctx.pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
              if (
                rollbackReady?.ok &&
                prevProject.dbEngine === "sqlite" &&
                prevProject.dbDeleted &&
                !ctx.isControllerDisposed()
              ) {
                await ctx.pauseAndUnlinkDeletedSqlite(
                  prevProject,
                  "applyTemplateRollbackDeletedDbCleanup"
                );
              }
            }
          } else {
            await ctx.writePhxEnvFile(prevProject).catch(() => {});
          }
        }
      } else if (!ctx.isControllerDisposed() && stoppedPhoenix && !restarted) {
        await ctx.writePhxEnvFile(ctx.state.activeProject).catch(() => {});
        await ctx.startPhoenixSupervisor({ needCompile: false }).catch(async () => {
          await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "applyTemplateCleanup").catch(() => {});
        });
        restarted = true;
      }
      if (!stoppedPhoenix) {
        ctx.emitServerState("ready", "Running");
      } else if (rollbackFailed) {
        ctx.emitServerState("error", rollbackErrorMsg || err?.message || "Failed to roll back template");
      } else {
        ctx.emitServerState(
          rollbackReady?.ok ? "ready" : "error",
          rollbackReady?.ok ? "Phoenix recovered" : err?.message || "Failed to apply template"
        );
      }
      throw err;
    } finally {
      if (!ctx.isControllerDisposed()) {
        await ctx
          .runExec(
            `rm -f ${shQuote(prevDbBackupPath)} ${shQuote(prevPgBackupPath)}`,
            "applyTemplateBackupCleanup"
          )
          .catch(() => {});
        if (!restarted) {
          await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "applyTemplateCleanup").catch(() => {});
        }
      }
    }
  }

  return { _applyTemplateInternal };
}
