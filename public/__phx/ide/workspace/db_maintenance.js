// Database maintenance operations: WAL-safe download/dump, transactional reset
// with ON_ERROR_STOP=1 PG backup/restore rollback, and ghost-DB-safe delete.

import {
  buildPgDropDbSh,
  buildPgEnsureDbSh,
  buildPgRestoreBackupSh,
} from "./pg_daemon.js";
import {
  DEFAULT_PG_MAJOR,
  PHX_RESTART_FLAG,
  POSTGRES_MOUNT_DIR,
  SQLITE_DIR,
  WORKSPACE_APP_DIR,
  drainReadableBytes,
  drainReadableText,
  normalizePgMajor,
  shQuote,
  validatePostgresDbName,
} from "./validators.js";

export function createDbMaintenance(ctx) {
  async function _downloadDatabaseInternal() {
    ctx.assertNotDisposed("downloadDatabase");
    const remotePg = ctx.state.remoteClusterPg;
    const isHaOrExt = Boolean(remotePg && (remotePg.mode === "replicated_ha" || remotePg.mode === "external"));
    if (remotePg && !isHaOrExt) {
      throw new Error(
        "Cannot modify local database while connected to shared cluster PostgreSQL"
      );
    }
    const activeProject = ctx.state.activeProject;
    const engine = isHaOrExt || activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(isHaOrExt ? remotePg.dbName : ctx.getDbName(activeProject));
    const pgPort = isHaOrExt ? String(remotePg.port || 15432) : "5432";
    const slug = activeProject.slug;

    if (engine === "postgres") {
      if (!isHaOrExt && activeProject.dbDeleted) {
        throw new Error("Database has been deleted");
      }
      if (!isHaOrExt) {
        const info = await ctx.inspectDatabaseInternal();
        if (!info.postgresRunning) {
          await ctx.startPostgresInternal({
            ensureDb: false,
            pgMajor: activeProject.pgMajor,
          });
        }
      }
      if (typeof ctx.spawnInVm === "function") {
        const proc = await ctx.runSpawn(
          `${POSTGRES_MOUNT_DIR}/bin/pg_dump`,
          ["-h", "127.0.0.1", "-p", pgPort, "-U", "postgres", dbName],
          { pty: false, user: "root" },
          "downloadDatabase"
        );
        const [bytes, stderrText, endInfo] = await Promise.all([
          drainReadableBytes(proc.stdout),
          drainReadableText(proc.stderr),
          proc.ended ? proc.ended.catch(() => null) : Promise.resolve(null),
        ]);
        ctx.assertNotDisposed("downloadDatabase");
        const exitCode = endInfo?.type === "exit" ? endInfo.code : proc.exitCode ?? 0;
        if (exitCode !== 0) {
          throw new Error(stderrText.trim() || `pg_dump failed (exit ${exitCode})`);
        }
        return { bytes, filename: `${slug}_dev.sql`, mime: "application/sql" };
      }

      const dumpPath = `/tmp/phx_export_${Date.now()}.sql`;
      try {
        const res = await ctx.runExec(
          `${POSTGRES_MOUNT_DIR}/bin/pg_dump -h 127.0.0.1 -p ${pgPort} -U postgres ${shQuote(dbName)} > ${shQuote(dumpPath)}`,
          "downloadDatabase"
        );
        if (res.code !== 0) {
          throw new Error(res.stderr || "pg_dump failed");
        }
        const bytes = await ctx.readGuestFileBytes(dumpPath);
        return { bytes, filename: `${slug}_dev.sql`, mime: "application/sql" };
      } finally {
        if (!ctx.isControllerDisposed()) {
          await ctx.runExec(`rm -f ${shQuote(dumpPath)}`, "downloadDatabaseCleanup").catch(() => {});
        }
      }
    }

    const sqlitePath = ctx.getSqlitePath(activeProject);
    const tmpBackup = `/tmp/phx_sqlite_export_${Date.now()}.db`;
    try {
      await ctx.checkpointSqliteViaRepo().catch(() => ({ ok: false }));
      ctx.assertNotDisposed("downloadDatabase");
      const prep = await ctx.runExec(
        `
        set -e
        SRC=${shQuote(sqlitePath)}
        if [ ! -f "$SRC" ] && [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
          SRC=${WORKSPACE_APP_DIR}/demo_dev.db
        fi
        if [ ! -f "$SRC" ]; then
          echo "DB_NOT_FOUND"
          exit 0
        fi
        rm -f ${shQuote(tmpBackup)}
        if command -v sqlite3 >/dev/null 2>&1; then
          sqlite3 "$SRC" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
          sqlite3 "$SRC" ".backup '${tmpBackup}'"
        else
          cp -f "$SRC" ${shQuote(tmpBackup)}
        fi
        echo "OK"
      `,
        "downloadDatabase"
      );
      if (prep.stdout.includes("DB_NOT_FOUND")) {
        throw new Error("SQLite database file does not exist yet.");
      }
      if (prep.code !== 0 || !prep.stdout.includes("OK")) {
        throw new Error(prep.stderr || "Failed to snapshot SQLite database for download");
      }
      const bytes = await ctx.readGuestFileBytes(tmpBackup);
      return { bytes, filename: `${slug}_dev.db`, mime: "application/x-sqlite3" };
    } finally {
      if (!ctx.isControllerDisposed()) {
        await ctx.runExec(`rm -f ${shQuote(tmpBackup)}`, "downloadDatabaseCleanup").catch(() => {});
      }
    }
  }

  async function _resetDatabaseInternal({
    mode = "migrate",
    onOutput = null,
    onStep = null,
    rollbackTimeoutMs = 25000,
  } = {}) {
    ctx.assertNotDisposed("resetDatabase");
    if (ctx.state.remoteClusterPg) {
      throw new Error(
        "Cannot modify local database while connected to shared cluster PostgreSQL"
      );
    }
    if (mode !== "migrate" && mode !== "empty") {
      throw new Error(`Invalid database reset mode (${String(mode)})`);
    }
    const emitStep = (msg) => {
      if (typeof onStep === "function" && !ctx.isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };
    const prevProject = { ...ctx.state.activeProject };
    const engine = prevProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(ctx.getDbName(prevProject));
    const sqlitePath = ctx.getSqlitePath(prevProject);
    const sqliteBackupPath = `/tmp/phx_reset_sqlite_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}.db`;
    const pgBackupPath = `/tmp/phx_reset_pg_bak_${Date.now()}_${Math.floor(Math.random() * 100000)}.sql`;
    let sqliteResetStarted = false;
    let droppedPg = false;
    let committed = false;
    let stoppedPhoenix = false;
    let restarted = false;

    ctx.log(`Resetting ${engine} database (${dbName}, mode ${mode})...`);

    const pgMajor = normalizePgMajor(
      prevProject.pgMajor ?? prevProject.savedPgMajor ?? ctx.bootedPgMajor,
      DEFAULT_PG_MAJOR
    );
    const engineTitle = engine === "postgres" ? `PostgreSQL ${pgMajor}` : "SQLite";
    const resetSteps = [
      "Stop Phoenix server",
      mode === "empty" ? "Recreate empty database" : "Recreate and migrate database",
      "Start Phoenix server",
    ];

    try {
      if (engine === "postgres") {
        emitStep(`Starting ${engineTitle}`);
        await ctx.startPostgresInternal({ dbName, ensureDb: false, pgMajor });
      } else if (!prevProject.dbDeleted) {
        await ctx.checkpointSqliteViaRepo().catch(() => {});
      }

      ctx.emitServerState("restarting", `Resetting ${engineTitle} database`, {
        title: `Resetting ${engineTitle} database`,
        steps: resetSteps,
        activeIndex: 0,
      });
      emitStep("Stopping Phoenix server");
      stoppedPhoenix = true;
      await ctx.stopPhoenixProcess();
      ctx.emitServerState("compiling", resetSteps[1], {
        title: `Resetting ${engineTitle} database`,
        steps: resetSteps,
        activeIndex: 1,
      });

      if (engine === "postgres") {
        if (mode === "migrate" && !prevProject.dbDeleted) {
          emitStep("Backing up database");
          const pgBakRes = await ctx.runExec(
            `
            set -e
            TARGET_DB=${shQuote(dbName)}
            BACKUP=${shQuote(pgBackupPath)}
            rm -f -- "$BACKUP"
            if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ] && [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_dump ]; then
              HAS="$(printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | tr -d '[:space:]')"
              if [ "$HAS" = "1" ]; then
                if ! ${POSTGRES_MOUNT_DIR}/bin/pg_dump -h 127.0.0.1 -U postgres "$TARGET_DB" > "$BACKUP"; then
                  rm -f -- "$BACKUP"
                  echo "pg_dump failed while backing up PostgreSQL database before reset" >&2
                  exit 1
                fi
              fi
            fi
          `,
            "resetDatabaseBackupPg"
          );
          if (pgBakRes.code !== 0) {
            throw new Error(
              pgBakRes.stderr?.trim() ||
                pgBakRes.stdout?.trim() ||
                "Failed to back up PostgreSQL database before reset"
            );
          }
        }

        emitStep("Recreating database");
        const dropCreate = await ctx.runExec(
          `
          set -e
          ${buildPgDropDbSh(dbName)}
          echo "PG_DROPPED=1"
          ${buildPgEnsureDbSh(dbName)}
        `,
          "resetDatabase"
        );
        if (dropCreate.code === 0 || String(dropCreate.stdout || "").includes("PG_DROPPED=1")) {
          droppedPg = true;
        }
        if (dropCreate.code !== 0) {
          throw new Error(dropCreate.stderr || "Failed to drop/recreate PostgreSQL database");
        }

        if (mode === "migrate") {
          emitStep("Running migrations and seeds");
          const mig = await ctx.runStreamingShell(
            `
              set -e
              ${ctx.buildMixEnvHeader(ctx.state.activeProject)}
              if [ -f priv/repo/seeds.exs ]; then
                mix do ecto.migrate, run priv/repo/seeds.exs
              else
                mix ecto.migrate
              fi
            `,
            { onOutput }
          );
          if (mig.code !== 0) {
            throw new Error(mig.stderr || mig.stdout || "mix ecto.migrate failed");
          }
        }
      } else {
        if (!prevProject.dbDeleted) {
          emitStep("Backing up database");
          const sqBakRes = await ctx.runExec(
            `
            set -e
            SRC=${shQuote(sqlitePath)}
            BAK=${shQuote(sqliteBackupPath)}
            rm -f -- "$BAK"
            if [ ! -f "$SRC" ] && [ -f ${WORKSPACE_APP_DIR}/demo_dev.db ]; then
              SRC=${WORKSPACE_APP_DIR}/demo_dev.db
            fi
            if [ -f "$SRC" ]; then
              if command -v sqlite3 >/dev/null 2>&1; then
                sqlite3 "$SRC" "PRAGMA wal_checkpoint(TRUNCATE);" >/dev/null 2>&1 || true
                sqlite3 "$SRC" ".backup '$BAK'" 2>/dev/null || cp -a "$SRC" "$BAK"
              else
                cp -a "$SRC" "$BAK"
              fi
            fi
          `,
            "resetDatabaseBackupSqlite"
          );
          if (sqBakRes.code !== 0) {
            throw new Error(
              sqBakRes.stderr?.trim() || "Failed to back up SQLite database before reset"
            );
          }
        }

        sqliteResetStarted = true;
        emitStep("Recreating database");
        if (mode === "empty") {
          const emptyRes = await ctx.runExec(
            `
            set -e
            mkdir -p ${shQuote(SQLITE_DIR)}
            TARGET=${shQuote(sqlitePath)}
            rm -f "$TARGET" "$TARGET-wal" "$TARGET-shm" "$TARGET-journal"
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            if command -v sqlite3 >/dev/null 2>&1; then
              sqlite3 "$TARGET" "VACUUM;"
            else
              : > "$TARGET"
            fi
            ln -sfn "$TARGET" ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "resetDatabase"
          );
          if (emptyRes.code !== 0) {
            throw new Error(emptyRes.stderr || "Failed to recreate empty SQLite database");
          }
        } else {
          const cleanRes = await ctx.runExec(
            `
            set -e
            mkdir -p ${shQuote(SQLITE_DIR)}
            rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            ln -sfn ${shQuote(sqlitePath)} ${WORKSPACE_APP_DIR}/demo_dev.db
          `,
            "resetDatabase"
          );
          if (cleanRes.code !== 0) {
            throw new Error(cleanRes.stderr || "Failed to reset SQLite database files");
          }

          emitStep("Running migrations and seeds");
          const mig = await ctx.runStreamingShell(
            `
              set -e
              ${ctx.buildMixEnvHeader(ctx.state.activeProject)}
              if [ -f priv/repo/seeds.exs ]; then
                mix do ecto.create, ecto.migrate, run priv/repo/seeds.exs
              else
                mix do ecto.create, ecto.migrate
              fi
            `,
            { onOutput }
          );
          if (mig.code !== 0) {
            throw new Error(mig.stderr || mig.stdout || "SQLite reset/migrate failed");
          }
        }
      }

      await ctx.persistActiveProjectMeta({ ...ctx.state.activeProject, dbDeleted: false });
      await ctx.writePhxEnvFile(ctx.state.activeProject);
      committed = true;
      await ctx
        .runExec(
          `rm -f -- ${shQuote(sqliteBackupPath)} ${shQuote(pgBackupPath)}`,
          "resetDatabaseBackupCleanup"
        )
        .catch(() => {});

      ctx.emitServerState("starting", "Restarting Phoenix server", {
        title: `Resetting ${engineTitle} database`,
        steps: resetSteps,
        activeIndex: 2,
      });
      emitStep("Restarting Phoenix server");
      const restartRes = await ctx.restartPhoenixInternal({
        fetchDeps: false,
        needCompile: false,
        skipStop: true,
        onOutput,
      });
      restarted = true;
      const db = await ctx.inspectDatabaseInternal();
      return { ok: restartRes.ok, mode, db, restart: restartRes };
    } catch (err) {
      if (!committed) {
        ctx.state.activeProject = prevProject;
      }
      let rollbackReady = { ok: false };
      if (!ctx.isControllerDisposed() && stoppedPhoenix && !restarted) {
        await ctx.stopPhoenixProcess().catch(() => {});
        if (!committed && prevProject.dbEngine === "sqlite" && prevProject.dbDeleted) {
          await ctx
            .runExec(
              `
            rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
            rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          `,
              "resetDatabaseRollbackDeletedDbPreClean"
            )
            .catch(() => {});
        } else if (
          !committed &&
          prevProject.dbEngine === "sqlite" &&
          !prevProject.dbDeleted &&
          sqliteResetStarted
        ) {
          await ctx
            .runExec(
              `
            set -e
            BAK=${shQuote(sqliteBackupPath)}
            TARGET=${shQuote(sqlitePath)}
            if [ -f "$BAK" ]; then
              mkdir -p ${shQuote(SQLITE_DIR)}
              rm -f "$TARGET-wal" "$TARGET-shm" "$TARGET-journal"
              rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
              mv -f -- "$BAK" "$TARGET"
              ln -sfn "$TARGET" ${WORKSPACE_APP_DIR}/demo_dev.db
            fi
          `,
              "resetDatabaseRollbackRestoreSqlite"
            )
            .catch(() => {});
        } else if (!committed && prevProject.dbEngine === "postgres" && prevProject.dbDeleted) {
          await ctx
            .runExec(buildPgDropDbSh(dbName), "resetDatabaseRollbackDeletedPgClean")
            .catch(() => {});
        } else if (
          !committed &&
          prevProject.dbEngine === "postgres" &&
          !prevProject.dbDeleted &&
          mode === "migrate" &&
          droppedPg
        ) {
          await ctx
            .runExec(
              buildPgRestoreBackupSh(
                dbName,
                pgBackupPath,
                "PostgreSQL psql unavailable for reset rollback restore"
              ),
              "resetDatabaseRollbackRestorePg"
            )
            .catch(() => {});
        }
        await ctx.writePhxEnvFile(ctx.state.activeProject).catch(() => {});
        let startedRollbackSup = false;
        try {
          await ctx.startPhoenixSupervisor({ needCompile: false });
          startedRollbackSup = true;
          restarted = true;
        } catch {
          await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "resetDatabaseCleanup").catch(() => {});
        }
        if (startedRollbackSup && !ctx.isControllerDisposed()) {
          rollbackReady = await ctx.pollPhoenixReady(rollbackTimeoutMs).catch(() => ({ ok: false }));
          if (
            rollbackReady?.ok &&
            !committed &&
            prevProject.dbEngine === "sqlite" &&
            prevProject.dbDeleted &&
            !ctx.isControllerDisposed()
          ) {
            await ctx.pauseAndUnlinkDeletedSqlite(
              prevProject,
              "resetDatabaseRollbackDeletedDbCleanup"
            );
          }
        }
      }
      if (!stoppedPhoenix) {
        ctx.emitServerState("ready", "Running");
      } else {
        ctx.emitServerState(
          rollbackReady?.ok ? "ready" : "error",
          rollbackReady?.ok ? "Phoenix recovered" : err?.message || "Database reset failed"
        );
      }
      throw err;
    } finally {
      if (!ctx.isControllerDisposed()) {
        await ctx
          .runExec(
            `rm -f -- ${shQuote(sqliteBackupPath)} ${shQuote(pgBackupPath)}`,
            "resetDatabaseBackupCleanup"
          )
          .catch(() => {});
        if (!restarted) {
          await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "resetDatabaseCleanup").catch(() => {});
        }
      }
    }
  }

  async function _deleteDatabaseInternal({ timeoutMs = 30000 } = {}) {
    ctx.assertNotDisposed("deleteDatabase");
    if (ctx.state.remoteClusterPg) {
      throw new Error(
        "Cannot modify local database while connected to shared cluster PostgreSQL"
      );
    }
    const activeProject = ctx.state.activeProject;
    const engine = activeProject.dbEngine === "postgres" ? "postgres" : "sqlite";
    const dbName = validatePostgresDbName(ctx.getDbName(activeProject));
    const sqlitePath = ctx.getSqlitePath(activeProject);

    ctx.log(`Deleting ${engine} database (${dbName})...`);

    if (engine === "postgres") {
      const pauseRes = await ctx.pauseDemoRepo().catch(() => ({ ok: false }));
      ctx.assertNotDisposed("deleteDatabase");
      try {
        const res = await ctx.runExec(
          `set -e\n${buildPgDropDbSh(dbName, { requireClient: true })}`,
          "deleteDatabase"
        );
        if (res.code !== 0) {
          throw new Error(res.stderr || "Failed to drop PostgreSQL database");
        }
        await ctx.persistActiveProjectMeta({ ...ctx.state.activeProject, dbDeleted: true });
      } catch (err) {
        if (pauseRes?.ok && !ctx.isControllerDisposed()) {
          await ctx.resumeDemoRepo(null).catch(() => ({ ok: false }));
        }
        throw err;
      }
    } else {
      const pauseRes = await ctx.pauseDemoRepo().catch(() => ({ ok: false }));
      ctx.assertNotDisposed("deleteDatabase");
      let stoppedPhoenix = false;
      if (!pauseRes?.ok) {
        ctx.log("Demo.Repo pause unavailable, stopping Phoenix before deleting SQLite database...");
        await ctx.stopPhoenixProcess();
        stoppedPhoenix = true;
      }
      let deleteErrMsg = "";
      try {
        const rmRes = await ctx.runExec(
          `
          rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
          rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
          sync
        `,
          "deleteDatabase"
        );
        if (rmRes.code !== 0) {
          throw new Error(rmRes.stderr || "Failed to delete SQLite database files");
        }
        await ctx.persistActiveProjectMeta({ ...ctx.state.activeProject, dbDeleted: true });
      } catch (err) {
        deleteErrMsg = err?.message || "Failed to delete SQLite database files";
        if (pauseRes?.ok && !stoppedPhoenix && !ctx.isControllerDisposed()) {
          await ctx.resumeDemoRepo(sqlitePath).catch(() => ({ ok: false }));
        }
        throw err;
      } finally {
        if (stoppedPhoenix && !ctx.isControllerDisposed()) {
          await ctx.startPhoenixSupervisor({ needCompile: false }).catch(async () => {
            await ctx.runExec(`rm -f ${shQuote(PHX_RESTART_FLAG)}`, "deleteDatabaseCleanup").catch(() => {});
          });
          if (deleteErrMsg) {
            ctx.emitServerState("error", deleteErrMsg);
          }
        }
      }
      if (stoppedPhoenix && !ctx.isControllerDisposed()) {
        const ready = await ctx.pollPhoenixReady(timeoutMs).catch(() => ({ ok: false }));
        if (ready.ok && !ctx.isControllerDisposed()) {
          const postPause = await ctx.pauseDemoRepo().catch(() => ({ ok: false }));
          if (postPause?.ok && !ctx.isControllerDisposed()) {
            await ctx
              .runExec(
                `
              rm -f ${shQuote(sqlitePath)} ${shQuote(sqlitePath + "-wal")} ${shQuote(sqlitePath + "-shm")} ${shQuote(sqlitePath + "-journal")}
              rm -f ${WORKSPACE_APP_DIR}/demo_dev.db ${WORKSPACE_APP_DIR}/demo_dev.db-wal ${WORKSPACE_APP_DIR}/demo_dev.db-shm ${WORKSPACE_APP_DIR}/demo_dev.db-journal
            `,
                "deleteDatabasePostCleanup"
              )
              .catch(() => {});
          }
          ctx.emitServerState("ready", "Running");
        } else {
          ctx.emitServerState("error", ready?.error || "Phoenix restart failed");
        }
      }
    }

    const db = await ctx.inspectDatabaseInternal();
    return { ok: true, db };
  }

  return {
    _downloadDatabaseInternal,
    _resetDatabaseInternal,
    _deleteDatabaseInternal,
  };
}
