// PostgreSQL 17 guest daemon lifecycle (/dev/wdf read-only EROFS mount,
// start, stop) and shared fail-closed PG drop/ensure/restore shell helpers.
// Never touches /dev/wdd (OPFS data disk).

import {
  POSTGRES_DATA_DIR,
  POSTGRES_DEVICE,
  POSTGRES_MOUNT_DIR,
  shQuote,
  validatePostgresDbName,
} from "./validators.js";

/**
 * Generates a POSIX sh snippet to drop a PostgreSQL database without swallowing
 * errors from `pg-drop-db` (never appends `|| true`).
 */
export function buildPgDropDbSh(dbName, { requireClient = false } = {}) {
  const safeDb = validatePostgresDbName(dbName);
  const missingBranch = requireClient
    ? `else
  echo "PostgreSQL client unavailable" >&2
  exit 1`
    : "";
  return `TARGET_DB=${shQuote(safeDb)}
if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db ]; then
  ${POSTGRES_MOUNT_DIR}/bin/pg-drop-db "$TARGET_DB"
elif [ -x ${POSTGRES_MOUNT_DIR}/bin/dropdb ] || [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
  if [ -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
    printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
  fi
  ${POSTGRES_MOUNT_DIR}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
${missingBranch}
fi`;
}

export function buildPgEnsureDbSh(dbName) {
  const safeDb = validatePostgresDbName(dbName);
  return `TARGET_DB=${shQuote(safeDb)}
if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
  ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
elif [ -x ${POSTGRES_MOUNT_DIR}/bin/createdb ]; then
  ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
fi`;
}

/**
 * Generates a POSIX sh snippet that drops, recreates, and restores a PostgreSQL
 * SQL backup with `ON_ERROR_STOP=1`.
 */
export function buildPgRestoreBackupSh(
  dbName,
  backupPath,
  unavailableMsg = "PostgreSQL psql unavailable for rollback restore"
) {
  const safeDb = validatePostgresDbName(dbName);
  return `set -e
BACKUP=${shQuote(backupPath)}
if [ -f "$BACKUP" ]; then
  if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/psql ]; then
    echo ${shQuote(unavailableMsg)} >&2
    exit 1
  fi
  ${buildPgDropDbSh(safeDb)}
  ${buildPgEnsureDbSh(safeDb)}
  ${POSTGRES_MOUNT_DIR}/bin/psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$TARGET_DB" -f ${shQuote(backupPath)}
fi`;
}

export function createPgDaemon(ctx) {
  async function _startPostgresInternal({ dbName = null, ensureDb, skipInspect = false } = {}) {
    ctx.assertNotDisposed("startPostgres");
    const rawDbName =
      dbName !== null && dbName !== undefined ? dbName : ctx.getDbName(ctx.state.activeProject);
    const targetDbName = validatePostgresDbName(rawDbName);
    const shouldEnsureDb =
      ensureDb !== undefined ? Boolean(ensureDb) : !ctx.state.activeProject.dbDeleted;
    ctx.log("Starting PostgreSQL 17...");

    const ensureDbBlock = shouldEnsureDb
      ? `
      TARGET_DB=${shQuote(targetDbName)}
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-ensure-db "$TARGET_DB"
      else
        printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${POSTGRES_MOUNT_DIR}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | grep -q 1 || \\
          ${POSTGRES_MOUNT_DIR}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
      fi`
      : "";

    const mountRes = await ctx.runExec(
      `
      set -e
      mkdir -p ${shQuote(POSTGRES_MOUNT_DIR)} /data/databases/postgres
      if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ] && [ ! -x ${POSTGRES_MOUNT_DIR}/usr/lib/postgresql/17/bin/postgres ]; then
        if [ -b ${POSTGRES_DEVICE} ] && ! mountpoint -q ${shQuote(POSTGRES_MOUNT_DIR)}; then
          mount -t erofs -o ro ${POSTGRES_DEVICE} ${shQuote(POSTGRES_MOUNT_DIR)} 2>/dev/null || mount -o ro ${POSTGRES_DEVICE} ${shQuote(POSTGRES_MOUNT_DIR)}
        fi
      fi
      if [ ! -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ] && [ ! -x ${POSTGRES_MOUNT_DIR}/usr/lib/postgresql/17/bin/postgres ]; then
        echo "PG_MISSING"
        exit 0
      fi
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-start ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-start ${shQuote(POSTGRES_DATA_DIR)}
      else
        if ! ${POSTGRES_MOUNT_DIR}/bin/pg_isready -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
          mkdir -p ${shQuote(POSTGRES_DATA_DIR)}
          chown -R postgres:postgres /data/databases/postgres 2>/dev/null || true
          if [ ! -f ${shQuote(POSTGRES_DATA_DIR)}/PG_VERSION ]; then
            su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/initdb -D ${POSTGRES_DATA_DIR} --username=postgres --auth=trust"
          fi
          su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/pg_ctl -D ${POSTGRES_DATA_DIR} -l /tmp/postgres.log -o '-h 127.0.0.1 -p 5432' start"
        fi
      fi
      ${ensureDbBlock}
      echo "PG_OK"
    `,
      "startPostgres"
    );

    if (mountRes.stdout.includes("PG_MISSING")) {
      throw new Error(
        "PostgreSQL 17 disk (/dev/wdf) is not attached or /opt/postgres is unavailable."
      );
    }
    if (mountRes.code !== 0 || !mountRes.stdout.includes("PG_OK")) {
      throw new Error(mountRes.stderr || mountRes.stdout || "Failed to start PostgreSQL 17");
    }

    if (skipInspect) {
      return { ok: true, db: null };
    }
    const db = await ctx.inspectDatabaseInternal();
    return { ok: true, db };
  }

  async function _stopPostgresInternal() {
    ctx.assertNotDisposed("stopPostgres");
    ctx.log("Stopping PostgreSQL 17...");
    await ctx.runExec(
      `
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-stop ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-stop ${shQuote(POSTGRES_DATA_DIR)} || true
      elif [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_ctl ] && [ -d ${shQuote(POSTGRES_DATA_DIR)} ]; then
        su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/pg_ctl -D ${POSTGRES_DATA_DIR} -m fast stop" 2>/dev/null || true
      else
        pkill -TERM postgres 2>/dev/null || true
      fi
    `,
      "stopPostgres"
    );
    const db = await ctx.inspectDatabaseInternal();
    return { ok: true, db };
  }

  return {
    _startPostgresInternal,
    _stopPostgresInternal,
  };
}
