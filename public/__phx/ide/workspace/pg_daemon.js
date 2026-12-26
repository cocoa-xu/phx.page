// Multi-version PostgreSQL (17, 18, 19) guest daemon lifecycle:
// lazy read-only EROFS mount (/dev/wdf -> /opt/postgres-17, /dev/wdg -> /opt/postgres-18,
// /dev/wdh -> /opt/postgres-19, active symlink /opt/postgres), start, stop,
// non-destructive logical version migration, and fail-closed drop/ensure/restore helpers.
// Never touches /dev/wdd (OPFS data disk).

import {
  DEFAULT_PG_MAJOR,
  POSTGRES_MOUNT_DIR,
  SUPPORTED_PG_MAJORS,
  getPostgresDataDirForMajor,
  getPostgresDeviceForMajor,
  getPostgresMountDirForMajor,
  normalizePgMajor,
  parsePgMajor,
  shQuote,
  validatePostgresDbName,
} from "./validators.js";

/**
 * Generates a POSIX sh snippet to mount PostgreSQL <pgMajor> EROFS at
 * /opt/postgres-<pgMajor> (falling back to legacy /opt/postgres if present),
 * wire /usr/lib/postgresql/<major> and /usr/share/postgresql/<major> symlinks,
 * and optionally update the active /opt/postgres symlink.
 * Sets PG_RESOLVED_ROOT to the mounted root (or empty string if unavailable).
 */
export function buildEnsurePgMountSh(pgMajor, { setActiveSymlink = true } = {}) {
  const major = normalizePgMajor(pgMajor);
  const device = getPostgresDeviceForMajor(major);
  const mountDir = getPostgresMountDirForMajor(major);
  const activeSymlinkBlock = setActiveSymlink
    ? `
  if [ "$PG_RESOLVED_ROOT" != ${shQuote(POSTGRES_MOUNT_DIR)} ]; then
    if [ -d ${shQuote(POSTGRES_MOUNT_DIR)} ] && [ ! -L ${shQuote(POSTGRES_MOUNT_DIR)} ] && ! mountpoint -q ${shQuote(POSTGRES_MOUNT_DIR)} 2>/dev/null; then
      rmdir ${shQuote(POSTGRES_MOUNT_DIR)} 2>/dev/null || true
    fi
    if [ ! -e ${shQuote(POSTGRES_MOUNT_DIR)} ] || [ -L ${shQuote(POSTGRES_MOUNT_DIR)} ]; then
      ln -sfn "$PG_RESOLVED_ROOT" ${shQuote(POSTGRES_MOUNT_DIR)}
    fi
  fi`
    : "";

  return `PG_MOUNT_MAJOR=${major}
PG_DEV=${shQuote(device)}
PG_MOUNT=${shQuote(mountDir)}
PG_RESOLVED_ROOT=""
if [ ! -x "$PG_MOUNT/bin/pg-start" ] && [ ! -x "$PG_MOUNT/usr/lib/postgresql/${major}/bin/postgres" ]; then
  if [ -b "$PG_DEV" ] && ! mountpoint -q "$PG_MOUNT" 2>/dev/null; then
    mkdir -p "$PG_MOUNT"
    if ! mount -t erofs -o ro "$PG_DEV" "$PG_MOUNT" 2>/dev/null && ! mount -o ro "$PG_DEV" "$PG_MOUNT" 2>/dev/null; then
      rmdir "$PG_MOUNT" 2>/dev/null || true
    fi
  fi
fi
if [ -x "$PG_MOUNT/bin/pg-start" ] || [ -x "$PG_MOUNT/usr/lib/postgresql/${major}/bin/postgres" ]; then
  PG_RESOLVED_ROOT="$PG_MOUNT"
elif [ -x ${shQuote(POSTGRES_MOUNT_DIR)}/usr/lib/postgresql/${major}/bin/postgres ]; then
  PG_RESOLVED_ROOT=${shQuote(POSTGRES_MOUNT_DIR)}
  if [ ! -e "$PG_MOUNT" ] || [ -L "$PG_MOUNT" ]; then
    ln -sfn ${shQuote(POSTGRES_MOUNT_DIR)} "$PG_MOUNT"
  fi
elif [ "${major}" = "17" ] && [ -x ${shQuote(POSTGRES_MOUNT_DIR)}/bin/pg-start ] && { [ ! -f ${shQuote(POSTGRES_MOUNT_DIR)}/PG_MAJOR ] || [ "$(tr -d '[:space:]' < ${shQuote(POSTGRES_MOUNT_DIR)}/PG_MAJOR 2>/dev/null)" = "17" ]; }; then
  PG_RESOLVED_ROOT=${shQuote(POSTGRES_MOUNT_DIR)}
fi
if [ -n "$PG_RESOLVED_ROOT" ]; then
  mkdir -p /usr/lib/postgresql /usr/share/postgresql
  if [ -d "$PG_RESOLVED_ROOT/usr/lib/postgresql/${major}" ]; then
    ln -sfn "$PG_RESOLVED_ROOT/usr/lib/postgresql/${major}" "/usr/lib/postgresql/${major}"
  fi
  if [ -d "$PG_RESOLVED_ROOT/usr/share/postgresql/${major}" ]; then
    ln -sfn "$PG_RESOLVED_ROOT/usr/share/postgresql/${major}" "/usr/share/postgresql/${major}"
  fi${activeSymlinkBlock}
fi`;
}

export function buildPgStopMajorSh(pgMajor) {
  const major = normalizePgMajor(pgMajor);
  const mountDir = getPostgresMountDirForMajor(major);
  const dataDir = getPostgresDataDirForMajor(major);
  return `_PG_STOP_DATA=${shQuote(dataDir)}
_PG_STOP_ROOT=${shQuote(mountDir)}
if [ -x "$_PG_STOP_ROOT/bin/pg-stop" ]; then
  "$_PG_STOP_ROOT/bin/pg-stop" "$_PG_STOP_DATA" || true
elif [ -x "$_PG_STOP_ROOT/bin/pg_ctl" ] && [ -f "$_PG_STOP_DATA/postmaster.pid" ]; then
  su -s /bin/sh postgres -c "$_PG_STOP_ROOT/bin/pg_ctl -D $_PG_STOP_DATA -m fast -w -t 20 stop" 2>/dev/null || true
elif [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-stop ] && [ -f "$_PG_STOP_DATA/postmaster.pid" ]; then
  ${POSTGRES_MOUNT_DIR}/bin/pg-stop "$_PG_STOP_DATA" || true
elif [ -x ${POSTGRES_MOUNT_DIR}/bin/pg_ctl ] && [ -f "$_PG_STOP_DATA/postmaster.pid" ]; then
  su -s /bin/sh postgres -c "${POSTGRES_MOUNT_DIR}/bin/pg_ctl -D $_PG_STOP_DATA -m fast -w -t 20 stop" 2>/dev/null || true
fi`;
}

function buildStopOtherPgMajorsSh(activeMajorVar = "$PG_ACTIVE_MAJOR") {
  return `for _other_m in ${SUPPORTED_PG_MAJORS.join(" ")}; do
  [ "$_other_m" = "${activeMajorVar}" ] && continue
  _other_data="/data/databases/postgres/$_other_m/main"
  if [ -f "$_other_data/postmaster.pid" ]; then
    _other_root="/opt/postgres-$_other_m"
    if [ -x "$_other_root/bin/pg-stop" ]; then
      "$_other_root/bin/pg-stop" "$_other_data" >/dev/null 2>&1 || true
    elif [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-stop ]; then
      ${POSTGRES_MOUNT_DIR}/bin/pg-stop "$_other_data" >/dev/null 2>&1 || true
    elif [ -x "$_other_root/bin/pg_ctl" ]; then
      su -s /bin/sh postgres -c "$_other_root/bin/pg_ctl -D $_other_data -m fast -w -t 20 stop" >/dev/null 2>&1 || true
    fi
  fi
done`;
}

function buildStartResolvedPgRootSh(pgDataVar = "$PGDATA") {
  return `if [ -x "$PG_RESOLVED_ROOT/bin/pg-start" ]; then
  "$PG_RESOLVED_ROOT/bin/pg-start" "${pgDataVar}"
else
  if ! "$PG_RESOLVED_ROOT/bin/pg_isready" -h 127.0.0.1 -p 5432 >/dev/null 2>&1; then
    mkdir -p "${pgDataVar}"
    chown -R postgres:postgres /data/databases/postgres 2>/dev/null || true
    if [ ! -f "${pgDataVar}/PG_VERSION" ]; then
      su -s /bin/sh postgres -c "$PG_RESOLVED_ROOT/bin/initdb -D ${pgDataVar} --username=postgres --auth=trust"
    fi
    su -s /bin/sh postgres -c "$PG_RESOLVED_ROOT/bin/pg_ctl -D ${pgDataVar} -l /tmp/postgres.log -o '-h 127.0.0.1 -p 5432' start"
  fi
fi`;
}

/**
 * Generates a POSIX sh snippet to drop a PostgreSQL database without swallowing
 * errors from `pg-drop-db` (never appends `|| true`).
 */
export function buildPgDropDbSh(dbName, { requireClient = false, pgRoot = POSTGRES_MOUNT_DIR } = {}) {
  const safeDb = validatePostgresDbName(dbName);
  const missingBranch = requireClient
    ? `else
  echo "PostgreSQL client unavailable" >&2
  exit 1`
    : "";
  return `TARGET_DB=${shQuote(safeDb)}
if [ -x ${pgRoot}/bin/pg-drop-db ]; then
  ${pgRoot}/bin/pg-drop-db "$TARGET_DB"
elif [ -x ${pgRoot}/bin/dropdb ] || [ -x ${pgRoot}/bin/psql ]; then
  if [ -x ${pgRoot}/bin/psql ]; then
    printf "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'dbname' AND pid <> pg_backend_pid();\\n" | ${pgRoot}/bin/psql -h 127.0.0.1 -U postgres -v "dbname=$TARGET_DB" >/dev/null 2>&1 || true
  fi
  ${pgRoot}/bin/dropdb --if-exists -h 127.0.0.1 -U postgres "$TARGET_DB"
${missingBranch}
fi`;
}

export function buildPgEnsureDbSh(dbName, { pgRoot = POSTGRES_MOUNT_DIR } = {}) {
  const safeDb = validatePostgresDbName(dbName);
  return `TARGET_DB=${shQuote(safeDb)}
if [ -x ${pgRoot}/bin/pg-ensure-db ]; then
  ${pgRoot}/bin/pg-ensure-db "$TARGET_DB"
elif [ -x ${pgRoot}/bin/createdb ]; then
  printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | ${pgRoot}/bin/psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | grep -q 1 || \\
    ${pgRoot}/bin/createdb -h 127.0.0.1 -U postgres "$TARGET_DB"
fi`;
}

/**
 * Generates a POSIX sh snippet that drops, recreates, and restores a PostgreSQL
 * SQL backup with `ON_ERROR_STOP=1`.
 */
export function buildPgRestoreBackupSh(
  dbName,
  backupPath,
  unavailableMsg = "PostgreSQL psql unavailable for rollback restore",
  { pgRoot = POSTGRES_MOUNT_DIR } = {}
) {
  const safeDb = validatePostgresDbName(dbName);
  return `set -e
BACKUP=${shQuote(backupPath)}
if [ -f "$BACKUP" ]; then
  if [ ! -x ${pgRoot}/bin/psql ]; then
    echo ${shQuote(unavailableMsg)} >&2
    exit 1
  fi
  ${buildPgDropDbSh(safeDb, { pgRoot })}
  ${buildPgEnsureDbSh(safeDb, { pgRoot })}
  ${pgRoot}/bin/psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$TARGET_DB" -f ${shQuote(backupPath)}
fi`;
}

export function createPgDaemon(ctx) {
  async function _startPostgresInternal({
    dbName = null,
    ensureDb,
    skipInspect = false,
    pgMajor = null,
  } = {}) {
    ctx.assertNotDisposed("startPostgres");
    const rawDbName =
      dbName !== null && dbName !== undefined ? dbName : ctx.getDbName(ctx.state.activeProject);
    const targetDbName = validatePostgresDbName(rawDbName);
    const shouldEnsureDb =
      ensureDb !== undefined ? Boolean(ensureDb) : !ctx.state.activeProject.dbDeleted;

    const explicitMajor = parsePgMajor(pgMajor);
    const projectMajor = parsePgMajor(ctx.state.activeProject?.pgMajor);
    const knownMajor = explicitMajor ?? projectMajor;
    const logMajor = knownMajor ?? parsePgMajor(ctx.bootedPgMajor) ?? DEFAULT_PG_MAJOR;
    ctx.log(`Starting PostgreSQL ${logMajor}...`);

    const ensureDbBlock = shouldEnsureDb
      ? `
      TARGET_DB=${shQuote(targetDbName)}
      if [ -x "$PG_RESOLVED_ROOT/bin/pg-ensure-db" ]; then
        "$PG_RESOLVED_ROOT/bin/pg-ensure-db" "$TARGET_DB"
      else
        printf "SELECT 1 FROM pg_database WHERE datname = :'dbname';\\n" | "$PG_RESOLVED_ROOT/bin/psql" -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -v "dbname=$TARGET_DB" -tA | grep -q 1 || \\
          "$PG_RESOLVED_ROOT/bin/createdb" -h 127.0.0.1 -U postgres "$TARGET_DB"
      fi`
      : "";

    let mountScript;
    if (knownMajor !== null) {
      const targetDataDir = getPostgresDataDirForMajor(knownMajor);
      mountScript = `
      set -e
      mkdir -p /data/databases/postgres
      PG_ACTIVE_MAJOR=${knownMajor}
      PGDATA=${shQuote(targetDataDir)}
      ${buildStopOtherPgMajorsSh("$PG_ACTIVE_MAJOR")}
      ${buildEnsurePgMountSh(knownMajor, { setActiveSymlink: true })}
      if [ -z "$PG_RESOLVED_ROOT" ]; then
        echo "PG_MAJOR=$PG_ACTIVE_MAJOR"
        echo "PG_MISSING"
        exit 0
      fi
      ${buildStartResolvedPgRootSh("$PGDATA")}
      ${ensureDbBlock}
      echo "PG_MAJOR=$PG_ACTIVE_MAJOR"
      echo "PG_OK"
      `;
    } else {
      const mountCases = SUPPORTED_PG_MAJORS.map(
        (m) => `${m})\n${buildEnsurePgMountSh(m, { setActiveSymlink: true })}\n;;`
      ).join("\n");
      mountScript = `
      set -e
      mkdir -p /data/databases/postgres
      PG_ACTIVE_MAJOR=${DEFAULT_PG_MAJOR}
      if [ -f /data/databases/postgres/17/main/PG_VERSION ] && [ ! -f /data/databases/postgres/${DEFAULT_PG_MAJOR}/main/PG_VERSION ]; then
        PG_ACTIVE_MAJOR=17
      elif [ ! -b /dev/wdh ] && [ ! -x /opt/postgres-19/bin/pg-start ] && [ ! -x /opt/postgres-19/usr/lib/postgresql/19/bin/postgres ]; then
        if [ -b /dev/wdg ] || [ -x /opt/postgres-18/bin/pg-start ] || [ -x /opt/postgres-18/usr/lib/postgresql/18/bin/postgres ]; then
          PG_ACTIVE_MAJOR=18
        elif [ -b /dev/wdf ] || [ -x /opt/postgres-17/bin/pg-start ] || [ -x /opt/postgres/bin/pg-start ] || [ -x /opt/postgres/usr/lib/postgresql/17/bin/postgres ]; then
          PG_ACTIVE_MAJOR=17
        fi
      fi
      PGDATA="/data/databases/postgres/$PG_ACTIVE_MAJOR/main"
      ${buildStopOtherPgMajorsSh("$PG_ACTIVE_MAJOR")}
      case "$PG_ACTIVE_MAJOR" in
        ${mountCases}
      esac
      if [ -z "$PG_RESOLVED_ROOT" ]; then
        echo "PG_MAJOR=$PG_ACTIVE_MAJOR"
        echo "PG_MISSING"
        exit 0
      fi
      ${buildStartResolvedPgRootSh("$PGDATA")}
      ${ensureDbBlock}
      echo "PG_MAJOR=$PG_ACTIVE_MAJOR"
      echo "PG_OK"
      `;
    }

    const mountRes = await ctx.runExec(mountScript, "startPostgres");
    const stdout = String(mountRes.stdout || "");
    const majorMatch = /^PG_MAJOR=(\d+)\s*$/m.exec(stdout);
    const resolvedMajor =
      parsePgMajor(majorMatch ? majorMatch[1] : null) ??
      knownMajor ??
      parsePgMajor(ctx.bootedPgMajor) ??
      DEFAULT_PG_MAJOR;

    if (stdout.includes("PG_MISSING")) {
      const errDev = getPostgresDeviceForMajor(resolvedMajor);
      const errMount = getPostgresMountDirForMajor(resolvedMajor);
      throw new Error(
        `PostgreSQL ${resolvedMajor} disk (${errDev}) is not attached or ${errMount} is unavailable.`
      );
    }
    if (mountRes.code !== 0 || !stdout.includes("PG_OK")) {
      throw new Error(mountRes.stderr || stdout || `Failed to start PostgreSQL ${resolvedMajor}`);
    }

    if (skipInspect) {
      return { ok: true, pgMajor: resolvedMajor, db: null };
    }
    const db = await ctx.inspectDatabaseInternal();
    return { ok: true, pgMajor: resolvedMajor, db };
  }

  async function _stopPostgresInternal({ pgMajor = null, skipInspect = false } = {}) {
    ctx.assertNotDisposed("stopPostgres");
    const targetMajor = parsePgMajor(pgMajor);
    ctx.log(targetMajor ? `Stopping PostgreSQL ${targetMajor}...` : "Stopping PostgreSQL...");

    const stopScript =
      targetMajor !== null
        ? buildPgStopMajorSh(targetMajor)
        : `
      ${[...SUPPORTED_PG_MAJORS].reverse().map((m) => buildPgStopMajorSh(m)).join("\n")}
      if [ -x ${POSTGRES_MOUNT_DIR}/bin/pg-stop ]; then
        ${POSTGRES_MOUNT_DIR}/bin/pg-stop /data/databases/postgres/17/main || true
      fi
      if pgrep -x postgres >/dev/null 2>&1; then
        pkill -TERM postgres 2>/dev/null || true
      fi
      `;

    await ctx.runExec(stopScript, "stopPostgres");
    if (skipInspect) {
      return { ok: true, db: null };
    }
    const db = await ctx.inspectDatabaseInternal();
    return { ok: true, db };
  }

  async function _migratePostgresVersionInternal({
    fromMajor,
    toMajor,
    mode = "auto",
    dbName = null,
    onStep = null,
  } = {}) {
    ctx.assertNotDisposed("migratePostgresVersion");
    const srcMajor = parsePgMajor(fromMajor);
    const dstMajor = parsePgMajor(toMajor);
    if (srcMajor === null || dstMajor === null) {
      throw new Error("PostgreSQL major versions must be 17, 18, or 19");
    }
    if (srcMajor === dstMajor) {
      throw new Error(`Source and target PostgreSQL versions are identical (${srcMajor})`);
    }
    if (!new Set(["auto", "migrate", "fresh", "existing"]).has(mode)) {
      throw new Error(`Invalid PostgreSQL migration mode (${String(mode)})`);
    }

    const rawDbName =
      dbName !== null && dbName !== undefined ? dbName : ctx.getDbName(ctx.state.activeProject);
    const targetDbName = validatePostgresDbName(rawDbName);
    const emitStep = (msg) => {
      if (typeof onStep === "function" && !ctx.isControllerDisposed()) {
        try {
          onStep(String(msg || ""));
        } catch {}
      }
    };

    const srcData = getPostgresDataDirForMajor(srcMajor);
    const dstData = getPostgresDataDirForMajor(dstMajor);
    const srcMount = getPostgresMountDirForMajor(srcMajor);
    const dstMount = getPostgresMountDirForMajor(dstMajor);
    const dumperMajor = Math.max(srcMajor, dstMajor);
    const dumperMount = getPostgresMountDirForMajor(dumperMajor);
    const dumpPath = `/tmp/phx_pg_migrate_${srcMajor}_to_${dstMajor}.sql`;

    let effectiveMode = mode;
    if (mode === "auto") {
      const probeRes = await ctx.runExec(
        `
        SRC_EXISTS=0; [ -f ${shQuote(`${srcData}/PG_VERSION`)} ] && SRC_EXISTS=1
        DST_EXISTS=0; [ -f ${shQuote(`${dstData}/PG_VERSION`)} ] && DST_EXISTS=1
        echo "SRC_EXISTS=$SRC_EXISTS"
        echo "DST_EXISTS=$DST_EXISTS"
        `,
        "migratePostgresProbe"
      );
      const out = String(probeRes.stdout || "");
      const srcExists = /^SRC_EXISTS=1$/m.test(out);
      const dstExists = /^DST_EXISTS=1$/m.test(out);
      if (dstExists) {
        effectiveMode = "existing";
      } else if (srcExists && !ctx.state.activeProject?.dbDeleted) {
        effectiveMode = "migrate";
      } else {
        effectiveMode = "fresh";
      }
    }

    ctx.log(
      `Switching PostgreSQL ${srcMajor} -> ${dstMajor} (mode=${effectiveMode}, db=${targetDbName})...`
    );

    const rollbackToSource = async (reason) => {
      if (ctx.isControllerDisposed()) return;
      ctx.log(`Rolling back PostgreSQL switch to ${srcMajor} (${reason})...`);
      await ctx
        .runExec(
          `
          rm -f -- ${shQuote(dumpPath)}
          ${buildPgStopMajorSh(dstMajor)}
          ${buildEnsurePgMountSh(srcMajor, { setActiveSymlink: true })}
          if [ -n "$PG_RESOLVED_ROOT" ]; then
            PGDATA=${shQuote(srcData)}
            ${buildStartResolvedPgRootSh("$PGDATA")}
          fi
          `,
          "migratePostgresRollback"
        )
        .catch(() => {});
    };

    let stoppedSource = false;

    try {
      if (effectiveMode === "migrate") {
        emitStep(`Mounting PostgreSQL ${srcMajor} and PostgreSQL ${dstMajor}`);
        const mountBothRes = await ctx.runExec(
          `
          set -e
          ${buildEnsurePgMountSh(srcMajor, { setActiveSymlink: false })}
          SRC_ROOT="$PG_RESOLVED_ROOT"
          ${buildEnsurePgMountSh(dstMajor, { setActiveSymlink: false })}
          DST_ROOT="$PG_RESOLVED_ROOT"
          if [ -z "$SRC_ROOT" ]; then
            echo "MISSING_SRC"
            exit 0
          fi
          if [ -z "$DST_ROOT" ]; then
            echo "MISSING_DST"
            exit 0
          fi
          echo "MOUNT_BOTH_OK"
          `,
          "migratePostgresMountBoth"
        );
        const mountOut = String(mountBothRes.stdout || "");
        if (mountOut.includes("MISSING_DST")) {
          throw new Error(
            `PostgreSQL ${dstMajor} disk (${getPostgresDeviceForMajor(dstMajor)}) is not attached or ${dstMount} is unavailable.`
          );
        }
        if (mountOut.includes("MISSING_SRC")) {
          throw new Error(
            `PostgreSQL ${srcMajor} disk (${getPostgresDeviceForMajor(srcMajor)}) is not attached or ${srcMount} is unavailable.`
          );
        }
        if (mountBothRes.code !== 0 || !mountOut.includes("MOUNT_BOTH_OK")) {
          throw new Error(
            mountBothRes.stderr || mountOut || `Failed to mount PostgreSQL ${srcMajor} and ${dstMajor}`
          );
        }

        emitStep(`Dumping ${targetDbName} from PostgreSQL ${srcMajor}`);
        const dumpRes = await ctx.runExec(
          `
          set -e
          PG_ACTIVE_MAJOR=${srcMajor}
          PGDATA=${shQuote(srcData)}
          TARGET_DB=${shQuote(targetDbName)}
          DUMP_PATH=${shQuote(dumpPath)}
          ${buildStopOtherPgMajorsSh("$PG_ACTIVE_MAJOR")}
          PG_RESOLVED_ROOT=${shQuote(srcMount)}
          if [ ! -x "$PG_RESOLVED_ROOT/bin/pg-start" ] && [ -x ${shQuote(POSTGRES_MOUNT_DIR)}/bin/pg-start ]; then
            PG_RESOLVED_ROOT=${shQuote(POSTGRES_MOUNT_DIR)}
          fi
          ${buildStartResolvedPgRootSh("$PGDATA")}
          DUMPER_BIN=${shQuote(`${dumperMount}/bin/pg_dump`)}
          if [ ! -x "$DUMPER_BIN" ]; then
            echo "PostgreSQL ${dumperMajor} pg_dump unavailable at $DUMPER_BIN" >&2
            exit 1
          fi
          rm -f -- "$DUMP_PATH"
          (umask 077; "$DUMPER_BIN" -h 127.0.0.1 -p 5432 -U postgres --no-owner --no-acl -d "$TARGET_DB" > "$DUMP_PATH")
          if [ ! -s "$DUMP_PATH" ]; then
            rm -f -- "$DUMP_PATH"
            echo "PostgreSQL ${dumperMajor} pg_dump produced an empty migration dump" >&2
            exit 1
          fi
          echo "DUMP_OK"
          `,
          "migratePostgresDump"
        );
        if (dumpRes.code !== 0 || !String(dumpRes.stdout || "").includes("DUMP_OK")) {
          throw new Error(
            dumpRes.stderr?.trim() ||
              dumpRes.stdout?.trim() ||
              `Failed to dump ${targetDbName} from PostgreSQL ${srcMajor}`
          );
        }

        emitStep(`Stopping PostgreSQL ${srcMajor}`);
        stoppedSource = true;
        const stopSrcRes = await ctx.runExec(
          `set -e\n${buildPgStopMajorSh(srcMajor)}`,
          "migratePostgresStopSource"
        );
        if (stopSrcRes.code !== 0) {
          throw new Error(stopSrcRes.stderr?.trim() || `Failed to stop PostgreSQL ${srcMajor}`);
        }

        emitStep(`Starting PostgreSQL ${dstMajor} and restoring ${targetDbName}`);
        const restoreRes = await ctx.runExec(
          `
          set -e
          PGDATA=${shQuote(dstData)}
          TARGET_DB=${shQuote(targetDbName)}
          DUMP_PATH=${shQuote(dumpPath)}
          ${buildEnsurePgMountSh(dstMajor, { setActiveSymlink: true })}
          if [ -z "$PG_RESOLVED_ROOT" ]; then
            echo "PostgreSQL ${dstMajor} mount unavailable" >&2
            exit 1
          fi
          ${buildStartResolvedPgRootSh("$PGDATA")}
          ${buildPgDropDbSh(targetDbName, { pgRoot: dstMount })}
          ${buildPgEnsureDbSh(targetDbName, { pgRoot: dstMount })}
          ${shQuote(`${dstMount}/bin/psql`)} -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 5432 -U postgres -d "$TARGET_DB" -f "$DUMP_PATH"
          rm -f -- "$DUMP_PATH"
          sync 2>/dev/null || true
          echo "MIGRATE_OK"
          `,
          "migratePostgresRestore"
        );
        if (restoreRes.code !== 0 || !String(restoreRes.stdout || "").includes("MIGRATE_OK")) {
          throw new Error(
            restoreRes.stderr?.trim() ||
              restoreRes.stdout?.trim() ||
              `Failed to restore ${targetDbName} into PostgreSQL ${dstMajor}`
          );
        }
      } else {
        emitStep(`Mounting PostgreSQL ${dstMajor}`);
        const mountDstRes = await ctx.runExec(
          `
          set -e
          ${buildEnsurePgMountSh(dstMajor, { setActiveSymlink: false })}
          if [ -z "$PG_RESOLVED_ROOT" ]; then
            echo "MISSING_DST"
            exit 0
          fi
          echo "MOUNT_DST_OK"
          `,
          "migratePostgresMountTarget"
        );
        const mountDstOut = String(mountDstRes.stdout || "");
        if (mountDstOut.includes("MISSING_DST")) {
          throw new Error(
            `PostgreSQL ${dstMajor} disk (${getPostgresDeviceForMajor(dstMajor)}) is not attached or ${dstMount} is unavailable.`
          );
        }
        if (mountDstRes.code !== 0 || !mountDstOut.includes("MOUNT_DST_OK")) {
          throw new Error(
            mountDstRes.stderr || mountDstOut || `Failed to mount PostgreSQL ${dstMajor}`
          );
        }

        emitStep(`Stopping PostgreSQL ${srcMajor}`);
        stoppedSource = true;
        const stopRes = await ctx.runExec(
          `
          set -e
          PG_ACTIVE_MAJOR=${dstMajor}
          ${buildPgStopMajorSh(srcMajor)}
          ${buildStopOtherPgMajorsSh("$PG_ACTIVE_MAJOR")}
          `,
          "migratePostgresStopSource"
        );
        if (stopRes.code !== 0) {
          throw new Error(stopRes.stderr?.trim() || `Failed to stop PostgreSQL ${srcMajor}`);
        }

        emitStep(`Starting PostgreSQL ${dstMajor}`);
        const dbSetupBlock =
          effectiveMode === "fresh"
            ? `${buildPgDropDbSh(targetDbName, { pgRoot: dstMount })}\n${buildPgEnsureDbSh(targetDbName, { pgRoot: dstMount })}`
            : !ctx.state.activeProject?.dbDeleted
              ? buildPgEnsureDbSh(targetDbName, { pgRoot: dstMount })
              : "";

        const startDstRes = await ctx.runExec(
          `
          set -e
          PGDATA=${shQuote(dstData)}
          ${buildEnsurePgMountSh(dstMajor, { setActiveSymlink: true })}
          if [ -z "$PG_RESOLVED_ROOT" ]; then
            echo "PostgreSQL ${dstMajor} mount unavailable" >&2
            exit 1
          fi
          ${buildStartResolvedPgRootSh("$PGDATA")}
          ${dbSetupBlock}
          sync 2>/dev/null || true
          echo "SWITCH_OK"
          `,
          "migratePostgresStartTarget"
        );
        if (startDstRes.code !== 0 || !String(startDstRes.stdout || "").includes("SWITCH_OK")) {
          throw new Error(
            startDstRes.stderr?.trim() ||
              startDstRes.stdout?.trim() ||
              `Failed to start PostgreSQL ${dstMajor}`
          );
        }
      }

      return {
        ok: true,
        fromMajor: srcMajor,
        toMajor: dstMajor,
        mode: effectiveMode,
        migrated: effectiveMode === "migrate",
      };
    } catch (err) {
      if (err?.code === "WORKSPACE_DISPOSED") throw err;
      if (stoppedSource) {
        await rollbackToSource(err?.message || String(err));
      }
      throw new Error(
        `PostgreSQL ${srcMajor} -> ${dstMajor} switch failed (${err?.message || err})${
          stoppedSource ? `; restored PostgreSQL ${srcMajor}` : ""
        }`
      );
    } finally {
      if (!ctx.isControllerDisposed()) {
        await ctx
          .runExec(`rm -f -- ${shQuote(dumpPath)}`, "migratePostgresCleanupDump")
          .catch(() => {});
      }
    }
  }

  return {
    _startPostgresInternal,
    _stopPostgresInternal,
    _migratePostgresVersionInternal,
  };
}
