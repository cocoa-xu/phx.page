// ============================================================================
// Isolated PostgreSQL 17 HA Guest Command Builders (Pure / Zero DOM)
// ============================================================================
// Builds base64-wrapped shell scripts executed as root -> su -s /bin/sh postgres
// with a minimal PG17 PATH/LD_LIBRARY_PATH (NEVER sourcing /opt/postgres/bin/pg-env.sh).
// Keeps HA clusters isolated at <haBase>/ha/<clusterId>/current on port 5433
// with private 0700 Unix socket /run/phx_ha/<clusterId> and external lineage
// stamp at <haRoot>/lineage_<nodeId>.json (D5).

import { CLUSTER_ID_RE, NODE_ID_RE } from "./core/jcs_and_ids.js";
import { isValidClusterPgDbName, POSTGRES_HA_APP_PORT } from "./mesh_codec.js";

const PG_BIN = "/opt/postgres/usr/lib/postgresql/17/bin";
const PG_LIB = "/opt/postgres/lib:/opt/postgres/usr/lib/postgresql/17/lib";
const SAFE_PATH_RE = /^\/[A-Za-z0-9_./-]{1,128}$/;
const SAFE_LSN_RE = /^[0-9A-Fa-f]{1,8}\/[0-9A-Fa-f]{1,8}$/;
const SAFE_SYSID_RE = /^[0-9]{1,32}$/;
const SAFE_SYNC_APP_RE = /^[a-z0-9_]{1,48}$/;

function toBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function assertClusterId(cid) {
  if (typeof cid !== "string" || !CLUSTER_ID_RE.test(cid)) throw new Error("Invalid clusterId");
  return cid;
}

function assertNodeId(nid) {
  if (typeof nid !== "string" || !NODE_ID_RE.test(nid)) throw new Error("Invalid nodeId");
  return nid;
}

function assertDbName(name) {
  if (!isValidClusterPgDbName(name)) throw new Error("Invalid HA database name");
  return name;
}

function assertHaBase(base) {
  const p = typeof base === "string" && base.trim() ? base.trim() : "/data/databases/postgres/17";
  if (!SAFE_PATH_RE.test(p) || p.includes("..")) throw new Error("Invalid haBase path");
  return p.replace(/\/+$/, "");
}

function sqlLiteral(val) {
  return `'${String(val).replace(/'/g, "''")}'`;
}

export function haPaths(clusterId, haBase = "/data/databases/postgres/17") {
  const cid = assertClusterId(clusterId);
  const base = assertHaBase(haBase);
  const root = `${base}/ha/${cid}`;
  return {
    root,
    current: `${root}/current`,
    sockDir: `/run/phx_ha/${cid}`,
    pgpass: `${root}/repl.pgpass`,
    logFile: `${root}/postgres.log`,
    lineagePath: (nodeId) => `${root}/lineage_${assertNodeId(nodeId)}.json`,
  };
}

function rootPreamble(paths) {
  return [
    "set -eu",
    "grep -q '^postgres:' /etc/group 2>/dev/null || echo 'postgres:x:115:' >> /etc/group",
    "grep -q '^postgres:' /etc/passwd 2>/dev/null || echo 'postgres:x:115:115:PostgreSQL administrator:/tmp:/bin/sh' >> /etc/passwd",
    "PG_UID=$(id -u postgres); PG_GID=$(id -g postgres)",
    "mkdir -p /usr/lib/postgresql /usr/share/postgresql",
    "[ -e /usr/lib/postgresql/17 ] || ln -sf /opt/postgres/usr/lib/postgresql/17 /usr/lib/postgresql/17",
    "[ -e /usr/share/postgresql/17 ] || ln -sf /opt/postgres/usr/share/postgresql/17 /usr/share/postgresql/17",
    `mkdir -p "${paths.root}" "${paths.sockDir}"`,
    `d="${paths.root}"; while [ "$d" != "/" ] && [ "$d" != "." ] && [ "$d" != "/tmp" ]; do chmod a+rx "$d" 2>/dev/null || true; d=$(dirname "$d"); done`,
    `chown "$PG_UID:$PG_GID" "${paths.root}" "${paths.sockDir}"`,
    `chmod 0700 "${paths.sockDir}"`,
  ].join("\n");
}

function wrapAsPostgresScript(paths, pgBody) {
  const innerB64 = toBase64(
    [
      "set -eu",
      `export PATH="${PG_BIN}:/usr/bin:/bin"`,
      `export LD_LIBRARY_PATH="${PG_LIB}"`,
      "export HOME=/tmp USER=postgres LOGNAME=postgres LC_ALL=C.UTF-8 LANG=C.UTF-8",
      "unset PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE PGPASSFILE",
      pgBody,
    ].join("\n")
  );
  return [
    rootPreamble(paths),
    `SCRIPT="/tmp/phx_ha_step_$$.sh"`,
    `trap 'rm -f "$SCRIPT"' EXIT`,
    `printf '%s' '${innerB64}' | base64 -d > "$SCRIPT"`,
    `chown "$PG_UID:$PG_GID" "$SCRIPT"`,
    `chmod 0700 "$SCRIPT"`,
    `setpriv --reuid="$PG_UID" --regid="$PG_GID" --clear-groups sh "$SCRIPT"`,
  ].join("\n");
}

export function renderPhxHaConf({
  sockDir,
  shmWritable = true,
  useTmpfs = false,
  syncStandbyName = "",
  primaryConninfo = "",
  port = POSTGRES_HA_APP_PORT,
}) {
  const walBudget = useTmpfs ? "16MB" : "64MB";
  const dsm = shmWritable ? "posix" : "mmap";
  const syncLine =
    syncStandbyName && SAFE_SYNC_APP_RE.test(syncStandbyName)
      ? `synchronous_standby_names = 'FIRST 1 ("${syncStandbyName}")'`
      : `synchronous_standby_names = ''`;
  const lines = [
    "# Managed by phx.page DB HA controller",
    `listen_addresses = '127.0.0.1'`,
    `port = ${port}`,
    `unix_socket_directories = '${sockDir}'`,
    `unix_socket_permissions = 0700`,
    `dynamic_shared_memory_type = '${dsm}'`,
    `shared_buffers = '${useTmpfs ? "32MB" : "64MB"}'`,
    `max_connections = 96`,
    `superuser_reserved_connections = 4`,
    `wal_level = 'replica'`,
    `wal_log_hints = on`,
    `max_wal_senders = 16`,
    `max_replication_slots = 16`,
    `max_slot_wal_keep_size = '${walBudget}'`,
    `wal_keep_size = '${walBudget}'`,
    `hot_standby = on`,
    `hot_standby_feedback = on`,
    `synchronous_commit = on`,
    `jit = off`,
    syncLine,
  ];
  if (primaryConninfo) {
    lines.push(`primary_conninfo = ${sqlLiteral(primaryConninfo)}`);
    lines.push(`recovery_target_timeline = 'latest'`);
  }
  return `${lines.join("\n")}\n`;
}

export function renderPhxHbaConf(dbName) {
  const db = assertDbName(dbName);
  return [
    "# Managed by phx.page DB HA controller",
    "local   all             postgres                                peer",
    `host    ${db}           phx_app         127.0.0.1/32            scram-sha-256`,
    "host    replication     phx_repl        127.0.0.1/32            scram-sha-256",
    "host    postgres        phx_repl        127.0.0.1/32            scram-sha-256",
  ].join("\n") + "\n";
}

export function buildProbeBinariesCmd() {
  return [
    "set -eu",
    `export PATH="${PG_BIN}:/usr/bin:/bin"`,
    `export LD_LIBRARY_PATH="${PG_LIB}"`,
    "for b in postgres pg_ctl initdb psql pg_dump pg_restore pg_basebackup pg_verifybackup pg_rewind pg_controldata pg_waldump; do",
    '  "$b" --version >/dev/null',
    "done",
    'SHM_OK=0; if [ -w /dev/shm ]; then SHM_OK=1; fi',
    'printf "PHX_HA_PROBE_OK shm=%s\\n" "$SHM_OK"',
  ].join("\n");
}

export function buildInitHaPrimaryCmd({
  clusterId,
  dbName,
  haBase,
  appScramVerifier,
  replScramVerifier,
  shmWritable = true,
  useTmpfs = false,
  sourceMainDbName = "",
}) {
  const paths = haPaths(clusterId, haBase);
  const db = assertDbName(dbName);
  const revDir = `${paths.root}/rev_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const confB64 = toBase64(renderPhxHaConf({ sockDir: paths.sockDir, shmWritable, useTmpfs }));
  const hbaB64 = toBase64(renderPhxHbaConf(db));
  const initSqlB64 = toBase64([
    `DO $$ BEGIN`,
    `  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'phx_app') THEN`,
    `    CREATE ROLE phx_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD ${sqlLiteral(appScramVerifier)};`,
    `  ELSE`,
    `    ALTER ROLE phx_app WITH PASSWORD ${sqlLiteral(appScramVerifier)};`,
    `  END IF;`,
    `  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'phx_repl') THEN`,
    `    CREATE ROLE phx_repl LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD ${sqlLiteral(replScramVerifier)};`,
    `  ELSE`,
    `    ALTER ROLE phx_repl WITH PASSWORD ${sqlLiteral(replScramVerifier)};`,
    `  END IF;`,
    `END $$;`,
    `GRANT EXECUTE ON FUNCTION pg_catalog.pg_ls_dir(text, boolean, boolean), pg_catalog.pg_stat_file(text, boolean), pg_catalog.pg_read_binary_file(text), pg_catalog.pg_read_binary_file(text, bigint, bigint, boolean) TO phx_repl;`,
    `SELECT 'CREATE DATABASE "${db}" OWNER phx_app' WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = ${sqlLiteral(db)})\\gexec`,
  ].join("\n"));

  const dumpRestoreLines = sourceMainDbName
    ? [
        `DUMP="/tmp/phx_ha_seed_${clusterId}.sql"`,
        `trap 'rm -f "$DUMP"' EXIT`,
        `PGPASSWORD=postgres pg_dump -h 127.0.0.1 -p 5432 -U postgres --no-owner --no-acl ${sqlLiteral(sourceMainDbName)} > "$DUMP"`,
        `psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d "${db}" -v ON_ERROR_STOP=1 -f "$DUMP" >/dev/null`,
        `psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d "${db}" -v ON_ERROR_STOP=1 -c "ALTER SCHEMA public OWNER TO phx_app; DO \\$\\$ DECLARE r RECORD; BEGIN FOR r IN SELECT tablename FROM pg_tables WHERE schemaname='public' LOOP EXECUTE format('ALTER TABLE public.%I OWNER TO phx_app', r.tablename); END LOOP; FOR r IN SELECT sequencename FROM pg_sequences WHERE schemaname='public' LOOP EXECUTE format('ALTER SEQUENCE public.%I OWNER TO phx_app', r.sequencename); END LOOP; FOR r IN SELECT table_name FROM information_schema.views WHERE table_schema='public' LOOP EXECUTE format('ALTER VIEW public.%I OWNER TO phx_app', r.table_name); END LOOP; END \\$\\$; GRANT ALL ON ALL TABLES IN SCHEMA public TO phx_app; GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO phx_app;" >/dev/null`,
        `rm -f "$DUMP"`,
      ]
    : [];

  return wrapAsPostgresScript(
    paths,
    [
      `initdb -D "${revDir}" --username=postgres --encoding=UTF8 --locale=C.UTF-8 --data-checksums --wal-segsize=8 >/dev/null`,
      `printf "\\ninclude_if_exists = 'phx_ha.conf'\\n" >> "${revDir}/postgresql.conf"`,
      `printf '%s' '${confB64}' | base64 -d > "${revDir}/phx_ha.conf"`,
      `printf '%s' '${hbaB64}' | base64 -d > "${revDir}/pg_hba.conf"`,
      `chmod 0600 "${revDir}/phx_ha.conf" "${revDir}/pg_hba.conf"`,
      `ln -sfn "${revDir}" "${paths.current}"`,
      `pg_ctl -D "${paths.current}" -l "${paths.logFile}" -w start >/dev/null`,
      `printf '%s' '${initSqlB64}' | base64 -d | psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -v ON_ERROR_STOP=1 >/dev/null`,
      ...dumpRestoreLines,
      `psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -tAc "CHECKPOINT; SELECT json_build_object('systemId', (SELECT system_identifier::text FROM pg_control_system()), 'timeline', (SELECT timeline_id FROM pg_control_checkpoint()), 'flushLsn', pg_current_wal_flush_lsn()::text);"`,
    ].join("\n")
  );
}

export function buildRenderHaConfigCmd({
  clusterId,
  haBase,
  dbName,
  shmWritable = true,
  useTmpfs = false,
  syncStandbyName = "",
  primaryConninfo = "",
  isStandby = false,
  replPassword = "",
  reload = true,
}) {
  const paths = haPaths(clusterId, haBase);
  const confB64 = toBase64(
    renderPhxHaConf({ sockDir: paths.sockDir, shmWritable, useTmpfs, syncStandbyName, primaryConninfo })
  );
  const hbaB64 = toBase64(renderPhxHbaConf(dbName));
  const pgpassLines = replPassword
    ? [
        `printf '%s' '${toBase64(`127.0.0.1:*:*:phx_repl:${replPassword}\n`)}' | base64 -d > "${paths.pgpass}"`,
        `chmod 0600 "${paths.pgpass}"`,
      ]
    : [];
  return wrapAsPostgresScript(
    paths,
    [
      ...pgpassLines,
      `grep -q "include_if_exists = 'phx_ha.conf'" "${paths.current}/postgresql.conf" 2>/dev/null || printf "\\ninclude_if_exists = 'phx_ha.conf'\\n" >> "${paths.current}/postgresql.conf"`,
      `printf '%s' '${confB64}' | base64 -d > "${paths.current}/phx_ha.conf"`,
      `printf '%s' '${hbaB64}' | base64 -d > "${paths.current}/pg_hba.conf"`,
      `chmod 0600 "${paths.current}/phx_ha.conf" "${paths.current}/pg_hba.conf"`,
      isStandby ? `touch "${paths.current}/standby.signal"` : `rm -f "${paths.current}/standby.signal"`,
      reload ? `pg_ctl -D "${paths.current}" status >/dev/null 2>&1 && pg_ctl -D "${paths.current}" reload >/dev/null || true` : "true",
      `echo "PHX_HA_CONFIG_OK"`,
    ].join("\n")
  );
}

export function buildRotateAppVerifierCmd({ clusterId, haBase, appScramVerifier }) {
  const paths = haPaths(clusterId, haBase);
  const sqlB64 = toBase64(
    `BEGIN; SET LOCAL synchronous_commit = local; ALTER ROLE phx_app WITH PASSWORD ${sqlLiteral(appScramVerifier)}; COMMIT;`
  );
  return wrapAsPostgresScript(
    paths,
    [
      `printf '%s' '${sqlB64}' | base64 -d | psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -v ON_ERROR_STOP=1 >/dev/null`,
      `echo "PHX_HA_VERIFIER_OK"`,
    ].join("\n")
  );
}

export function buildStartHaPgCmd({ clusterId, haBase }) {
  const paths = haPaths(clusterId, haBase);
  return wrapAsPostgresScript(
    paths,
    [
      `pg_ctl -D "${paths.current}" status >/dev/null 2>&1 || pg_ctl -D "${paths.current}" -l "${paths.logFile}" -w start >/dev/null`,
      `echo "PHX_HA_STARTED"`,
    ].join("\n")
  );
}

export function buildStopHaPgCmd({ clusterId, haBase, mode = "fast" }) {
  const paths = haPaths(clusterId, haBase);
  const stopMode = mode === "immediate" ? "immediate" : "fast";
  return wrapAsPostgresScript(
    paths,
    [
      `if [ -d "${paths.current}" ] && pg_ctl -D "${paths.current}" status >/dev/null 2>&1; then`,
      `  pg_ctl -D "${paths.current}" -m ${stopMode} -w -t 15 stop >/dev/null`,
      `fi`,
      `for i in 1 2 3 4 5 6 7 8 9 10; do [ -f "${paths.current}/postmaster.pid" ] || break; sleep 0.1; done`,
      `if [ -d "${paths.current}" ]; then`,
      `  CTRL=$(pg_controldata "${paths.current}")`,
      `  STATE=$(printf '%s\\n' "$CTRL" | awk -F': *' '/Database cluster state/{print $2; exit}')`,
      `  SYSID=$(printf '%s\\n' "$CTRL" | awk -F': *' '/Database system identifier/{print $2; exit}')`,
      `  TL=$(printf '%s\\n' "$CTRL" | awk -F': *' '/TimeLineID/{print $2; exit}')`,
      `  LSN=$(printf '%s\\n' "$CTRL" | awk -F': *' '/Latest checkpoint location/{print $2; exit}')`,
      `  printf '{"stopped":true,"state":"%s","systemId":"%s","timeline":%s,"checkpointLsn":"%s"}\\n' "$STATE" "$SYSID" "${'${TL:-0}'}" "$LSN"`,
      `else`,
      `  printf '{"stopped":true,"state":"missing","systemId":"","timeline":0,"checkpointLsn":""}\\n'`,
      `fi`,
    ].join("\n")
  );
}

export function buildBasebackupReplicaCmd({
  clusterId,
  nodeId,
  haBase,
  replPort,
  replPassword,
  expectedSystemId,
  dbName,
  shmWritable = true,
  useTmpfs = false,
}) {
  const paths = haPaths(clusterId, haBase);
  const nid = assertNodeId(nodeId);
  if (!Number.isInteger(replPort) || replPort < 1024 || replPort > 65535) throw new Error("Invalid replPort");
  if (!SAFE_SYSID_RE.test(String(expectedSystemId || ""))) throw new Error("Invalid expectedSystemId");
  const slotName = `phx_slot_${nid}`;
  const appName = `rep_${nid}`;
  const revDir = `${paths.root}/rev_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const conninfo = `host=127.0.0.1 port=${replPort} user=phx_repl application_name=${appName} passfile=${paths.pgpass}`;
  const confB64 = toBase64(
    renderPhxHaConf({ sockDir: paths.sockDir, shmWritable, useTmpfs, primaryConninfo: conninfo })
  );
  const hbaB64 = toBase64(renderPhxHbaConf(dbName));
  const pgpassB64 = toBase64(`127.0.0.1:*:*:phx_repl:${replPassword}\n`);

  return wrapAsPostgresScript(
    paths,
    [
      `printf '%s' '${pgpassB64}' | base64 -d > "${paths.pgpass}"`,
      `chmod 0600 "${paths.pgpass}"`,
      `PGPASSFILE="${paths.pgpass}" pg_basebackup -h 127.0.0.1 -p ${replPort} -U phx_repl -D "${revDir}" -R -X stream -C -S "${slotName}" --checkpoint=fast --manifest-checksums=SHA256`,
      `pg_verifybackup "${revDir}" >/dev/null`,
      `SYSID=$(pg_controldata "${revDir}" | awk -F': *' '/Database system identifier/{print $2; exit}')`,
      `if [ "$SYSID" != "${expectedSystemId}" ]; then rm -rf "${revDir}"; echo "SYSTEM_ID_MISMATCH:$SYSID" >&2; exit 2; fi`,
      `grep -q "include_if_exists = 'phx_ha.conf'" "${revDir}/postgresql.conf" 2>/dev/null || printf "\\ninclude_if_exists = 'phx_ha.conf'\\n" >> "${revDir}/postgresql.conf"`,
      `printf '%s' '${confB64}' | base64 -d > "${revDir}/phx_ha.conf"`,
      `printf '%s' '${hbaB64}' | base64 -d > "${revDir}/pg_hba.conf"`,
      `chmod 0600 "${revDir}/phx_ha.conf" "${revDir}/pg_hba.conf"`,
      `touch "${revDir}/standby.signal"`,
      `if [ -d "${paths.current}" ] && pg_ctl -D "${paths.current}" status >/dev/null 2>&1; then pg_ctl -D "${paths.current}" -m fast -w stop >/dev/null; fi`,
      `ln -sfn "${revDir}" "${paths.current}"`,
      `pg_ctl -D "${paths.current}" -l "${paths.logFile}" -w start >/dev/null`,
      `printf '{"seeded":true,"systemId":"%s","revDir":"%s"}\\n' "$SYSID" "${revDir}"`,
    ].join("\n")
  );
}

export function buildCheckSwitchoverReadyCmd({ clusterId, haBase, shutdownCheckpointLsn }) {
  const paths = haPaths(clusterId, haBase);
  if (!SAFE_LSN_RE.test(String(shutdownCheckpointLsn || ""))) throw new Error("Invalid shutdownCheckpointLsn");
  return wrapAsPostgresScript(
    paths,
    `psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -tAc "CHECKPOINT; SELECT json_build_object('checkpointLsn', (SELECT checkpoint_lsn::text FROM pg_control_checkpoint()), 'replayLsn', pg_last_wal_replay_lsn()::text, 'matched', ((SELECT checkpoint_lsn FROM pg_control_checkpoint()) = '${shutdownCheckpointLsn}'::pg_lsn));"`
  );
}

export function buildPromoteReplicaCmd({
  clusterId,
  haBase,
  dbName = "",
  shmWritable = true,
  useTmpfs = false,
  appScramVerifier,
  peerNodeIds = [],
}) {
  const paths = haPaths(clusterId, haBase);
  const confB64 = toBase64(renderPhxHaConf({ sockDir: paths.sockDir, shmWritable, useTmpfs }));
  const hbaLines = dbName
    ? [`printf '%s' '${toBase64(renderPhxHbaConf(dbName))}' | base64 -d > "${paths.current}/pg_hba.conf"`, `chmod 0600 "${paths.current}/pg_hba.conf"`]
    : [];
  const slotSql = (peerNodeIds || [])
    .filter((id) => NODE_ID_RE.test(id))
    .map(
      (id) =>
        `SELECT pg_create_physical_replication_slot('phx_slot_${id}') WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = 'phx_slot_${id}');`
    )
    .join("\n");
  const sqlB64 = toBase64([
    "CHECKPOINT;",
    `BEGIN; SET LOCAL synchronous_commit = local; ALTER ROLE phx_app WITH PASSWORD ${sqlLiteral(appScramVerifier)}; COMMIT;`,
    slotSql,
    `SELECT json_build_object('systemId', (SELECT system_identifier::text FROM pg_control_system()), 'timeline', (SELECT timeline_id FROM pg_control_checkpoint()), 'flushLsn', pg_current_wal_flush_lsn()::text);`,
  ].join("\n"));

  return wrapAsPostgresScript(
    paths,
    [
      `printf '%s' '${confB64}' | base64 -d > "${paths.current}/phx_ha.conf"`,
      `chmod 0600 "${paths.current}/phx_ha.conf"`,
      ...hbaLines,
      `pg_ctl -D "${paths.current}" -w promote >/dev/null`,
      `for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do`,
      `  REC=$(psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -tAc "SELECT pg_is_in_recovery();" 2>/dev/null || echo t)`,
      `  [ "$REC" = "f" ] && break`,
      `  sleep 0.1`,
      `done`,
      `pg_ctl -D "${paths.current}" reload >/dev/null || true`,
      `printf '%s' '${sqlB64}' | base64 -d | psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -v ON_ERROR_STOP=1 -tA | tail -n 1`,
    ].join("\n")
  );
}

export function buildRewindReplicaCmd({
  clusterId,
  nodeId,
  haBase,
  replPort,
  replPassword,
  dbName,
  shmWritable = true,
  useTmpfs = false,
}) {
  const paths = haPaths(clusterId, haBase);
  const nid = assertNodeId(nodeId);
  if (!Number.isInteger(replPort) || replPort < 1024 || replPort > 65535) throw new Error("Invalid replPort");
  const appName = `rep_${nid}`;
  const conninfo = `host=127.0.0.1 port=${replPort} user=phx_repl application_name=${appName} passfile=${paths.pgpass}`;
  const confB64 = toBase64(
    renderPhxHaConf({ sockDir: paths.sockDir, shmWritable, useTmpfs, primaryConninfo: conninfo })
  );
  const hbaB64 = toBase64(renderPhxHbaConf(dbName));
  const pgpassB64 = toBase64(`127.0.0.1:*:*:phx_repl:${replPassword}\n`);

  return wrapAsPostgresScript(
    paths,
    [
      `printf '%s' '${pgpassB64}' | base64 -d > "${paths.pgpass}"`,
      `chmod 0600 "${paths.pgpass}"`,
      `if pg_ctl -D "${paths.current}" status >/dev/null 2>&1; then pg_ctl -D "${paths.current}" -m fast -w stop >/dev/null; fi`,
      `PGPASSFILE="${paths.pgpass}" pg_rewind --target-pgdata="${paths.current}" --source-server="host=127.0.0.1 port=${replPort} user=phx_repl dbname=postgres"`,
      `grep -q "include_if_exists = 'phx_ha.conf'" "${paths.current}/postgresql.conf" 2>/dev/null || printf "\\ninclude_if_exists = 'phx_ha.conf'\\n" >> "${paths.current}/postgresql.conf"`,
      `printf '%s' '${confB64}' | base64 -d > "${paths.current}/phx_ha.conf"`,
      `printf '%s' '${hbaB64}' | base64 -d > "${paths.current}/pg_hba.conf"`,
      `chmod 0600 "${paths.current}/phx_ha.conf" "${paths.current}/pg_hba.conf"`,
      `touch "${paths.current}/standby.signal"`,
      `pg_ctl -D "${paths.current}" -l "${paths.logFile}" -w start >/dev/null`,
      `echo "PHX_HA_REWIND_OK"`,
    ].join("\n")
  );
}

export function buildQueryHaStatusCmd({ clusterId, haBase }) {
  const paths = haPaths(clusterId, haBase);
  const sqlB64 = toBase64([
    "SELECT json_build_object(",
    "  'running', true,",
    "  'inRecovery', pg_is_in_recovery(),",
    "  'systemId', (SELECT system_identifier::text FROM pg_control_system()),",
    "  'timeline', CASE WHEN pg_is_in_recovery() THEN GREATEST((SELECT timeline_id FROM pg_control_checkpoint()), COALESCE((SELECT received_tli FROM pg_stat_wal_receiver LIMIT 1), 0)) ELSE (SELECT timeline_id FROM pg_control_checkpoint()) END,",
    "  'lsn', CASE WHEN pg_is_in_recovery() THEN COALESCE(pg_last_wal_replay_lsn()::text, pg_last_wal_receive_lsn()::text, '0/0') ELSE pg_current_wal_flush_lsn()::text END,",
    "  'receiveLsn', COALESCE(pg_last_wal_receive_lsn()::text, '0/0'),",
    "  'replayLsn', COALESCE(pg_last_wal_replay_lsn()::text, '0/0'),",
    "  'walReceiverStatus', COALESCE((SELECT status FROM pg_stat_wal_receiver LIMIT 1), ''),",
    "  'replicas', COALESCE((SELECT json_agg(json_build_object('app', application_name, 'state', state, 'syncState', sync_state, 'flushLsn', COALESCE(flush_lsn::text, '0/0'), 'replayLsn', COALESCE(replay_lsn::text, '0/0'), 'replyAgeMs', COALESCE(ROUND(EXTRACT(EPOCH FROM (now() - reply_time)) * 1000), 999999))) FROM pg_stat_replication), '[]'::json)",
    ");",
  ].join("\n"));

  return wrapAsPostgresScript(
    paths,
    [
      `if [ ! -d "${paths.current}" ] || ! pg_ctl -D "${paths.current}" status >/dev/null 2>&1; then`,
      `  printf '{"running":false,"hasData":%s}\\n' "$([ -f "${paths.current}/PG_VERSION" ] && echo true || echo false)"`,
      `  exit 0`,
      `fi`,
      `printf '%s' '${sqlB64}' | base64 -d | psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -tA`,
    ].join("\n")
  );
}

export function buildWriteLineageCmd({ clusterId, nodeId, haBase, lineage }) {
  const paths = haPaths(clusterId, haBase);
  const file = paths.lineagePath(nodeId);
  const payloadB64 = toBase64(JSON.stringify(lineage));
  return [
    rootPreamble(paths),
    `TMP="${file}.tmp.$$"`,
    `printf '%s' '${payloadB64}' | base64 -d > "$TMP"`,
    `sync "$TMP" 2>/dev/null || true`,
    `mv -f "$TMP" "${file}"`,
    `chown "$PG_UID:$PG_GID" "${file}"`,
    `chmod 0600 "${file}"`,
  ].join("\n");
}

export function buildReadLineageCmd({ clusterId, nodeId, haBase }) {
  const paths = haPaths(clusterId, haBase);
  const file = paths.lineagePath(nodeId);
  return `if [ -f "${file}" ]; then cat "${file}"; else printf 'null\\n'; fi`;
}

export function buildDropSlotCmd({ clusterId, haBase, nodeId }) {
  const paths = haPaths(clusterId, haBase);
  const nid = assertNodeId(nodeId);
  return wrapAsPostgresScript(
    paths,
    `psql -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres -d postgres -tAc "SELECT pg_drop_replication_slot('phx_slot_${nid}') WHERE EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = 'phx_slot_${nid}' AND NOT active);" >/dev/null || true; echo "PHX_HA_SLOT_DROPPED"`
  );
}

export function buildRenameMainDbForCutoverCmd({ dbName, archiveName }) {
  const db = assertDbName(dbName);
  const arch = assertDbName(archiveName);
  return [
    "set -eu",
    `export PATH="${PG_BIN}:/usr/bin:/bin"`,
    `export LD_LIBRARY_PATH="${PG_LIB}"`,
    `PGPASSWORD=postgres psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ${sqlLiteral(db)} AND pid <> pg_backend_pid();" >/dev/null`,
    `PGPASSWORD=postgres psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1 -c "ALTER DATABASE \\"${db}\\" RENAME TO \\"${arch}\\";" >/dev/null`,
    `echo "PHX_HA_RENAMED"`,
  ].join("\n");
}

export function buildRestoreHaToMainCmd({ clusterId, haBase, dbName }) {
  const paths = haPaths(clusterId, haBase);
  const db = assertDbName(dbName);
  return wrapAsPostgresScript(
    paths,
    [
      `DUMP="/tmp/phx_ha_back_to_main_${clusterId}.sql"`,
      `trap 'rm -f "$DUMP"' EXIT`,
      `pg_dump -h "${paths.sockDir}" -p ${POSTGRES_HA_APP_PORT} -U postgres --no-owner --no-acl ${sqlLiteral(db)} > "$DUMP"`,
      `PGPASSWORD=postgres psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = ${sqlLiteral(db)} AND pid <> pg_backend_pid();" >/dev/null`,
      `PGPASSWORD=postgres psql -h 127.0.0.1 -p 5432 -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \\"${db}\\"; CREATE DATABASE \\"${db}\\" OWNER postgres;" >/dev/null`,
      `PGPASSWORD=postgres psql -h 127.0.0.1 -p 5432 -U postgres -d "${db}" -v ON_ERROR_STOP=1 -f "$DUMP" >/dev/null`,
      `rm -f "$DUMP"`,
      `echo "PHX_HA_RESTORED_MAIN"`,
    ].join("\n")
  );
}
