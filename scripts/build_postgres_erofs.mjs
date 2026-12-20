#!/usr/bin/env node
// Build standalone optional lazy-loadable postgres.erofs
// Contains Debian Trixie PostgreSQL 17 server + client + contrib + pgvector (if available)
// + runtime shared library closure + wrapper scripts.
// Mounted on-demand at /opt/postgres ONLY when PostgreSQL is enabled.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const DIST_DIR = path.join(POC_DIR, "dist");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");

fs.mkdirSync(DIST_DIR, { recursive: true });
const { createKernel, nodeFs } = await import(pathToFileURL(UNKERNEL_NODE).href);

function sha256File(filePath) {
  const h = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(4 * 1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
      h.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return h.digest("hex");
}

function b64(text) {
  return Buffer.from(text, "utf8").toString("base64");
}

const PG_ENV_SH = `#!/bin/sh
export PGROOT="/opt/postgres"
export PGBIN="/opt/postgres/usr/lib/postgresql/17/bin"
case ":\${LD_LIBRARY_PATH:-}:" in
  *":/opt/postgres/lib:/opt/postgres/usr/lib/postgresql/17/lib:"*) ;;
  *)
    export LD_LIBRARY_PATH="/opt/postgres/lib:/opt/postgres/usr/lib/postgresql/17/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
    ;;
esac
case ":\${PATH:-}:" in
  *":/opt/postgres/bin:/opt/postgres/usr/lib/postgresql/17/bin:"*) ;;
  *)
    export PATH="/opt/postgres/bin:/opt/postgres/usr/lib/postgresql/17/bin\${PATH:+:\$PATH}"
    ;;
esac
export PGHOST="\${PGHOST:-127.0.0.1}"
export PGPORT="\${PGPORT:-5432}"
export PGUSER="\${PGUSER:-postgres}"
export PGPASSWORD="\${PGPASSWORD:-postgres}"
`;

const PG_START_SH = `#!/bin/sh
set -eu
. /opt/postgres/bin/pg-env.sh

PGDATA="\${1:-/data/databases/postgres/17/main}"
PGLOG="\${PGLOG:-/tmp/postgres.log}"
PG_PORT="\${PGPORT:-5432}"

# Ensure Debian compiled-in paths resolve to /opt/postgres
if [ "\$(id -u)" -eq 0 ]; then
  mkdir -p /usr/share/postgresql /usr/lib/postgresql 2>/dev/null || true
  ln -sfn /opt/postgres/usr/share/postgresql/17 /usr/share/postgresql/17 2>/dev/null || true
  ln -sfn /opt/postgres/usr/lib/postgresql/17 /usr/lib/postgresql/17 2>/dev/null || true
fi

# Ensure non-root postgres group & user exist (PostgreSQL refuses to run as root)
if ! grep -q '^postgres:' /etc/group 2>/dev/null; then
  if [ "\$(id -u)" -eq 0 ]; then
    echo 'postgres:x:115:' >> /etc/group
  fi
fi
if ! grep -q '^postgres:' /etc/passwd 2>/dev/null; then
  if [ "\$(id -u)" -eq 0 ]; then
    echo 'postgres:x:115:115:PostgreSQL administrator:/tmp:/bin/sh' >> /etc/passwd
  fi
fi

PG_UID=\$(id -u postgres)
PG_GID=\$(id -g postgres)

run_as_pg() {
  if [ "\$(id -u)" -eq 0 ]; then
    setpriv --reuid="\$PG_UID" --regid="\$PG_GID" --clear-groups \\
      env \\
        HOME="/tmp" \\
        USER="postgres" \\
        LOGNAME="postgres" \\
        LC_ALL="C.UTF-8" \\
        LANG="C.UTF-8" \\
        PGROOT="\$PGROOT" \\
        PGBIN="\$PGBIN" \\
        LD_LIBRARY_PATH="\$LD_LIBRARY_PATH" \\
        PATH="\$PATH" \\
        PGHOST="127.0.0.1" \\
        PGPORT="\$PG_PORT" \\
        PGUSER="postgres" \\
        PGPASSWORD="\$PGPASSWORD" \\
        "\$@"
  else
    LC_ALL="C.UTF-8" LANG="C.UTF-8" "\$@"
  fi
}

# Ensure PGDATA and traversable parent directories exist
PGPARENT=\$(dirname "\$PGDATA")
mkdir -p "\$PGPARENT"
mkdir -p "\$PGDATA"
if [ "\$(id -u)" -eq 0 ]; then
  d="\$PGPARENT"
  while [ "\$d" != "/" ] && [ "\$d" != "." ] && [ "\$d" != "/tmp" ]; do
    chmod a+rx "\$d" 2>/dev/null || true
    d=\$(dirname "\$d")
  done
  chown "\$PG_UID:\$PG_GID" "\$PGDATA"
  chmod 700 "\$PGDATA"
  touch "\$PGLOG"
  chown "\$PG_UID:\$PG_GID" "\$PGLOG"
else
  chmod 700 "\$PGDATA" 2>/dev/null || true
fi

is_pg_pid_alive() {
  pid="\$1"
  case "\$pid" in
    ""|*[!0-9]*) return 1 ;;
  esac
  [ "\$pid" -gt 1 ] || return 1
  kill -0 "\$pid" 2>/dev/null || return 1
  if [ -r "/proc/\$pid/comm" ]; then
    comm=\$(cat "/proc/\$pid/comm" 2>/dev/null || true)
    case "\$comm" in
      postgres|postmaster) return 0 ;;
      *) return 1 ;;
    esac
  fi
  return 0
}

# Check for already-running server or clean stale postmaster.pid / socket lock
if [ -f "\$PGDATA/postmaster.pid" ]; then
  OLD_PID=\$(head -n 1 "\$PGDATA/postmaster.pid" 2>/dev/null | tr -d '[:space:]' || true)
  if is_pg_pid_alive "\$OLD_PID"; then
    if "\$PGBIN/pg_isready" -h 127.0.0.1 -p "\$PG_PORT" -q 2>/dev/null; then
      exit 0
    fi
  else
    rm -f "\$PGDATA/postmaster.pid"
    rm -f "/tmp/.s.PGSQL.\${PG_PORT}" "/tmp/.s.PGSQL.\${PG_PORT}.lock"
  fi
fi

if [ -f "/tmp/.s.PGSQL.\${PG_PORT}.lock" ]; then
  SOCK_PID=\$(head -n 1 "/tmp/.s.PGSQL.\${PG_PORT}.lock" 2>/dev/null | tr -d '[:space:]' || true)
  if ! is_pg_pid_alive "\$SOCK_PID"; then
    rm -f "/tmp/.s.PGSQL.\${PG_PORT}" "/tmp/.s.PGSQL.\${PG_PORT}.lock"
  fi
fi

FIRST_INIT=0
if [ ! -f "\$PGDATA/PG_VERSION" ]; then
  FIRST_INIT=1
  if [ "\$(id -u)" -eq 0 ]; then
    chown -R "\$PG_UID:\$PG_GID" "\$PGDATA"
  fi
  run_as_pg "\$PGBIN/initdb" \\
    -D "\$PGDATA" \\
    --username=postgres \\
    --auth=trust \\
    --encoding=UTF8 \\
    --locale=C.UTF-8 \\
    --wal-segsize=8 \\
    --no-instructions

  DSM_TYPE="posix"
  if [ ! -d /dev/shm ] || [ ! -w /dev/shm ]; then
    DSM_TYPE="mmap"
  fi

  cat >> "\$PGDATA/postgresql.conf" <<CONF

# --- phx.page browser-sandbox tuning ---
listen_addresses = '127.0.0.1'
port = \${PG_PORT}
unix_socket_directories = '/tmp'
max_connections = 20
shared_buffers = 32MB
effective_cache_size = 64MB
work_mem = 4MB
maintenance_work_mem = 16MB
wal_buffers = 2MB
min_wal_size = 16MB
max_wal_size = 64MB
synchronous_commit = off
dynamic_shared_memory_type = \${DSM_TYPE}
max_worker_processes = 4
max_parallel_workers = 2
logging_collector = off
log_min_messages = warning
jit = off
CONF

  cat > "\$PGDATA/pg_hba.conf" <<'HBA'
# phx.page loopback-only single-user sandbox pg_hba.conf
local   all             all                                     trust
host    all             all             127.0.0.1/32            trust
host    all             all             ::1/128                 trust
HBA

  if [ "\$(id -u)" -eq 0 ]; then
    chown "\$PG_UID:\$PG_GID" "\$PGDATA/postgresql.conf" "\$PGDATA/pg_hba.conf"
  fi
  chmod 600 "\$PGDATA/postgresql.conf" "\$PGDATA/pg_hba.conf"
else
  if [ "\$(id -u)" -eq 0 ]; then
    CUR_UID=\$(stat -c '%u' "\$PGDATA" 2>/dev/null || echo "")
    if [ "\$CUR_UID" != "\$PG_UID" ]; then
      chown -R "\$PG_UID:\$PG_GID" "\$PGDATA"
    fi
    chmod 700 "\$PGDATA"
  fi
fi

if ! run_as_pg "\$PGBIN/pg_ctl" -D "\$PGDATA" -l "\$PGLOG" -w -t 20 start; then
  echo "--- tail \$PGLOG ---" >&2
  tail -n 40 "\$PGLOG" >&2 2>/dev/null || true
  exit 1
fi

if [ "\$FIRST_INIT" -eq 1 ]; then
  "\$PGBIN/psql" -h 127.0.0.1 -p "\$PG_PORT" -U postgres -d postgres -v ON_ERROR_STOP=1 -q \\
    -c "ALTER USER postgres WITH PASSWORD 'postgres';" >/dev/null
fi
`;

const PG_STOP_SH = `#!/bin/sh
set -eu
. /opt/postgres/bin/pg-env.sh

PGDATA="\${1:-/data/databases/postgres/17/main}"
PG_PORT="\${PGPORT:-5432}"

if [ ! -f "\$PGDATA/postmaster.pid" ]; then
  exit 0
fi

OLD_PID=\$(head -n 1 "\$PGDATA/postmaster.pid" 2>/dev/null | tr -d '[:space:]' || true)
ALIVE=0
case "\$OLD_PID" in
  ""|*[!0-9]*) ALIVE=0 ;;
  *)
    if [ "\$OLD_PID" -gt 1 ] && kill -0 "\$OLD_PID" 2>/dev/null; then
      if [ -r "/proc/\$OLD_PID/comm" ]; then
        comm=\$(cat "/proc/\$OLD_PID/comm" 2>/dev/null || true)
        case "\$comm" in
          postgres|postmaster) ALIVE=1 ;;
        esac
      else
        ALIVE=1
      fi
    fi
    ;;
esac

if [ "\$ALIVE" -eq 0 ]; then
  rm -f "\$PGDATA/postmaster.pid"
  exit 0
fi

if [ "\$(id -u)" -eq 0 ]; then
  PG_UID=\$(id -u postgres)
  PG_GID=\$(id -g postgres)
  exec setpriv --reuid="\$PG_UID" --regid="\$PG_GID" --clear-groups \\
    env \\
      HOME="/tmp" \\
      USER="postgres" \\
      LOGNAME="postgres" \\
      LC_ALL="C.UTF-8" \\
      LANG="C.UTF-8" \\
      PGROOT="\$PGROOT" \\
      PGBIN="\$PGBIN" \\
      LD_LIBRARY_PATH="\$LD_LIBRARY_PATH" \\
      PATH="\$PATH" \\
      PGHOST="127.0.0.1" \\
      PGPORT="\$PG_PORT" \\
      PGUSER="postgres" \\
      PGPASSWORD="\$PGPASSWORD" \\
      "\$PGBIN/pg_ctl" -D "\$PGDATA" -m fast -w -t 20 stop
else
  exec "\$PGBIN/pg_ctl" -D "\$PGDATA" -m fast -w -t 20 stop
fi
`;

const PG_ENSURE_DB_SH = `#!/bin/sh
set -eu
. /opt/postgres/bin/pg-env.sh

DBNAME="\${1:-}"
validate_dbname() {
  (
    LC_ALL=C
    export LC_ALL
    NL='
'
    case "\$1" in
      ""|*"\$NL"*|[!a-z]*|*[!a-z0-9_]*) exit 1 ;;
    esac
    [ "\${#1}" -le 63 ]
  )
}

if ! validate_dbname "\$DBNAME"; then
  echo "pg-ensure-db: invalid database name '\$DBNAME' (must match ^[a-z][a-z0-9_]{0,62}\$)" >&2
  exit 1
fi

EXISTS=\$("\$PGBIN/psql" -d postgres -v ON_ERROR_STOP=1 -tAc "SELECT 1 FROM pg_database WHERE datname = '\$DBNAME';")
if [ "\$EXISTS" = "1" ]; then
  exit 0
fi

if ! "\$PGBIN/psql" -d postgres -v ON_ERROR_STOP=1 -q -c "CREATE DATABASE \\"\$DBNAME\\";" >/dev/null; then
  EXISTS=\$("\$PGBIN/psql" -d postgres -v ON_ERROR_STOP=1 -tAc "SELECT 1 FROM pg_database WHERE datname = '\$DBNAME';")
  [ "\$EXISTS" = "1" ] && exit 0
  exit 1
fi
`;

const PG_DROP_DB_SH = `#!/bin/sh
set -eu
. /opt/postgres/bin/pg-env.sh

DBNAME="\${1:-}"
validate_dbname() {
  (
    LC_ALL=C
    export LC_ALL
    NL='
'
    case "\$1" in
      ""|*"\$NL"*|[!a-z]*|*[!a-z0-9_]*) exit 1 ;;
    esac
    [ "\${#1}" -le 63 ]
  )
}

if ! validate_dbname "\$DBNAME"; then
  echo "pg-drop-db: invalid database name '\$DBNAME' (must match ^[a-z][a-z0-9_]{0,62}\$)" >&2
  exit 1
fi

case "\$DBNAME" in
  postgres|template0|template1)
    echo "pg-drop-db: refusing to drop system database '\$DBNAME'" >&2
    exit 1
    ;;
esac

"\$PGBIN/psql" -d postgres -v ON_ERROR_STOP=1 -q \\
  -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '\$DBNAME' AND pid <> pg_backend_pid();" >/dev/null
"\$PGBIN/psql" -d postgres -v ON_ERROR_STOP=1 -q \\
  -c "DROP DATABASE IF EXISTS \\"\$DBNAME\\";" >/dev/null
`;

const t0 = performance.now();
console.log("[pg-erofs] Booting builder VM (8 vCPU, 2048 MiB)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  cpus: 8,
  memoryMiB: 2048,
  shm: true,
  net: { kind: "net", backend: { kind: "direct" } },
  mounts: { "/mnt/dist": nodeFs(DIST_DIR) },
});

async function run(label, cmd) {
  const s = performance.now();
  const r = await vm.exec("sh", ["-c", cmd], { user: "root", timeout: 600000 });
  const dt = ((performance.now() - s) / 1000).toFixed(1);
  console.log(`\n=== ${label} (exit=${r.exitCode ?? r.code}, ${dt}s) ===`);
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write("[stderr]\n" + r.stderr);
  if ((r.exitCode ?? r.code) !== 0) {
    vm.stop();
    process.exit(1);
  }
}

await run("Install erofs-utils, postgresql-17, postgresql-client-17, contrib, pgvector", `
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq

PKGS="erofs-utils postgresql-17 postgresql-client-17"
if apt-cache policy postgresql-contrib 2>/dev/null | grep -qE 'Candidate: [^ (]'; then
  PKGS="$PKGS postgresql-contrib"
fi
if apt-cache show postgresql-17-pgvector >/dev/null 2>&1; then
  echo "[pg-erofs] postgresql-17-pgvector is available — including!"
  PKGS="$PKGS postgresql-17-pgvector"
else
  echo "[pg-erofs] postgresql-17-pgvector not found in apt"
fi

echo "[pg-erofs] Installing packages: $PKGS"
apt-get install -y -qq --no-install-recommends $PKGS

# Stop Debian's auto-created default cluster so builder VM stays clean
pg_ctlcluster 17 main stop >/dev/null 2>&1 || true
/usr/lib/postgresql/17/bin/postgres --version
`);

await run("Assemble self-contained /tmp/pg_root tree + shared library closure + wrappers", `
set -e
rm -rf /tmp/pg_root
mkdir -p \
  /tmp/pg_root/bin \
  /tmp/pg_root/lib \
  /tmp/pg_root/usr/lib/postgresql/17/bin \
  /tmp/pg_root/usr/lib/postgresql/17/lib \
  /tmp/pg_root/usr/share/postgresql/17

# 1. Copy PostgreSQL 17 binaries
cp -a /usr/lib/postgresql/17/bin/. /tmp/pg_root/usr/lib/postgresql/17/bin/

# 2. Copy PostgreSQL 17 extension & encoding .so libraries
#    Exclude llvmjit.so, llvmjit_types.bc, bitcode/, and pgxs/ (avoids ~125 MB LLVM bloat; jit=off)
for f in /usr/lib/postgresql/17/lib/*.so*; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  case "$base" in
    llvmjit.so*) continue ;;
  esac
  cp -a "$f" "/tmp/pg_root/usr/lib/postgresql/17/lib/$base"
done

# 3. Copy PostgreSQL 17 share data (SQL templates, timezonesets, tsearch_data, extension .control/.sql, postgres.bki)
cp -a /usr/share/postgresql/17/. /tmp/pg_root/usr/share/postgresql/17/
# Strip manpages, docs, and non-English locales to keep image compact
rm -rf \
  /tmp/pg_root/usr/share/postgresql/17/man \
  /tmp/pg_root/usr/share/postgresql/17/doc \
  /tmp/pg_root/usr/share/postgresql/17/locale

# 4. Collect transitive shared library closure (excluding core base libs guaranteed in debian.erofs)
copy_ldd_deps() {
  for bin in "$@"; do
    [ -f "$bin" ] || continue
    ldd "$bin" 2>/dev/null | grep '=> /' | awk '{print $3}'
  done | sort -u | while read -r lib; do
    [ -f "$lib" ] || continue
    base=$(basename "$lib")
    case "$base" in
      libc.so*|libm.so*|libdl.so*|librt.so*|libpthread.so*|libresolv.so*|libgcc_s.so*|libstdc++.so*|ld-linux*) continue ;;
    esac
    [ -e "/tmp/pg_root/usr/lib/postgresql/17/lib/$base" ] && continue
    [ -e "/tmp/pg_root/lib/$base" ] && continue
    cp -L "$lib" "/tmp/pg_root/lib/$base" 2>/dev/null || true
  done
}

# Pass 1: all PostgreSQL binaries and extension .so files
copy_ldd_deps /tmp/pg_root/usr/lib/postgresql/17/bin/* /tmp/pg_root/usr/lib/postgresql/17/lib/*.so*
# Pass 2, 3, 4: transitive closure over collected shared libs
copy_ldd_deps /tmp/pg_root/lib/*.so*
copy_ldd_deps /tmp/pg_root/lib/*.so*
copy_ldd_deps /tmp/pg_root/lib/*.so*

LIB_COUNT=$(ls /tmp/pg_root/lib/*.so* 2>/dev/null | wc -l)
EXT_SO_COUNT=$(ls /tmp/pg_root/usr/lib/postgresql/17/lib/*.so* 2>/dev/null | wc -l)
echo "Collected $LIB_COUNT runtime shared libs and $EXT_SO_COUNT PostgreSQL extension/module .so files"
test "$LIB_COUNT" -gt 10
test -f /tmp/pg_root/lib/libpq.so.5
test -f /tmp/pg_root/usr/lib/postgresql/17/lib/plpgsql.so
test -f /tmp/pg_root/usr/lib/postgresql/17/lib/citext.so
test -f /tmp/pg_root/usr/lib/postgresql/17/lib/pg_trgm.so
test -f /tmp/pg_root/usr/lib/postgresql/17/lib/uuid-ossp.so
test -f /tmp/pg_root/usr/lib/postgresql/17/lib/hstore.so
test -f /tmp/pg_root/usr/lib/postgresql/17/lib/pgcrypto.so
if [ -f /tmp/pg_root/usr/lib/postgresql/17/lib/vector.so ]; then
  echo "pgvector bundled: YES ($(ls -lh /tmp/pg_root/usr/lib/postgresql/17/lib/vector.so | awk '{print $5}'))"
else
  echo "pgvector bundled: NO"
fi

# 5. Write wrapper scripts in /tmp/pg_root/bin/
printf '%s' '${b64(PG_ENV_SH)}' | base64 -d > /tmp/pg_root/bin/pg-env.sh
printf '%s' '${b64(PG_START_SH)}' | base64 -d > /tmp/pg_root/bin/pg-start
printf '%s' '${b64(PG_STOP_SH)}' | base64 -d > /tmp/pg_root/bin/pg-stop
printf '%s' '${b64(PG_ENSURE_DB_SH)}' | base64 -d > /tmp/pg_root/bin/pg-ensure-db
printf '%s' '${b64(PG_DROP_DB_SH)}' | base64 -d > /tmp/pg_root/bin/pg-drop-db

chmod +x \
  /tmp/pg_root/bin/pg-env.sh \
  /tmp/pg_root/bin/pg-start \
  /tmp/pg_root/bin/pg-stop \
  /tmp/pg_root/bin/pg-ensure-db \
  /tmp/pg_root/bin/pg-drop-db

# Thin CLI wrappers sourcing pg-env.sh and exec'ing the real binary
for tool in psql pg_dump pg_dumpall pg_restore pg_isready createdb dropdb createuser dropuser pg_ctl initdb pgbench vacuumdb reindexdb; do
  if [ -x "/tmp/pg_root/usr/lib/postgresql/17/bin/$tool" ]; then
    cat > "/tmp/pg_root/bin/$tool" <<WRAP
#!/bin/sh
. /opt/postgres/bin/pg-env.sh
exec "/opt/postgres/usr/lib/postgresql/17/bin/$tool" "\\$@"
WRAP
    chmod +x "/tmp/pg_root/bin/$tool"
  fi
done

# Sanity check generated wrappers syntax with sh -n
for s in /tmp/pg_root/bin/*; do
  sh -n "$s"
done
echo "All wrapper scripts passed sh -n syntax check:"
ls -la /tmp/pg_root/bin/
echo "--- sample wrapper: psql ---"
cat /tmp/pg_root/bin/psql

# Self-test via /opt/postgres symlink before packing
ln -sfn /tmp/pg_root /opt/postgres
/opt/postgres/bin/psql --version
/opt/postgres/bin/pg_ctl --version
/opt/postgres/bin/initdb --version
/opt/postgres/bin/pg_dump --version

du -sh /tmp/pg_root /tmp/pg_root/* /tmp/pg_root/usr/lib/postgresql/17/* /tmp/pg_root/usr/share/postgresql/17
`);

await run("Pack ZSTD-9 postgres.erofs", `
set -e
rm -f /mnt/dist/postgres.erofs
mkfs.erofs -zzstd,9 -C 65536 --workers=8 -L phxpg /mnt/dist/postgres.erofs /tmp/pg_root
ls -lh /mnt/dist/postgres.erofs
`);

vm.stop();

const outPath = path.join(DIST_DIR, "postgres.erofs");
const stat = fs.statSync(outPath);
const sha256 = sha256File(outPath);
console.log(`\n[pg-erofs] DONE in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
console.log(`[pg-erofs] Output: ${outPath}`);
console.log(`[pg-erofs] Size:   ${stat.size} bytes (${(stat.size / 1048576).toFixed(2)} MiB)`);
console.log(`[pg-erofs] SHA256: ${sha256}`);
process.exit(0);
