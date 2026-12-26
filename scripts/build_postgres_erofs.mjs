#!/usr/bin/env node
// Build standalone optional lazy-loadable postgres-<major>.erofs (17, 18, or 19).
// Contains PostgreSQL server + client + contrib + pgvector (from official PGDG
// trixie-pgdg arm64 repo) + runtime shared library closure + self-locating wrappers
// + dynamic VM-size-aware PGTune Web Application configuration (phx_tuning.conf).
//
// Usage:
//   node scripts/build_postgres_erofs.mjs --major 19 [--out dist/postgres-19.erofs]
//   node scripts/build_postgres_erofs.mjs --major 18
//   node scripts/build_postgres_erofs.mjs --major 17
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { importUnkernelNode, sha256File, copyLddDepsShellSnippet } from "./lib/vm_helpers.mjs";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const DIST_DIR = path.join(POC_DIR, "dist");

const SUPPORTED_MAJORS = new Set([17, 18, 19]);

function parseArgs(argv) {
  let major = 19;
  let outPath = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--major" && argv[i + 1]) {
      major = Number(argv[++i]);
    } else if (a.startsWith("--major=")) {
      major = Number(a.slice("--major=".length));
    } else if (a === "--out" && argv[i + 1]) {
      outPath = path.resolve(argv[++i]);
    } else if (a.startsWith("--out=")) {
      outPath = path.resolve(a.slice("--out=".length));
    } else if (a === "-h" || a === "--help") {
      console.log("Usage: node scripts/build_postgres_erofs.mjs --major <17|18|19> [--out <path>]");
      process.exit(0);
    } else {
      throw new Error(`Unknown argument ${a}`);
    }
  }
  if (!SUPPORTED_MAJORS.has(major)) {
    throw new Error(`Unsupported PostgreSQL major version ${major} (expected 17, 18, or 19)`);
  }
  if (!outPath) {
    outPath = path.join(DIST_DIR, `postgres-${major}.erofs`);
  }
  return { major, outPath };
}

const { major: PG_MAJOR, outPath: OUT_PATH } = parseArgs(process.argv.slice(2));
const OUT_DIR = path.dirname(OUT_PATH);
const OUT_NAME = path.basename(OUT_PATH);

fs.mkdirSync(OUT_DIR, { recursive: true });
const { createKernel, nodeFs } = await importUnkernelNode(POC_DIR);

function b64(text) {
  return Buffer.from(text, "utf8").toString("base64");
}

// Self-locating environment helper so /opt/postgres-17, /opt/postgres-18, /opt/postgres-19,
// and active symlink /opt/postgres can all be mounted and invoked simultaneously.
const PG_ENV_SH = `#!/bin/sh
export PG_MAJOR="${PG_MAJOR}"
if [ -n "\${PGROOT:-}" ] && [ -d "\$PGROOT/usr/lib/postgresql/${PG_MAJOR}/bin" ]; then
  :
elif [ -d "/opt/postgres-${PG_MAJOR}/usr/lib/postgresql/${PG_MAJOR}/bin" ]; then
  PGROOT="/opt/postgres-${PG_MAJOR}"
else
  PGROOT="/opt/postgres"
fi
export PGROOT
export PGBIN="\$PGROOT/usr/lib/postgresql/${PG_MAJOR}/bin"
export PGLIB="\$PGROOT/lib:\$PGROOT/usr/lib/postgresql/${PG_MAJOR}/lib"
case ":\${LD_LIBRARY_PATH:-}:" in
  *":\$PGLIB:"*) ;;
  *)
    export LD_LIBRARY_PATH="\$PGLIB\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
    ;;
esac
case ":\${PATH:-}:" in
  *":\$PGROOT/bin:\$PGBIN:"*) ;;
  *)
    export PATH="\$PGROOT/bin:\$PGBIN\${PATH:+:\$PATH}"
    ;;
esac
export PGHOST="\${PGHOST:-127.0.0.1}"
export PGPORT="\${PGPORT:-5432}"
export PGUSER="\${PGUSER:-postgres}"
export PGPASSWORD="\${PGPASSWORD:-postgres}"
`;

const PG_START_SH = `#!/bin/sh
set -eu
SCRIPT_DIR=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
export PGROOT=\$(dirname -- "\$SCRIPT_DIR")
. "\$SCRIPT_DIR/pg-env.sh"

PGDATA="\${1:-/data/databases/postgres/${PG_MAJOR}/main}"
PGLOG="\${PGLOG:-/tmp/postgres-${PG_MAJOR}.log}"
PG_PORT="\${PGPORT:-5432}"

# Ensure Debian compiled-in versioned paths resolve cleanly to this EROFS
if [ "\$(id -u)" -eq 0 ]; then
  mkdir -p /usr/share/postgresql /usr/lib/postgresql 2>/dev/null || true
  ln -sfn "\$PGROOT/usr/share/postgresql/${PG_MAJOR}" "/usr/share/postgresql/${PG_MAJOR}" 2>/dev/null || true
  ln -sfn "\$PGROOT/usr/lib/postgresql/${PG_MAJOR}" "/usr/lib/postgresql/${PG_MAJOR}" 2>/dev/null || true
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
        PG_MAJOR="\$PG_MAJOR" \\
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

# Ensure parent directories are traversable by postgres
PGPARENT=\$(dirname "\$PGDATA")
mkdir -p "\$PGPARENT"
if [ "\$(id -u)" -eq 0 ]; then
  d="\$PGPARENT"
  while [ "\$d" != "/" ] && [ "\$d" != "." ] && [ "\$d" != "/tmp" ]; do
    chmod a+rx "\$d" 2>/dev/null || true
    d=\$(dirname "\$d")
  done
  touch "\$PGLOG"
  chown "\$PG_UID:\$PG_GID" "\$PGLOG"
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

# Atomic initdb into <PGDATA>.new -> mv so interrupted tab close never leaves a broken cluster
FIRST_INIT=0
if [ ! -f "\$PGDATA/PG_VERSION" ]; then
  FIRST_INIT=1
  if [ -d "\$PGDATA" ]; then
    rmdir "\$PGDATA" 2>/dev/null || rm -rf "\$PGDATA"
  fi
  PGNEW="\${PGDATA}.new.\$\$"
  rm -rf "\$PGNEW"
  mkdir -p "\$PGNEW"
  if [ "\$(id -u)" -eq 0 ]; then
    chown "\$PG_UID:\$PG_GID" "\$PGNEW"
  fi
  chmod 700 "\$PGNEW"

  run_as_pg "\$PGBIN/initdb" \\
    -D "\$PGNEW" \\
    --username=postgres \\
    --auth=trust \\
    --encoding=UTF8 \\
    --locale-provider=builtin \\
    --locale=C.UTF-8 \\
    --wal-segsize=8 \\
    --no-sync \\
    --no-instructions

  cat > "\$PGNEW/pg_hba.conf" <<'HBA'
# phx.page loopback-only single-user sandbox pg_hba.conf
local   all             all                                     trust
host    all             all             127.0.0.1/32            trust
host    all             all             ::1/128                 trust
HBA

  printf "\\ninclude_if_exists = 'phx_tuning.conf'\\n" >> "\$PGNEW/postgresql.conf"

  if [ "\$(id -u)" -eq 0 ]; then
    chown "\$PG_UID:\$PG_GID" "\$PGNEW/postgresql.conf" "\$PGNEW/pg_hba.conf"
  fi
  chmod 600 "\$PGNEW/postgresql.conf" "\$PGNEW/pg_hba.conf"
  mv "\$PGNEW" "\$PGDATA"
  sync 2>/dev/null || true
else
  if [ "\$(id -u)" -eq 0 ]; then
    CUR_UID=\$(stat -c '%u' "\$PGDATA" 2>/dev/null || echo "")
    if [ "\$CUR_UID" != "\$PG_UID" ]; then
      chown -R "\$PG_UID:\$PG_GID" "\$PGDATA"
    fi
    chmod 700 "\$PGDATA"
  fi
  if ! grep -q "include_if_exists = 'phx_tuning.conf'" "\$PGDATA/postgresql.conf" 2>/dev/null; then
    printf "\\ninclude_if_exists = 'phx_tuning.conf'\\n" >> "\$PGDATA/postgresql.conf"
    if [ "\$(id -u)" -eq 0 ]; then
      chown "\$PG_UID:\$PG_GID" "\$PGDATA/postgresql.conf"
    fi
  fi
fi

# Dynamic VM-size-aware PGTune Web Application tuning (refreshed every start)
DSM_TYPE="posix"
if [ ! -d /dev/shm ] || [ ! -w /dev/shm ]; then
  DSM_TYPE="mmap"
fi

VM_CPUS=\$(nproc 2>/dev/null || echo 1)
case "\$VM_CPUS" in ""|*[!0-9]*) VM_CPUS=1 ;; esac
VM_MEM_MIB=\$(awk '/^MemTotal:/{printf "%d", \$2/1024}' /proc/meminfo 2>/dev/null || echo 1024)
case "\$VM_MEM_MIB" in ""|*[!0-9]*) VM_MEM_MIB=1024 ;; esac

if [ "\$VM_MEM_MIB" -ge 1600 ]; then
  TUNE_PROFILE="8c-2g-web"
  TUNE_MAX_CONN=64
  TUNE_SHARED_BUFFERS="128MB"
  TUNE_EFFECTIVE_CACHE="384MB"
  TUNE_WORK_MEM="8MB"
  TUNE_MAINT_WORK_MEM="64MB"
  TUNE_WAL_BUFFERS="8MB"
  TUNE_MIN_WAL="64MB"
  TUNE_MAX_WAL="256MB"
  TUNE_EFF_IO=8
  if [ "\$VM_CPUS" -ge 8 ]; then
    TUNE_MAX_WORKERS=8
    TUNE_MAX_PAR=4
    TUNE_MAX_PAR_GATHER=2
  elif [ "\$VM_CPUS" -ge 4 ]; then
    TUNE_MAX_WORKERS=4
    TUNE_MAX_PAR=2
    TUNE_MAX_PAR_GATHER=1
  else
    TUNE_MAX_WORKERS=2
    TUNE_MAX_PAR=0
    TUNE_MAX_PAR_GATHER=0
  fi
elif [ "\$VM_CPUS" -ge 2 ]; then
  TUNE_PROFILE="4c-1g-web"
  TUNE_MAX_CONN=32
  TUNE_SHARED_BUFFERS="48MB"
  TUNE_EFFECTIVE_CACHE="144MB"
  TUNE_WORK_MEM="4MB"
  TUNE_MAINT_WORK_MEM="24MB"
  TUNE_WAL_BUFFERS="4MB"
  TUNE_MIN_WAL="32MB"
  TUNE_MAX_WAL="128MB"
  TUNE_EFF_IO=4
  TUNE_MAX_WORKERS=4
  TUNE_MAX_PAR=2
  TUNE_MAX_PAR_GATHER=1
else
  TUNE_PROFILE="1c-1g-web"
  TUNE_MAX_CONN=20
  TUNE_SHARED_BUFFERS="32MB"
  TUNE_EFFECTIVE_CACHE="96MB"
  TUNE_WORK_MEM="2MB"
  TUNE_MAINT_WORK_MEM="16MB"
  TUNE_WAL_BUFFERS="2MB"
  TUNE_MIN_WAL="16MB"
  TUNE_MAX_WAL="64MB"
  TUNE_EFF_IO=2
  TUNE_MAX_WORKERS=2
  TUNE_MAX_PAR=0
  TUNE_MAX_PAR_GATHER=0
fi

IO_METHOD_LINE=""
if [ "\$PG_MAJOR" -ge 18 ]; then
  IO_METHOD="\${PG_IO_METHOD:-sync}"
  case "\$IO_METHOD" in
    sync|worker) ;;
    *) IO_METHOD="sync" ;;
  esac
  IO_METHOD_LINE="io_method = '\${IO_METHOD}'"
fi

TUNING_TMP="\$PGDATA/phx_tuning.conf.tmp.\$\$"
cat > "\$TUNING_TMP" <<CONF
# Auto-generated by phx.page pg-start (PGTune Web Application profile, scaled to VM budget)
# profile=\${TUNE_PROFILE} pg_major=\${PG_MAJOR} vm_cpus=\${VM_CPUS} vm_mem_mib=\${VM_MEM_MIB}
listen_addresses = '127.0.0.1'
port = \${PG_PORT}
unix_socket_directories = '/tmp'
max_connections = \${TUNE_MAX_CONN}
shared_buffers = \${TUNE_SHARED_BUFFERS}
effective_cache_size = \${TUNE_EFFECTIVE_CACHE}
work_mem = \${TUNE_WORK_MEM}
maintenance_work_mem = \${TUNE_MAINT_WORK_MEM}
wal_buffers = \${TUNE_WAL_BUFFERS}
min_wal_size = \${TUNE_MIN_WAL}
max_wal_size = \${TUNE_MAX_WAL}
checkpoint_completion_target = 0.9
default_statistics_target = 100
random_page_cost = 1.1
effective_io_concurrency = \${TUNE_EFF_IO}
synchronous_commit = off
dynamic_shared_memory_type = \${DSM_TYPE}
max_worker_processes = \${TUNE_MAX_WORKERS}
max_parallel_workers = \${TUNE_MAX_PAR}
max_parallel_workers_per_gather = \${TUNE_MAX_PAR_GATHER}
huge_pages = off
logging_collector = off
log_min_messages = warning
jit = off
\${IO_METHOD_LINE}
CONF
if [ "\$(id -u)" -eq 0 ]; then
  chown "\$PG_UID:\$PG_GID" "\$TUNING_TMP"
fi
chmod 600 "\$TUNING_TMP"
mv -f "\$TUNING_TMP" "\$PGDATA/phx_tuning.conf"

if ! run_as_pg "\$PGBIN/pg_ctl" -D "\$PGDATA" -l "\$PGLOG" -w -t 30 start; then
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
SCRIPT_DIR=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
export PGROOT=\$(dirname -- "\$SCRIPT_DIR")
. "\$SCRIPT_DIR/pg-env.sh"

PGDATA="\${1:-/data/databases/postgres/${PG_MAJOR}/main}"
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
      PG_MAJOR="\$PG_MAJOR" \\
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
SCRIPT_DIR=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
export PGROOT=\$(dirname -- "\$SCRIPT_DIR")
. "\$SCRIPT_DIR/pg-env.sh"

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
SCRIPT_DIR=\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)
export PGROOT=\$(dirname -- "\$SCRIPT_DIR")
. "\$SCRIPT_DIR/pg-env.sh"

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
console.log(`[pg-erofs] Building PostgreSQL ${PG_MAJOR} EROFS -> ${OUT_PATH}`);
console.log("[pg-erofs] Booting builder VM (8 vCPU, 2048 MiB)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  cpus: 8,
  memoryMiB: 2048,
  shm: true,
  net: { kind: "net", backend: { kind: "direct" } },
  mounts: { "/mnt/out": nodeFs(OUT_DIR) },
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

await run(`Configure PGDG trixie-pgdg repo & install PostgreSQL ${PG_MAJOR}`, `
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends ca-certificates curl erofs-utils

# Add official PGDG APT repository (trixie-pgdg arm64) for latest PG 17/18/19 + pgvector
install -d /etc/apt/keyrings
curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /etc/apt/keyrings/pgdg.asc
chmod 644 /etc/apt/keyrings/pgdg.asc
cat > /etc/apt/sources.list.d/pgdg.list <<'PGDG'
deb [signed-by=/etc/apt/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt trixie-pgdg main
PGDG

# Prevent Debian/PGDG package install from auto-creating/starting a default cluster
mkdir -p /etc/postgresql-common/createcluster.d
printf 'create_main_cluster = false\n' > /etc/postgresql-common/createcluster.d/no-auto.conf

apt-get update -qq

PKGS="postgresql-${PG_MAJOR} postgresql-client-${PG_MAJOR}"
if apt-cache show "postgresql-${PG_MAJOR}-pgvector" >/dev/null 2>&1; then
  echo "[pg-erofs] postgresql-${PG_MAJOR}-pgvector is available, including!"
  PKGS="$PKGS postgresql-${PG_MAJOR}-pgvector"
else
  echo "[pg-erofs] postgresql-${PG_MAJOR}-pgvector not found in apt"
fi

echo "[pg-erofs] Installing packages: $PKGS"
apt-get install -y -qq --no-install-recommends $PKGS

/usr/lib/postgresql/${PG_MAJOR}/bin/postgres --version
/usr/lib/postgresql/${PG_MAJOR}/bin/psql --version
`);

await run(`Assemble self-contained PostgreSQL ${PG_MAJOR} /tmp/pg_root tree + shared library closure + wrappers`, `
set -e
rm -rf /tmp/pg_root
mkdir -p \
  /tmp/pg_root/bin \
  /tmp/pg_root/lib \
  /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/bin \
  /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib \
  /tmp/pg_root/usr/share/postgresql/${PG_MAJOR}

# 1. Copy PostgreSQL binaries
cp -a /usr/lib/postgresql/${PG_MAJOR}/bin/. /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/bin/

# 2. Copy PostgreSQL extension & encoding .so libraries (exclude LLVM JIT bloat; jit=off)
for f in /usr/lib/postgresql/${PG_MAJOR}/lib/*.so*; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  case "$base" in
    llvmjit.so*) continue ;;
  esac
  cp -a "$f" "/tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/$base"
done

# 3. Copy share data (strip man/doc/locale to keep image lean)
cp -a /usr/share/postgresql/${PG_MAJOR}/. /tmp/pg_root/usr/share/postgresql/${PG_MAJOR}/
rm -rf \
  /tmp/pg_root/usr/share/postgresql/${PG_MAJOR}/man \
  /tmp/pg_root/usr/share/postgresql/${PG_MAJOR}/doc \
  /tmp/pg_root/usr/share/postgresql/${PG_MAJOR}/locale

# 4. Collect transitive shared library closure
${copyLddDepsShellSnippet("/tmp/pg_root/lib", [`/tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib`])}

copy_ldd_deps /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/bin/* /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/*.so*
copy_ldd_deps /tmp/pg_root/lib/*.so*
copy_ldd_deps /tmp/pg_root/lib/*.so*
copy_ldd_deps /tmp/pg_root/lib/*.so*

LIB_COUNT=$(ls /tmp/pg_root/lib/*.so* 2>/dev/null | wc -l)
EXT_SO_COUNT=$(ls /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/*.so* 2>/dev/null | wc -l)
echo "Collected $LIB_COUNT runtime shared libs and $EXT_SO_COUNT PostgreSQL extension/module .so files"
test "$LIB_COUNT" -gt 10
test -f /tmp/pg_root/lib/libpq.so.5
test -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/plpgsql.so
test -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/citext.so
test -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/pg_trgm.so
test -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/uuid-ossp.so
test -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/hstore.so
test -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/pgcrypto.so
if [ -f /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/vector.so ]; then
  echo "pgvector bundled: YES ($(ls -lh /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/lib/vector.so | awk '{print $5}'))"
else
  echo "pgvector bundled: NO"
fi

# 5. Write self-locating wrapper scripts in /tmp/pg_root/bin/
printf '%s' '${b64(PG_ENV_SH)}' | base64 -d > /tmp/pg_root/bin/pg-env.sh
printf '%s' '${b64(PG_START_SH)}' | base64 -d > /tmp/pg_root/bin/pg-start
printf '%s' '${b64(PG_STOP_SH)}' | base64 -d > /tmp/pg_root/bin/pg-stop
printf '%s' '${b64(PG_ENSURE_DB_SH)}' | base64 -d > /tmp/pg_root/bin/pg-ensure-db
printf '%s' '${b64(PG_DROP_DB_SH)}' | base64 -d > /tmp/pg_root/bin/pg-drop-db
printf '%s\n' '${PG_MAJOR}' > /tmp/pg_root/PG_MAJOR

chmod +x \
  /tmp/pg_root/bin/pg-env.sh \
  /tmp/pg_root/bin/pg-start \
  /tmp/pg_root/bin/pg-stop \
  /tmp/pg_root/bin/pg-ensure-db \
  /tmp/pg_root/bin/pg-drop-db

# Thin self-locating CLI wrappers
for tool in psql pg_dump pg_dumpall pg_restore pg_isready createdb dropdb createuser dropuser pg_ctl initdb pgbench vacuumdb reindexdb pg_upgrade pg_basebackup pg_verifybackup pg_rewind pg_controldata pg_waldump; do
  if [ -x "/tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/bin/$tool" ]; then
    cat > "/tmp/pg_root/bin/$tool" <<'WRAP'
#!/bin/sh
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export PGROOT=$(dirname -- "$SCRIPT_DIR")
. "$SCRIPT_DIR/pg-env.sh"
WRAP
    printf 'exec "$PGBIN/%s" "$@"\n' "$tool" >> "/tmp/pg_root/bin/$tool"
    chmod +x "/tmp/pg_root/bin/$tool"
  fi
done

for s in /tmp/pg_root/bin/*; do
  sh -n "$s"
done
echo "All wrapper scripts passed sh -n syntax check:"
ls -la /tmp/pg_root/bin/

# Self-test via versioned mount path AND /opt/postgres symlink before packing
ln -sfn /tmp/pg_root /opt/postgres-${PG_MAJOR}
ln -sfn /opt/postgres-${PG_MAJOR} /opt/postgres
/opt/postgres-${PG_MAJOR}/bin/psql --version
/opt/postgres/bin/pg_ctl --version
/opt/postgres/bin/initdb --version
/opt/postgres/bin/pg_dump --version
/opt/postgres/bin/pg_upgrade --version

du -sh /tmp/pg_root /tmp/pg_root/* /tmp/pg_root/usr/lib/postgresql/${PG_MAJOR}/* /tmp/pg_root/usr/share/postgresql/${PG_MAJOR}
`);

await run(`Pack ZSTD-9 ${OUT_NAME}`, `
set -e
rm -f "/mnt/out/${OUT_NAME}"
mkfs.erofs -zzstd,9 -C 65536 --workers=8 -L phxpg${PG_MAJOR} "/mnt/out/${OUT_NAME}" /tmp/pg_root
ls -lh "/mnt/out/${OUT_NAME}"
`);

vm.stop();

const stat = fs.statSync(OUT_PATH);
const sha256 = sha256File(OUT_PATH);
console.log(`\n[pg-erofs] DONE PG ${PG_MAJOR} in ${((performance.now() - t0) / 1000).toFixed(1)}s`);
console.log(`[pg-erofs] Output: ${OUT_PATH}`);
console.log(`[pg-erofs] Size:   ${stat.size} bytes (${(stat.size / 1048576).toFixed(2)} MiB)`);
console.log(`[pg-erofs] SHA256: ${sha256}`);
process.exit(0);
