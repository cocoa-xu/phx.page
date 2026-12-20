#!/usr/bin/env node
// Standalone clean-VM verification for dist/postgres.erofs.
// Boots a CLEAN debian.erofs VM (NO apt-get, NO extra libs, NO network) with
// dist/postgres.erofs attached read-only on /dev/wdb and a clean writable /data
// tmpfs, mounts /dev/wdb at /opt/postgres, and verifies:
//   - Zero missing shared libraries (ldd across all binaries & .so files)
//   - Cold initdb + pg-start timing and pg_isready
//   - Exact RSS / PSS / Private_Dirty RAM footprint of all postgres processes
//   - pg-ensure-db validation & idempotency
//   - jsonb, text[], INSERT, SELECT ... FOR UPDATE SKIP LOCKED (concurrent)
//   - LISTEN / NOTIFY (cross-session)
//   - Extensions: citext, pg_trgm, uuid-ossp, hstore, pgcrypto, plpgsql, and vector (if bundled)
//   - Parallel query DSM exercise
//   - pg_dump (>200 bytes valid SQL)
//   - Stale postmaster.pid recovery
//   - pg-stop -> warm pg-start timing & data persistence
//   - pg-drop-db with active connection termination
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");
const PG_EROFS = path.join(POC_DIR, "dist", "postgres.erofs");
const UNKERNEL_NODE =
  process.env.UNKERNEL_NODE || path.join(process.env.UNKERNEL_DIR || path.resolve(POC_DIR, "../unkernel"), "dist/node.mjs");

if (!fs.existsSync(PG_EROFS)) {
  console.error(`Missing ${PG_EROFS}`);
  process.exit(1);
}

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

function parseMemInfo(text) {
  const out = {};
  for (const line of text.split("\n")) {
    const m = /^(\w+):\s+(\d+)\s+kB/.exec(line);
    if (m) out[m[1]] = Number(m[2]);
  }
  return out;
}

const erofsBytes = fs.statSync(PG_EROFS).size;
const erofsSha256 = sha256File(PG_EROFS);
console.log(`[verify-pg] Target image: ${PG_EROFS}`);
console.log(`[verify-pg] Size:   ${erofsBytes} bytes (${(erofsBytes / 1048576).toFixed(2)} MiB)`);
console.log(`[verify-pg] SHA256: ${erofsSha256}`);

const { createKernel } = await import(pathToFileURL(UNKERNEL_NODE).href);

const tVm0 = performance.now();
console.log("[verify-pg] Booting CLEAN debian.erofs VM (no apt-get, no network, postgres.erofs on /dev/wdb)...");
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  disks: [
    { kind: "file", path: PG_EROFS, readOnly: true },
  ],
  cpus: 4,
  memoryMiB: 1024,
  shm: true,
});
const vmBootMs = Math.round(performance.now() - tVm0);
console.log(`[verify-pg] Clean VM booted in ${vmBootMs} ms`);

async function execChecked(label, cmd, timeout = 60000) {
  const t0 = performance.now();
  const r = await vm.exec("sh", ["-c", cmd], { user: "root", timeout });
  const ms = Math.round(performance.now() - t0);
  const code = r.exitCode ?? r.code;
  console.log(`\n=== ${label} (exit=${code}, ${ms} ms) ===`);
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write("[stderr]\n" + r.stderr);
  if (code !== 0) {
    throw new Error(`${label} failed with exit=${code}`);
  }
  return { ms, stdout: r.stdout || "", stderr: r.stderr || "" };
}

async function measurePostgresRam() {
  const psRes = await vm.exec("sh", ["-c", `
    ps -eo pid,rss,vsz,comm,args | awk '$4 == "postgres" || $4 == "postmaster" {print}'
  `], { user: "root", timeout: 15000 });
  const rssLines = (psRes.stdout || "").trim().split("\n").filter(Boolean);
  let totalRssKiB = 0;
  for (const line of rssLines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 2 && /^\d+$/.test(parts[1])) {
      totalRssKiB += Number(parts[1]);
    }
  }
  const pssRes = await vm.exec("sh", ["-c", `
    files=""
    for p in $(ps -eo pid,comm | awk '$2 == "postgres" || $2 == "postmaster" {print $1}'); do
      [ -r "/proc/$p/smaps_rollup" ] && files="$files /proc/$p/smaps_rollup"
    done
    if [ -n "$files" ]; then
      awk '/^Pss:/{p+=$2} /^Private_Dirty:/{d+=$2} END{print p+0, d+0}' $files
    else
      echo "0 0"
    fi
  `], { user: "root", timeout: 15000 });
  const [totalPssKiB = 0, totalPrivDirtyKiB = 0] = (pssRes.stdout || "0 0").trim().split(/\s+/).map(Number);
  return {
    procCount: rssLines.length,
    rssLines,
    totalRssKiB,
    totalRssMiB: +(totalRssKiB / 1024).toFixed(2),
    totalPssMiB: +(totalPssKiB / 1024).toFixed(2),
    totalPrivDirtyMiB: +(totalPrivDirtyKiB / 1024).toFixed(2),
  };
}

try {
  // 1. Mount /dev/wdb at /opt/postgres and create clean writable /data tmpfs
  const mountRes = await execChecked("Mount /dev/wdb -> /opt/postgres + writable /data", `
    set -e
    mkdir -p /opt/postgres /data
    mount -t erofs -o ro /dev/wdb /opt/postgres
    mount -t tmpfs -o size=256M tmpfs /data
    ls -la /opt/postgres /opt/postgres/bin
    echo "lib count: $(ls /opt/postgres/lib/*.so* 2>/dev/null | wc -l)"
    echo "ext so count: $(ls /opt/postgres/usr/lib/postgresql/17/lib/*.so* 2>/dev/null | wc -l)"
    if [ -f /opt/postgres/usr/lib/postgresql/17/lib/vector.so ]; then
      echo "PGVECTOR_BUNDLED=yes"
    else
      echo "PGVECTOR_BUNDLED=no"
    fi
  `);
  const pgvectorBundled = /PGVECTOR_BUNDLED=yes/.test(mountRes.stdout);

  // 2. Clean-VM ldd check across ALL binaries and .so files
  await execChecked("Clean-VM ldd check (0 missing shared libraries)", `
    export LD_LIBRARY_PATH="/opt/postgres/lib:/opt/postgres/usr/lib/postgresql/17/lib"
    MISSING=""
    for f in \
      /opt/postgres/usr/lib/postgresql/17/bin/* \
      /opt/postgres/usr/lib/postgresql/17/lib/*.so* \
      /opt/postgres/lib/*.so*; do
      [ -f "$f" ] || continue
      M=$(ldd "$f" 2>&1 | grep "not found" || true)
      if [ -n "$M" ]; then
        echo "MISSING in $f:"
        echo "$M"
        MISSING="yes"
      fi
    done
    if [ -n "$MISSING" ]; then
      exit 1
    fi
    echo "ldd check OK: 0 missing shared libraries across all binaries & .so files"
  `, 90000);

  // 3. Verify thin CLI wrappers work directly
  const verRes = await execChecked("Verify thin wrappers (--version)", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    psql --version
    pg_isready --version
    pg_dump --version
    pg_ctl --version
    initdb --version
  `);
  const psqlVersion = verRes.stdout.trim().split("\n")[0];

  // Record baseline /proc/meminfo
  const memBeforeRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memBefore = parseMemInfo(memBeforeRaw.stdout || "");

  // 4. Cold start: initdb + start
  const coldStartRes = await execChecked("Cold start: pg-start /data/databases/postgres/17/main", `
    set -e
    /opt/postgres/bin/pg-start /data/databases/postgres/17/main
    /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432
  `, 60000);
  const coldStartMs = coldStartRes.ms;

  // Verify idempotent pg-start when already running
  await execChecked("Idempotent pg-start (already running)", `
    set -e
    /opt/postgres/bin/pg-start /data/databases/postgres/17/main
    /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432
  `);

  // Inspect active settings and server log
  const settingsRes = await execChecked("Check PostgreSQL runtime settings & log", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    psql -d postgres -tAc "SELECT version();"
    psql -d postgres -c "SELECT name, setting FROM pg_settings WHERE name IN ('listen_addresses','port','unix_socket_directories','max_connections','shared_buffers','effective_cache_size','work_mem','maintenance_work_mem','wal_buffers','min_wal_size','max_wal_size','synchronous_commit','dynamic_shared_memory_type','max_worker_processes','max_parallel_workers','logging_collector','log_min_messages','jit') ORDER BY name;"
    echo "--- /tmp/postgres.log ---"
    cat /tmp/postgres.log 2>/dev/null || true
  `);
  if (/cannot open shared object|error while loading shared libraries|FATAL:/i.test(settingsRes.stdout)) {
    throw new Error(`Unexpected error in PostgreSQL log:\n${settingsRes.stdout}`);
  }

  // 5. Measure idle RSS/PSS RAM right after cold start
  const ramIdle = await measurePostgresRam();
  const memAfterColdRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memAfterCold = parseMemInfo(memAfterColdRaw.stdout || "");
  console.log("\n=== PostgreSQL Processes & RAM (Idle after Cold Start) ===");
  for (const line of ramIdle.rssLines) console.log("  " + line);
  console.log(`Total postgres RSS (sum across ${ramIdle.procCount} procs): ${ramIdle.totalRssMiB} MiB | True PSS: ${ramIdle.totalPssMiB} MiB | Private_Dirty: ${ramIdle.totalPrivDirtyMiB} MiB`);
  console.log(`MemAvailable delta: ${(((memBefore.MemAvailable || 0) - (memAfterCold.MemAvailable || 0)) / 1024).toFixed(2)} MiB`);

  // 6. Test pg-ensure-db validation & creation of test_oban_dev
  await execChecked("pg-ensure-db validation + create test_oban_dev", `
    set -e
    # Reject invalid names
    for bad in "" "BadName" "1start" "foo-bar" "foo;DROP" "a b"; do
      if /opt/postgres/bin/pg-ensure-db "$bad" 2>/dev/null; then
        echo "ERROR: pg-ensure-db accepted invalid name '$bad'"
        exit 1
      fi
    done
    echo "Invalid DB names properly rejected"

    # Create and re-ensure (idempotent)
    /opt/postgres/bin/pg-ensure-db test_oban_dev
    /opt/postgres/bin/pg-ensure-db test_oban_dev
    /opt/postgres/bin/psql -d postgres -tAc "SELECT datname FROM pg_database WHERE datname = 'test_oban_dev';" | grep -qx "test_oban_dev"
    echo "test_oban_dev ensured OK"
  `);

  // 7. SQL feature tests: jsonb, text[], INSERT, concurrent FOR UPDATE SKIP LOCKED
  await execChecked("SQL: jsonb, text[], INSERT, FOR UPDATE SKIP LOCKED (concurrent)", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    psql -d test_oban_dev -v ON_ERROR_STOP=1 <<'SQL'
CREATE TABLE oban_jobs (
  id bigserial PRIMARY KEY,
  queue text NOT NULL,
  args jsonb NOT NULL,
  tags text[] NOT NULL DEFAULT '{}',
  state text NOT NULL DEFAULT 'available',
  inserted_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO oban_jobs (queue, args, tags) VALUES
  ('default', '{"worker":"Mailer","user_id":101,"nested":{"ok":true}}'::jsonb, ARRAY['email','priority']),
  ('default', '{"worker":"Indexer","doc_id":202}'::jsonb, ARRAY['search','bg']),
  ('events',  '{"worker":"Webhook","attempt":1}'::jsonb, ARRAY['http']);

SELECT id, queue, args->>'worker' AS worker, tags[1] AS first_tag
FROM oban_jobs
ORDER BY id;
SQL

    # Prove real concurrent FOR UPDATE SKIP LOCKED:
    # Session A locks row 1 for 1.2s; Session B runs SKIP LOCKED and must get row 2!
    psql -d test_oban_dev -v ON_ERROR_STOP=1 -qAt <<'SQL' > /tmp/lock_a.out &
BEGIN;
SELECT id FROM oban_jobs WHERE state = 'available' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1;
DO $$ BEGIN PERFORM pg_sleep(1.2); END $$;
COMMIT;
SQL
    PID_A=$!
    sleep 0.35
    LOCK_B=$(psql -d test_oban_dev -v ON_ERROR_STOP=1 -qAt <<'SQL' | tr -d '[:space:]'
BEGIN;
SELECT id FROM oban_jobs WHERE state = 'available' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1;
COMMIT;
SQL
)
    wait "$PID_A"
    LOCK_A=$(tr -d '[:space:]' < /tmp/lock_a.out)
    echo "Concurrent FOR UPDATE SKIP LOCKED: sessionA=$LOCK_A, sessionB=$LOCK_B"
    test "$LOCK_A" = "1"
    test "$LOCK_B" = "2"
  `);

  // 8. LISTEN / NOTIFY cross-session verification
  await execChecked("SQL: LISTEN test_ch + NOTIFY test_ch, 'hello' (cross-session)", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    rm -f /tmp/notify.out
    (
      echo "LISTEN test_ch;"
      sleep 0.6
      echo "SELECT 1;"
      echo "\\q"
    ) | psql -d test_oban_dev > /tmp/notify.out 2>&1 &
    PID_LISTEN=$!
    sleep 0.25
    psql -d test_oban_dev -v ON_ERROR_STOP=1 -c "NOTIFY test_ch, 'hello';"
    wait "$PID_LISTEN"
    cat /tmp/notify.out
    grep -q 'Asynchronous notification "test_ch" with payload "hello" received' /tmp/notify.out
    echo "Cross-session LISTEN/NOTIFY verified OK"
  `);

  // 9. Extensions verification (citext, pg_trgm, uuid-ossp, hstore, pgcrypto, plpgsql, + vector if bundled)
  const extVerified = ["plpgsql", "citext", "pg_trgm", "uuid-ossp", "hstore", "pgcrypto"];
  const vectorSql = pgvectorBundled
    ? `
CREATE EXTENSION vector;
CREATE TABLE items (id serial PRIMARY KEY, embedding vector(3));
INSERT INTO items (embedding) VALUES ('[1,2,3]'), ('[4,5,6]'), ('[1,2,2.5]');
SELECT id, embedding, round((embedding <-> '[1,2,3]')::numeric, 3) AS dist
FROM items
ORDER BY embedding <-> '[1,2,3]'
LIMIT 2;
`
    : "";
  if (pgvectorBundled) extVerified.push("vector");

  await execChecked(`SQL: Extensions (${extVerified.join(", ")}) + Parallel DSM query`, `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    psql -d test_oban_dev -v ON_ERROR_STOP=1 <<'SQL'
CREATE EXTENSION citext;
CREATE EXTENSION pg_trgm;
CREATE EXTENSION "uuid-ossp";
CREATE EXTENSION hstore;
CREATE EXTENSION pgcrypto;

SELECT 'Phx.Page'::citext = 'phx.page'::citext AS citext_ok;
SELECT similarity('phoenix', 'phoenyx') > 0.3 AS trgm_ok;
SELECT length(uuid_generate_v4()::text) = 36 AS uuid_ok;
SELECT ('a=>1,b=>2'::hstore -> 'b') = '2' AS hstore_ok;
SELECT length(encode(digest('phx.page', 'sha256'), 'hex')) = 64 AS pgcrypto_ok;

DO $$
DECLARE v int;
BEGIN
  SELECT count(*) INTO v FROM oban_jobs;
  IF v <> 3 THEN
    RAISE EXCEPTION 'Expected 3 jobs, got %', v;
  END IF;
END $$;

-- Exercise dynamic shared memory (DSM) with a parallel query
SET max_parallel_workers_per_gather = 2;
SET parallel_setup_cost = 0;
SET parallel_tuple_cost = 0;
SET min_parallel_table_scan_size = 0;
CREATE TABLE big_dsm AS SELECT g AS id, md5(g::text) AS val FROM generate_series(1, 20000) g;
EXPLAIN (COSTS OFF) SELECT count(*) FROM big_dsm WHERE val LIKE 'a%';
SELECT count(*) AS dsm_parallel_count FROM big_dsm WHERE val LIKE 'a%';
DROP TABLE big_dsm;
${vectorSql}
SQL
    echo "All extensions and parallel DSM query verified OK"
  `);

  // Measure active/post-workload RSS RAM
  const ramActive = await measurePostgresRam();
  console.log("\n=== PostgreSQL Processes & RAM (Post-Workload) ===");
  for (const line of ramActive.rssLines) console.log("  " + line);
  console.log(`Total postgres RSS (sum across ${ramActive.procCount} procs): ${ramActive.totalRssMiB} MiB | True PSS: ${ramActive.totalPssMiB} MiB | Private_Dirty: ${ramActive.totalPrivDirtyMiB} MiB`);

  // 10. pg_dump verification (>200 bytes valid SQL)
  const dumpRes = await execChecked("pg_dump test_oban_dev (>200 bytes valid SQL)", `
    set -e
    /opt/postgres/bin/pg_dump -d test_oban_dev > /tmp/test_oban_dev.sql
    SIZE=$(wc -c < /tmp/test_oban_dev.sql)
    echo "pg_dump size: $SIZE bytes"
    test "$SIZE" -gt 200
    grep -q "CREATE TABLE public.oban_jobs" /tmp/test_oban_dev.sql
    grep -q "Mailer" /tmp/test_oban_dev.sql
    echo "PG_DUMP_BYTES=$SIZE"
  `);
  const dumpBytes = Number((/PG_DUMP_BYTES=(\d+)/.exec(dumpRes.stdout) || [])[1] || 0);

  // 11. pg-stop -> stale postmaster.pid cleanup -> warm restart -> data persistence!
  await execChecked("pg-stop /data/databases/postgres/17/main", `
    set -e
    /opt/postgres/bin/pg-stop /data/databases/postgres/17/main
    if ps -eo comm | grep -qxE 'postgres|postmaster'; then
      echo "ERROR: postgres still running after pg-stop"
      exit 1
    fi
    echo "PostgreSQL cleanly stopped (0 processes)"
  `);

  // Inject stale postmaster.pid to verify reload/snapshot recovery
  await execChecked("Inject stale postmaster.pid & verify pg-start recovery", `
    set -e
    printf '99999\n/data/databases/postgres/17/main\n' > /data/databases/postgres/17/main/postmaster.pid
    /opt/postgres/bin/pg-start /data/databases/postgres/17/main
    /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432
    echo "Recovered cleanly from stale postmaster.pid"
  `);

  // Clean stop -> measure pure warm restart latency
  await execChecked("Stop before measuring pure warm restart", `
    set -e
    /opt/postgres/bin/pg-stop /data/databases/postgres/17/main
  `);

  const warmStartRes = await execChecked("Warm restart: pg-start /data/databases/postgres/17/main", `
    set -e
    /opt/postgres/bin/pg-start /data/databases/postgres/17/main
    /opt/postgres/bin/pg_isready -h 127.0.0.1 -p 5432
  `);
  const warmStartMs = warmStartRes.ms;

  // Verify data & extensions persisted across restart
  await execChecked("Verify data & extensions persisted across restart", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    CNT=$(psql -d test_oban_dev -tAc "SELECT count(*) FROM oban_jobs;")
    echo "oban_jobs row count after restart: $CNT"
    test "$CNT" = "3"
    psql -d test_oban_dev -tAc "SELECT extname FROM pg_extension ORDER BY extname;"
    ${pgvectorBundled ? `
    VCNT=$(psql -d test_oban_dev -tAc "SELECT count(*) FROM items;")
    echo "vector items row count after restart: $VCNT"
    test "$VCNT" = "3"
    ` : ""}
    echo "Persistence verified 100%"
  `);

  const ramWarm = await measurePostgresRam();
  console.log("\n=== PostgreSQL Processes & RAM (Warm Restart) ===");
  for (const line of ramWarm.rssLines) console.log("  " + line);
  console.log(`Total postgres RSS (sum across ${ramWarm.procCount} procs): ${ramWarm.totalRssMiB} MiB | True PSS: ${ramWarm.totalPssMiB} MiB | Private_Dirty: ${ramWarm.totalPrivDirtyMiB} MiB`);

  // 12. Test pg-drop-db with an active idle session connected to test_oban_dev
  await execChecked("pg-drop-db test_oban_dev (with active connection termination)", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    # Open a lingering session to test_oban_dev
    psql -d test_oban_dev -c "SELECT pg_sleep(30);" >/dev/null 2>&1 &
    PID_CONN=$!
    sleep 0.25
    /opt/postgres/bin/pg-drop-db test_oban_dev
    wait "$PID_CONN" 2>/dev/null || true
    REM=$(psql -d postgres -tAc "SELECT count(*) FROM pg_database WHERE datname = 'test_oban_dev';")
    test "$REM" = "0"
    echo "test_oban_dev cleanly dropped (even with active session)"
  `);

  // 13. Final clean shutdown & check /tmp/postgres.log
  await execChecked("Final pg-stop & log check", `
    set -e
    /opt/postgres/bin/pg-stop /data/databases/postgres/17/main
    if ps -eo comm | grep -qxE 'postgres|postmaster'; then
      echo "ERROR: postgres still running after final pg-stop"
      exit 1
    fi
    echo "--- final /tmp/postgres.log ---"
    cat /tmp/postgres.log 2>/dev/null || true
  `);

  console.log("\n=== SUMMARY ===");
  console.log(JSON.stringify({
    erofsBytes,
    erofsMiB: +(erofsBytes / 1048576).toFixed(2),
    erofsSha256,
    psqlVersion,
    vmBootMs,
    coldStartMs,
    warmStartMs,
    pgvectorBundled,
    extensionsVerified: extVerified,
    pgDumpBytes: dumpBytes,
    ramIdleAfterColdStart: {
      procCount: ramIdle.procCount,
      rssSumMiB: ramIdle.totalRssMiB,
      pssMiB: ramIdle.totalPssMiB,
      privDirtyMiB: ramIdle.totalPrivDirtyMiB,
    },
    ramPostWorkload: {
      procCount: ramActive.procCount,
      rssSumMiB: ramActive.totalRssMiB,
      pssMiB: ramActive.totalPssMiB,
      privDirtyMiB: ramActive.totalPrivDirtyMiB,
    },
    ramAfterWarmRestart: {
      procCount: ramWarm.procCount,
      rssSumMiB: ramWarm.totalRssMiB,
      pssMiB: ramWarm.totalPssMiB,
      privDirtyMiB: ramWarm.totalPrivDirtyMiB,
    },
    allPassed: true,
  }, null, 2));
} finally {
  try { vm.stop(); } catch {}
}
process.exit(0);
