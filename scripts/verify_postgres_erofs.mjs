#!/usr/bin/env node
// Standalone clean-VM verification & benchmark for dist/postgres-<major>.erofs.
// Boots a CLEAN debian.erofs VM (NO apt-get, NO extra libs, NO network) with
// postgres-<major>.erofs attached read-only on /dev/wdb, mounts at
// /opt/postgres-<major> with symlink /opt/postgres -> /opt/postgres-<major>,
// and verifies:
//   - Zero missing shared libraries (ldd across all binaries & .so files)
//   - Dynamic VM-size-aware phx_tuning.conf settings for the chosen cpus/mem
//   - Cold atomic initdb + pg-start timing and pg_isready
//   - Exact RSS / PSS / Private_Dirty RAM footprint of all postgres processes
//   - pg-ensure-db validation & idempotency
//   - jsonb, text[], INSERT, SELECT ... FOR UPDATE SKIP LOCKED (concurrent)
//   - LISTEN / NOTIFY (cross-session)
//   - Extensions: citext, pg_trgm, uuid-ossp, hstore, pgcrypto, plpgsql, vector
//   - PG 18+ features: uuidv7(), virtual generated column, io_method
//   - PG 19+ features: version check, REPACK availability
//   - HA binary checks: pg_basebackup, pg_verifybackup, pg_rewind, pg_upgrade
//   - Parallel DSM query (when cpus >= 2), pgbench short Web-OLTP throughput
//   - pg_dump, stale postmaster.pid recovery, warm restart, persistence, pg-drop-db
//
// Usage:
//   node scripts/verify_postgres_erofs.mjs --major 19 [--cpus 4 --mem 1024 --io-method sync]
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { importUnkernelNode, sha256File, parseMemInfo } from "./lib/vm_helpers.mjs";

const POC_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DISTRO_DIR = process.env.DISTRO_DIR || path.join(POC_DIR, "distros");

function parseArgs(argv) {
  let major = 17;
  let imagePath = null;
  let cpus = 4;
  let memoryMiB = 1024;
  let ioMethod = "sync";
  let runBench = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--major" && argv[i + 1]) major = Number(argv[++i]);
    else if (a.startsWith("--major=")) major = Number(a.slice("--major=".length));
    else if (a === "--image" && argv[i + 1]) imagePath = path.resolve(argv[++i]);
    else if (a.startsWith("--image=")) imagePath = path.resolve(a.slice("--image=".length));
    else if (a === "--cpus" && argv[i + 1]) cpus = Number(argv[++i]);
    else if (a.startsWith("--cpus=")) cpus = Number(a.slice("--cpus=".length));
    else if (a === "--mem" && argv[i + 1]) memoryMiB = Number(argv[++i]);
    else if (a.startsWith("--mem=")) memoryMiB = Number(a.slice("--mem=".length));
    else if (a === "--io-method" && argv[i + 1]) ioMethod = argv[++i];
    else if (a.startsWith("--io-method=")) ioMethod = a.slice("--io-method=".length);
    else if (a === "--bench") runBench = true;
    else throw new Error(`Unknown argument ${a}`);
  }
  if (!imagePath) {
    const versioned = path.join(POC_DIR, "dist", `postgres-${major}.erofs`);
    imagePath = fs.existsSync(versioned) ? versioned : path.join(POC_DIR, "dist", "postgres.erofs");
  }
  return { major, imagePath, cpus, memoryMiB, ioMethod, runBench };
}

const { major: PG_MAJOR, imagePath: PG_EROFS, cpus: VM_CPUS, memoryMiB: VM_MEM, ioMethod: IO_METHOD, runBench: RUN_BENCH } =
  parseArgs(process.argv.slice(2));

if (!fs.existsSync(PG_EROFS)) {
  console.error(`Missing ${PG_EROFS}`);
  process.exit(1);
}

const PG_MOUNT = `/opt/postgres-${PG_MAJOR}`;
const PG_DATA = `/data/databases/postgres/${PG_MAJOR}/main`;
const PG_LOG = `/tmp/postgres-${PG_MAJOR}.log`;

const erofsBytes = fs.statSync(PG_EROFS).size;
const erofsSha256 = sha256File(PG_EROFS);
console.log(`[verify-pg] Target PG ${PG_MAJOR} image ${PG_EROFS}`);
console.log(`[verify-pg] Size ${erofsBytes} bytes (${(erofsBytes / 1048576).toFixed(2)} MiB)`);
console.log(`[verify-pg] SHA256 ${erofsSha256}`);
console.log(`[verify-pg] VM preset cpus=${VM_CPUS} mem=${VM_MEM}MiB io_method=${IO_METHOD}`);

const { createKernel } = await importUnkernelNode(POC_DIR);

const tVm0 = performance.now();
const vm = await createKernel({
  distro: path.join(DISTRO_DIR, "debian.erofs"),
  disks: [
    { kind: "file", path: PG_EROFS, readOnly: true },
  ],
  cpus: VM_CPUS,
  memoryMiB: VM_MEM,
  shm: VM_CPUS > 1,
});
const vmBootMs = Math.round(performance.now() - tVm0);
console.log(`[verify-pg] Clean VM booted in ${vmBootMs} ms`);

async function execChecked(label, cmd, timeout = 90000) {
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
  // 1. Mount /dev/wdb at /opt/postgres-<major> and symlink /opt/postgres
  const mountRes = await execChecked(`Mount /dev/wdb -> ${PG_MOUNT} + symlink /opt/postgres + /data`, `
    set -e
    mkdir -p ${PG_MOUNT} /data
    mount -t erofs -o ro /dev/wdb ${PG_MOUNT}
    ln -sfn ${PG_MOUNT} /opt/postgres
    mount -t tmpfs -o size=384M tmpfs /data
    ls -la ${PG_MOUNT} ${PG_MOUNT}/bin
    test "$(cat ${PG_MOUNT}/PG_MAJOR)" = "${PG_MAJOR}"
    echo "lib count: $(ls ${PG_MOUNT}/lib/*.so* 2>/dev/null | wc -l)"
    echo "ext so count: $(ls ${PG_MOUNT}/usr/lib/postgresql/${PG_MAJOR}/lib/*.so* 2>/dev/null | wc -l)"
    if [ -f ${PG_MOUNT}/usr/lib/postgresql/${PG_MAJOR}/lib/vector.so ]; then
      echo "PGVECTOR_BUNDLED=yes"
    else
      echo "PGVECTOR_BUNDLED=no"
    fi
  `);
  const pgvectorBundled = /PGVECTOR_BUNDLED=yes/.test(mountRes.stdout);

  // 2. Clean-VM ldd check across ALL binaries and .so files
  await execChecked("Clean-VM ldd check (0 missing shared libraries)", `
    export LD_LIBRARY_PATH="${PG_MOUNT}/lib:${PG_MOUNT}/usr/lib/postgresql/${PG_MAJOR}/lib"
    MISSING=""
    for f in \
      ${PG_MOUNT}/usr/lib/postgresql/${PG_MAJOR}/bin/* \
      ${PG_MOUNT}/usr/lib/postgresql/${PG_MAJOR}/lib/*.so* \
      ${PG_MOUNT}/lib/*.so*; do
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

  // 3. Verify thin wrappers (both versioned path and /opt/postgres symlink)
  const verRes = await execChecked("Verify thin wrappers (--version)", `
    set -e
    for tool in psql pg_isready pg_dump pg_dumpall pg_restore pg_ctl initdb pg_upgrade pg_basebackup pg_verifybackup pg_rewind pg_controldata pgbench; do
      "${PG_MOUNT}/bin/$tool" --version
    done
    /opt/postgres/bin/psql --version
  `);
  const psqlVersion = verRes.stdout.trim().split("\n")[0];
  if (!psqlVersion.includes(` ${PG_MAJOR}.`)) {
    throw new Error(`Expected PG ${PG_MAJOR} in psql --version, got: ${psqlVersion}`);
  }

  const memBeforeRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memBefore = parseMemInfo(memBeforeRaw.stdout || "");

  // 4. Cold start: atomic initdb + dynamic phx_tuning.conf + start
  const coldStartRes = await execChecked(`Cold start: pg-start ${PG_DATA}`, `
    set -e
    PG_IO_METHOD=${IO_METHOD} ${PG_MOUNT}/bin/pg-start ${PG_DATA}
    ${PG_MOUNT}/bin/pg_isready -h 127.0.0.1 -p 5432
  `, 90000);
  const coldStartMs = coldStartRes.ms;

  await execChecked("Idempotent pg-start (already running)", `
    set -e
    PG_IO_METHOD=${IO_METHOD} ${PG_MOUNT}/bin/pg-start ${PG_DATA}
    ${PG_MOUNT}/bin/pg_isready -h 127.0.0.1 -p 5432
  `);

  const extraSetting = PG_MAJOR >= 18 ? ",'io_method'" : "";
  const settingsRes = await execChecked("Check PostgreSQL runtime settings, phx_tuning.conf & log", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    cat ${PG_DATA}/phx_tuning.conf
    psql -d postgres -tAc "SELECT version();"
    psql -d postgres -c "SELECT name, setting FROM pg_settings WHERE name IN ('listen_addresses','port','unix_socket_directories','max_connections','shared_buffers','effective_cache_size','work_mem','maintenance_work_mem','wal_buffers','min_wal_size','max_wal_size','checkpoint_completion_target','random_page_cost','effective_io_concurrency','synchronous_commit','dynamic_shared_memory_type','max_worker_processes','max_parallel_workers','max_parallel_workers_per_gather','huge_pages','logging_collector','log_min_messages','jit'${extraSetting}) ORDER BY name;"
    echo "--- ${PG_LOG} ---"
    cat ${PG_LOG} 2>/dev/null || true
  `);
  if (/cannot open shared object|error while loading shared libraries|FATAL:/i.test(settingsRes.stdout)) {
    throw new Error(`Unexpected error in PostgreSQL log:\n${settingsRes.stdout}`);
  }
  const expectedSharedBuf = VM_MEM >= 1600 ? "128MB" : VM_CPUS >= 2 ? "48MB" : "32MB";
  if (!settingsRes.stdout.includes(`shared_buffers = ${expectedSharedBuf}`)) {
    throw new Error(`Expected dynamic phx_tuning.conf shared_buffers = ${expectedSharedBuf}`);
  }
  if (!settingsRes.stdout.includes("random_page_cost = 1.1")) {
    throw new Error("Expected random_page_cost = 1.1 in phx_tuning.conf");
  }
  if (PG_MAJOR >= 18 && !settingsRes.stdout.includes(`io_method = '${IO_METHOD}'`)) {
    throw new Error(`Expected io_method = '${IO_METHOD}' in phx_tuning.conf`);
  }

  // 5. Measure idle RSS/PSS RAM
  const ramIdle = await measurePostgresRam();
  const memAfterColdRaw = await vm.exec("cat", ["/proc/meminfo"], { user: "root" });
  const memAfterCold = parseMemInfo(memAfterColdRaw.stdout || "");
  console.log("\n=== PostgreSQL Processes & RAM (Idle after Cold Start) ===");
  for (const line of ramIdle.rssLines) console.log("  " + line);
  console.log(`Total postgres RSS (${ramIdle.procCount} procs): ${ramIdle.totalRssMiB} MiB | True PSS: ${ramIdle.totalPssMiB} MiB | Private_Dirty: ${ramIdle.totalPrivDirtyMiB} MiB`);
  console.log(`MemAvailable delta: ${(((memBefore.MemAvailable || 0) - (memAfterCold.MemAvailable || 0)) / 1024).toFixed(2)} MiB`);

  // 6. Test pg-ensure-db validation & creation of test_oban_dev
  await execChecked("pg-ensure-db validation + create test_oban_dev", `
    set -e
    for bad in "" "BadName" "1start" "foo-bar" "foo;DROP" "a b"; do
      if /opt/postgres/bin/pg-ensure-db "$bad" 2>/dev/null; then
        echo "ERROR: pg-ensure-db accepted invalid name '$bad'"
        exit 1
      fi
    done
    /opt/postgres/bin/pg-ensure-db test_oban_dev
    /opt/postgres/bin/pg-ensure-db test_oban_dev
    /opt/postgres/bin/psql -d postgres -tAc "SELECT datname FROM pg_database WHERE datname = 'test_oban_dev';" | grep -qx "test_oban_dev"
    echo "test_oban_dev ensured OK"
  `);

  // 7. SQL feature tests + concurrent FOR UPDATE SKIP LOCKED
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
SQL
    psql -d test_oban_dev -v ON_ERROR_STOP=1 -qAt <<'SQL' > /tmp/lock_a.out &
BEGIN;
SELECT id FROM oban_jobs WHERE state = 'available' ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 1;
DO $$ BEGIN PERFORM pg_sleep(1.0); END $$;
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

  // 8. LISTEN / NOTIFY
  await execChecked("SQL: LISTEN + NOTIFY cross-session", `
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
    grep -q 'Asynchronous notification "test_ch" with payload "hello" received' /tmp/notify.out
    echo "Cross-session LISTEN/NOTIFY verified OK"
  `);

  // 9. Extensions + PG 18/19 version-specific features + Parallel DSM
  const extVerified = ["plpgsql", "citext", "pg_trgm", "uuid-ossp", "hstore", "pgcrypto"];
  const vectorSql = pgvectorBundled
    ? `
CREATE EXTENSION vector;
CREATE TABLE items (id serial PRIMARY KEY, embedding vector(3));
INSERT INTO items (embedding) VALUES ('[1,2,3]'), ('[4,5,6]'), ('[1,2,2.5]');
SELECT id, round((embedding <-> '[1,2,3]')::numeric, 3) AS dist FROM items ORDER BY embedding <-> '[1,2,3]' LIMIT 2;
`
    : "";
  if (pgvectorBundled) extVerified.push("vector");

  const pg18Sql = PG_MAJOR >= 18
    ? `
SELECT length(uuidv7()::text) = 36 AS uuidv7_ok;
CREATE TABLE vgen_test (a int, b int GENERATED ALWAYS AS (a * 2) VIRTUAL);
INSERT INTO vgen_test (a) VALUES (21);
SELECT b = 42 AS virtual_gen_ok FROM vgen_test;
DROP TABLE vgen_test;
`
    : "";

  const pg19Sql = PG_MAJOR >= 19
    ? `
CREATE TABLE repack_test (id int PRIMARY KEY, payload text);
INSERT INTO repack_test SELECT g, repeat('x', 40) FROM generate_series(1, 200) g;
DELETE FROM repack_test WHERE id % 2 = 0;
REPACK repack_test;
SELECT count(*) = 100 AS repack_ok FROM repack_test;
DROP TABLE repack_test;
`
    : "";

  const parallelSql = VM_CPUS >= 2
    ? `
SET max_parallel_workers_per_gather = 2;
SET parallel_setup_cost = 0;
SET parallel_tuple_cost = 0;
SET min_parallel_table_scan_size = 0;
CREATE TABLE big_dsm AS SELECT g AS id, md5(g::text) AS val FROM generate_series(1, 20000) g;
EXPLAIN (COSTS OFF) SELECT count(*) FROM big_dsm WHERE val LIKE 'a%';
SELECT count(*) AS dsm_parallel_count FROM big_dsm WHERE val LIKE 'a%';
DROP TABLE big_dsm;
`
    : "";

  await execChecked(`SQL: Extensions (${extVerified.join(", ")}) + PG ${PG_MAJOR} features`, `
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
${pg18Sql}
${pg19Sql}
${parallelSql}
${vectorSql}
SQL
    echo "All extensions and PG ${PG_MAJOR} features verified OK"
  `);

  let benchResult = null;
  if (RUN_BENCH) {
    const benchRes = await execChecked(`pgbench Web-OLTP microbenchmark (io_method=${IO_METHOD})`, `
      set -e
      export PATH="/opt/postgres/bin:$PATH"
      createdb pgbench_test
      pgbench -i -s 2 -q pgbench_test
      echo "--- read-only select (4 clients, 5s) ---"
      pgbench -S -c 4 -j 2 -T 5 pgbench_test
      echo "--- mixed web OLTP (4 clients, 5s) ---"
      pgbench -c 4 -j 2 -T 5 pgbench_test
      echo "--- seq scan cold-ish table (100k rows) ---"
      psql -d pgbench_test -v ON_ERROR_STOP=1 -c "CREATE TABLE scan_bench AS SELECT g AS id, md5(g::text) || repeat('a', 120) AS pad FROM generate_series(1, 100000) g;"
      psql -d pgbench_test -v ON_ERROR_STOP=1 -c "VACUUM ANALYZE scan_bench;"
      psql -d pgbench_test -v ON_ERROR_STOP=1 -c "\\timing on" -c "SELECT count(*) FROM scan_bench WHERE pad LIKE '%abc%';"
      dropdb pgbench_test
    `, 120000);
    benchResult = benchRes.stdout;
  }

  const ramActive = await measurePostgresRam();

  // 10. pg_dump + stale PID + warm restart + persistence + pg-drop-db
  const dumpRes = await execChecked("pg_dump test_oban_dev", `
    set -e
    ${PG_MOUNT}/bin/pg_dump -d test_oban_dev > /tmp/test_oban_dev.sql
    SIZE=$(wc -c < /tmp/test_oban_dev.sql)
    test "$SIZE" -gt 200
    grep -q "CREATE TABLE public.oban_jobs" /tmp/test_oban_dev.sql
    echo "PG_DUMP_BYTES=$SIZE"
  `);
  const dumpBytes = Number((/PG_DUMP_BYTES=(\d+)/.exec(dumpRes.stdout) || [])[1] || 0);

  await execChecked("pg-stop + stale PID recovery + warm restart", `
    set -e
    ${PG_MOUNT}/bin/pg-stop ${PG_DATA}
    if ps -eo comm | grep -qxE 'postgres|postmaster'; then exit 1; fi
    printf '99999\n${PG_DATA}\n' > ${PG_DATA}/postmaster.pid
    PG_IO_METHOD=${IO_METHOD} ${PG_MOUNT}/bin/pg-start ${PG_DATA}
    ${PG_MOUNT}/bin/pg_isready -h 127.0.0.1 -p 5432
    ${PG_MOUNT}/bin/pg-stop ${PG_DATA}
  `);

  const warmStartRes = await execChecked("Pure warm restart", `
    set -e
    PG_IO_METHOD=${IO_METHOD} ${PG_MOUNT}/bin/pg-start ${PG_DATA}
    ${PG_MOUNT}/bin/pg_isready -h 127.0.0.1 -p 5432
    CNT=$(/opt/postgres/bin/psql -d test_oban_dev -tAc "SELECT count(*) FROM oban_jobs;")
    test "$CNT" = "3"
  `);
  const warmStartMs = warmStartRes.ms;

  await execChecked("pg-drop-db with active connection + final pg-stop", `
    set -e
    export PATH="/opt/postgres/bin:$PATH"
    psql -d test_oban_dev -c "SELECT pg_sleep(30);" >/dev/null 2>&1 &
    PID_CONN=$!
    sleep 0.25
    ${PG_MOUNT}/bin/pg-drop-db test_oban_dev
    wait "$PID_CONN" 2>/dev/null || true
    REM=$(psql -d postgres -tAc "SELECT count(*) FROM pg_database WHERE datname = 'test_oban_dev';")
    test "$REM" = "0"
    ${PG_MOUNT}/bin/pg-stop ${PG_DATA}
    if ps -eo comm | grep -qxE 'postgres|postmaster'; then exit 1; fi
  `);

  console.log("\n=== SUMMARY ===");
  console.log(JSON.stringify({
    pgMajor: PG_MAJOR,
    cpus: VM_CPUS,
    memoryMiB: VM_MEM,
    ioMethod: IO_METHOD,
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
    allPassed: true,
  }, null, 2));
  if (benchResult) {
    const tpsLines = benchResult.split("\n").filter((l) => /tps =|Time:|--- /.test(l));
    console.log("\n=== PGBENCH SUMMARY ===");
    console.log(tpsLines.join("\n"));
  }
} finally {
  try { vm.stop(); } catch {}
}
process.exit(0);
