import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  SUPPORTED_PG_MAJORS,
  DEFAULT_PG_MAJOR,
  normalizePgMajor,
  getPostgresDeviceForMajor,
  getPostgresMountDirForMajor,
  getPostgresDataDirForMajor,
  parseDbQueryParam,
} from "../../public/__phx/ide/workspace/validators.js";
import {
  getPostgresVersionsFromManifest,
  resolveBootPresetConfig,
  buildBootDiskSpecs,
} from "../../public/__phx/ide/vm/disk_specs.js";
import { createDbStore, LAST_PG_MAJOR_PREF_KEY } from "../../public/__phx/ide/core/db_store.js";
import { createWorkspaceDbController } from "../../public/workspace_db.js";
import {
  DB_CHARTER_PAYLOAD_KEYS,
  DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR,
  normalizeDbCharterFields,
  getCharterPgMajor,
} from "../../public/__phx/cluster/core/db_charter.js";
import {
  haPaths,
  renderPhxHaConf,
  buildProbeBinariesCmd,
} from "../../public/__phx/cluster/pg_ha_commands.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

test("multi-version PG validators and 8-disk deterministic buildBootDiskSpecs", () => {
  assert.deepEqual([...SUPPORTED_PG_MAJORS], [17, 18, 19]);
  assert.equal(DEFAULT_PG_MAJOR, 19);
  assert.equal(normalizePgMajor("18"), 18);
  assert.equal(normalizePgMajor(17), 17);
  assert.equal(normalizePgMajor("invalid", 19), 19);
  assert.equal(getPostgresDeviceForMajor(17), "/dev/wdf");
  assert.equal(getPostgresDeviceForMajor(18), "/dev/wdg");
  assert.equal(getPostgresDeviceForMajor(19), "/dev/wdh");
  assert.equal(getPostgresMountDirForMajor(19), "/opt/postgres-19");
  assert.equal(getPostgresDataDirForMajor(18), "/data/databases/postgres/18/main");
  assert.deepEqual(parseDbQueryParam("pg19"), { wantsPg: true, pgMajor: 19 });
  assert.deepEqual(parseDbQueryParam("pg17"), { wantsPg: true, pgMajor: 17 });
  assert.deepEqual(parseDbQueryParam("pg"), { wantsPg: true, pgMajor: null });

  const sha = "a".repeat(64);
  const manifest = {
    defaultPgMajor: 19,
    images: {
      debian: { url: "/distros/debian.erofs", bytes: 100, sha256: sha, identity: "distro erofs size=100" },
      livemdRuntime: { url: "/distros/rt.erofs", bytes: 100, sha256: sha },
      phxPoc: { url: "/dist/phx.erofs", bytes: 100, sha256: sha },
      cdpHeadless: { url: "/dist/cdp.erofs", device: "/dev/wde", bytes: 100, sha256: sha },
      postgres: { url: "/dist/postgres-17.erofs", device: "/dev/wdf", bytes: 170, sha256: sha },
      postgres18: { url: "/dist/postgres-18.erofs", device: "/dev/wdg", bytes: 180, sha256: sha },
      postgres19: { url: "/dist/postgres-19.erofs", device: "/dev/wdh", bytes: 190, sha256: sha },
    },
    presets: {
      "4c-1g": {
        cpus: 4,
        memoryMiB: 1024,
        shm: true,
        url: "/dist/phx-preboot-4c-1g.kwsnap.zst",
        rawBytes: 1000,
        rawSha256: sha,
        postgres: {
          url: "/dist/phx-preboot-pg-4c-1g.kwsnap.zst",
          rawBytes: 1000,
          rawSha256: sha,
        },
      },
    },
  };

  const pgInfo = getPostgresVersionsFromManifest(manifest);
  assert.deepEqual(pgInfo.majors, [17, 18, 19]);
  assert.equal(pgInfo.defaultPgMajor, 19);

  const plan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest,
    crossOriginIsolated: true,
    lastDbPref: "postgres",
    lastPgMajorPref: 18,
  });
  assert.equal(plan.usePgPreboot, true);
  assert.equal(plan.bootedPgMajor, 18);

  const { diskSpecs } = buildBootDiskSpecs({
    manifest,
    usePersistentOpfsDisk: true,
    cdpCfg: plan.cdpCfg,
    pgCfg: plan.pgCfg,
    pgVersions: plan.pgVersions,
  });
  // distro is separate (/dev/wda); diskSpecs has /dev/wdb..wdh (7 entries -> 8 total disks)
  assert.equal(diskSpecs.length, 7);
  assert.equal(diskSpecs[4].url, "/dist/postgres-17.erofs");
  assert.equal(diskSpecs[5].url, "/dist/postgres-18.erofs");
  assert.equal(diskSpecs[6].url, "/dist/postgres-19.erofs");
  assert.equal(diskSpecs[4].lazyOpen, true);
  assert.equal(diskSpecs[5].lazyOpen, true);
  assert.equal(diskSpecs[6].lazyOpen, true);
});

test("dbStore guards phx_poc_last_pg_major persistence in sandbox and tracks multi-PG info", () => {
  const prefs = new Map();
  const store = createDbStore({
    readPref: (k) => prefs.get(k) ?? null,
    writePref: (k, v) => prefs.set(k, v),
  });
  store.persistLastPgMajor(18, { sandboxStorageLocked: true, opfsMountedInVm: true });
  assert.equal(prefs.has(LAST_PG_MAJOR_PREF_KEY), false);
  store.persistLastPgMajor(18, { sandboxStorageLocked: false, opfsMountedInVm: true });
  assert.equal(prefs.get(LAST_PG_MAJOR_PREF_KEY), "18");
  assert.equal(store.getLastPgMajor(), 18);
});

test("switchPostgresVersion migrates 17 -> 19 non-destructively and rolls back on failure", async () => {
  const cmds = [];
  let failRestore = false;
  let activePg = 17;
  const ctrl = createWorkspaceDbController({
    prebootDbEngine: "postgres",
    prebootPgMajor: 17,
    execInVm: async (cmd) => {
      cmds.push(cmd);
      if (cmd.includes("META_B64=") || cmd.includes("OPFS_STATUS=")) {
        const metaB64 = Buffer.from(
          JSON.stringify({ slug: "example_task_board", name: "Task Board", template: "example-sqlite", dbEngine: "postgres", pgMajor: 17 })
        ).toString("base64");
        return {
          code: 0,
          stdout: [
            "OPFS_STATUS=restored",
            `META_B64=${metaB64}`,
            "MIX_CHANGED=0",
            "MIX_FILES_CHANGED=0",
            "CONFIG_CHANGED=0",
            "CODE_CHANGED=0",
            "SUPERVISION_CHANGED=0",
            "APP_BUILD_HIT=0",
            "EXTRA_DEPS_HIT=0",
            "HAS_PG17_LEGACY=1",
          ].join("\n"),
          stderr: "",
        };
      }
      if (cmd.includes("MOUNT_BOTH_OK")) {
        return { code: 0, stdout: "MOUNT_BOTH_OK\n", stderr: "" };
      }
      if (cmd.includes("DUMP_OK")) {
        return { code: 0, stdout: "DUMP_OK\n", stderr: "" };
      }
      if (cmd.includes("MIGRATE_OK") && failRestore) {
        return { code: 1, stdout: "", stderr: "psql restore error" };
      }
      if (cmd.includes("MIGRATE_OK")) {
        activePg = 19;
        return { code: 0, stdout: "MIGRATE_OK\n", stderr: "" };
      }
      if (cmd.includes("MOUNT_DST_OK")) {
        return { code: 0, stdout: "MOUNT_DST_OK\n", stderr: "" };
      }
      if (cmd.includes("SWITCH_OK")) {
        return { code: 0, stdout: "SWITCH_OK\n", stderr: "" };
      }
      if (cmd.includes("PG_OK")) {
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("OPFS_MOUNTED=")) {
        return {
          code: 0,
          stdout: [
            "OPFS_MOUNTED=1",
            `PG_AVAIL=1`,
            `PG_RUN=1`,
            `PG_MAJOR=${activePg}`,
            `PG_VER=${activePg}.0`,
            "PG_MAJORS=17,18,19",
            "PG_CLUSTER_17=1:409600",
            `PG_CLUSTER_18=0:0`,
            `PG_CLUSTER_19=${activePg === 19 ? "1:409600" : "0:0"}`,
            "SQLITE_SIZE=0",
            "PG_SIZE=409600",
            "ADAPTER=postgres",
            "DB_NAME=example_task_board_dev",
          ].join("\n"),
          stderr: "",
        };
      }
      return { code: 0, stdout: "OK\n", stderr: "" };
    },
    fetchInVm: async () =>
      new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: { content: [{ type: "text", text: "true" }] },
        }),
        { status: 200, headers: { "content-type": "application/json", "mcp-session-id": "s1" } }
      ),
  });

  // Prime active project on PG 17 via initOpfsWorkspace
  ctrl.setBootPgContext?.({ prebootPgMajor: 17 });
  await ctrl.initOpfsWorkspace();
  assert.equal(ctrl.getActiveProject().dbEngine, "postgres");
  assert.equal(ctrl.getActiveProject().pgMajor, 17);

  // Successful 17 -> 19 non-destructive migration
  const res = await ctrl.switchPostgresVersion(19, { mode: "migrate" });
  assert.equal(res.ok, true);
  assert.equal(res.fromMajor, 17);
  assert.equal(res.toMajor, 19);
  assert.equal(res.migrated, true);
  const dumpCmd = cmds.find((c) => c.includes("DUMP_OK"));
  const restoreCmd = cmds.find((c) => c.includes("MIGRATE_OK"));
  assert.ok(dumpCmd.includes("/opt/postgres-19/bin/pg_dump"), "Must use target (newer) PG 19 pg_dump");
  assert.ok(restoreCmd.includes("/opt/postgres-19/bin/psql"), "Must restore via target PG 19 psql");
  assert.ok(!dumpCmd.includes("rm -rf /data/databases/postgres/17"), "Must never delete source PG 17 PGDATA");
  assert.ok(!restoreCmd.includes("rm -rf /data/databases/postgres/17"), "Must never delete source PG 17 PGDATA");

  // Failure rollback test
  failRestore = true;
  await assert.rejects(() => ctrl.switchPostgresVersion(18, { mode: "migrate" }));
  assert.equal(ctrl.getActiveProject().pgMajor, 19);
  ctrl.dispose();
});

test("Cluster HA db_charter pgMajor lock and pg_ha_commands PG 18/19 tuning", () => {
  assert.equal(DB_CHARTER_PAYLOAD_KEYS.length, 16);
  assert.equal(DB_CHARTER_PAYLOAD_KEYS_WITH_PG_MAJOR.length, 17);
  assert.equal(getCharterPgMajor({ engine: "postgres" }), 17);
  assert.equal(getCharterPgMajor({ engine: "postgres", pgMajor: 19 }), 19);
  assert.equal(getCharterPgMajor({ engine: "sqlite", pgMajor: null }), null);

  const normalized = normalizeDbCharterFields({
    charterEpoch: 1,
    mode: "replicated_ha",
    engine: "postgres",
    pgMajor: 19,
    dbName: "demo_dev",
  });
  assert.equal(normalized.pgMajor, 19);
  assert.throws(
    () => normalizeDbCharterFields({ charterEpoch: 1, mode: "replicated_ha", engine: "postgres", pgMajor: 20, dbName: "demo_dev" }),
    /pgMajor/i
  );

  const cid = "a".repeat(26);
  assert.equal(haPaths(cid, undefined, 19).root, `/data/databases/postgres/19/ha/${cid}`);
  const conf19 = renderPhxHaConf({ sockDir: "/run/phx_ha/x", pgMajor: 19 });
  assert.ok(conf19.includes("io_method = 'sync'"));
  assert.ok(conf19.includes("random_page_cost = 1.1"));
  assert.ok(conf19.includes("huge_pages = off"));
  const conf17 = renderPhxHaConf({ sockDir: "/run/phx_ha/x", pgMajor: 17 });
  assert.equal(conf17.includes("io_method"), false);
  const probe19 = buildProbeBinariesCmd({ pgMajor: 19 });
  assert.ok(probe19.includes("/dev/wdh"));
  assert.ok(probe19.includes("PG_MAJOR_MISMATCH"));
});

test("Plan A UI elements exist cleanly in public/ide.html and pre-OPFS overlay stays version-neutral when pgMajor is unknown", () => {
  const html = fs.readFileSync(path.join(ROOT, "public/ide.html"), "utf8");
  assert.ok(html.includes('id="pg-version-row"'));
  assert.ok(html.includes('id="btn-pg-v19"'));
  assert.ok(html.includes('id="btn-pg-v18"'));
  assert.ok(html.includes('id="btn-pg-v17"'));
  assert.ok(html.includes('id="db-pg-migrate-modal"'));

  const hydrateSrc = fs.readFileSync(path.join(ROOT, "public/__phx/ide/vm/post_boot_hydrate.js"), "utf8");
  assert.ok(
    hydrateSrc.includes('const bootPgLabel = knownPrebootPgMajor !== null ? `PostgreSQL ${knownPrebootPgMajor}` : "PostgreSQL";'),
    "Pre-OPFS PG restore overlay must avoid guessing PostgreSQL 19 before OPFS/pref version is known"
  );
});
