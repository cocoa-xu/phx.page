// OPFS snapshot cache, storage resilience, 3-tier GC, and Cold Red Team
// audit regression tests migrated to node:test.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import { computeImportClosure } from "../../infra/site/module_graph.mjs";
import { buildPlaygroundExs } from "../../public/export_import.js";
import { WORKSPACE_SYNC_HELPERS_SH } from "../../public/workspace_db.js";
import {
  makeSnapCacheFileName,
  formatStorageBytes,
  formatStorageQuota,
  getStorageResilienceState,
  requestStoragePersistence,
  resetStoragePersistenceSession,
  shouldShowSafariStorageTip,
  dismissSafariStorageTip,
  pruneOpfsSnapshotCache,
  isTier1APressure,
  isTier1BPressure,
  isTier3Pressure,
  SAFARI_STORAGE_TIP_STORAGE_KEY,
} from "../../public/opfs_snap_cache.js";
import { resolveBootPresetConfig } from "../../public/__phx/ide/vm/disk_specs.js";
import { verifySnapshotSha256 } from "../../public/__phx/ide/vm/snapshot_loader.js";
import { createRuntimeEnv } from "../../public/__phx/ide/core/runtime_env.js";
import { readIdeStylesCss } from "../helpers/ide_styles.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..", "..");

const BANNED_UI_PUNCT_RE = /[\u2014\u2013\u00b7\uff1a]/;

const bundleCache = new Map();
function readPublicBundle(entryRel) {
  if (bundleCache.has(entryRel)) return bundleCache.get(entryRel);
  const pubDir = path.join(ROOT, "public");
  const { files } = computeImportClosure(pubDir, entryRel, { allowRootAbsolute: true });
  const joined = files
    .filter((rel) => !rel.startsWith("vendor/"))
    .map((rel) => fs.readFileSync(path.join(pubDir, rel), "utf8"))
    .join("\n");
  bundleCache.set(entryRel, joined);
  return joined;
}

function readPublicFile(rel) {
  return fs.readFileSync(path.join(ROOT, "public", rel), "utf8");
}

function makePosixShEnv(tmpRoot) {
  const probe = spawnSync("realpath", ["-m", "/"], { encoding: "utf8" });
  if (probe.status === 0) {
    return { ...process.env };
  }
  const binDir = path.join(tmpRoot, "_shim_bin");
  fs.mkdirSync(binDir, { recursive: true });
  const shimScript = path.join(binDir, "realpath");
  const nodeBin = process.execPath;
  const code = `#!${nodeBin}
const fs = require("node:fs");
const path = require("node:path");
const args = process.argv.slice(2);
const targets = [];
let endOpts = false;
for (const a of args) {
  if (!endOpts && a === "--") { endOpts = true; continue; }
  if (!endOpts && a.startsWith("-")) continue;
  targets.push(a);
}
function realpathMissing(raw, depth = 0) {
  if (depth > 40) throw new Error("ELOOP");
  let cur = path.resolve(raw);
  const tail = [];
  while (true) {
    let st = null;
    try { st = fs.lstatSync(cur); } catch { st = null; }
    if (st) {
      if (st.isSymbolicLink()) {
        const linkTarget = fs.readlinkSync(cur);
        const nextBase = path.resolve(path.dirname(cur), linkTarget);
        const combined = tail.length ? path.join(nextBase, ...tail) : nextBase;
        return realpathMissing(combined, depth + 1);
      }
      const resolvedBase = fs.realpathSync(cur);
      return tail.length ? path.join(resolvedBase, ...tail) : resolvedBase;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      return tail.length ? path.join(cur, ...tail) : cur;
    }
    tail.unshift(path.basename(cur));
    cur = parent;
  }
}
for (const t of targets) {
  process.stdout.write(realpathMissing(t) + "\\n");
}
`;
  fs.writeFileSync(shimScript, code, { mode: 0o755 });
  return {
    ...process.env,
    PATH: `${binDir}:${process.env.PATH || "/usr/bin:/bin"}`,
  };
}

test("21.5 Helium and Neon security and correctness regressions across OPFS snap cache, snapshot loader, disk specs, runtime env, and workspace_db", async () => {
  // 1. opfs_snap_cache.js exact 64-hex prefix eviction regex and safe eviction guards
  const snapCacheSrc = readPublicBundle("opfs_snap_cache.js");
  assert.ok(
    snapCacheSrc.includes("[a-f0-9]{64}\\\\.kwsnap"),
    "opfs_snap_cache.js must match exact 64-hex SHA suffix so 4c-1g never evicts 4c-1g-pg"
  );
  assert.ok(
    snapCacheSrc.includes("validShaSet && validShaSet.size > 0") &&
      snapCacheSrc.includes("let evictedEarly = false;"),
    "opfs_snap_cache.js must guard empty validShaSet and defer eviction until after commit when quota permits"
  );

  // 2. disk_specs.js activeSnapCfg does NOT spread SQLite preset into PG config and requires valid 64-hex rawSha256
  const diskSpecsSrc = readPublicFile("__phx/ide/vm/disk_specs.js");
  const zstdSrc = readPublicFile("__phx/ide/vm/zstd_decompress.js");
  const bootHelpersSrc = readPublicFile("__phx/ide/vm/boot_helpers.js");
  const runtimeEnvSrc = readPublicFile("__phx/ide/core/runtime_env.js");

  assert.equal(
    diskSpecsSrc.includes("{ ...preset, ...preset.postgres }"),
    false,
    "activeSnapCfg must NOT spread SQLite preset.rawUrl into PG preboot config"
  );
  assert.ok(
    diskSpecsSrc.includes("rawUrl: preset.postgres.rawUrl || undefined"),
    "activeSnapCfg must explicitly bind preset.postgres.rawUrl"
  );
  assert.ok(diskSpecsSrc.includes("pgPrebootShaValid"), "disk_specs.js must require valid 64-hex rawSha256 for PG preboot");
  assert.ok(bootHelpersSrc.includes("__phxPrePaintEntropyPromise"), "boot_helpers.js must reuse pre-paint entropy promise");
  assert.ok(
    zstdSrc.includes("Snapshot manifest is missing a valid 64-hex rawSha256 digest"),
    "verifySnapshotSha256 must fail closed on missing/invalid rawSha256"
  );
  assert.ok(
    runtimeEnvSrc.includes('resolved.protocol !== "https:" && resolved.protocol !== "http:"') &&
      runtimeEnvSrc.includes("resolved.origin !== manifestBaseUrl.origin"),
    "resolveManifestAssetUrl must enforce http/https protocol and same/manifest origin"
  );

  // Behavioral check on resolveBootPresetConfig, resolveManifestAssetUrl, and verifySnapshotSha256
  const validPgSha = "b".repeat(64);
  const validSqliteSha = "a".repeat(64);
  const sampleManifest = {
    postgres: { url: "/dist/pg.erofs" },
    presets: {
      "4c-1g": {
        cpus: 4,
        memoryMiB: 1024,
        shm: true,
        url: "/dist/phx-4c-1g.kwsnap.zst",
        rawUrl: "/dist/phx-4c-1g.kwsnap",
        rawSha256: validSqliteSha,
        postgres: {
          url: "/dist/phx-pg-4c-1g.kwsnap.zst",
          rawSha256: validPgSha,
        },
      },
    },
  };
  const pgBootPlan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest: sampleManifest,
    crossOriginIsolated: true,
    usePersistentOpfsDisk: true,
    lastDbPref: "postgres",
    currentOrigin: "https://phx.page",
  });
  assert.equal(pgBootPlan.usePgPreboot, true);
  assert.equal(pgBootPlan.activeSnapCfg.rawUrl, undefined, "PG activeSnapCfg must never inherit SQLite preset.rawUrl");
  assert.equal(pgBootPlan.snapPresetCacheId, "4c-1g-pg");

  const invalidShaPlan = resolveBootPresetConfig({
    presetKey: "4c-1g",
    manifest: {
      ...sampleManifest,
      presets: {
        "4c-1g": {
          ...sampleManifest.presets["4c-1g"],
          postgres: { url: "/dist/phx-pg-4c-1g.kwsnap.zst", rawSha256: "short" },
        },
      },
    },
    crossOriginIsolated: true,
    usePersistentOpfsDisk: true,
    lastDbPref: "postgres",
    currentOrigin: "https://phx.page",
  });
  assert.equal(invalidShaPlan.usePgPreboot, false, "Invalid PG rawSha256 must disable PG preboot");

  const env = createRuntimeEnv({
    __PHX_CONFIG__: { manifestUrl: "https://images.phx.page/dist/manifest.json" },
    location: {
      href: "https://phx.page/",
      origin: "https://phx.page",
      hostname: "phx.page",
      host: "phx.page",
      protocol: "https:",
    },
  });
  assert.equal(env.resolveManifestAssetUrl("https://evil.example/a.wasm"), null);
  assert.equal(env.resolveManifestAssetUrl("javascript:alert(1)"), null);
  assert.equal(env.resolveManifestAssetUrl("snap.kwsnap"), "https://images.phx.page/dist/snap.kwsnap");

  await assert.rejects(
    () => verifySnapshotSha256(new Uint8Array([1, 2, 3]), "not-a-sha"),
    /missing a valid 64-hex rawSha256/
  );

  // 3. workspace_db.js hardening (KEEP_LIVE_BEAM, empty-OPFS PG self-heal, umask 077, set -C, runExclusive, Plan A)
  const wsSrc = readPublicBundle("workspace_db.js");
  assert.ok(wsSrc.includes("KEEP_LIVE_BEAM=1"), "KEEP_LIVE_BEAM guard must prevent clobbering live BEAM _build");
  assert.ok(
    wsSrc.includes('if [ "$BOOTED_ENGINE" = "postgres" ] && [ "$ENGINE" = "sqlite" ] && [ -d /opt/phx/app ]'),
    "Empty OPFS or temporary fallback with PG preboot must restore clean SQLite files from /opt/phx/app"
  );
  assert.ok(wsSrc.includes("umask 077; "), "writeGuestTextFile must enforce umask 077 on chmod 600 temp files");
  assert.ok(wsSrc.includes("set -C;"), "writeGuestTextFile must use noclobber (set -C) on temp file creation");
  assert.ok(
    wsSrc.includes('runExclusive("reseedSessionEntropy"'),
    "reseedSessionEntropy must be serialized via runExclusive"
  );
  assert.ok(
    wsSrc.includes("Application.get_env(otp_app, :ecto_repos") &&
      wsSrc.includes("Ecto.Migrator.run(repo_mod, migrations_dir, :up, all: true)"),
    "resumeDemoRepoPg must discover ecto_repos dynamically and run pending migrations safely"
  );
  assert.ok(
    wsSrc.includes("mktemp /tmp/phx_app_sha.XXXXXX") &&
      wsSrc.includes("mktemp /tmp/phx_seed_list.XXXXXX") &&
      wsSrc.includes("mktemp /tmp/phx_restore_list.XXXXXX") &&
      wsSrc.includes('[ -L "$PROJ_DIR/.seed_complete" ]') &&
      wsSrc.includes('[ -d "$PROJ_DIR/.opfs_deps/$_bld_name" ]'),
    "workspace_db.js must use mktemp, protect .seed_complete symlinks, and fail closed on unverified .opfs_build app dirs"
  );
  assert.ok(
    wsSrc.includes('cp -a -- "$_APP_BUILD_DIR/ebin" "$_stage_dir/ebin"') &&
      wsSrc.includes("ln -sfn ../../../../priv"),
    "Plan A persist/restore must copy ebin/.mix (bypassing Mix priv symlink) and relink priv safely on restore"
  );

  // 4. Real POSIX sh test verifying compute_app_src_sha rejects symlinked root dir and symlinked mix.exs
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-sha-symlink-"));
  try {
    const realTmp = fs.realpathSync(tmpDir);
    const posixEnv = makePosixShEnv(realTmp);
    const targetDir = path.join(realTmp, "real_app");
    const linkDir = path.join(realTmp, "link_app");
    fs.mkdirSync(targetDir, { recursive: true });
    fs.writeFileSync(path.join(targetDir, "mix.exs"), "defmodule Demo.MixProject do end\n");
    fs.symlinkSync(targetDir, linkDir);

    const rDirLink = spawnSync(
      "sh",
      ["-c", `${WORKSPACE_SYNC_HELPERS_SH}\ncompute_app_src_sha ${JSON.stringify(linkDir)} postgres`],
      { encoding: "utf8", env: posixEnv }
    );
    assert.notEqual(rDirLink.status, 0, "compute_app_src_sha must reject symlinked app root dir");

    const symMixDir = path.join(realTmp, "sym_mix_app");
    fs.mkdirSync(symMixDir, { recursive: true });
    fs.symlinkSync(path.join(targetDir, "mix.exs"), path.join(symMixDir, "mix.exs"));
    const rMixLink = spawnSync(
      "sh",
      ["-c", `${WORKSPACE_SYNC_HELPERS_SH}\ncompute_app_src_sha ${JSON.stringify(symMixDir)} postgres`],
      { encoding: "utf8", env: posixEnv }
    );
    assert.notEqual(rMixLink.status, 0, "compute_app_src_sha must reject symlinked mix.exs");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 5. Cloudflare _headers CORP detach and upload_staging_r2.sh PG snapshot entries
  const buildDistSrc = fs.readFileSync(path.join(ROOT, "infra/site/build_dist.mjs"), "utf8");
  assert.ok(
    buildDistSrc.includes("! Cross-Origin-Resource-Policy") &&
      buildDistSrc.includes("Cross-Origin-Resource-Policy: cross-origin"),
    "build_dist.mjs must detach CORP before overriding /og-image.png to cross-origin"
  );
  const uploadSh = fs.readFileSync(path.join(ROOT, "infra/images-worker/upload_staging_r2.sh"), "utf8");
  assert.ok(
    uploadSh.includes("phx-preboot-pg-4c-1g.kwsnap.zst") &&
      uploadSh.includes("phx-preboot-pg-8c-2g.kwsnap.br") &&
      uploadSh.includes("verifyPresetSnapshot") &&
      uploadSh.includes("verifyCompressedArtifact"),
    "upload_staging_r2.sh must verify all 12 PG+SQLite .kwsnap.{zst,br} and 4 .wasm.{br,gz} against rawBytes+rawSha256"
  );
});

test("24.2 Cold Red Team Audit regressions (BLOCKER-2, HIGH-3, HIGH-4, MEDIUM-5, LOW-6..9)", () => {
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const verifySrc = fs.readFileSync(path.join(ROOT, "scripts", "verify_full_stack.mjs"), "utf8");
  const tasksSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "tasks.ex"), "utf8");
  const proxySrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "primary_proxy.ex"), "utf8");
  const boardStateSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "board_state.ex"), "utf8");
  const homeLiveSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex"), "utf8");
  const taskComponentsSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "components", "task_components.ex"),
    "utf8"
  );
  const taskCardSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "live", "task_card_component.ex"),
    "utf8"
  );

  // BLOCKER-2 cached branch in build_expert_and_phx_erofs.mjs syncs priv/repo and always runs mix ecto.migrate
  const cachedStart = erofsSrc.indexOf('echo "[phx] Using cached Phoenix app build from /mnt/cache/phx-app"');
  const coldBranchMarker = erofsSrc.indexOf(
    "  if [ -d /mnt/cache/mix_home ]; then cp -a /mnt/cache/mix_home/. /opt/phx/mix_home/; fi\n  if [ -d /mnt/cache/hex_home ]; then cp -a /mnt/cache/hex_home/. /opt/phx/hex_home/; fi\n  mkdir -p /workspace/app"
  );
  assert.ok(cachedStart > 0 && coldBranchMarker > cachedStart, "Cached EROFS branch must be locatable");
  const cachedBranch = erofsSrc.slice(cachedStart, coldBranchMarker);
  assert.ok(
    erofsSrc.includes("stage_app_allowlist()") &&
      erofsSrc.includes("cp -a /mnt/app/priv/. /workspace/app/priv/") &&
      erofsSrc.includes("ERROR: host test/ directory leaked into /workspace/app") &&
      cachedBranch.includes("stage_app_allowlist"),
    "Cached EROFS branch must stage allowlisted app files including /mnt/app/priv/. cleanly via stage_app_allowlist"
  );
  assert.ok(
    cachedBranch.includes("if [ ! -f /workspace/app/demo_dev.db ]; then") &&
      cachedBranch.includes("else\n    mix ecto.migrate\n  fi"),
    "Cached EROFS branch must run mix ecto.migrate unconditionally even when demo_dev.db exists"
  );
  assert.ok(
    cachedBranch.includes("cp -a /workspace/app/priv/repo/. /mnt/cache/phx-app/priv/repo/") &&
      cachedBranch.includes("cp -a /workspace/app/demo_dev.db* /mnt/cache/phx-app/"),
    "Cached EROFS branch must sync priv/repo and migrated demo_dev.db back to /mnt/cache/phx-app"
  );

  // HIGH-3 HomeLive schedules single bounded token-tagged retry timer while partitioned and renders Retry button
  assert.ok(homeLiveSrc.includes("assign(:reconcile_retry_timer, nil)"), "HomeLive must track :reconcile_retry_timer");
  assert.ok(
    homeLiveSrc.includes("token = make_ref()") &&
      homeLiveSrc.includes("Process.send_after(self(), {:reconcile_retry, token}, 2_000)") &&
      homeLiveSrc.includes("assign(socket, :reconcile_retry_timer, {ref, token})"),
    "HomeLive must schedule bounded 2s token-tagged {:reconcile_retry, token} timer while partitioned"
  );
  assert.ok(
    homeLiveSrc.includes("Process.cancel_timer(ref)"),
    "HomeLive must cancel pending retry timer when partition clears"
  );
  assert.ok(
    homeLiveSrc.includes("def handle_info({:reconcile_retry, token}, socket)") &&
      homeLiveSrc.includes("{_ref, ^token} ->") &&
      homeLiveSrc.includes('def handle_event("retry_connection", _params, socket)') &&
      taskComponentsSrc.includes('phx-click="retry_connection"'),
    "HomeLive must handle token-tagged {:reconcile_retry, token} and TaskComponents must expose Retry button"
  );

  // HIGH-4 and LOW-6 Demo.PrimaryProxy narrows db_unavailable_error?/1, handles FK race and missing tables, Tasks raises in get_task!/1
  assert.equal(proxySrc.includes("Ecto.QueryError"), false, "db_unavailable_error?/1 must NOT match Ecto.QueryError");
  assert.ok(proxySrc.includes(":pending ->\n          :unreachable"), "PrimaryProxy.route/0 must treat :pending as :unreachable");
  assert.ok(
    proxySrc.includes("@pg_unavailable_codes") &&
      proxySrc.includes(":cannot_connect_now") &&
      proxySrc.includes(":connection_failure") &&
      proxySrc.includes(":read_only_sql_transaction") &&
      proxySrc.includes("DBConnection.ConnectionError") &&
      proxySrc.includes("postgres: nil") &&
      proxySrc.includes("database is locked|database is busy"),
    "db_unavailable_error?/1 must narrow Postgrex and Exqlite errors to availability classes only"
  );
  assert.ok(
    tasksSrc.includes("PrimaryProxy.fk_violation_error?(e) -> {:error, :task_not_found}") &&
      proxySrc.includes("code: :foreign_key_violation") &&
      proxySrc.includes("FOREIGN KEY constraint failed"),
    "toggle_reaction/3 must rescue PG and SQLite FK races as {:error, :task_not_found}"
  );
  assert.ok(
    homeLiveSrc.includes("{:error, :task_not_found} ->\n        {:noreply, refresh_tasks(socket)}"),
    "HomeLive must refresh_tasks(socket) when toggle_reaction returns {:error, :task_not_found}"
  );
  assert.ok(
    tasksSrc.includes("PrimaryProxy.missing_table_error?(e), do: %{}") &&
      tasksSrc.includes("PrimaryProxy.missing_table_error?(e), do: 0") &&
      proxySrc.includes("code: :undefined_table") &&
      proxySrc.includes("no such table"),
    "query_reaction_counts/1 and query_counter/0 must fall back cleanly on older unmigrated OPFS DBs"
  );
  assert.ok(
    tasksSrc.includes('raise RuntimeError, "Primary database unreachable"'),
    "get_task!/1 must raise RuntimeError when primary database is unreachable"
  );

  // MEDIUM-5 verify_full_stack.mjs finds assign( independently and computes def list_tasks line dynamically
  assert.ok(
    verifySrc.includes("const assignLine = lines.findIndex((l) => /\\bassign\\(/.test(l))") &&
      verifySrc.includes("position: { line: assignLine, character: assignCol }"),
    "verify_full_stack.mjs must locate assign( line independently of Tasks.list_tasks()"
  );
  assert.ok(
    verifySrc.includes("const expectedListTasksLine =") &&
      verifySrc.includes("defTarget.line !== expectedListTasksLine") &&
      !verifySrc.includes("defTarget.line !== 6"),
    "verify_full_stack.mjs must compute expected def list_tasks line dynamically from tasks.ex"
  );

  // LOW-7 HomeLive disables title input and priority picker when partitioned, reconciles on inc/dec recovery, catch-all handle_info
  const titleInputMatch = homeLiveSrc.match(/<input[\s\S]*?placeholder="Add a task\.\.\."[\s\S]*?\/>/);
  assert.ok(titleInputMatch && titleInputMatch[0].includes("disabled={@db_partitioned}"), "Title input must be disabled when partitioned");
  assert.ok(
    homeLiveSrc.includes("<.priority_picker") &&
      homeLiveSrc.includes("disabled={@db_partitioned}") &&
      taskComponentsSrc.includes('phx-click="toggle_priority"') &&
      taskComponentsSrc.includes("disabled={@disabled}"),
    "Priority dropdown button must be disabled when partitioned"
  );
  assert.ok(
    homeLiveSrc.includes("if socket.assigns.db_partitioned do\n            refresh_snapshot(socket)"),
    "inc/dec recovery while partitioned must trigger refresh_snapshot"
  );
  assert.ok(
    homeLiveSrc.includes("def handle_info(_msg, socket), do: {:noreply, socket}"),
    "HomeLive must define a catch-all handle_info/2"
  );

  // LOW-8 BoardState sends 5-tuple sync messages and broadcasts ONLY :board_reconciled on :nodeup/:nodedown
  assert.ok(
    boardStateSrc.includes("{:peer_sync_hello, node(), map_size(s.pids), %{}, %{}}") &&
      boardStateSrc.includes("{:peer_sync_ack, node(), map_size(s2.pids), %{}, %{}}"),
    "BoardState must send 5-tuple peer sync messages for older node compatibility"
  );
  assert.equal(
    boardStateSrc.includes("broadcast_local(:tasks_updated)"),
    false,
    "BoardState must broadcast ONLY :board_reconciled on :nodeup/:nodedown without duplicate :tasks_updated"
  );

  // LOW-9 TaskCardComponent preserves assigns on partial send_update and export_import.js detects multi-alias syntax
  assert.ok(
    taskCardSrc.includes("socket = assign(socket, assigns)") &&
      taskCardSrc.includes("case Map.get(socket.assigns, :reactions) do"),
    "TaskCardComponent.update/2 must preserve existing socket assigns and coerce nil reactions to %{}"
  );
  assert.equal(
    taskCardSrc.includes("phx-value-id"),
    false,
    "TaskCardComponent must NEVER rely on client-tamperable phx-value-id"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias Demo.{Tasks, BoardState}\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect multi-alias syntax alias Demo.{Tasks, BoardState}"
  );
  assert.ok(
    buildPlaygroundExs("defmodule DemoWeb.HomeLive do\n  alias DemoWeb.{TaskCardComponent, Layouts}\nend").startsWith("# Notice"),
    "buildPlaygroundExs must detect multi-alias syntax alias DemoWeb.{TaskCardComponent, Layouts}"
  );
});

test("24.3 Storage Resilience Pack (3-tier OPFS GC, persist() gating, Safari 7-day tip, Tier 3 threshold, and launch OG copy)", async () => {
  function createMockStorageEnv({
    files = {},
    usage = 100 * 1024 * 1024,
    quota = 1000 * 1024 * 1024,
    persisted = false,
    persistGrant = true,
    userAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
    standalone = false,
    onPersistCall = null,
    usageAfterDelete = true,
  } = {}) {
    const fileMap = new Map(Object.entries(files));
    let currentUsage = usage;
    let currentPersisted = persisted;

    const cacheDir = {
      async *entries() {
        for (const [name, size] of Array.from(fileMap.entries())) {
          yield [
            name,
            {
              async getFile() {
                return { size };
              },
            },
          ];
        }
      },
      async removeEntry(name) {
        const size = fileMap.get(name) || 0;
        if (!fileMap.has(name)) throw new Error("NotFoundError");
        fileMap.delete(name);
        if (usageAfterDelete) {
          currentUsage = Math.max(0, currentUsage - size);
        }
      },
    };

    const nav = {
      userAgent,
      standalone,
      storage: {
        async persisted() {
          return currentPersisted;
        },
        async persist() {
          onPersistCall?.();
          currentPersisted = Boolean(persistGrant);
          return currentPersisted;
        },
        async estimate() {
          return { usage: currentUsage, quota };
        },
        async getDirectory() {
          return {
            async getDirectoryHandle(name) {
              if (name === "phx_snap_cache") return cacheDir;
              throw new Error("NotFoundError");
            },
          };
        },
      },
      locks: {
        async request(_key, _opts, cb) {
          return cb({});
        },
      },
    };

    const win = {
      matchMedia(query) {
        return { matches: Boolean(standalone && /standalone/i.test(query)) };
      },
    };

    return { nav, win, fileMap, getUsage: () => currentUsage };
  }

  // A. Tier 1A cross-preset eviction keeps activeFileName when pressure drops below Tier 1B
  const sha1 = "a".repeat(64);
  const sha2 = "b".repeat(64);
  const sha3 = "c".repeat(64);
  const activeName = makeSnapCacheFileName("4c-1g", sha1);
  const otherPreset1 = makeSnapCacheFileName("8c-2g", sha2);
  const otherPreset2 = makeSnapCacheFileName("4c-1g-pg", sha3);
  const tmpEntry = `${otherPreset1}.tmp`;

  const env1A = createMockStorageEnv({
    files: {
      [activeName]: 120 * 1024 * 1024,
      [otherPreset1]: 150 * 1024 * 1024,
      [otherPreset2]: 140 * 1024 * 1024,
      [tmpEntry]: 10 * 1024 * 1024,
    },
    usage: 780 * 1024 * 1024,
    quota: 1000 * 1024 * 1024,
  });
  const res1A = await pruneOpfsSnapshotCache({
    activeFileName: activeName,
    keepCurrent: true,
    nav: env1A.nav,
    win: env1A.win,
  });
  assert.equal(res1A.tierApplied, "tier1a");
  assert.equal(env1A.fileMap.has(activeName), true, "Tier 1A must keep active snapshot when pressure drops below 85%");
  assert.equal(env1A.fileMap.has(otherPreset1), false, "Tier 1A must evict 8c-2g snapshot across presets");
  assert.equal(env1A.fileMap.has(otherPreset2), false, "Tier 1A must evict 4c-1g-pg snapshot across presets");
  assert.equal(env1A.fileMap.has(tmpEntry), false, "Tier 1A must remove .tmp files");
  assert.equal(res1A.freedBytes, 300 * 1024 * 1024);

  // B. Tier 1B evicts EVEN activeFileName when pressure remains >= 85% after Tier 1A
  const env1B = createMockStorageEnv({
    files: {
      [activeName]: 120 * 1024 * 1024,
      [otherPreset1]: 50 * 1024 * 1024,
    },
    usage: 950 * 1024 * 1024,
    quota: 1000 * 1024 * 1024,
  });
  const res1B = await pruneOpfsSnapshotCache({
    activeFileName: activeName,
    keepCurrent: true,
    nav: env1B.nav,
    win: env1B.win,
  });
  assert.equal(res1B.tierApplied, "tier1b");
  assert.equal(env1B.fileMap.size, 0, "Tier 1B must evict even activeFileName when usage stays >= 85%");
  assert.equal(res1B.freedBytes, 170 * 1024 * 1024);

  // C. onlyIfPressured skips pruning when storage is healthy (< 75% and >= 250 MiB free)
  const envHealthy = createMockStorageEnv({
    files: { [activeName]: 100 * 1024 * 1024, [otherPreset1]: 100 * 1024 * 1024 },
    usage: 200 * 1024 * 1024,
    quota: 2000 * 1024 * 1024,
  });
  const resHealthy = await pruneOpfsSnapshotCache({
    activeFileName: activeName,
    keepCurrent: true,
    onlyIfPressured: true,
    nav: envHealthy.nav,
    win: envHealthy.win,
  });
  assert.equal(resHealthy.tierApplied, "none");
  assert.equal(envHealthy.fileMap.size, 2);

  // D. keepCurrent false (manual Free cache) removes ALL cache entries even when healthy
  const resManual = await pruneOpfsSnapshotCache({
    activeFileName: activeName,
    keepCurrent: false,
    nav: envHealthy.nav,
    win: envHealthy.win,
  });
  assert.equal(resManual.tierApplied, "tier1b");
  assert.equal(envHealthy.fileMap.size, 0);

  // E. requestStoragePersistence skips non-interactive Firefox, calls interactive Firefox, and calls Chrome/Safari once per session
  const firefoxUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.5; rv:127.0) Gecko/20100101 Firefox/127.0";
  const safariUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15";
  const chromeUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

  resetStoragePersistenceSession();
  let ffCalls = 0;
  const envFf = createMockStorageEnv({ userAgent: firefoxUa, persisted: false, onPersistCall: () => { ffCalls += 1; } });
  const ffSilent = await requestStoragePersistence({ interactive: false, nav: envFf.nav, win: envFf.win });
  assert.equal(ffSilent.skipped, true);
  assert.equal(ffSilent.reason, "firefox-requires-gesture");
  assert.equal(ffCalls, 0, "Non-interactive persist() must NEVER prompt on Firefox");

  const ffClick = await requestStoragePersistence({ interactive: true, nav: envFf.nav, win: envFf.win });
  assert.equal(ffClick.persisted, true);
  assert.equal(ffCalls, 1, "Interactive Protect button must invoke persist() on Firefox");

  resetStoragePersistenceSession();
  let chromeCalls = 0;
  const envChrome = createMockStorageEnv({
    userAgent: chromeUa,
    persisted: false,
    persistGrant: false,
    onPersistCall: () => { chromeCalls += 1; },
  });
  const ch1 = await requestStoragePersistence({ interactive: false, nav: envChrome.nav, win: envChrome.win });
  const ch2 = await requestStoragePersistence({ interactive: false, nav: envChrome.nav, win: envChrome.win });
  assert.equal(ch1.attempted, true);
  assert.equal(ch2.skipped, true);
  assert.equal(ch2.reason, "already-attempted");
  assert.equal(chromeCalls, 1, "Silent persist() must run at most once per session on Chrome/Safari/Edge");

  resetStoragePersistenceSession();
  let safariCalls = 0;
  const envSafari = createMockStorageEnv({
    userAgent: safariUa,
    persisted: false,
    persistGrant: false,
    onPersistCall: () => { safariCalls += 1; },
  });
  await requestStoragePersistence({ interactive: false, nav: envSafari.nav, win: envSafari.win });
  assert.equal(safariCalls, 1, "Silent persist() should run once on Safari");

  // F. Safari 7-day ITP tip gating
  const memStoreMap = new Map();
  const mockLocalStorage = {
    getItem: (k) => (memStoreMap.has(k) ? memStoreMap.get(k) : null),
    setItem: (k, v) => memStoreMap.set(k, String(v)),
  };

  const safariState = await getStorageResilienceState({ nav: envSafari.nav, win: envSafari.win });
  assert.equal(safariState.isSafari, true);
  assert.equal(safariState.isFirefox, false);
  assert.equal(safariState.isStandalone, false);
  assert.equal(shouldShowSafariStorageTip(safariState, { storage: mockLocalStorage }), true);

  const chromeState = await getStorageResilienceState({ nav: envChrome.nav, win: envChrome.win });
  assert.equal(chromeState.isSafari, false);
  assert.equal(shouldShowSafariStorageTip(chromeState, { storage: mockLocalStorage }), false);

  const envSafariStandalone = createMockStorageEnv({ userAgent: safariUa, standalone: true, persisted: false });
  const safariStandaloneState = await getStorageResilienceState({
    nav: envSafariStandalone.nav,
    win: envSafariStandalone.win,
  });
  assert.equal(shouldShowSafariStorageTip(safariStandaloneState, { storage: mockLocalStorage }), false);

  const envSafariPersisted = createMockStorageEnv({ userAgent: safariUa, standalone: false, persisted: true });
  const safariPersistedState = await getStorageResilienceState({
    nav: envSafariPersisted.nav,
    win: envSafariPersisted.win,
  });
  assert.equal(shouldShowSafariStorageTip(safariPersistedState, { storage: mockLocalStorage }), false);

  dismissSafariStorageTip({ storage: mockLocalStorage });
  assert.equal(memStoreMap.get(SAFARI_STORAGE_TIP_STORAGE_KEY), "1");
  assert.equal(shouldShowSafariStorageTip(safariState, { storage: mockLocalStorage }), false);

  // G. Tier 1A / 1B / 3 thresholds and quota formatting
  assert.equal(isTier1APressure({ ratio: 0.75, freeBytes: 500 * 1024 * 1024 }), true);
  assert.equal(isTier1APressure({ ratio: 0.4, freeBytes: 249 * 1024 * 1024 }), true);
  assert.equal(isTier1BPressure({ ratio: 0.85, freeBytes: 500 * 1024 * 1024 }), true);
  assert.equal(isTier1BPressure({ ratio: 0.4, freeBytes: 149 * 1024 * 1024 }), true);
  assert.equal(isTier3Pressure({ ratio: 0.90, freeBytes: 200 * 1024 * 1024 }), true);
  assert.equal(isTier3Pressure({ ratio: 0.4, freeBytes: 79 * 1024 * 1024 }), true);
  assert.equal(isTier3Pressure({ ratio: 0.89, freeBytes: 85 * 1024 * 1024 }), false);
  assert.equal(formatStorageQuota(142 * 1024 * 1024, 4 * 1024 * 1024 * 1024), "142 MB / 4.0 GB");
  assert.equal(formatStorageBytes(512 * 1024), "512 KB");

  // H. HTML UI wiring, Tier 2 VM GC safety, launch OG copy, and zero banned punctuation
  const ideHtml = readPublicFile("ide.html");
  const storageUiSrc = readPublicFile("__phx/ide/vm/storage_resilience_ui.js");
  const appCss = readIdeStylesCss(ROOT);
  const snapCacheSrc = readPublicBundle("opfs_snap_cache.js");

  assert.ok(
    ideHtml.includes('id="storage-resilience-row"') &&
      ideHtml.includes('id="storage-persist-badge"') &&
      ideHtml.includes('id="storage-quota-text"') &&
      ideHtml.includes('id="btn-storage-protect"') &&
      ideHtml.includes('id="btn-storage-free-cache"') &&
      ideHtml.includes('id="storage-pressure-warn"') &&
      ideHtml.includes('id="storage-safari-note"') &&
      ideHtml.includes('id="safari-storage-banner"') &&
      ideHtml.includes('id="btn-safari-tip-zip"') &&
      ideHtml.includes('id="btn-safari-tip-dismiss"'),
    "ide.html must render all Storage Resilience and Safari tip UI controls"
  );
  assert.ok(
    ideHtml.includes("Saved locally. Safari clears unused sites after 7 days (add to Home Screen or export .zip to keep).") &&
      ideHtml.includes("Browser storage is nearly full. Export .zip or free disk space to protect your database."),
    "ide.html must include exact approved Safari tip and Tier 3 warning copy"
  );
  assert.ok(
    ideHtml.includes('property="og:description" content="Browser-native Phoenix LiveView IDE with multi-tab distributed Elixir clusters, shared PostgreSQL 17') &&
      ideHtml.includes('name="twitter:description" content="Browser-native Phoenix LiveView IDE with multi-tab distributed Elixir clusters, shared PostgreSQL 17'),
    "ide.html must expose polished launch og:description and twitter:description copy"
  );

  const gcMatch = storageUiSrc.match(
    /async function runStoragePressureGc[\s\S]*?return \{ ran: false, skipped: "exec-error" \};\s*\}\s*\}/
  );
  assert.ok(gcMatch, "storage_resilience_ui.js must define runStoragePressureGc");
  assert.ok(gcMatch[0].includes("STORAGE_VM_GC_DEBOUNCE_MS"), "Tier 2 GC must be debounced");
  assert.equal(gcMatch[0].includes("/workspace/app"), false, "Tier 2 GC must NEVER touch /workspace/app");
  assert.equal(gcMatch[0].includes("/data/databases"), false, "Tier 2 GC must NEVER touch /data/databases");
  assert.equal(gcMatch[0].includes("/data/pgdata/base"), false, "Tier 2 GC must NEVER touch /data/pgdata/base");
  assert.equal(gcMatch[0].includes("pg_wal"), false, "Tier 2 GC must NEVER touch pg_wal");

  for (const [label, src] of [
    ["ide.html", ideHtml],
    ["app.css", appCss],
    ["opfs_snap_cache.js", snapCacheSrc],
    ["storage_resilience_ui.js", storageUiSrc],
  ]) {
    assert.equal(BANNED_UI_PUNCT_RE.test(src), false, `${label} must contain zero banned punctuation`);
  }
});

test("24.4 Final Cold Red Team Sign-Off regressions (BLOCKER 1, MEDIUM 3, LOW A..D)", async () => {
  const erofsSrc = fs.readFileSync(path.join(ROOT, "scripts", "build_expert_and_phx_erofs.mjs"), "utf8");
  const storageUiSrc = readPublicFile("__phx/ide/vm/storage_resilience_ui.js");
  const snapCacheSrc = readPublicBundle("opfs_snap_cache.js");
  const homeLivePath = path.join(ROOT, "app", "lib", "demo_web", "live", "home_live.ex");
  const homeLiveSrc = fs.readFileSync(homeLivePath, "utf8");
  const tasksSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "tasks.ex"), "utf8");
  const boardStateSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "board_state.ex"), "utf8");

  // 1. BLOCKER 1 Expert LSP pre-warm resolves assign_line independently against real home_live.ex
  assert.ok(
    erofsSrc.includes("import json, os, re, select, subprocess, time"),
    "Step 3/4 Python prewarm snippet must import re"
  );
  const pyBlockMatch = erofsSrc.match(
    /lines = home_text\.splitlines\(\)[\s\S]*?enum_col = lines\[enum_line\]\.index\("filter"\) \+ 2/
  );
  assert.ok(pyBlockMatch, "Step 3/4 Python position lookup block must be present");
  assert.ok(
    erofsSrc.includes('"position": {"line": assign_line, "character": assign_col}'),
    "Hover request for assign must pass assign_line and assign_col"
  );
  const emittedLookupPy = vm.runInNewContext("`" + pyBlockMatch[0] + "`");
  assert.ok(
    emittedLookupPy.includes('re.search(r"\\bassign\\(", l)'),
    "Emitted Python code must search for \\bassign\\( with intact regex escapes"
  );
  const pyScript = [
    "import json, re, sys",
    "home_text = open(sys.argv[1], 'r', encoding='utf-8').read()",
    emittedLookupPy,
    "print(json.dumps({",
    "  'target_line': target_line, 'target_col': target_col, 'target_text': lines[target_line],",
    "  'assign_line': assign_line, 'assign_col': assign_col, 'assign_text': lines[assign_line],",
    "  'enum_line': enum_line, 'enum_col': enum_col, 'enum_text': lines[enum_line]",
    "}))",
  ].join("\n");
  const pyRes = spawnSync("python3", ["-c", pyScript, homeLivePath], { encoding: "utf8" });
  assert.equal(pyRes.status, 0, `Python position lookup failed (${pyRes.stderr})`);
  const resolved = JSON.parse(pyRes.stdout.trim());
  assert.notEqual(resolved.assign_line, resolved.target_line, "assign_line must resolve independently of target_line");
  assert.ok(resolved.target_text.includes("Tasks.list_tasks()"), "target_line must contain Tasks.list_tasks()");
  assert.equal(resolved.target_text.slice(resolved.target_col - 2, resolved.target_col - 2 + 10), "list_tasks");
  assert.ok(/\bassign\(/.test(resolved.assign_text), "assign_line must contain assign(");
  assert.equal(resolved.assign_text.slice(resolved.assign_col - 2, resolved.assign_col - 2 + 7), "assign(");
  assert.ok(resolved.enum_text.includes("Enum.filter("), "enum_line must contain Enum.filter(");
  assert.equal(resolved.enum_text.slice(resolved.enum_col - 2, resolved.enum_col - 2 + 6), "filter");

  // 2. MEDIUM 3 Boot at 1% usage preserves other preset .kwsnap while still cleaning orphaned .tmp files
  assert.ok(
    storageUiSrc.includes("onlyIfPressured: keepCurrent,"),
    "runStoragePressureSweep must pass onlyIfPressured set to keepCurrent without an atBoot bypass"
  );
  assert.equal(
    storageUiSrc.includes("onlyIfPressured: !atBoot && keepCurrent"),
    false,
    "runStoragePressureSweep must not bypass onlyIfPressured at boot"
  );

  function makeMockOpfsEnv({ files, usage, quota }) {
    const fileMap = new Map(Object.entries(files));
    let curUsage = usage;
    const cacheDir = {
      async *entries() {
        for (const [name, size] of Array.from(fileMap.entries())) {
          yield [name, { async getFile() { return { size }; } }];
        }
      },
      async removeEntry(name) {
        const size = fileMap.get(name) || 0;
        if (!fileMap.has(name)) throw new Error("NotFoundError");
        fileMap.delete(name);
        curUsage = Math.max(0, curUsage - size);
      },
    };
    const nav = {
      userAgent: "Mozilla/5.0 Chrome/126.0.0.0 Safari/537.36",
      storage: {
        async persisted() { return false; },
        async estimate() { return { usage: curUsage, quota }; },
        async getDirectory() {
          return {
            async getDirectoryHandle(name) {
              if (name === "phx_snap_cache") return cacheDir;
              throw new Error("NotFoundError");
            },
          };
        },
      },
      locks: {
        async request(_key, _opts, cb) { return cb({}); },
      },
    };
    const win = { matchMedia: () => ({ matches: false }) };
    return { nav, win, fileMap };
  }

  const shaA = "1".repeat(64);
  const shaB = "2".repeat(64);
  const activeSnap = makeSnapCacheFileName("4c-1g", shaA);
  const pgPresetSnap = makeSnapCacheFileName("4c-1g-pg", shaB);
  const staleTmp = `${pgPresetSnap}.tmp`;

  const envBoot1Pct = makeMockOpfsEnv({
    files: {
      [activeSnap]: 40 * 1024 * 1024,
      [pgPresetSnap]: 50 * 1024 * 1024,
      [staleTmp]: 10 * 1024 * 1024,
    },
    usage: 100 * 1024 * 1024,
    quota: 10 * 1024 * 1024 * 1024,
  });
  const bootRes = await pruneOpfsSnapshotCache({
    activeFileName: activeSnap,
    keepCurrent: true,
    onlyIfPressured: true,
    nav: envBoot1Pct.nav,
    win: envBoot1Pct.win,
  });
  assert.equal(envBoot1Pct.fileMap.has(activeSnap), true, "Active 4c-1g snapshot must be preserved at 1% usage");
  assert.equal(envBoot1Pct.fileMap.has(pgPresetSnap), true, "Other preset 4c-1g-pg snapshot must be preserved at 1% usage");
  assert.equal(envBoot1Pct.fileMap.has(staleTmp), false, "Stale .tmp file must still be cleaned at 1% usage");
  assert.deepEqual(bootRes.removedFiles, [staleTmp]);
  assert.equal(bootRes.freedBytes, 10 * 1024 * 1024);

  const env75Pct = makeMockOpfsEnv({
    files: {
      [activeSnap]: 100 * 1024 * 1024,
      [pgPresetSnap]: 200 * 1024 * 1024,
    },
    usage: 760 * 1024 * 1024,
    quota: 1000 * 1024 * 1024,
  });
  const res75 = await pruneOpfsSnapshotCache({
    activeFileName: activeSnap,
    keepCurrent: true,
    onlyIfPressured: true,
    nav: env75Pct.nav,
    win: env75Pct.win,
  });
  assert.equal(res75.tierApplied, "tier1a");
  assert.equal(env75Pct.fileMap.has(activeSnap), true, "Active 4c-1g snapshot stays when pressure drops below Tier 1B");
  assert.equal(env75Pct.fileMap.has(pgPresetSnap), false, "Tier 1A at >= 75% must evict non-active 4c-1g-pg snapshot");

  const envLowFree = makeMockOpfsEnv({
    files: {
      [activeSnap]: 100 * 1024 * 1024,
      [pgPresetSnap]: 120 * 1024 * 1024,
    },
    usage: 360 * 1024 * 1024,
    quota: 600 * 1024 * 1024,
  });
  const resLowFree = await pruneOpfsSnapshotCache({
    activeFileName: activeSnap,
    keepCurrent: true,
    onlyIfPressured: true,
    nav: envLowFree.nav,
    win: envLowFree.win,
  });
  assert.equal(resLowFree.tierApplied, "tier1a");
  assert.equal(envLowFree.fileMap.has(activeSnap), true);
  assert.equal(envLowFree.fileMap.has(pgPresetSnap), false, "Tier 1A at < 250 MiB free must evict non-active presets");

  // 3. LOW-A Tier 2 VM GC avoids newline splitting and guards top-level symlink directories
  const gcBlock = storageUiSrc.match(
    /async function runStoragePressureGc[\s\S]*?return \{ ran: false, skipped: "exec-error" \};\s*\}\s*\}/
  );
  assert.ok(gcBlock, "runStoragePressureGc must be defined");
  assert.ok(gcBlock[0].includes('[ -d "$dir" ] && [ ! -L "$dir" ]'), "Top-level GC dirs must reject symlinks");
  assert.ok(gcBlock[0].includes("[ -d /tmp ] && [ ! -L /tmp ]"), "/tmp check must reject symlinks");
  assert.ok(gcBlock[0].includes("[ -d /data/pgdata/log ] && [ ! -L /data/pgdata/log ]"), "/data/pgdata/log check must reject symlinks");
  assert.ok(
    gcBlock[0].includes(`-exec sh -c 'for f do [ -f "$f" ] && [ ! -L "$f" ] && : > "$f" 2>/dev/null || true; done' _ {} +`),
    "Log truncation must use -exec sh -c with {} +"
  );
  assert.ok(gcBlock[0].includes("-exec rm -f -- {} +"), "Temp and PG log cleanup must use -exec rm -f -- {} +");
  assert.equal(gcBlock[0].includes("while IFS= read -r"), false, "Tier 2 VM GC must not split find paths on newlines");

  // 4. LOW-B Stronger manual sweep waits for in-flight passive sweep instead of returning the passive promise
  const sweepBlock = storageUiSrc.match(/async function runStoragePressureSweep[\s\S]*?return sweepPromise;\s*\}/);
  assert.ok(sweepBlock, "runStoragePressureSweep must be defined");
  assert.ok(
    sweepBlock[0].includes("const isStrongSweep = !keepCurrent || forceVmGc;") &&
      sweepBlock[0].includes("while (storagePressureSweepInFlight)"),
    "Stronger manual sweeps must await in-flight passive sweeps and then run"
  );

  // 5. LOW-C HomeLive tags reconcile_retry timers with a unique ref token and ignores stale tokens
  assert.ok(
    homeLiveSrc.includes("token = make_ref()") &&
      homeLiveSrc.includes("Process.send_after(self(), {:reconcile_retry, token}, 2_000)") &&
      homeLiveSrc.includes("assign(socket, :reconcile_retry_timer, {ref, token})") &&
      homeLiveSrc.includes("def handle_info({:reconcile_retry, token}, socket)") &&
      homeLiveSrc.includes("{_ref, ^token} ->"),
    "HomeLive must store {ref, token} in :reconcile_retry_timer and ignore stale tokens"
  );

  // 6. LOW-D adjust_counter rescues missing_table_error?/1 without showing a fake partition banner
  const adjustMatch = tasksSrc.match(/def adjust_counter\(delta\)[\s\S]*?def list_tasks do/);
  assert.ok(adjustMatch, "Demo.Tasks.adjust_counter/1 must exist");
  assert.ok(
    adjustMatch[0].includes("PrimaryProxy.missing_table_error?(e)") &&
      adjustMatch[0].includes("{:error, :table_missing}"),
    "Demo.Tasks.adjust_counter/1 must rescue missing_table_error?/1 as {:error, :table_missing}"
  );
  assert.ok(
    boardStateSrc.includes("{:error, _reason} = err ->"),
    "Demo.BoardState.adjust_counter/1 must forward {:error, :table_missing}"
  );
  assert.ok(
    homeLiveSrc.includes('def handle_event("inc", _params, socket), do: adjust_counter(socket, 1)') &&
      homeLiveSrc.includes('def handle_event("dec", _params, socket), do: adjust_counter(socket, -1)') &&
      homeLiveSrc.includes("defp adjust_counter(socket, delta)") &&
      homeLiveSrc.includes("{:error, _} ->\n        {:noreply, socket}"),
    "HomeLive inc and dec handlers must delegate to adjust_counter/2 and ignore {:error, :table_missing}"
  );

  // 7. Zero banned punctuation across all updated files
  const proxySrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "primary_proxy.ex"), "utf8");
  const webSupSrc = fs.readFileSync(path.join(ROOT, "app", "lib", "demo", "web_supervisor.ex"), "utf8");
  const taskComponentsSrc = fs.readFileSync(
    path.join(ROOT, "app", "lib", "demo_web", "components", "task_components.ex"),
    "utf8"
  );
  for (const [label, src] of [
    ["opfs_snap_cache.js", snapCacheSrc],
    ["storage_resilience_ui.js", storageUiSrc],
    ["home_live.ex", homeLiveSrc],
    ["tasks.ex", tasksSrc],
    ["primary_proxy.ex", proxySrc],
    ["web_supervisor.ex", webSupSrc],
    ["board_state.ex", boardStateSrc],
    ["task_components.ex", taskComponentsSrc],
  ]) {
    assert.equal(BANNED_UI_PUNCT_RE.test(src), false, `${label} must contain zero banned punctuation`);
  }
});
