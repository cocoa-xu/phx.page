import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { WORKSPACE_SYNC_HELPERS_SH } from "../../public/__phx/ide/workspace/posix_sync_sh.js";
import { buildOpfsPrepSh, buildOpfsSeedOrRestoreSh } from "../../public/__phx/ide/workspace/opfs_seed_sh.js";
import { createWorkspaceDbController } from "../../public/workspace_db.js";
import { createVmBootController } from "../../public/__phx/ide/vm/post_boot_hydrate.js";
import { createFileBus } from "../../public/__phx/ide/core/file_bus.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

function makePosixShEnv(tmpRoot) {
  const binDir = path.join(tmpRoot, "_bin");
  fs.mkdirSync(binDir, { recursive: true });
  const realpathShim = path.join(binDir, "realpath");
  fs.writeFileSync(
    realpathShim,
    `#!/bin/sh
if [ "$1" = "-m" ]; then shift; fi
if [ "$1" = "--" ]; then shift; fi
node -e 'const fs=require("fs"),p=require("path");const x=process.argv[1];try{console.log(fs.realpathSync(x))}catch{console.log(p.resolve(x))}' "$1"
`,
    { mode: 0o755 }
  );
  return { ...process.env, PATH: `${binDir}:${process.env.PATH || "/usr/bin:/bin"}` };
}

const PRE_53E9358_PG_MIX = `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [
      app: :demo,
      version: "0.1.0",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      aliases: aliases(),
      deps: deps(),
      listeners: [Phoenix.CodeReloader]
    ]
  end

  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:postgrex, "~> 0.23.0"}
    ]
  end
end
`;

const POST_53E9358_PG_MIX = `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [
      app: :demo,
      version: "0.1.0",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      consolidate_protocols: Mix.env() != :dev,
      aliases: aliases(),
      deps: deps(),
      listeners: [Phoenix.CodeReloader]
    ]
  end

  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:postgrex, "~> 0.23.0"}
    ]
  end
end
`;

const SQLITE_ONLY_MIX = `defmodule Demo.MixProject do
  use Mix.Project

  def project do
    [
      app: :demo,
      version: "0.1.0",
      consolidate_protocols: Mix.env() != :dev,
      deps: deps()
    ]
  end

  defp deps do
    [
      {:phoenix, "~> 1.8.0"},
      {:ecto_sqlite3, "~> 0.27.0"}
    ]
  end
end
`;

test("mix_exs_hot_equiv matches consolidate_protocols-only diff and rejects any real mix.exs change (real POSIX sh)", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-mix-equiv-"));
  try {
    const env = makePosixShEnv(tmpDir);
    const runEquiv = (aText, bText) => {
      const aPath = path.join(tmpDir, "a_mix.exs");
      const bPath = path.join(tmpDir, "b_mix.exs");
      fs.writeFileSync(aPath, aText);
      fs.writeFileSync(bPath, bText);
      const res = spawnSync(
        "sh",
        ["-e", "-c", `${WORKSPACE_SYNC_HELPERS_SH}\nif mix_exs_hot_equiv ${JSON.stringify(aPath)} ${JSON.stringify(bPath)}; then echo EQ=1; else echo EQ=0; fi`],
        { env, encoding: "utf8" }
      );
      assert.equal(res.status, 0, `mix_exs_hot_equiv script error: ${res.stderr}`);
      return res.stdout.includes("EQ=1");
    };

    assert.equal(runEquiv(POST_53E9358_PG_MIX, POST_53E9358_PG_MIX), true, "Byte-identical mix.exs must match");
    assert.equal(runEquiv(PRE_53E9358_PG_MIX, POST_53E9358_PG_MIX), true, "Pre-53e9358 vs 53e9358 mix.exs must match");
    assert.equal(runEquiv(POST_53E9358_PG_MIX, PRE_53E9358_PG_MIX), true, "Symmetric match required");
    assert.equal(
      runEquiv(
        PRE_53E9358_PG_MIX,
        POST_53E9358_PG_MIX.replace("consolidate_protocols: Mix.env() != :dev,", "consolidate_protocols: Mix.env() != :dev")
      ),
      true,
      "Optional trailing comma must match"
    );
    assert.equal(
      runEquiv(
        PRE_53E9358_PG_MIX,
        POST_53E9358_PG_MIX.replace('{:postgrex, "~> 0.23.0"}', '{:postgrex, "~> 0.23.0"}, {:oban, "~> 2.18"}')
      ),
      false,
      "Added dependency must NOT match"
    );
    assert.equal(
      runEquiv(
        PRE_53E9358_PG_MIX,
        POST_53E9358_PG_MIX.replace("app: :demo,", "app: :other,")
      ),
      false,
      "Changed OTP app name must NOT match"
    );
    assert.equal(
      runEquiv(
        PRE_53E9358_PG_MIX,
        POST_53E9358_PG_MIX.replace("consolidate_protocols: Mix.env() != :dev,", "consolidate_protocols: true,")
      ),
      false,
      "Different consolidate_protocols expression must NOT match"
    );
    assert.equal(runEquiv(POST_53E9358_PG_MIX, SQLITE_ONLY_MIX), false, "SQLite vs Postgres deps must NOT match");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("opfs_seed_sh preserves zero-restart hot-rebind for pre-53e9358 PG17 workspaces and isolates _SNAP_MIX_TMP from SQLite /opt/phx/app/mix.exs", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-pg17-restore-"));
  try {
    const realTmp = fs.realpathSync(tmpDir);
    const env = makePosixShEnv(realTmp);

    const runRestore = ({ engine = "postgres", bootedEngine = "postgres", setup }) => {
      const caseDir = fs.mkdtempSync(path.join(realTmp, "case-"));
      const ws = path.join(caseDir, "ws");
      const proj = path.join(caseDir, "proj");
      const optMix = path.join(caseDir, "opt_sqlite_mix.exs");
      const sqlDir = path.join(caseDir, "sqlite");
      const sqlDb = path.join(sqlDir, "demo_dev.db");

      fs.mkdirSync(path.join(ws, "lib", "demo"), { recursive: true });
      fs.mkdirSync(path.join(ws, "lib", "demo_web"), { recursive: true });
      fs.mkdirSync(path.join(proj, "lib", "demo"), { recursive: true });
      fs.mkdirSync(path.join(proj, "lib", "demo_web"), { recursive: true });
      fs.mkdirSync(sqlDir, { recursive: true });

      fs.writeFileSync(optMix, SQLITE_ONLY_MIX);
      fs.writeFileSync(path.join(ws, "mix.exs"), POST_53E9358_PG_MIX);
      fs.writeFileSync(path.join(ws, "mix.lock"), "%{\"postgrex\" => {:hex, :postgrex, \"0.23.0\"}}\n");
      fs.writeFileSync(path.join(ws, "lib", "demo", "application.ex"), "defmodule Demo.Application do end\n");
      fs.writeFileSync(path.join(ws, "lib", "demo", "board_state.ex"), "defmodule Demo.BoardState do end\n");
      fs.writeFileSync(path.join(ws, "lib", "demo_web", "endpoint.ex"), "plug DemoWeb.FastDevChecks, otp_app: :demo\n");
      fs.writeFileSync(path.join(ws, "lib", "demo_web", "fast_dev_checks.ex"), "defmodule DemoWeb.FastDevChecks do end\n");

      fs.writeFileSync(path.join(proj, "mix.exs"), PRE_53E9358_PG_MIX);
      fs.writeFileSync(path.join(proj, "mix.lock"), "%{\"postgrex\" => {:hex, :postgrex, \"0.23.0\"}}\n");
      fs.writeFileSync(path.join(proj, "lib", "demo", "application.ex"), "defmodule Demo.Application do end\n");
      fs.writeFileSync(path.join(proj, "lib", "demo", "board_state.ex"), "defmodule Demo.BoardState do end\n");
      fs.writeFileSync(path.join(proj, "lib", "demo_web", "endpoint.ex"), "plug Phoenix.CodeReloader\nplug Phoenix.Ecto.CheckRepoStatus, otp_app: :demo\n");
      fs.writeFileSync(path.join(proj, ".seed_complete"), "");

      if (setup) setup({ ws, proj, optMix });

      const script = buildOpfsSeedOrRestoreSh({
        projDir: proj,
        sqlitePath: sqlDb,
        engine,
        bootedEngine,
        stoppedPhoenixBeforeRestore: false,
        dbDeletedFlag: "0",
        isNonDefaultTemplate: false,
        isNonPhoenixRepo: false,
      })
        .replaceAll("WORKSPACE_APP='/workspace/app'", `WORKSPACE_APP=${JSON.stringify(ws)}`)
        .replaceAll("'/data/databases/sqlite'", JSON.stringify(sqlDir))
        .replaceAll("/opt/phx/app/mix.exs", optMix);

      const res = spawnSync("sh", ["-e", "-c", script], { env, encoding: "utf8" });
      assert.equal(res.status, 0, `Restore shell failed: ${res.stderr}`);
      return { stdout: res.stdout, ws, proj };
    };

    // 1. Pre-53e9358 PG17 workspace without .mix_sha -> zero restart (MIX_CHANGED=0, MIX_FILES_CHANGED=0, SUPERVISION_CHANGED=0)
    const rPre = runRestore({});
    assert.ok(rPre.stdout.includes("MODE=RESTORED"), rPre.stdout);
    assert.ok(rPre.stdout.includes("MIX_CHANGED=0"), `Expected MIX_CHANGED=0, got:\n${rPre.stdout}`);
    assert.ok(rPre.stdout.includes("MIX_FILES_CHANGED=0"), `Expected MIX_FILES_CHANGED=0, got:\n${rPre.stdout}`);
    assert.ok(rPre.stdout.includes("CONFIG_CHANGED=0"), rPre.stdout);
    assert.ok(rPre.stdout.includes("CODE_CHANGED=1"), rPre.stdout);
    assert.ok(rPre.stdout.includes("SUPERVISION_CHANGED=0"), `Pruning fast_dev_checks.ex must NOT set SUPERVISION_CHANGED=1:\n${rPre.stdout}`);
    assert.equal(fs.existsSync(path.join(rPre.ws, "lib", "demo_web", "fast_dev_checks.ex")), false, "fast_dev_checks.ex should be pruned");
    assert.ok(fs.readFileSync(path.join(rPre.ws, "lib", "demo_web", "endpoint.ex"), "utf8").includes("Phoenix.CodeReloader"));

    // 2. PG17 workspace with mix.lock change ONLY and no .mix_sha -> compares against _SNAP_MIX_TMP (not SQLite /opt/phx/app/mix.exs)
    const rLockOnly = runRestore({
      setup: ({ proj }) => {
        fs.writeFileSync(path.join(proj, "mix.lock"), "%{\"postgrex\" => {:hex, :postgrex, \"0.23.1\"}}\n");
      },
    });
    assert.ok(rLockOnly.stdout.includes("MIX_FILES_CHANGED=1"), rLockOnly.stdout);
    assert.ok(rLockOnly.stdout.includes("MIX_CHANGED=0"), `PG17 mix.exs matching PG snapshot must stay MIX_CHANGED=0 despite SQLite /opt/phx/app/mix.exs:\n${rLockOnly.stdout}`);

    // 3. PG17 workspace with an actual extra dep in mix.exs and no .mix_sha -> MIX_CHANGED=1, MIX_FILES_CHANGED=1
    const rNewDep = runRestore({
      setup: ({ proj }) => {
        fs.writeFileSync(
          path.join(proj, "mix.exs"),
          PRE_53E9358_PG_MIX.replace('{:postgrex, "~> 0.23.0"}', '{:postgrex, "~> 0.23.0"}, {:oban, "~> 2.18"}')
        );
      },
    });
    assert.ok(rNewDep.stdout.includes("MIX_FILES_CHANGED=1"), rNewDep.stdout);
    assert.ok(rNewDep.stdout.includes("MIX_CHANGED=1"), `Extra dep in mix.exs must still set MIX_CHANGED=1:\n${rNewDep.stdout}`);

    // 4. Pruning any OTHER lib/*.ex file (e.g. lib/demo/board_state.ex) STILL sets SUPERVISION_CHANGED=1
    const rOtherPrune = runRestore({
      setup: ({ proj }) => {
        fs.rmSync(path.join(proj, "lib", "demo", "board_state.ex"));
      },
    });
    assert.ok(rOtherPrune.stdout.includes("SUPERVISION_CHANGED=1"), `Pruning non-FastDevChecks lib/*.ex must still set SUPERVISION_CHANGED=1:\n${rOtherPrune.stdout}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("buildOpfsPrepSh creates /mnt/local and post_boot_hydrate removes redundant pre-init mount /dev/wdd", () => {
  const prepSh = buildOpfsPrepSh();
  assert.ok(prepSh.includes("mkdir -p /mnt/local"), "buildOpfsPrepSh must create /mnt/local");
  const hydrateSrc = fs.readFileSync(path.join(ROOT, "public/__phx/ide/vm/post_boot_hydrate.js"), "utf8");
  assert.equal(hydrateSrc.includes("/dev/wdd"), false, "post_boot_hydrate.js must not run redundant mount /dev/wdd before initOpfsWorkspace");
});

test("startPostgresInternal({ skipInspect: true }) and opfs_seed avoid duplicate inspectDatabaseInternal calls", async () => {
  let inspectCalls = 0;
  const ctrl = createWorkspaceDbController({
    prebootDbEngine: "postgres",
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("OPFS_MOUNTED=") && cmd.includes("active_project.json")) {
        const meta = JSON.stringify({ slug: "demo", name: "Demo", template: "example-sqlite", dbEngine: "postgres", dbDeleted: false });
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${meta}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=0\n", stderr: "" };
      }
      if (cmd.includes("PG_OK")) {
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        inspectCalls += 1;
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  // Direct startPostgres with skipInspect: true skips inspectDatabaseInternal
  const skipRes = await ctrl.startPostgres({ skipInspect: true });
  assert.equal(skipRes.ok, true);
  assert.equal(skipRes.db, null);
  assert.equal(inspectCalls, 0, "startPostgres({ skipInspect: true }) must not call inspectDatabaseInternal");

  // Direct startPostgres default (skipInspect: false) still inspects
  const fullRes = await ctrl.startPostgres();
  assert.equal(fullRes.ok, true);
  assert.ok(fullRes.db && fullRes.db.postgresRunning === true);
  assert.equal(inspectCalls, 1);

  // initOpfsWorkspace on PG17 workspace runs inspectDatabaseInternal ONLY ONCE (not twice!)
  inspectCalls = 0;
  await ctrl.initOpfsWorkspace();
  assert.equal(inspectCalls, 1, "initOpfsWorkspace must inspect PG database once, not twice");
  ctrl.dispose();
});

test("phoenix_runtime uses 0.05s stop poll and single-BEAM PHX_DEPS_OK_SKIP_PRECOMPILE on satisfied deps", async () => {
  const phoenixRuntimeSrc = fs.readFileSync(path.join(ROOT, "public/__phx/ide/workspace/phoenix_runtime.js"), "utf8");
  assert.equal(phoenixRuntimeSrc.includes("sleep 0.25"), false, "stopPhoenixProcess must not use slow sleep 0.25");
  assert.ok(phoenixRuntimeSrc.includes("sleep 0.05") && phoenixRuntimeSrc.includes('"$i" -lt 60'), "stopPhoenixProcess must poll at 0.05s x 60 (3s total)");

  const makeStream = (text) =>
    new ReadableStream({
      start(c) {
        if (text) c.enqueue(new TextEncoder().encode(text));
        c.close();
      },
    });

  // Case A: mix deps.loadpaths succeeds -> emits PHX_DEPS_OK_SKIP_PRECOMPILE=1 -> defers compile to Phoenix supervisor (1 BEAM)
  const supervisorCmdsA = [];
  const persistCallsA = [];
  let syncVmCallsA = 0;
  const ctrlA = createWorkspaceDbController({
    syncVm: async () => {
      syncVmCallsA += 1;
      return true;
    },
    fetchInVm: async () => ({ ok: true, status: 200, headers: new Map(), text: async () => "ok", json: async () => ({}) }),
    spawnInVm: async () => ({
      stdout: makeStream("PHX_DEPS_OK_SKIP_PRECOMPILE=1\n"),
      stderr: makeStream(""),
      ended: Promise.resolve({ type: "exit", code: 0 }),
      exitCode: 0,
    }),
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("phx-server-loop")) supervisorCmdsA.push(cmd);
      if (cmd.includes("_needs_dep_persist")) persistCallsA.push(cmd);
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlA.initOpfsWorkspace();
  const resA = await ctrlA.restartPhoenix({ fetchDeps: true, needCompile: true, skipStop: true });
  assert.equal(resA.ok, true);
  assert.equal(supervisorCmdsA.length, 1);
  assert.ok(
    supervisorCmdsA[0].includes("touch '/tmp/phx_need_compile'"),
    "When PHX_DEPS_OK_SKIP_PRECOMPILE=1, supervisor must compile + boot Phoenix in a single BEAM"
  );
  assert.equal(persistCallsA.length, 1, "Must skip redundant pre-compile persistExtraDepsToOpfs and persist once after Phoenix is ready");
  assert.ok(persistCallsA[0].includes("sync 2>/dev/null || true"), "persistExtraDepsToOpfs must run guest sync");
  assert.equal(syncVmCallsA, 1, "persistExtraDepsToOpfs must call syncVm() for durable OPFS persistence");
  ctrlA.dispose();

  // Case B: mix deps.loadpaths fails -> runs PHX_RAN_DEPS_GET=1 + mix do deps.get, compile -> supervisor uses --no-compile
  const supervisorCmdsB = [];
  const persistCallsB = [];
  const ctrlB = createWorkspaceDbController({
    fetchInVm: async () => ({ ok: true, status: 200, headers: new Map(), text: async () => "ok", json: async () => ({}) }),
    spawnInVm: async () => ({
      stdout: makeStream("PHX_RAN_DEPS_GET=1\nCompiled\n"),
      stderr: makeStream(""),
      ended: Promise.resolve({ type: "exit", code: 0 }),
      exitCode: 0,
    }),
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("phx-server-loop")) supervisorCmdsB.push(cmd);
      if (cmd.includes("_needs_dep_persist")) persistCallsB.push(cmd);
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlB.initOpfsWorkspace();
  const resB = await ctrlB.restartPhoenix({ fetchDeps: true, needCompile: true, skipStop: true });
  assert.equal(resB.ok, true);
  assert.ok(
    supervisorCmdsB[0].includes("rm -f '/tmp/phx_need_compile'"),
    "When PHX_RAN_DEPS_GET=1 already compiled, supervisor must launch with --no-compile"
  );
  assert.equal(persistCallsB.length, 2, "When deps.get ran, persistExtraDepsToOpfs persists deps and then app build");
  ctrlB.dispose();
});

test("applyTemplate persists includeAppBuild:true for blank-postgres and blank-sqlite with guest sync + syncVm", async () => {
  for (const tpl of ["blank-postgres", "blank-sqlite"]) {
    const persistCmds = [];
    let syncVmCount = 0;
    const ctrl = createWorkspaceDbController({
      syncVm: async () => {
        syncVmCount += 1;
        return true;
      },
      fetchInVm: async () => ({ ok: true, status: 200, headers: new Map(), text: async () => "ok", json: async () => ({}) }),
      execInVm: async (cmd) => {
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
        if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
        if (cmd.includes("[ -d /workspace/app/deps/postgrex ]")) return { code: 0, stdout: "YES\n", stderr: "" };
        if (cmd.includes("PG_AVAIL=")) return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=4096\n", stderr: "" };
        if (cmd.includes("_APP_NAME='demo'") && cmd.includes(".app_src_sha")) persistCmds.push(cmd);
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    await ctrl.initOpfsWorkspace();
    const res = await ctrl.applyTemplate(tpl);
    assert.equal(res.ok, true);
    assert.equal(persistCmds.length, 1, `applyTemplate("${tpl}") must persist .opfs_build/demo with .app_src_sha`);
    assert.ok(persistCmds[0].includes("sync 2>/dev/null || true"), `applyTemplate("${tpl}") persist must run guest sync`);
    assert.ok(syncVmCount >= 1, `applyTemplate("${tpl}") must call syncVm() to flush OPFS`);
    ctrl.dispose();
  }

  const modRegSrc = fs.readFileSync(path.join(ROOT, "public/__phx/ide/core/module_registry.js"), "utf8");
  assert.match(modRegSrc, /syncVm:\s*async\s*\(\)\s*=>\s*\{[\s\S]{0,160}expectedVm\.sync\(\{\s*timeout:\s*2000\s*\}\)/);
});

test("post_boot_hydrate starts restartPhoenixServer and warm code-reload fetch in parallel with refreshFileTree", async () => {
  const runHydrateScenario = async (initRes) => {
    const events = [];
    let releaseListFiles;
    const listFilesGate = new Promise((r) => {
      releaseListFiles = r;
    });
    let releaseRestart;
    const restartGate = new Promise((r) => {
      releaseRestart = r;
    });
    let restartFinished = false;

    const vm = { id: "vm-par" };
    const actions = {
      execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
      logVm: () => {},
      syncStorageBadge: () => {},
      renderMachineDbStatus: () => {},
      syncClusterPgWithCurrentState: () => {},
      rebindAllTerminals: () => {},
      navigatePreviewFrame: () => events.push("navigate"),
      buildGuestFrameUrl: () => "/__vm/4000/",
      handlePhoenixServerState: () => events.push("server_ready"),
      isPreviewParkedForRestart: () => false,
      isPreviewFrameParkedOrUnloaded: () => false,
      restoreAllPendingDockPanels: async () => events.push("restore_panels"),
      restartPhoenixServer: async (opts) => {
        events.push(`restart_start:compile=${opts.needCompile}`);
        await restartGate;
        restartFinished = true;
        events.push("restart_done");
        return { ok: true };
      },
    };
    const ctx = {
      win: {
        fetch: async (url) => {
          events.push(`warm_fetch:${url}`);
          return { ok: true, status: 200 };
        },
      },
      doc: null,
      $: () => null,
      state: {
        bootGen: 1,
        vm,
        pendingReopenFilePaths: ["lib/demo_web/live/home_live.ex"],
        dock: { isPanelVisible: () => false, getDynamicPanelIds: () => [] },
        vmFileOps: {
          listFiles: async () => {
            events.push("list_files_start");
            await listFilesGate;
            events.push("list_files_done");
            return ["lib/demo_web/live/home_live.ex"];
          },
          listEmptyDirs: async () => [],
        },
      },
      stores: {
        storageStore: { getState: () => ({ opfsMountedInVm: true, vmDataDiskPersistent: true }), patch: () => {} },
        trustStore: { isSandboxLocked: () => false },
        dbStore: { persistLastDbEngine: () => {} },
        fileBus: createFileBus(),
        runtimeEnv: { IS_DEDICATED_SANDBOX_ORIGIN: false, readPref: () => null },
      },
      modules: {
        getWorkspaceDb: async () => ({
          isOpfsMounted: () => true,
          initOpfsWorkspace: async () => initRes,
        }),
        getWorkbench: async () => ({
          setEmptyDirs: () => {},
          setFiles: async () => events.push("set_files"),
          openFile: async (p) => events.push(`open_file:${p}`),
          getAllFiles: () => ["lib/demo_web/live/home_live.ex"],
        }),
      },
      actions,
      register(map) {
        Object.assign(actions, map);
      },
    };

    const bootCtrl = createVmBootController(ctx);
    const task = bootCtrl.hydratePostBootWorkspace({
      myGen: 1,
      nextVm: vm,
      usePgPreboot: true,
      sessionEntropy: {},
      resolveOpfsInitOnly: () => {},
    });

    // Wait a few microtasks so initOpfsWorkspace finishes and parallel work begins
    await new Promise((r) => setTimeout(r, 20));
    const eventsBeforeTreeDone = [...events];
    releaseListFiles();
    await new Promise((r) => setTimeout(r, 20));
    const restartFinishedBeforeGate = restartFinished;
    releaseRestart();
    await task;
    return { eventsBeforeTreeDone, events, restartFinishedBeforeGate, restartFinished };
  };

  // 1. Restart path: restartPhoenixServer MUST start BEFORE listFiles finishes!
  const rRestart = await runHydrateScenario({
    restoredExisting: true,
    opfsMounted: true,
    needsRecompile: true,
    needsRestart: true,
    mixExsChanged: false,
    configChanged: false,
    codeChanged: true,
    appBuildCached: false,
    stoppedPhoenixBeforeRestore: true,
    project: { slug: "demo", dbEngine: "postgres", dbDeleted: false },
  });
  assert.ok(
    rRestart.eventsBeforeTreeDone.includes("restart_start:compile=true"),
    `restartPhoenixServer must start in parallel BEFORE refreshFileTree finishes: ${JSON.stringify(rRestart.eventsBeforeTreeDone)}`
  );
  assert.equal(rRestart.restartFinishedBeforeGate, false);
  assert.equal(rRestart.restartFinished, true, "hydratePostBootWorkspace must await restartPhoenixServer before returning");
  assert.ok(rRestart.events.includes("open_file:lib/demo_web/live/home_live.ex"));

  // 2. Hot-rebind codeChanged path: warm /__vm/4000/ fetch MUST start BEFORE listFiles finishes!
  const rWarm = await runHydrateScenario({
    restoredExisting: true,
    opfsMounted: true,
    needsRecompile: false,
    needsRestart: false,
    codeChanged: true,
    dbRebound: true,
    project: { slug: "demo", dbEngine: "postgres", dbDeleted: false },
  });
  assert.ok(
    rWarm.eventsBeforeTreeDone.includes("warm_fetch:/__vm/4000/"),
    `Warm CodeReloader fetch must start in parallel BEFORE refreshFileTree finishes: ${JSON.stringify(rWarm.eventsBeforeTreeDone)}`
  );
  assert.ok(rWarm.events.includes("navigate"));
});
