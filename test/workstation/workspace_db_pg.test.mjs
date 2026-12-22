import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

import { extractTarGzArchive } from "../../public/export_import.js";
import { DEFAULT_TERMINAL_BOOTSTRAP_CMD } from "../../public/terminal_panel.js";
import {
  WORKSPACE_SYNC_HELPERS_SH,
  isReservedRuntimeEnvKey,
  validatePostgresDbName,
  extractPostgresDbNameFromConfig,
  createWorkspaceDbController,
} from "../../public/workspace_db.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../..");

function readIdeFile(rel) {
  return fs.readFileSync(path.join(ROOT, "public", "__phx", "ide", rel), "utf8");
}

// Build a portable realpath -m shim on macOS (GNU Linux already ships realpath -m natively)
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

function makeTarHeader(name, size, typeflag = "0", { prefix = "", linkname = "" } = {}) {
  const hdr = new Uint8Array(512);
  const enc = new TextEncoder();
  const putStr = (str, off, maxLen) => {
    const b = enc.encode(str);
    hdr.set(b.subarray(0, maxLen), off);
  };
  const putOctal = (val, off, len) => {
    const s = val.toString(8).padStart(len - 1, "0") + "\0";
    putStr(s, off, len);
  };
  putStr(name, 0, 100);
  putOctal(typeflag === "5" ? 0o755 : 0o644, 100, 8);
  putOctal(0, 108, 8);
  putOctal(0, 116, 8);
  putOctal(size, 124, 12);
  putOctal(Math.floor(Date.now() / 1000), 136, 12);
  for (let i = 148; i < 156; i++) hdr[i] = 0x20;
  hdr[156] = typeflag === "\0" ? 0 : typeflag.charCodeAt(0);
  if (linkname) putStr(linkname, 157, 100);
  putStr("ustar\0", 257, 6);
  putStr("00", 263, 2);
  if (prefix) putStr(prefix, 345, 155);

  let sum = 0;
  for (let i = 0; i < 512; i++) sum += hdr[i];
  const chk = sum.toString(8).padStart(6, "0") + "\0 ";
  putStr(chk, 148, 8);
  return hdr;
}

function makePaxRecord(key, value) {
  const enc = new TextEncoder();
  const tail = enc.encode(` ${key}=${value}\n`);
  let len = tail.byteLength + 1;
  while (true) {
    const prefix = enc.encode(String(len));
    const total = prefix.byteLength + tail.byteLength;
    if (total === len) {
      const out = new Uint8Array(total);
      out.set(prefix, 0);
      out.set(tail, prefix.byteLength);
      return out;
    }
    len = total;
  }
}

function buildTarGz(entries) {
  const enc = new TextEncoder();
  const chunks = [];
  const pushData = (bytes) => {
    chunks.push(bytes);
    const rem = bytes.byteLength % 512;
    if (rem !== 0) chunks.push(new Uint8Array(512 - rem));
  };
  for (const e of entries) {
    if (e.paxGlobal) {
      const recs = Object.entries(e.paxGlobal).map(([k, v]) => makePaxRecord(k, v));
      const payload = Buffer.concat(recs.map((r) => Buffer.from(r)));
      chunks.push(makeTarHeader("pax_global_header", payload.byteLength, "g"));
      pushData(new Uint8Array(payload));
      continue;
    }
    if (e.paxPath) {
      const paxBuf = makePaxRecord("path", e.paxPath);
      chunks.push(makeTarHeader("PaxHeader/long", paxBuf.byteLength, "x"));
      pushData(paxBuf);
    }
    if (e.gnuLongName) {
      const longBytes = enc.encode(e.gnuLongName + "\0");
      chunks.push(makeTarHeader("././@LongLink", longBytes.byteLength, "L"));
      pushData(longBytes);
    }
    const data =
      e.content instanceof Uint8Array
        ? e.content
        : typeof e.content === "string"
          ? enc.encode(e.content)
          : new Uint8Array(0);
    chunks.push(
      makeTarHeader(e.name || "truncated", data.byteLength, e.typeflag ?? "0", {
        prefix: e.prefix || "",
        linkname: e.linkname || "",
      })
    );
    if (data.byteLength > 0) pushData(data);
  }
  chunks.push(new Uint8Array(1024));
  const tarBuf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  return new Uint8Array(zlib.gzipSync(tarBuf));
}

test("17.3 Standard Postgres/SQLite environment variables and terminal bootstrap unset coverage", () => {
  const ctrl = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
  });

  // 1. PostgreSQL engine exports full standard libpq + Ecto + Postgres env vars with postgres://
  const pgEnv = ctrl.buildDbEnvExports({
    slug: "my-blog",
    dbEngine: "postgres",
    customDbName: null,
  });
  assert.ok(pgEnv.startsWith("unset PHX_DB_PATH\n"));
  assert.ok(pgEnv.includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/my_blog_dev'"));
  assert.equal(pgEnv.includes("ecto://"), false);
  for (const line of [
    'export PGHOST="127.0.0.1"',
    'export PGPORT="5432"',
    'export PGUSER="postgres"',
    'export PGPASSWORD="postgres"',
    "export PGDATABASE='my_blog_dev'",
    "export PHX_PG_DATABASE='my_blog_dev'",
    'export POSTGRES_HOST="127.0.0.1"',
    'export POSTGRES_PORT="5432"',
    'export POSTGRES_USER="postgres"',
    'export POSTGRES_PASSWORD="postgres"',
    "export POSTGRES_DB='my_blog_dev'",
  ]) {
    assert.ok(pgEnv.includes(line), `Missing PG env line: ${line}`);
  }

  // 2. SQLite only unsets all stale Postgres vars and exports PHX_DB_PATH
  const sqEnv = ctrl.buildDbEnvExports(
    { slug: "my-blog", dbEngine: "sqlite" },
    { includePostgres: false }
  );
  assert.ok(
    sqEnv.includes(
      "unset DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB"
    )
  );
  assert.ok(sqEnv.includes("export PHX_DB_PATH='/data/databases/sqlite/my_blog_dev.db'"));

  // 3. SQLite + includePostgres (manualPostgresMode) exports BOTH PHX_DB_PATH and full Postgres vars
  const dualEnv = ctrl.buildDbEnvExports(
    { slug: "my-blog", dbEngine: "sqlite" },
    { includePostgres: true }
  );
  assert.ok(dualEnv.includes("export PHX_DB_PATH='/data/databases/sqlite/my_blog_dev.db'"));
  assert.ok(dualEnv.includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/my_blog_dev'"));
  assert.ok(dualEnv.includes('export PGHOST="127.0.0.1"'));
  assert.ok(dualEnv.includes("export POSTGRES_DB='my_blog_dev'"));
  assert.equal(dualEnv.includes("unset "), false);

  // 4. terminal_panel.js bootstrap clears all standard env vars before sourcing /tmp/phx_env.sh
  assert.ok(
    DEFAULT_TERMINAL_BOOTSTRAP_CMD.includes(
      "unset PHX_DB_PATH DATABASE_URL PHX_PG_DATABASE PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE POSTGRES_HOST POSTGRES_PORT POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB; . /tmp/phx_env.sh"
    )
  );

  ctrl.dispose();
});

test("17.4 switchDatabaseEngine('postgres') happy path patches files atomically, upgrades legacy blank home_live, migrates, and syncs OPFS", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const files = {
    "mix.exs": `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"}\n    ]\n  end\nend\n`,
    "lib/demo/repo.ex": `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`,
    "config/dev.exs": `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5,\n  stacktrace: true,\n  show_sensitive_data_on_connection_error: true\n\nconfig :demo, DemoWeb.Endpoint,\n  http: [ip: {127, 0, 0, 1}, port: 4000]\n`,
    "config/test.exs": `import Config\n\nconfig :demo, Demo.Repo,\n  database: Path.expand("../demo_test.db", __DIR__),\n  pool: Ecto.Adapters.SQL.Sandbox,\n  pool_size: 5\n`,
    "lib/demo_web/live/home_live.ex": `defmodule DemoWeb.HomeLive do\n  use DemoWeb, :live_view\n\n  @impl true\n  def mount(_params, _session, socket) do\n    db_status =\n      case Ecto.Adapters.SQL.query(Demo.Repo, "SELECT sqlite_version()", []) do\n        {:ok, %{rows: [[ver | _] | _]}} -> String.slice(to_string(ver), 0, 48)\n        {:error, reason} -> "Error (" <> inspect(reason) <> ")"\n      end\n\n    {:ok,\n     socket\n     |> assign(:count, 0)\n     |> assign(:db_label, "SQLite3")\n     |> assign(:db_status, db_status)}\n  end\nend\n`,
  };

  let pgRunning = false;
  let lastPhxEnv = "";
  const mixCmds = [];
  const syncedFilesCmds = [];

  const execInVm = async (cmd) => {
    if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
      return {
        code: 0,
        stdout: [
          `MIX_EXS_B64=${b64(files["mix.exs"])}`,
          `DEV_EXS_B64=${b64(files["config/dev.exs"])}`,
          `TEST_EXS_B64=${b64(files["config/test.exs"])}`,
          `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
          `REPO_CONTENT_B64=${b64(files["lib/demo/repo.ex"])}`,
        ].join("\n") + "\n",
        stderr: "",
      };
    }
    if (cmd.includes("FILE_B64=") && cmd.includes("home_live.ex")) {
      return { code: 0, stdout: `FILE_B64=${b64(files["lib/demo_web/live/home_live.ex"])}\n`, stderr: "" };
    }
    if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
      const mContent = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
      assert.ok(mContent, `Expected atomic temp+mv write for workspace file, got: ${cmd}`);
      files[mContent[3]] = Buffer.from(mContent[1], "base64").toString("utf8");
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("/tmp/phx_env.sh") && cmd.includes("base64 -d")) {
      const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
      if (m) lastPhxEnv = Buffer.from(m[1], "base64").toString("utf8");
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("PG_OK")) {
      pgRunning = true;
      return { code: 0, stdout: "PG_OK\n", stderr: "" };
    }
    if (cmd.includes("PG_AVAIL=")) {
      return {
        code: 0,
        stdout: `OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=${pgRunning ? 1 : 0}\nEXISTS=1\nSIZE=32768\n`,
        stderr: "",
      };
    }
    if (cmd.includes("MODE=SEEDED")) {
      return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
    }
    if (cmd.includes("ecto.migrate")) {
      mixCmds.push(cmd);
      return { code: 0, stdout: "Migrated\n", stderr: "" };
    }
    if (cmd.includes("copy_file_atomic_safe") && cmd.includes("lib/demo/repo.ex")) {
      syncedFilesCmds.push(cmd);
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
      return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  const ctrl = createWorkspaceDbController({
    execInVm,
    fetchImpl: async () => {
      throw new Error("offline");
    },
  });
  await ctrl.initOpfsWorkspace();

  const res = await ctrl.switchDatabaseEngine("postgres");
  assert.equal(res.ok, true);
  assert.equal(res.switched, true);
  assert.equal(ctrl.getActiveProject().dbEngine, "postgres");
  assert.equal(res.db.engine, "postgres");
  assert.equal(res.db.postgresRunning, true);
  assert.equal(res.db.manualPostgresMode, false);

  const changedPaths = res.changedFiles.map((f) => f.path);
  assert.deepEqual(changedPaths, [
    "lib/demo/repo.ex",
    "config/dev.exs",
    "config/test.exs",
    "mix.exs",
    "lib/demo_web/live/home_live.ex",
  ]);
  assert.ok(files["lib/demo/repo.ex"].includes("adapter: Ecto.Adapters.Postgres"));
  assert.ok(files["config/dev.exs"].includes("postgres://postgres:postgres@127.0.0.1:5432/example_task_board_dev"));
  assert.ok(files["config/test.exs"].includes("example_task_board_test"));
  assert.equal(files["config/test.exs"].includes("DATABASE_URL"), false, "Patched config/test.exs must not use DATABASE_URL");
  assert.ok(files["config/test.exs"].includes("Ecto.Adapters.SQL.Sandbox"));
  assert.ok(files["mix.exs"].includes('{:postgrex, "~> 0.23.0"}'));
  assert.ok(files["lib/demo_web/live/home_live.ex"].includes("Demo.Repo.__adapter__()"));

  assert.ok(lastPhxEnv.includes("unset PHX_DB_PATH"));
  assert.ok(lastPhxEnv.includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/example_task_board_dev'"));
  assert.ok(lastPhxEnv.includes('export PGHOST="127.0.0.1"'));
  assert.ok(lastPhxEnv.includes("export POSTGRES_DB='example_task_board_dev'"));

  assert.equal(mixCmds.length, 1);
  assert.ok(mixCmds[0].includes("mix deps.get"), "Should run mix deps.get because mix.exs changed");
  assert.ok(mixCmds[0].includes("mix do compile, ecto.create, ecto.migrate, run priv/repo/seeds.exs"), "Should batch compile/create/migrate/seeds into one BEAM via mix do");
  assert.equal(syncedFilesCmds.length, 1, "Changed files must be synced to OPFS");

  // Calling switchDatabaseEngine("postgres") again is an alreadyActive no-op
  const again = await ctrl.switchDatabaseEngine("postgres");
  assert.equal(again.ok, true);
  assert.equal(again.switched, false);
  assert.equal(again.alreadyActive, true);
  assert.deepEqual(again.changedFiles, []);

  ctrl.dispose();
});

test("17.5 switchDatabaseEngine('postgres') manual fallback for multi-repo or custom dev.exs keeps user files untouched and coexists with SQLite", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  let workspaceWriteAttempted = false;
  let lastPhxEnv = "";
  let pgRunning = false;

  const execInVm = async (cmd) => {
    if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
      return {
        code: 0,
        stdout: [
          `MIX_EXS_B64=${b64("defmodule Multi.MixProject do def project, do: [app: :multi] end")}`,
          `DEV_EXS_B64=${b64("import Config\n")}`,
          `REPO_FILE_B64=${b64("lib/multi/repo.ex")}`,
          `REPO_CONTENT_B64=${b64("defmodule Multi.Repo do use Ecto.Repo, otp_app: :multi, adapter: Ecto.Adapters.SQLite3 end")}`,
          `REPO_FILE_B64=${b64("lib/multi/analytics_repo.ex")}`,
          `REPO_CONTENT_B64=${b64("defmodule Multi.AnalyticsRepo do use Ecto.Repo, otp_app: :multi, adapter: Ecto.Adapters.Postgres end")}`,
        ].join("\n") + "\n",
        stderr: "",
      };
    }
    if (cmd.includes("/workspace/app/") && cmd.includes("base64 -d")) {
      workspaceWriteAttempted = true;
    }
    if (cmd.includes("/tmp/phx_env.sh") && cmd.includes("base64 -d")) {
      const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
      if (m) lastPhxEnv = Buffer.from(m[1], "base64").toString("utf8");
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("PG_OK")) {
      pgRunning = true;
      return { code: 0, stdout: "PG_OK\n", stderr: "" };
    }
    if (cmd.includes("pg-stop") || cmd.includes("pkill -TERM postgres")) {
      pgRunning = false;
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("PG_AVAIL=")) {
      return {
        code: 0,
        stdout: `OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=${pgRunning ? 1 : 0}\nEXISTS=1\nSIZE=4096\n`,
        stderr: "",
      };
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  const ctrl = createWorkspaceDbController({ execInVm });
  const res = await ctrl.switchDatabaseEngine("postgres");

  assert.equal(res.ok, true);
  assert.equal(res.switched, false);
  assert.equal(res.manualRequired, true);
  assert.match(res.reason, /Multiple Ecto\.Repo/i);
  assert.deepEqual(res.changedFiles, []);
  assert.equal(workspaceWriteAttempted, false, "Manual fallback must NOT touch any user files");
  assert.equal(ctrl.getActiveProject().dbEngine, "sqlite");
  assert.equal(res.db.postgresRunning, true);
  assert.equal(res.db.manualPostgresMode, true);
  assert.ok(res.configSnippet.includes("config :multi, Demo.Repo,"));
  assert.ok(res.configSnippet.includes("postgres://postgres:postgres@127.0.0.1:5432/example_task_board_dev"));
  assert.ok(lastPhxEnv.includes("export PHX_DB_PATH='/data/databases/sqlite/example_task_board_dev.db'"));
  assert.ok(lastPhxEnv.includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/example_task_board_dev'"));

  // Switching back to SQLite stops PG 17, clears manualPostgresMode, and unsets PG env vars
  const stopRes = await ctrl.switchDatabaseEngine("sqlite");
  assert.equal(stopRes.ok, true);
  assert.equal(stopRes.switched, false);
  assert.equal(stopRes.alreadyActive, false);
  assert.equal(stopRes.db.postgresRunning, false);
  assert.equal(stopRes.db.manualPostgresMode, false);
  assert.ok(lastPhxEnv.includes("unset DATABASE_URL PHX_PG_DATABASE PGHOST"));

  ctrl.dispose();
});

test("17.6 switchDatabaseEngine('sqlite') happy path and full rollback when mix ecto.migrate fails", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const initialRepo = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.Postgres\nend\n`;
  const initialDev = `import Config\n\nconfig :demo, Demo.Repo,\n  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/pg_app_dev",\n  pool_size: 5,\n  stacktrace: true,\n  show_sensitive_data_on_connection_error: true\n`;
  const initialMix = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"},\n      {:postgrex, ">= 0.0.0"}\n    ]\n  end\nend\n`;

  const makeMockVm = ({ failMigrate }) => {
    const files = {
      "mix.exs": initialMix,
      "lib/demo/repo.ex": initialRepo,
      "config/dev.exs": initialDev,
    };
    let pgRunning = true;
    let pgStartsAfterSwitch = 0;
    let pgStops = 0;
    let lastPhxEnv = "";
    const meta = JSON.stringify({
      slug: "pg_app",
      name: "PG App",
      template: "blank-postgres",
      dbEngine: "postgres",
      dbDeleted: false,
    });
    let inSwitch = false;

    const execInVm = async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${meta}`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(files["mix.exs"])}`,
            `DEV_EXS_B64=${b64(files["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(files["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
        const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
        if (m) files[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/tmp/phx_env.sh") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) lastPhxEnv = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) {
        pgRunning = true;
        if (inSwitch) pgStartsAfterSwitch += 1;
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("pg-stop") || cmd.includes("pkill -TERM postgres")) {
        pgRunning = false;
        pgStops += 1;
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return {
          code: 0,
          stdout: `OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=${pgRunning ? 1 : 0}\nEXISTS=1\nSIZE=16384\n`,
          stderr: "",
        };
      }
      if (cmd.includes("ecto.migrate")) {
        if (failMigrate) {
          return { code: 1, stdout: "", stderr: "SQLite does not support jsonb column type" };
        }
        return { code: 0, stdout: "Migrated SQLite\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    };
    return {
      execInVm,
      files,
      markInSwitch: () => {
        inSwitch = true;
      },
      state: () => ({ pgRunning, pgStartsAfterSwitch, pgStops, lastPhxEnv }),
    };
  };

  // A. Happy path Postgres -> SQLite
  const okVm = makeMockVm({ failMigrate: false });
  const ctrlOk = createWorkspaceDbController({ execInVm: okVm.execInVm });
  await ctrlOk.initOpfsWorkspace();
  okVm.markInSwitch();
  const resOk = await ctrlOk.switchDatabaseEngine("sqlite");
  assert.equal(resOk.ok, true);
  assert.equal(resOk.switched, true);
  assert.equal(ctrlOk.getActiveProject().dbEngine, "sqlite");
  assert.ok(okVm.files["lib/demo/repo.ex"].includes("adapter: Ecto.Adapters.SQLite3"));
  assert.ok(okVm.files["config/dev.exs"].includes('System.get_env("PHX_DB_PATH")'));
  assert.equal(okVm.state().pgRunning, false, "PostgreSQL 17 must stop after switching to SQLite");
  assert.ok(okVm.state().pgStops >= 1);
  assert.ok(okVm.state().lastPhxEnv.includes("unset DATABASE_URL PHX_PG_DATABASE PGHOST"));
  ctrlOk.dispose();

  // B. Rollback when SQLite migration fails (e.g. Postgres-only migration)
  const failVm = makeMockVm({ failMigrate: true });
  const states = [];
  const ctrlFail = createWorkspaceDbController({
    execInVm: failVm.execInVm,
    onServerState: (s) => states.push(s),
  });
  await ctrlFail.initOpfsWorkspace();
  failVm.markInSwitch();
  await assert.rejects(
    () => ctrlFail.switchDatabaseEngine("sqlite", { rollbackTimeoutMs: 500 }),
    /jsonb/i
  );
  assert.equal(ctrlFail.getActiveProject().dbEngine, "postgres", "activeProject must roll back to postgres");
  assert.equal(failVm.files["lib/demo/repo.ex"], initialRepo, "repo.ex must be restored verbatim");
  assert.equal(failVm.files["config/dev.exs"], initialDev, "config/dev.exs must be restored verbatim");
  assert.equal(failVm.state().pgRunning, true, "PostgreSQL 17 must stay running after rollback");
  assert.ok(failVm.state().pgStartsAfterSwitch >= 1, "Rollback must ensure PostgreSQL 17 is started");
  assert.ok(failVm.state().lastPhxEnv.includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/pg_app_dev'"));
  assert.equal(states.at(-1), "ready", "Phoenix must recover to ready state after rollback");
  ctrlFail.dispose();
});

test("17.7 Split resetDatabase modes: mode 'empty' vs 'migrate' for both SQLite and PostgreSQL", async () => {
  // Invalid mode rejected cleanly
  const ctrlInvalid = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
  });
  await assert.rejects(() => ctrlInvalid.resetDatabase({ mode: "nuke" }), /Invalid database reset mode/i);
  ctrlInvalid.dispose();

  // 1. SQLite mode: "empty" creates valid empty SQLite DB and SKIPS ecto.create / ecto.migrate / seeds.exs
  const sqEmptyCmds = [];
  const ctrlSqEmpty = createWorkspaceDbController({
    execInVm: async (cmd) => {
      sqEmptyCmds.push(cmd);
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const sqEmptyRes = await ctrlSqEmpty.resetDatabase({ mode: "empty" });
  assert.equal(sqEmptyRes.ok, true);
  assert.equal(sqEmptyRes.mode, "empty");
  assert.ok(
    sqEmptyCmds.some((c) => c.includes('sqlite3 "$TARGET" "VACUUM;"') && c.includes("ln -sfn")),
    "SQLite empty reset must create valid empty DB via VACUUM and symlink demo_dev.db"
  );
  assert.equal(sqEmptyCmds.some((c) => c.includes("mix ecto.migrate")), false, "SQLite empty reset MUST skip mix ecto.migrate");
  assert.equal(sqEmptyCmds.some((c) => c.includes("seeds.exs")), false, "SQLite empty reset MUST skip seeds.exs");
  ctrlSqEmpty.dispose();

  // 2. SQLite mode: "migrate" (default) runs ecto.create + ecto.migrate + seeds.exs
  const sqMigCmds = [];
  const ctrlSqMig = createWorkspaceDbController({
    execInVm: async (cmd) => {
      sqMigCmds.push(cmd);
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const sqMigRes = await ctrlSqMig.resetDatabase();
  assert.equal(sqMigRes.ok, true);
  assert.equal(sqMigRes.mode, "migrate");
  assert.ok(sqMigCmds.some((c) => c.includes("mix do ecto.create, ecto.migrate, run priv/repo/seeds.exs")));
  ctrlSqMig.dispose();

  // 3. Postgres mode: "empty" drops/recreates ONLY active DB and SKIPS mix ecto.migrate and seeds.exs
  const pgEmptyCmds = [];
  const pgMeta = JSON.stringify({
    slug: "pg_empty_proj",
    name: "PG Empty",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: false,
  });
  const ctrlPgEmpty = createWorkspaceDbController({
    execInVm: async (cmd) => {
      pgEmptyCmds.push(cmd);
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${pgMeta}`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("PG_OK")) {
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=7168\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlPgEmpty.initOpfsWorkspace();
  pgEmptyCmds.length = 0;
  const pgEmptyRes = await ctrlPgEmpty.resetDatabase({ mode: "empty" });
  assert.equal(pgEmptyRes.ok, true);
  assert.equal(pgEmptyRes.mode, "empty");
  assert.ok(
    pgEmptyCmds.some((c) => c.includes("TARGET_DB='pg_empty_proj_dev'") && c.includes("pg-drop-db") && c.includes("pg-ensure-db")),
    "Postgres empty reset must drop and recreate ONLY pg_empty_proj_dev"
  );
  assert.equal(pgEmptyCmds.some((c) => c.includes("mix ecto.migrate")), false, "Postgres empty reset MUST skip mix ecto.migrate");
  assert.equal(pgEmptyCmds.some((c) => c.includes("seeds.exs")), false, "Postgres empty reset MUST skip seeds.exs");
  ctrlPgEmpty.dispose();
});

test("17.8 initOpfsWorkspace auto-detects Ecto.Adapters.Postgres repos (customDbName vs DATABASE_URL) and handles temporary unmounted /data cleanly", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // Case A: Imported Postgres project with hardcoded database: "imported_blog_dev" (no DATABASE_URL/PGDATABASE)
  let ensuredDbCmdA = "";
  let envWrittenA = "";
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64("defmodule Blog.MixProject do def project, do: [app: :blog] end")}`,
            `DEV_EXS_B64=${b64('import Config\nconfig :blog, Blog.Repo,\n  username: "postgres",\n  database: "imported_blog_dev",\n  hostname: "localhost"\n')}`,
            `REPO_FILE_B64=${b64("lib/blog/repo.ex")}`,
            `REPO_CONTENT_B64=${b64("defmodule Blog.Repo do\n  use Ecto.Repo, otp_app: :blog, adapter: Ecto.Adapters.Postgres\nend\n")}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) {
        ensuredDbCmdA = cmd;
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("/tmp/phx_env.sh") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) envWrittenA = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=16384\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const initA = await ctrlA.initOpfsWorkspace();
  assert.equal(initA.detectedPostgresRepo, true);
  assert.equal(initA.project.dbEngine, "postgres");
  assert.equal(initA.project.customDbName, "imported_blog_dev");
  assert.equal(initA.needsRestart, true);
  assert.ok(ensuredDbCmdA.includes("TARGET_DB='imported_blog_dev'"), "Should ensure hardcoded custom PG DB exists");
  assert.ok(envWrittenA.includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/imported_blog_dev'"));
  assert.ok(envWrittenA.includes("export PGDATABASE='imported_blog_dev'"));
  ctrlA.dispose();

  // Case B: Postgres project whose config/dev.exs reads DATABASE_URL stays isolated on <slug>_dev (customDbName: null)
  let ensuredDbCmdB = "";
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64("defmodule Demo.MixProject do def project, do: [app: :demo] end")}`,
            `DEV_EXS_B64=${b64('import Config\nconfig :demo, Demo.Repo,\n  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/some_other_dev"\n')}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64("defmodule Demo.Repo do\n  use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres\nend\n")}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) {
        ensuredDbCmdB = cmd;
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=16384\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const initB = await ctrlB.initOpfsWorkspace();
  assert.equal(initB.detectedPostgresRepo, true);
  assert.equal(initB.project.dbEngine, "postgres");
  assert.equal(initB.project.customDbName, null);
  assert.ok(ensuredDbCmdB.includes("TARGET_DB='example_task_board_dev'"), "DATABASE_URL repos must stay isolated on <slug>_dev");
  ctrlB.dispose();

  // Case C: Temporary unmounted /data (OPFS_MOUNTED=0) succeeds, sets isOpfsMounted()=false, and OPFS syncs no-op cleanly
  let opfsProjectSyncCalled = false;
  let metaWriteCalled = false;
  let mkdirDataDbsCalled = false;
  const ctrlTemp = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("/data/databases/sqlite") && cmd.includes("/data/databases/postgres") && cmd.includes("OPFS_MOUNTED=")) {
        mkdirDataDbsCalled = true;
        return { code: 0, stdout: "OPFS_MOUNTED=0\n", stderr: "" };
      }
      if (
        cmd.includes("/data/projects") &&
        (cmd.includes("MODE=SEEDED") || cmd.includes("copy_file_atomic_safe") || cmd.includes("phx_fullsync_list"))
      ) {
        opfsProjectSyncCalled = true;
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        metaWriteCalled = true;
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=0\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const initTemp = await ctrlTemp.initOpfsWorkspace();
  assert.equal(mkdirDataDbsCalled, true, "Must still create /data/databases/{sqlite,postgres} in RAM tmpfs");
  assert.equal(initTemp.opfsMounted, false);
  assert.equal(ctrlTemp.isOpfsMounted(), false);
  assert.equal(initTemp.db.opfsMounted, false);
  assert.equal(opfsProjectSyncCalled, false, "Temporary mode must skip /data/projects OPFS mirror");
  assert.equal(metaWriteCalled, false, "Temporary mode must skip /data/active_project.json writes");

  const syncNoop = await ctrlTemp.syncWorkspaceToOpfs(["lib/demo/foo.ex"]);
  assert.deepEqual(syncNoop, { ok: true, skipped: "temporary", synced: 0 });
  ctrlTemp.scheduleSyncToOpfs(["lib/demo/foo.ex"], 5000);
  const flushNoop = await ctrlTemp.flushSync();
  assert.equal(flushNoop.ok, true);
  assert.equal(flushNoop.skipped, "temporary");
  assert.equal(flushNoop.flushed, false);
  assert.equal(opfsProjectSyncCalled, false, "syncWorkspaceToOpfs/flushSync must be pure no-ops in temporary mode");
  ctrlTemp.dispose();
});

test("17.9 switchDatabaseEngine('postgres') rollback on migrate error, getDatabaseConfigSnippet fallback, and real POSIX sh repo scan", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const origRepo = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`;
  const origDev = `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5,\n  stacktrace: true,\n  show_sensitive_data_on_connection_error: true\n`;
  const origMix = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"},\n      {:postgrex, ">= 0.0.0"}\n    ]\n  end\nend\n`;
  const files = {
    "mix.exs": origMix,
    "lib/demo/repo.ex": origRepo,
    "config/dev.exs": origDev,
  };
  let lastPhxEnv = "";
  const states = [];

  const ctrlRb = createWorkspaceDbController({
    onServerState: (s) => states.push(s),
    execInVm: async (cmd) => {
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(files["mix.exs"])}`,
            `DEV_EXS_B64=${b64(files["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(files["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
        const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
        if (m) files[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/tmp/phx_env.sh") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) lastPhxEnv = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      if (cmd.includes("ecto.migrate")) {
        return { code: 1, stdout: "", stderr: "invalid PostgreSQL migration syntax" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(
    () => ctrlRb.switchDatabaseEngine("postgres", { rollbackTimeoutMs: 500 }),
    /invalid PostgreSQL migration syntax/
  );
  assert.equal(ctrlRb.getActiveProject().dbEngine, "sqlite", "Must roll back activeProject to sqlite");
  assert.equal(files["lib/demo/repo.ex"], origRepo, "Must restore repo.ex verbatim on Postgres switch failure");
  assert.equal(files["config/dev.exs"], origDev, "Must restore config/dev.exs verbatim on Postgres switch failure");
  assert.ok(lastPhxEnv.includes("export PHX_DB_PATH="), "Must restore SQLite /tmp/phx_env.sh on rollback");
  assert.equal(states.at(-1), "ready", "Phoenix must recover to ready state after rollback");
  ctrlRb.dispose();

  // getDatabaseConfigSnippet clean fallback when workspace has non-standard/missing files
  let capturedRepoScanCmd = "";
  const ctrlFallback = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        capturedRepoScanCmd = cmd;
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const fallbackSnip = await ctrlFallback.getDatabaseConfigSnippet();
  assert.equal(fallbackSnip.otpApp, "demo");
  assert.equal(fallbackSnip.repoModule, "Demo.Repo");
  assert.equal(fallbackSnip.dbName, "example_task_board_dev");
  assert.equal(fallbackSnip.canAutoSwitch, false);
  assert.ok(fallbackSnip.snippet.includes("config :demo, Demo.Repo,"));
  assert.ok(fallbackSnip.snippet.includes("postgres://postgres:postgres@127.0.0.1:5432/example_task_board_dev"));
  ctrlFallback.dispose();

  // Execute the real captured POSIX sh repo scan script against a real temp workspace (skipping deps/node_modules)
  assert.ok(capturedRepoScanCmd.length > 0);
  const tmpWs = fs.mkdtempSync(path.join(os.tmpdir(), "phx-repo-scan-"));
  try {
    const realTmpWs = fs.realpathSync(tmpWs);
    fs.mkdirSync(path.join(realTmpWs, "lib", "my_app"), { recursive: true });
    fs.mkdirSync(path.join(realTmpWs, "lib", "deps", "fake_dep"), { recursive: true });
    fs.mkdirSync(path.join(realTmpWs, "config"), { recursive: true });
    fs.writeFileSync(path.join(realTmpWs, "mix.exs"), "defmodule MyApp.MixProject do def project, do: [app: :my_app] end\n");
    fs.writeFileSync(
      path.join(realTmpWs, "lib", "my_app", "repo.ex"),
      "defmodule MyApp.Repo do\n  use Ecto.Repo, otp_app: :my_app, adapter: Ecto.Adapters.SQLite3\nend\n"
    );
    fs.writeFileSync(
      path.join(realTmpWs, "lib", "deps", "fake_dep", "repo.ex"),
      "defmodule FakeDep.Repo do\n  use Ecto.Repo, otp_app: :fake, adapter: Ecto.Adapters.Postgres\nend\n"
    );
    fs.writeFileSync(
      path.join(realTmpWs, "config", "dev.exs"),
      'import Config\nconfig :my_app, MyApp.Repo,\n  database: "dev.db"\n'
    );

    const sandboxedScan = capturedRepoScanCmd.replace("'/workspace/app'", JSON.stringify(realTmpWs));
    const shEnv = makePosixShEnv(realTmpWs);
    const shRes = spawnSync("sh", ["-c", sandboxedScan], { env: shEnv, encoding: "utf8" });
    assert.equal(shRes.status, 0, `Repo scan shell failed: ${shRes.stderr}`);
    assert.ok(shRes.stdout.includes("MIX_EXS_B64="));
    assert.ok(shRes.stdout.includes("DEV_EXS_B64="));
    assert.ok(shRes.stdout.includes(`REPO_FILE_B64=${b64("lib/my_app/repo.ex")}`));
    assert.equal(shRes.stdout.includes(b64("lib/deps/fake_dep/repo.ex")), false, "Repo scan must prune deps/ directory");

    // Feed real shell stdout back into controller inspectProjectRepo()
    const ctrlReal = createWorkspaceDbController({
      execInVm: async () => ({ code: 0, stdout: shRes.stdout, stderr: "" }),
    });
    const repoInfo = await ctrlReal.inspectProjectRepo();
    assert.equal(repoInfo.otpApp, "my_app");
    assert.equal(repoInfo.repoModule, "MyApp.Repo");
    assert.equal(repoInfo.repoFile, "lib/my_app/repo.ex");
    assert.equal(repoInfo.adapter, "sqlite");
    assert.equal(repoInfo.canAutoSwitch, true);
    ctrlReal.dispose();
  } finally {
    fs.rmSync(tmpWs, { recursive: true, force: true });
  }
});

test("18.1 Reserved PG system DBs rejected everywhere, env-var detection expanded, and cross-project customDbName collision blocked", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // 1. validatePostgresDbName rejects postgres, template0, template1
  for (const reserved of ["postgres", "template0", "template1"]) {
    assert.throws(
      () => validatePostgresDbName(reserved),
      /Reserved PostgreSQL system database/i,
      `validatePostgresDbName must reject ${reserved}`
    );
  }
  assert.equal(validatePostgresDbName("postgres_app_dev"), "postgres_app_dev");

  // 2. extractPostgresDbNameFromConfig rejects reserved DBs and non-static expressions
  for (const cfg of [
    'import Config\nconfig :demo, Demo.Repo, database: "postgres"\n',
    'import Config\nconfig :demo, Demo.Repo, database: "template0"\n',
    'import Config\nconfig :demo, Demo.Repo, database: "template1"\n',
    'import Config\nconfig :demo, Demo.Repo, url: "postgres://postgres:postgres@127.0.0.1:5432/postgres"\n',
    'import Config\nconfig :demo, Demo.Repo, url: "postgres://postgres:postgres@127.0.0.1:5432/template1"\n',
    'import Config\nconfig :demo, Demo.Repo, database: get_dynamic_db() || "fallback_dev"\n',
    'import Config\nconfig :demo, Demo.Repo, database: System.fetch_env!("CUSTOM_DB")\n',
  ]) {
    assert.equal(
      extractPostgresDbNameFromConfig(cfg, "demo", "Demo.Repo"),
      null,
      `extractPostgresDbNameFromConfig must reject: ${cfg}`
    );
  }

  // 3. buildDbEnvExports / getDbName ignores reserved customDbName
  const ctrlEnv = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
  });
  const envOut = ctrlEnv.buildDbEnvExports({
    slug: "safe_proj",
    dbEngine: "postgres",
    customDbName: "postgres",
  });
  assert.ok(envOut.includes("export PGDATABASE='safe_proj_dev'"), "Reserved customDbName must fall back to <slug>_dev");
  assert.equal(envOut.includes("PGDATABASE='postgres'"), false);
  ctrlEnv.dispose();

  // 4. stanzaReferencesDbEnvVar detects any System.get_env / System.fetch_env / System.fetch_env!
  for (const devCfg of [
    'import Config\nconfig :demo, Demo.Repo,\n  database: System.get_env("CUSTOM_DB") || "demo_custom_dev"\n',
    'import Config\nconfig :demo, Demo.Repo,\n  database: System.fetch_env!("MY_PG_DB")\n',
    'import Config\nconfig :demo, Demo.Repo,\n  database: "demo_custom_dev",\n  pool_size: System.fetch_env("POOL_SIZE")\n',
  ]) {
    const ctrlInspect = createWorkspaceDbController({
      execInVm: async (cmd) => {
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return {
            code: 0,
            stdout: [
              `MIX_EXS_B64=${b64("defmodule Demo.MixProject do def project, do: [app: :demo] end")}`,
              `DEV_EXS_B64=${b64(devCfg)}`,
              `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
              `REPO_CONTENT_B64=${b64("defmodule Demo.Repo do use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres end")}`,
            ].join("\n") + "\n",
            stderr: "",
          };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    const info = await ctrlInspect.inspectProjectRepo();
    assert.equal(info.devConfigUsesEnv, true, `Expected devConfigUsesEnv=true for: ${devCfg}`);
    ctrlInspect.dispose();
  }

  // 5. initOpfsWorkspace rejects reserved DB name, mismatched mixOtpApp/repoOtpApp, AND cross-project collision
  const runAutoDetectCase = async ({ mixApp, repoApp, devDb, existingSlugs = [] }) => {
    let ensuredDbCmd = "";
    const ctrl = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        if (cmd.includes("PROJ_SLUG=")) {
          return {
            code: 0,
            stdout: existingSlugs.map((s) => `PROJ_SLUG=${s}`).join("\n") + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return {
            code: 0,
            stdout: [
              `MIX_EXS_B64=${b64(`defmodule X.MixProject do def project, do: [app: :${mixApp}] end`)}`,
              `DEV_EXS_B64=${b64(`import Config\nconfig :${mixApp}, X.Repo, database: "${devDb}"\n`)}`,
              `REPO_FILE_B64=${b64("lib/x/repo.ex")}`,
              `REPO_CONTENT_B64=${b64(`defmodule X.Repo do use Ecto.Repo, otp_app: :${repoApp}, adapter: Ecto.Adapters.Postgres end`)}`,
            ].join("\n") + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("PG_OK")) {
          ensuredDbCmd = cmd;
          return { code: 0, stdout: "PG_OK\n", stderr: "" };
        }
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    const initRes = await ctrl.initOpfsWorkspace();
    ctrl.dispose();
    return { initRes, ensuredDbCmd };
  };

  const resReserved = await runAutoDetectCase({ mixApp: "blog", repoApp: "blog", devDb: "postgres" });
  assert.equal(resReserved.initRes.project.customDbName, null);
  assert.ok(resReserved.ensuredDbCmd.includes("TARGET_DB='example_task_board_dev'"));

  const resMismatch = await runAutoDetectCase({ mixApp: "blog", repoApp: "other_app", devDb: "imported_custom_dev" });
  assert.equal(resMismatch.initRes.project.customDbName, null);
  assert.ok(resMismatch.ensuredDbCmd.includes("TARGET_DB='example_task_board_dev'"));

  const resCollide = await runAutoDetectCase({
    mixApp: "blog",
    repoApp: "blog",
    devDb: "billing_app_dev",
    existingSlugs: ["example_task_board", "billing-app"],
  });
  assert.equal(resCollide.initRes.project.customDbName, null, "Must refuse customDbName colliding with another project slug");
  assert.ok(resCollide.ensuredDbCmd.includes("TARGET_DB='example_task_board_dev'"));

  const resAllowed = await runAutoDetectCase({
    mixApp: "blog",
    repoApp: "blog",
    devDb: "unique_blog_dev",
    existingSlugs: ["example_task_board", "billing-app"],
  });
  assert.equal(resAllowed.initRes.project.customDbName, "unique_blog_dev");
  assert.ok(resAllowed.ensuredDbCmd.includes("TARGET_DB='unique_blog_dev'"));
});

test("18.2 isDataDiskPersistent: () => false forces opfsMounted=false even when OPFS_MOUNTED=1 while keeping DB and template ops working", async () => {
  let opfsProjectWriteCalled = false;
  let activeMetaWriteCalled = false;
  let restoreFromOpfsCalled = false;
  let persistExtraDepsCalled = false;
  let resetRan = false;

  const ctrl = createWorkspaceDbController({
    isDataDiskPersistent: () => false,
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("OPFS_MOUNTED=0") && cmd.includes("cat '/data/active_project.json'")) {
        return {
          code: 0,
          stdout: `OPFS_MOUNTED=1\n${JSON.stringify({ slug: "stale_proj", dbEngine: "postgres" })}\n`,
          stderr: "",
        };
      }
      if (cmd.includes("/data/projects") && (cmd.includes("MODE=SEEDED") || cmd.includes("phx_fullsync_list") || cmd.includes("copy_file_atomic_safe"))) {
        opfsProjectWriteCalled = true;
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        activeMetaWriteCalled = true;
      }
      if (cmd.includes("phx_rollback_list")) {
        restoreFromOpfsCalled = true;
      }
      if (cmd.includes(".opfs_deps") && cmd.includes(".mix_sha")) {
        persistExtraDepsCalled = true;
      }
      if (cmd.includes('sqlite3 "$TARGET" "VACUUM;"')) {
        resetRan = true;
      }
      if (cmd.includes("mix ecto.create && mix ecto.migrate")) {
        return { code: 1, stdout: "", stderr: "template migrate fail in temp mode" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  assert.equal(ctrl.isOpfsMounted(), false, "Initial isOpfsMounted() must reflect isDataDiskPersistent()=false");
  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.opfsMounted, false, "opfsMounted must be false even when guest reports OPFS_MOUNTED=1");
  assert.equal(ctrl.isOpfsMounted(), false);
  assert.equal(initRes.db.opfsMounted, false);
  assert.equal(initRes.project.slug, "example_task_board", "Temp mode must ignore stale active_project.json");
  assert.equal(opfsProjectWriteCalled, false);
  assert.equal(activeMetaWriteCalled, false);

  const resetRes = await ctrl.resetDatabase({ mode: "empty" });
  assert.equal(resetRes.ok, true);
  assert.equal(resetRan, true);
  assert.equal(resetRes.db.opfsMounted, false);
  assert.equal(activeMetaWriteCalled, false);

  await assert.rejects(
    () => ctrl.applyTemplate("blank-sqlite", { rollbackTimeoutMs: 200 }),
    /template migrate fail in temp mode/
  );
  assert.equal(restoreFromOpfsCalled, false, "Temp mode rollback must skip restoreWorkspaceFromProjectOpfs");
  assert.equal(opfsProjectWriteCalled, false);
  assert.equal(persistExtraDepsCalled, false);

  ctrl.dispose();
});

test("18.3 switchDatabaseEngine defers active_project.json commit, syncs files first, handles post-commit sync failure, preserves savedPgDbName, guards seeds with DB_EXISTED, backs up mix.lock, and stops PG on rollback", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const baseMix = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"},\n      {:postgrex, ">= 0.0.0"}\n    ]\n  end\nend\n`;
  const baseRepoSq = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`;
  const baseDevSq = `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5\n`;

  // Case A: Commit ordering + DB_EXISTED + deps check + mix.lock backup
  const events = [];
  const filesA = { "mix.exs": baseMix, "lib/demo/repo.ex": baseRepoSq, "config/dev.exs": baseDevSq };
  let capturedMixCmd = "";
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(filesA["mix.exs"])}`,
            `DEV_EXS_B64=${b64(filesA["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(filesA["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("MIX_LOCK_BACKED_UP=")) {
        events.push("backupMixLock");
        return { code: 0, stdout: "MIX_LOCK_BACKED_UP=1\n", stderr: "" };
      }
      if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
        const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
        if (m) filesA[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("ecto.migrate")) {
        capturedMixCmd = cmd;
        events.push("mixMigrate");
        return { code: 0, stdout: "Migrated\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        events.push("phoenixReady");
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("copy_file_atomic_safe") && cmd.includes("lib/demo/repo.ex")) {
        events.push("syncChangedFiles");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        events.push("writeActiveProjectJson");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=16384\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlA.initOpfsWorkspace();
  events.length = 0;

  const resA = await ctrlA.switchDatabaseEngine("postgres");
  assert.equal(resA.ok, true);
  assert.equal(resA.switched, true);
  const iMig = events.indexOf("mixMigrate");
  const iReady = events.indexOf("phoenixReady");
  const iSync = events.indexOf("syncChangedFiles");
  const iMeta = events.indexOf("writeActiveProjectJson");
  assert.ok(iMig >= 0 && iReady > iMig, `Phoenix ready must happen after migrate: ${events}`);
  assert.ok(iSync > iReady, `Changed files sync must happen after Phoenix restart: ${events}`);
  assert.ok(iMeta > iSync, `active_project.json commit must happen AFTER changed files sync: ${events}`);
  assert.equal(events.filter((e) => e === "writeActiveProjectJson").length, 1, "active_project.json must only be written once post-commit");
  assert.ok(capturedMixCmd.includes("DB_EXISTED=0") && capturedMixCmd.includes('if [ "$DB_EXISTED" = "0" ] && [ -f priv/repo/seeds.exs ]'), "seeds.exs must be gated on DB_EXISTED=0");
  assert.ok(capturedMixCmd.includes("if [ ! -d deps/postgrex ]; then"), "Missing deps/postgrex must trigger mix deps.get even when mix.exs unchanged");
  ctrlA.dispose();

  // Case B: Post-commit OPFS sync failure logs warning, schedules retry, never emits server error
  const statesB = [];
  const logsB = [];
  const filesB = { "mix.exs": baseMix, "lib/demo/repo.ex": baseRepoSq, "config/dev.exs": baseDevSq };
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    onServerState: (s) => statesB.push(s),
    logVm: (m) => logsB.push(m),
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(filesB["mix.exs"])}`,
            `DEV_EXS_B64=${b64(filesB["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(filesB["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
        const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
        if (m) filesB[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("copy_file_atomic_safe") && cmd.includes("lib/demo/repo.ex")) {
        return { code: 1, stdout: "", stderr: "transient OPFS EIO post-commit" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=16384\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlB.initOpfsWorkspace();
  statesB.length = 0;

  const resB = await ctrlB.switchDatabaseEngine("postgres");
  assert.equal(resB.ok, true);
  assert.equal(resB.switched, true);
  assert.equal(resB.changedFiles.length, 2);
  assert.equal(statesB.includes("error"), false, `Post-commit OPFS failure must NEVER emit server error: ${statesB}`);
  assert.equal(ctrlB.hasPendingSync(), true, "Post-commit OPFS failure must schedule retry sync");
  assert.ok(logsB.some((m) => m.includes("Post-switch OPFS sync warning")), "Post-commit OPFS failure must log warning");
  ctrlB.dispose();

  // Case C: Failed SQLite -> Postgres rollback stops Postgres, restores mix.lock, never writes active_project.json
  let pgStoppedOnRollback = false;
  let mixLockRestoredOnRollback = false;
  let metaWrittenDuringFail = false;
  let dbChangeCalls = 0;
  const filesC = { "mix.exs": baseMix, "lib/demo/repo.ex": baseRepoSq, "config/dev.exs": baseDevSq };
  const ctrlC = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    onDbChange: () => {
      dbChangeCalls += 1;
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(filesC["mix.exs"])}`,
            `DEV_EXS_B64=${b64(filesC["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(filesC["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("MIX_LOCK_BACKED_UP=")) return { code: 0, stdout: "MIX_LOCK_BACKED_UP=1\n", stderr: "" };
      if (cmd.includes("phx_mix_lock_bak_") && cmd.includes("mv -f --")) {
        mixLockRestoredOnRollback = true;
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        metaWrittenDuringFail = true;
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("pg-stop") || cmd.includes("pkill -TERM postgres")) {
        pgStoppedOnRollback = true;
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      if (cmd.includes("ecto.migrate")) return { code: 1, stdout: "", stderr: "migrate boom" };
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  dbChangeCalls = 0;
  await assert.rejects(() => ctrlC.switchDatabaseEngine("postgres", { rollbackTimeoutMs: 200 }), /migrate boom/);
  assert.equal(metaWrittenDuringFail, false, "Failed switch must NEVER touch active_project.json");
  assert.equal(mixLockRestoredOnRollback, true, "Failed switch must restore mix.lock backup");
  assert.equal(pgStoppedOnRollback, true, "Failed SQLite -> Postgres rollback must stop Postgres when prev was SQLite non-manual");
  assert.ok(dbChangeCalls >= 2, "Failed rollback must re-run _inspectDatabaseInternal() to update UI state");
  ctrlC.dispose();

  // Case D: Postgres (customDbName) -> SQLite -> Postgres round-trip preserves and reuses savedPgDbName
  const filesD = {
    "mix.exs": baseMix,
    "lib/demo/repo.ex": baseRepoSq.replace("SQLite3", "Postgres"),
    "config/dev.exs": `import Config\n\nconfig :demo, Demo.Repo,\n  database: "imported_blog_dev",\n  hostname: "127.0.0.1"\n`,
  };
  const storedMetaD = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "postgres",
    customDbName: "imported_blog_dev",
    dbDeleted: false,
  });
  const ctrlD = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${storedMetaD}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(filesD["mix.exs"])}`,
            `DEV_EXS_B64=${b64(filesD["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(filesD["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
        const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
        if (m) filesD[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlD.initOpfsWorkspace();
  assert.equal(ctrlD.getActiveProject().customDbName, "imported_blog_dev");

  await ctrlD.switchDatabaseEngine("sqlite");
  assert.equal(ctrlD.getActiveProject().dbEngine, "sqlite");
  assert.equal(ctrlD.getActiveProject().customDbName, null);
  assert.equal(ctrlD.getActiveProject().savedPgDbName, "imported_blog_dev", "Switching Postgres -> SQLite must preserve customDbName in savedPgDbName");

  await ctrlD.switchDatabaseEngine("postgres");
  assert.equal(ctrlD.getActiveProject().dbEngine, "postgres");
  assert.equal(ctrlD.getActiveProject().customDbName, "imported_blog_dev", "Switching SQLite -> Postgres must reuse savedPgDbName cleanly");
  assert.ok(filesD["config/dev.exs"].includes("postgres://postgres:postgres@127.0.0.1:5432/imported_blog_dev"));
  ctrlD.dispose();
});

test("18.4 Two-way initOpfsWorkspace reconcile: PG repo skips SQLite resumeDemoRepo, and SQLite repo reconciles stale PG metadata back to SQLite", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // Case A: Stale SQLite metadata + Postgres repo -> must NOT briefly call resumeDemoRepo
  let resumeDemoRepoCalled = false;
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return { ok: true, status: 200, headers: new Headers({ "mcp-session-id": "s-tw-a" }), text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }) };
      }
      const code = body.params?.arguments?.code || "";
      if (code.includes("Supervisor.restart_child(Demo.Supervisor, Demo.Repo)")) {
        resumeDemoRepoCalled = true;
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] } }),
      };
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64("defmodule Demo.MixProject do def project, do: [app: :demo] end")}`,
            `DEV_EXS_B64=${b64('import Config\nconfig :demo, Demo.Repo, url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/demo_dev"\n')}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64("defmodule Demo.Repo do use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres end")}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const initA = await ctrlA.initOpfsWorkspace();
  assert.equal(initA.detectedPostgresRepo, true);
  assert.equal(initA.project.dbEngine, "postgres");
  assert.equal(resumeDemoRepoCalled, false, "Detected Postgres workspace must NEVER briefly resume SQLite Demo.Repo");
  ctrlA.dispose();

  // Case B: Stale Postgres metadata + SQLite repo -> reconciles back to sqlite
  let linkedDemoDb = false;
  let pgStartCalled = false;
  let lastEnvB = "";
  let savedMetaB = "";
  const stalePgMeta = JSON.stringify({
    slug: "my_app",
    name: "My App",
    template: "blank-postgres",
    dbEngine: "postgres",
    customDbName: "stale_custom_pg_dev",
    dbDeleted: false,
  });
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${stalePgMeta}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64("defmodule Demo.MixProject do def project, do: [app: :demo] end")}`,
            `DEV_EXS_B64=${b64('import Config\nconfig :demo, Demo.Repo, database: Path.expand("../demo_dev.db", __DIR__)\n')}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64("defmodule Demo.Repo do use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.SQLite3 end")}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("ln -sfn") && cmd.includes("demo_dev.db")) {
        linkedDemoDb = true;
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) {
        pgStartCalled = true;
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("/tmp/phx_env.sh") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) lastEnvB = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) savedMetaB = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const initB = await ctrlB.initOpfsWorkspace();
  assert.equal(initB.project.dbEngine, "sqlite", "Stale PG metadata must reconcile back to sqlite");
  assert.equal(initB.project.customDbName, null, "Reconciled SQLite project must clear customDbName");
  assert.equal(linkedDemoDb, true, "Reconciled SQLite project must safely re-link demo_dev.db");
  assert.equal(pgStartCalled, false, "Reconciled SQLite project must NOT auto-start Postgres");
  assert.ok(lastEnvB.includes("export PHX_DB_PATH='/data/databases/sqlite/my_app_dev.db'"));
  assert.ok(lastEnvB.includes("unset DATABASE_URL"));
  assert.equal(JSON.parse(savedMetaB).dbEngine, "sqlite");
  assert.equal(JSON.parse(savedMetaB).customDbName, undefined);
  ctrlB.dispose();
});

test("18.6 NUL-safe REPO_FILE_B64 scan and symlink containment in real POSIX sh and JS parser", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // 1. JS parser strictly rejects trailing whitespace, leading whitespace, non-lib/, non-.ex, and control chars
  const validRepo = "defmodule Demo.Repo do use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.SQLite3 end\n";
  const ctrlJs = createWorkspaceDbController({
    execInVm: async () => ({
      code: 0,
      stdout: [
        `MIX_EXS_B64=${b64("defmodule Demo.MixProject do def project, do: [app: :demo] end")}`,
        `DEV_EXS_B64=${b64('import Config\nconfig :demo, Demo.Repo, database: "demo.db"\n')}`,
        `REPO_FILE_B64=${b64("lib/demo/repo.ex ")}`,
        `REPO_CONTENT_B64=${b64(validRepo)}`,
        `REPO_FILE_B64=${b64(" lib/demo/repo.ex")}`,
        `REPO_CONTENT_B64=${b64(validRepo)}`,
        `REPO_FILE_B64=${b64("config/repo.ex")}`,
        `REPO_CONTENT_B64=${b64(validRepo)}`,
        `REPO_FILE_B64=${b64("lib/demo/repo.exs")}`,
        `REPO_CONTENT_B64=${b64(validRepo)}`,
        `REPO_FILE_B64=${b64("lib/demo/bad\nrepo.ex")}`,
        `REPO_CONTENT_B64=${b64(validRepo)}`,
        `REPO_FILE_B64=${b64("lib/demo/good_repo.ex")}`,
        `REPO_CONTENT_B64=${b64(validRepo)}`,
      ].join("\n") + "\n",
      stderr: "",
    }),
  });
  const jsInfo = await ctrlJs.inspectProjectRepo();
  assert.deepEqual(jsInfo.repoFiles, ["lib/demo/good_repo.ex"], "JS parser must reject malformed/non-lib/whitespace REPO_FILE_B64 entries");
  assert.equal(jsInfo.repoFile, "lib/demo/good_repo.ex");
  ctrlJs.dispose();

  // 2. Capture real POSIX sh repo scan script and run against adversarial temp workspace
  let capturedScan = "";
  const ctrlCap = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) capturedScan = cmd;
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlCap.inspectProjectRepo();
  ctrlCap.dispose();
  assert.ok(capturedScan.length > 0);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-sec-scan-"));
  try {
    const realTmp = fs.realpathSync(tmpRoot);
    const ws = path.join(realTmp, "ws");
    const outside = path.join(realTmp, "outside");
    fs.mkdirSync(path.join(ws, "lib", "app"), { recursive: true });
    fs.mkdirSync(outside, { recursive: true });

    fs.writeFileSync(path.join(ws, "mix.exs"), "defmodule App.MixProject do def project, do: [app: :app] end\n");
    fs.writeFileSync(path.join(outside, "dev.exs"), 'import Config\nconfig :app, App.Repo, database: "stolen"\n');
    fs.writeFileSync(path.join(outside, "evil_repo.ex"), "defmodule Evil.Repo do use Ecto.Repo, otp_app: :app, adapter: Ecto.Adapters.Postgres end\n");
    fs.symlinkSync(outside, path.join(ws, "config"));
    fs.symlinkSync(path.join(outside, "evil_repo.ex"), path.join(ws, "lib", "app", "link_repo.ex"));
    fs.symlinkSync(outside, path.join(ws, "lib", "evil_sub"));
    fs.writeFileSync(
      path.join(ws, "lib", "app", "bad\nrepo.ex"),
      "defmodule BadNl.Repo do use Ecto.Repo, otp_app: :app, adapter: Ecto.Adapters.Postgres end\n"
    );
    fs.writeFileSync(
      path.join(ws, "lib", "app", "huge_repo.ex"),
      "defmodule Huge.Repo do use Ecto.Repo, otp_app: :app, adapter: Ecto.Adapters.Postgres end\n" + "# ".repeat(300000)
    );
    fs.writeFileSync(
      path.join(ws, "lib", "app", "repo.ex"),
      "defmodule App.Repo do\n  use Ecto.Repo, otp_app: :app, adapter: Ecto.Adapters.SQLite3\nend\n"
    );

    const sandboxed = capturedScan.replace("'/workspace/app'", JSON.stringify(ws));
    const shRes = spawnSync("sh", ["-c", sandboxed], { env: makePosixShEnv(realTmp), encoding: "utf8" });
    assert.equal(shRes.status, 0, `Adversarial POSIX sh scan failed: ${shRes.stderr}`);
    assert.ok(shRes.stdout.includes("MIX_EXS_B64="));
    assert.equal(shRes.stdout.includes("DEV_EXS_B64="), false, "Symlinked config/ dir must NOT be read");
    assert.ok(shRes.stdout.includes(`REPO_FILE_B64=${b64("lib/app/repo.ex")}`));
    assert.equal(shRes.stdout.includes(b64("lib/app/link_repo.ex")), false, "Symlinked repo file must be skipped");
    assert.equal(shRes.stdout.includes(b64("lib/evil_sub/evil_repo.ex")), false, "Symlinked subdir must be skipped");
    assert.equal(shRes.stdout.includes(b64("lib/app/bad\nrepo.ex")), false, "Embedded newline filename must be rejected");
    assert.equal(shRes.stdout.includes(b64("lib/app/huge_repo.ex")), false, "Oversized >512KiB repo file must be skipped");

    // 3. Real POSIX sh check of writeWorkspaceTextFileAtomic rejecting symlinked parent config/ and safe demo_dev.db link
    let capturedPatchSh = "";
    let capturedLinkSh = "";
    const ctrlShCap = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return {
            code: 0,
            stdout: [
              `MIX_EXS_B64=${b64('defmodule Demo.MixProject do def project, do: [app: :demo, deps: deps()]\ndefp deps, do: [{:ecto_sql, "~> 3.12"}, {:ecto_sqlite3, "~> 0.27.0"}, {:postgrex, ">= 0.0.0"}]\nend\n')}`,
              `DEV_EXS_B64=${b64('import Config\nconfig :demo, Demo.Repo,\n  url: System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/demo_dev"\n')}`,
              `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
              `REPO_CONTENT_B64=${b64("defmodule Demo.Repo do use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres end\n")}`,
            ].join("\n") + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("Refusing unsafe or symlinked workspace write path") && cmd.includes("config/dev.exs")) {
          capturedPatchSh = cmd;
        }
        if (cmd.includes("Refusing to replace directory demo_dev.db")) {
          capturedLinkSh = cmd;
        }
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=4096\n", stderr: "" };
        }
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    await ctrlShCap.switchDatabaseEngine("sqlite");
    ctrlShCap.dispose();
    assert.ok(capturedPatchSh.length > 0, "Must capture atomic workspace write shell");
    assert.ok(capturedLinkSh.length > 0, "Must capture safe demo_dev.db link shell");

    const sandboxedPatch = capturedPatchSh.replaceAll("'/workspace/app'", JSON.stringify(ws)).replaceAll("/workspace/app/", `${ws}/`);
    const patchRes = spawnSync("sh", ["-c", sandboxedPatch], { env: makePosixShEnv(realTmp), encoding: "utf8" });
    assert.notEqual(patchRes.status, 0, "Atomic workspace write MUST fail when config/ is a symlink");
    assert.equal(fs.readFileSync(path.join(outside, "dev.exs"), "utf8"), 'import Config\nconfig :app, App.Repo, database: "stolen"\n');

    const wsLink = path.join(realTmp, "ws_link");
    const sqliteDir = path.join(realTmp, "sqlite_dir");
    const targetDb = path.join(sqliteDir, "example_task_board_dev.db");
    fs.mkdirSync(path.join(wsLink, "demo_dev.db"), { recursive: true });
    const sandboxedLink = capturedLinkSh
      .replace(/WORKSPACE_APP='[^']*'/, `WORKSPACE_APP=${JSON.stringify(wsLink)}`)
      .replace(/SQLITE_DB='[^']*'/, `SQLITE_DB=${JSON.stringify(targetDb)}`)
      .replace(/mkdir -p '\/data\/databases\/sqlite'/, `mkdir -p ${JSON.stringify(sqliteDir)}`);
    const dirLinkRes = spawnSync("sh", ["-c", sandboxedLink], { env: makePosixShEnv(realTmp), encoding: "utf8" });
    assert.notEqual(dirLinkRes.status, 0, "Safe demo_dev.db link MUST fail when demo_dev.db is a directory");

    fs.rmSync(path.join(wsLink, "demo_dev.db"), { recursive: true, force: true });
    fs.writeFileSync(path.join(wsLink, "demo_dev.db"), "REGULAR_SQLITE_BYTES");
    const regLinkRes = spawnSync("sh", ["-c", sandboxedLink], { env: makePosixShEnv(realTmp), encoding: "utf8" });
    assert.equal(regLinkRes.status, 0, `Safe demo_dev.db link failed on regular file: ${regLinkRes.stderr}`);
    assert.equal(fs.lstatSync(path.join(wsLink, "demo_dev.db")).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(targetDb, "utf8"), "REGULAR_SQLITE_BYTES", "Regular demo_dev.db contents must be preserved in SQLITE_DB");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("18.7 resetDatabase({ mode: 'migrate' }) backs up and restores SQLite/Postgres on failure, and pg-drop-db failure is never swallowed", async () => {
  // Static check: zero `pg-drop-db "$TARGET_DB" || true` anywhere in workspace modules
  const wsDir = path.join(ROOT, "public", "__phx", "ide", "workspace");
  for (const name of fs.readdirSync(wsDir).filter((n) => n.endsWith(".js"))) {
    const src = fs.readFileSync(path.join(wsDir, name), "utf8");
    assert.equal(
      src.includes('pg-drop-db "$TARGET_DB" || true'),
      false,
      `workspace/${name} must NEVER swallow pg-drop-db errors with || true`
    );
  }

  // Case A: SQLite resetDatabase({ mode: "migrate" }) backs up before delete, restores on migrate failure, unlinks on success
  let sqBackedUp = false;
  let sqRestored = false;
  let sqBackupCleaned = false;
  const ctrlSq = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("phx_reset_sqlite_bak_") && cmd.includes("cp -a")) sqBackedUp = true;
      if (cmd.includes("phx_reset_sqlite_bak_") && cmd.includes("mv -f --")) sqRestored = true;
      if (cmd.includes("rm -f --") && cmd.includes("phx_reset_sqlite_bak_")) sqBackupCleaned = true;
      if (cmd.includes("ecto.migrate")) return { code: 1, stdout: "", stderr: "sqlite migrate crash" };
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await assert.rejects(() => ctrlSq.resetDatabase({ mode: "migrate", rollbackTimeoutMs: 200 }), /sqlite migrate crash/);
  assert.equal(sqBackedUp, true, "SQLite reset must back up sqlitePath before deleting it");
  assert.equal(sqRestored, true, "SQLite reset failure must restore backup");
  assert.equal(sqBackupCleaned, true, "SQLite reset finally must unlink temp backup");
  ctrlSq.dispose();

  // Case B: Postgres resetDatabase({ mode: "migrate" }) backs up via pg_dump before drop and restores via psql -f on migrate failure
  let pgDumped = false;
  let pgRestored = false;
  let pgBackupCleaned = false;
  const pgMeta = JSON.stringify({
    slug: "pg_safe_reset",
    name: "PG Safe",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: false,
  });
  const ctrlPg = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${pgMeta}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("pg_dump") && cmd.includes("phx_reset_pg_bak_")) pgDumped = true;
      if (cmd.includes("psql -v ON_ERROR_STOP=1") && cmd.includes("phx_reset_pg_bak_")) pgRestored = true;
      if (cmd.includes("rm -f --") && cmd.includes("phx_reset_pg_bak_")) pgBackupCleaned = true;
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      if (cmd.includes("ecto.migrate")) return { code: 1, stdout: "", stderr: "pg migrate crash" };
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlPg.initOpfsWorkspace();
  await assert.rejects(() => ctrlPg.resetDatabase({ mode: "migrate", rollbackTimeoutMs: 200 }), /pg migrate crash/);
  assert.equal(pgDumped, true, "Postgres migrate reset must pg_dump backup before drop");
  assert.equal(pgRestored, true, "Postgres migrate reset failure must restore backup via psql");
  assert.equal(pgBackupCleaned, true, "Postgres reset finally must unlink temp backup");
  ctrlPg.dispose();

  // Case C: pg-drop-db failure is NOT swallowed by || true
  const ctrlDropFail = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${pgMeta}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("pg-drop-db")) {
        assert.equal(cmd.includes('pg-drop-db "$TARGET_DB" || true'), false);
        return { code: 1, stdout: "", stderr: "pg-drop-db failed: database locked" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlDropFail.initOpfsWorkspace();
  await assert.rejects(() => ctrlDropFail.resetDatabase({ mode: "empty", rollbackTimeoutMs: 200 }), /database locked/);
  ctrlDropFail.dispose();
});

test("20.1 Cross-project customDbName isolation: .phx_project.json collision scan (real POSIX sh), fail-closed on exec error, detectedRepo===null strip, and switchProject persists reconciled activeProject", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");

  // A. Capture real getOtherProjectClaimedDbNames shell script and run in real POSIX sh
  let capturedClaimedScript = "";
  const tmpProjects = fs.mkdtempSync(path.join(os.tmpdir(), "phx-sec20-claimed-"));
  try {
    const pAlpha = path.join(tmpProjects, "alpha-app");
    const pBeta = path.join(tmpProjects, "beta-app");
    const pSymMeta = path.join(tmpProjects, "sym-meta-app");
    const outsideSecret = path.join(tmpProjects, "outside_secret.json");
    fs.mkdirSync(pAlpha, { recursive: true });
    fs.mkdirSync(pBeta, { recursive: true });
    fs.mkdirSync(pSymMeta, { recursive: true });
    fs.writeFileSync(
      path.join(pAlpha, ".phx_project.json"),
      JSON.stringify({ slug: "alpha-app", dbEngine: "postgres", customDbName: "shared_custom_dev" })
    );
    fs.writeFileSync(
      path.join(pBeta, ".phx_project.json"),
      JSON.stringify({ slug: "beta-app", dbEngine: "sqlite", savedPgDbName: "saved_beta_pg_dev" })
    );
    fs.writeFileSync(outsideSecret, JSON.stringify({ customDbName: "secret_symlink_db" }));
    fs.symlinkSync(outsideSecret, path.join(pSymMeta, ".phx_project.json"));

    const ctrlScan = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("cat '/data/active_project.json'")) {
          return {
            code: 0,
            stdout:
              "OPFS_MOUNTED=1\n" +
              JSON.stringify({
                slug: "gamma_app",
                name: "Gamma",
                template: "example-sqlite",
                dbEngine: "postgres",
                customDbName: "shared_custom_dev",
                savedPgDbName: "saved_beta_pg_dev",
                dbDeleted: false,
              }) +
              "\n",
            stderr: "",
          };
        }
        if (cmd.includes("PROJ_SLUG=")) {
          capturedClaimedScript = cmd;
          const sandboxed = cmd.replaceAll("'/data/projects'", JSON.stringify(tmpProjects));
          const shRes = spawnSync("sh", ["-c", sandboxed], { encoding: "utf8" });
          return { code: shRes.status ?? 1, stdout: shRes.stdout || "", stderr: shRes.stderr || "" };
        }
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });

    const initScanRes = await ctrlScan.initOpfsWorkspace();
    assert.ok(capturedClaimedScript.length > 0, "Expected getOtherProjectClaimedDbNames shell script to run");
    assert.equal(initScanRes.project.customDbName, null, "Colliding customDbName from another project's .phx_project.json must be stripped even when detectedRepo === null");
    assert.equal(initScanRes.project.savedPgDbName, null, "Colliding savedPgDbName from another project's .phx_project.json must be stripped even when detectedRepo === null");
    ctrlScan.dispose();

    const directOut = spawnSync("sh", ["-c", capturedClaimedScript.replaceAll("'/data/projects'", JSON.stringify(tmpProjects))], { encoding: "utf8" });
    assert.equal(directOut.status, 0);
    assert.ok(directOut.stdout.includes("PROJ_META=alpha-app:"), "Regular .phx_project.json must be scanned");
    assert.equal(directOut.stdout.includes("PROJ_META=sym-meta-app:"), false, "Symlinked .phx_project.json must be ignored");

    const symRoot = path.join(tmpProjects, "sym_root");
    fs.symlinkSync(pAlpha, symRoot);
    const symRootOut = spawnSync("sh", ["-c", capturedClaimedScript.replaceAll("'/data/projects'", JSON.stringify(symRoot))], { encoding: "utf8" });
    assert.notEqual(symRootOut.status, 0, "Symlinked projects root must fail closed with non-zero exit");
  } finally {
    fs.rmSync(tmpProjects, { recursive: true, force: true });
  }

  // B. Fail closed when getOtherProjectClaimedDbNames exec returns non-zero OR throws
  for (const mode of ["nonzero", "throw"]) {
    let envCmdWritten = "";
    const ctrlFailClosed = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("cat '/data/active_project.json'")) {
          return {
            code: 0,
            stdout:
              "OPFS_MOUNTED=1\n" +
              JSON.stringify({
                slug: "fail_closed_proj",
                name: "Fail Closed",
                template: "example-sqlite",
                dbEngine: "postgres",
                customDbName: "unique_custom_dev",
                savedPgDbName: "unique_saved_dev",
                dbDeleted: false,
              }) +
              "\n",
            stderr: "",
          };
        }
        if (cmd.includes("PROJ_SLUG=")) {
          if (mode === "throw") throw new Error("transient exec error");
          return { code: 1, stdout: "", stderr: "I/O error" };
        }
        if (cmd.includes("/tmp/phx_env.sh")) {
          envCmdWritten = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return {
            code: 0,
            stdout: [
              `MIX_EXS_B64=${b64("defmodule FC.MixProject do def project, do: [app: :fc] end")}`,
              `DEV_EXS_B64=${b64('import Config\nconfig :fc, FC.Repo, database: "unique_custom_dev"\n')}`,
              `REPO_FILE_B64=${b64("lib/fc/repo.ex")}`,
              `REPO_CONTENT_B64=${b64("defmodule FC.Repo do use Ecto.Repo, otp_app: :fc, adapter: Ecto.Adapters.Postgres end")}`,
            ].join("\n") + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    const resFC = await ctrlFailClosed.initOpfsWorkspace();
    assert.equal(resFC.project.customDbName, null, `getOtherProjectClaimedDbNames (${mode}) must fail closed and disallow customDbName`);
    assert.equal(resFC.project.savedPgDbName, null, `getOtherProjectClaimedDbNames (${mode}) must fail closed and disallow savedPgDbName`);
    const envMatch = /printf '%s' '([^']+)' \| base64 -d/.exec(envCmdWritten);
    const decodedEnv = envMatch ? Buffer.from(envMatch[1], "base64").toString("utf8") : envCmdWritten;
    assert.ok(decodedEnv.includes("fail_closed_proj_dev"), "writePhxEnvFile must see fail-closed default DB name");
    assert.equal(decodedEnv.includes("unique_custom_dev"), false, "writePhxEnvFile must never emit customDbName when claimed-DB scan failed closed");
    ctrlFailClosed.dispose();
  }

  // C. switchProject persists reconciled activeProject in BOTH restart: true and restart: false branches
  for (const restartOpt of [true, false]) {
    let lastPersistedActiveMeta = null;
    const ctrlSwitch = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("cat '/data/active_project.json'")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\n", stderr: "" };
        }
        if (cmd.includes("target_pg/.phx_project.json")) {
          return {
            code: 0,
            stdout:
              JSON.stringify({
                slug: "target_pg",
                name: "Target PG",
                template: "blank-postgres",
                dbEngine: "postgres",
                customDbName: "other_claimed_dev",
                dbDeleted: false,
              }) + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("PROJ_SLUG=")) {
          const otherMetaB64 = b64(
            JSON.stringify({ slug: "other_proj", dbEngine: "postgres", customDbName: "other_claimed_dev" })
          );
          return {
            code: 0,
            stdout: `PROJ_SLUG=other_proj\nPROJ_META=other_proj:${otherMetaB64}\nPROJ_SLUG=target_pg\n`,
            stderr: "",
          };
        }
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return {
            code: 0,
            stdout: [
              `MIX_EXS_B64=${b64("defmodule Demo.MixProject do def project, do: [app: :demo] end")}`,
              `DEV_EXS_B64=${b64('import Config\nconfig :demo, Demo.Repo, database: "other_claimed_dev"\n')}`,
              `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
              `REPO_CONTENT_B64=${b64("defmodule Demo.Repo do use Ecto.Repo, otp_app: :demo, adapter: Ecto.Adapters.Postgres end")}`,
            ].join("\n") + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
          const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
          if (m) lastPersistedActiveMeta = JSON.parse(Buffer.from(m[1], "base64").toString("utf8"));
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    await ctrlSwitch.initOpfsWorkspace();
    lastPersistedActiveMeta = null;
    const swRes = await ctrlSwitch.switchProject("target_pg", { restart: restartOpt });
    assert.equal(swRes.project.slug, "target_pg");
    assert.equal(swRes.project.customDbName, null, `switchProject(restart=${restartOpt}) must strip colliding customDbName`);
    assert.ok(lastPersistedActiveMeta, `switchProject(restart=${restartOpt}) must persist active_project.json`);
    assert.equal(
      lastPersistedActiveMeta.customDbName,
      undefined,
      `switchProject(restart=${restartOpt}) must persist reconciled activeProject (without stale colliding customDbName)`
    );
    ctrlSwitch.dispose();
  }
});

test("20.2 Round-trip imported Postgres customDbName -> SQLite -> Postgres -> reload initOpfsWorkspace preserves imported_blog_dev", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const baseMix = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"},\n      {:postgrex, ">= 0.0.0"}\n    ]\n  end\nend\n`;
  const files = {
    "mix.exs": baseMix,
    "lib/demo/repo.ex": `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.Postgres\nend\n`,
    "config/dev.exs": `import Config\n\nconfig :demo, Demo.Repo,\n  database: "imported_blog_dev",\n  hostname: "127.0.0.1"\n`,
  };
  let persistedActiveJson = "";
  let lastPgEnsureCmd = "";

  const makeCtrl = (otherProjectsStdout = "PROJ_SLUG=example_task_board\n") =>
    createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("cat '/data/active_project.json'")) {
          return {
            code: 0,
            stdout: persistedActiveJson ? `OPFS_MOUNTED=1\n${persistedActiveJson}\n` : "OPFS_MOUNTED=1\n",
            stderr: "",
          };
        }
        if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
          const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
          if (m) persistedActiveJson = Buffer.from(m[1], "base64").toString("utf8");
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("PROJ_SLUG=")) {
          return { code: 0, stdout: otherProjectsStdout, stderr: "" };
        }
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          return {
            code: 0,
            stdout: [
              `MIX_EXS_B64=${b64(files["mix.exs"])}`,
              `DEV_EXS_B64=${b64(files["config/dev.exs"])}`,
              `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
              `REPO_CONTENT_B64=${b64(files["lib/demo/repo.ex"])}`,
            ].join("\n") + "\n",
            stderr: "",
          };
        }
        if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
          const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
          if (m) files[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("PG_OK")) {
          lastPgEnsureCmd = cmd;
          return { code: 0, stdout: "PG_OK\n", stderr: "" };
        }
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
        }
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        return { code: 0, stdout: "", stderr: "" };
      },
    });

  // 1. Initial load detects imported_blog_dev
  const ctrl1 = makeCtrl();
  const init1 = await ctrl1.initOpfsWorkspace();
  assert.equal(init1.project.dbEngine, "postgres");
  assert.equal(init1.project.customDbName, "imported_blog_dev");

  // 2. Switch to SQLite -> preserves savedPgDbName
  await ctrl1.switchDatabaseEngine("sqlite");
  assert.equal(ctrl1.getActiveProject().dbEngine, "sqlite");
  assert.equal(ctrl1.getActiveProject().customDbName, null);
  assert.equal(ctrl1.getActiveProject().savedPgDbName, "imported_blog_dev");

  // 3. Switch back to Postgres -> rewrites config/dev.exs
  await ctrl1.switchDatabaseEngine("postgres");
  assert.equal(ctrl1.getActiveProject().dbEngine, "postgres");
  assert.equal(ctrl1.getActiveProject().customDbName, "imported_blog_dev");
  assert.ok(files["config/dev.exs"].includes('System.get_env("DATABASE_URL") || "postgres://postgres:postgres@127.0.0.1:5432/imported_blog_dev"'));
  assert.equal(
    extractPostgresDbNameFromConfig(files["config/dev.exs"], "demo", "Demo.Repo"),
    "imported_blog_dev",
    "extractPostgresDbNameFromConfig must extract fallback literal DB name from DATABASE_URL || URL"
  );
  ctrl1.dispose();

  // 4. Reload preserves imported_blog_dev
  lastPgEnsureCmd = "";
  const ctrl2 = makeCtrl();
  const init2 = await ctrl2.initOpfsWorkspace();
  assert.equal(init2.project.dbEngine, "postgres");
  assert.equal(init2.project.customDbName, "imported_blog_dev", "Reload after PG -> SQLite -> PG round-trip must preserve imported_blog_dev");
  assert.ok(lastPgEnsureCmd.includes("TARGET_DB='imported_blog_dev'"), "Reload must start/ensure imported_blog_dev");
  ctrl2.dispose();

  // 5. If another project claims imported_blog_dev, reload MUST strip it to null
  const collisionMetaB64 = b64(JSON.stringify({ slug: "rival_app", dbEngine: "postgres", customDbName: "imported_blog_dev" }));
  const ctrl3 = makeCtrl(`PROJ_SLUG=rival_app\nPROJ_META=rival_app:${collisionMetaB64}\n`);
  const init3 = await ctrl3.initOpfsWorkspace();
  assert.equal(init3.project.customDbName, null, "Reload must clear customDbName if another project claims it");
  ctrl3.dispose();
});

test("20.4 Symlink containment in copy_file_atomic_safe / restore / applyTemplate (real POSIX sh) and independent post-commit metadata persist in switchDatabaseEngine", async () => {
  // A. copy_file_atomic_safe removes pre-existing symlink at $_cp_tmp in real POSIX sh
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-sec20-sym-"));
  try {
    const realTmp = fs.realpathSync(tmpDir);
    const posixEnv = makePosixShEnv(realTmp);
    const srcRoot = path.join(realTmp, "src");
    const dstRoot = path.join(realTmp, "dst");
    const victimFile = path.join(realTmp, "outside_victim.txt");
    fs.mkdirSync(srcRoot, { recursive: true });
    fs.mkdirSync(dstRoot, { recursive: true });
    fs.writeFileSync(path.join(srcRoot, "hello.txt"), "NEW_SAFE_CONTENT\n");
    fs.writeFileSync(victimFile, "UNTOUCHED_VICTIM\n");

    const script = `
      set -e
      ${WORKSPACE_SYNC_HELPERS_SH}
      resolve_root_realpath ${JSON.stringify(srcRoot)}
      resolve_root_realpath ${JSON.stringify(dstRoot)}
      ln -s ${JSON.stringify(victimFile)} ${JSON.stringify(path.join(dstRoot, "hello.txt"))}".phx_tmp.$$"
      copy_file_atomic_safe ${JSON.stringify(srcRoot)} ${JSON.stringify(dstRoot)} "hello.txt"
    `;
    const shRes = spawnSync("sh", ["-e", "-c", script], { encoding: "utf8", env: posixEnv });
    assert.equal(shRes.status, 0, `copy_file_atomic_safe failed: ${shRes.stderr}`);
    assert.equal(fs.readFileSync(victimFile, "utf8"), "UNTOUCHED_VICTIM\n", "Pre-existing symlink at $_cp_tmp must be unlinked, never followed");
    assert.equal(fs.readFileSync(path.join(dstRoot, "hello.txt"), "utf8"), "NEW_SAFE_CONTENT\n");

    // B. applyTemplate blank-sqlite script refuses symlinked priv directory in real POSIX sh
    const wsSym = path.join(realTmp, "ws_sym");
    const outsideTarget = path.join(realTmp, "outside_priv");
    fs.mkdirSync(wsSym, { recursive: true });
    fs.mkdirSync(outsideTarget, { recursive: true });
    fs.writeFileSync(path.join(outsideTarget, "keep.txt"), "KEEP");
    fs.symlinkSync(outsideTarget, path.join(wsSym, "priv"));

    let capturedBlankScript = "";
    const ctrlSymTpl = createWorkspaceDbController({
      execInVm: async (cmd) => {
        if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
          return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        }
        if (cmd.includes('_keep_tmp="/tmp/phx_blank_keep.$$"')) {
          capturedBlankScript = cmd;
          return { code: 1, stdout: "", stderr: "stop after capture" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    await assert.rejects(() => ctrlSymTpl.applyTemplate("blank-sqlite"), /stop after capture/);
    ctrlSymTpl.dispose();

    const tplShRes = spawnSync(
      "sh",
      ["-e", "-c", capturedBlankScript.replaceAll("/opt/phx/app", path.join(realTmp, "no_opt")).replaceAll("/workspace/app", wsSym)],
      { encoding: "utf8", env: posixEnv }
    );
    assert.notEqual(tplShRes.status, 0, "applyTemplate must fail closed when $WORKSPACE_APP/priv is a symlink");
    assert.equal(fs.readFileSync(path.join(outsideTarget, "keep.txt"), "utf8"), "KEEP");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // C. _switchDatabaseEngineInternal persists metadata independently even when post-commit file sync fails (BOTH PG and SQLite branches)
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const baseMix = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, deps: deps()]\n  defp deps do\n    [\n      {:ecto_sql, "~> 3.12"},\n      {:ecto_sqlite3, "~> 0.27.0"},\n      {:postgrex, ">= 0.0.0"}\n    ]\n  end\nend\n`;
  const files = {
    "mix.exs": baseMix,
    "lib/demo/repo.ex": `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`,
    "config/dev.exs": `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5\n`,
  };
  let persistedMetas = [];
  const ctrlPost = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
        return {
          code: 0,
          stdout: [
            `MIX_EXS_B64=${b64(files["mix.exs"])}`,
            `DEV_EXS_B64=${b64(files["config/dev.exs"])}`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(files["lib/demo/repo.ex"])}`,
          ].join("\n") + "\n",
          stderr: "",
        };
      }
      if (cmd.includes("base64 -d >") && cmd.includes("/workspace/app/")) {
        const m = /printf '%s' '([^']+)' \| base64 -d > '\/workspace\/app\/([^']+)\.phx_tmp\.[^']+' && mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
        if (m) files[m[3]] = Buffer.from(m[1], "base64").toString("utf8");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("copy_file_atomic_safe") && cmd.includes("lib/demo/repo.ex")) {
        return { code: 1, stdout: "", stderr: "post-commit OPFS file sync error" };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) persistedMetas.push(JSON.parse(Buffer.from(m[1], "base64").toString("utf8")));
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await ctrlPost.initOpfsWorkspace();
  persistedMetas = [];
  await ctrlPost.switchDatabaseEngine("postgres");
  assert.equal(ctrlPost.hasPendingSync(), true, "PG post-commit sync failure must schedule retry");
  assert.equal(persistedMetas.at(-1)?.dbEngine, "postgres", "PG post-commit metadata must STILL persist even when file sync fails");

  persistedMetas = [];
  await ctrlPost.switchDatabaseEngine("sqlite");
  assert.equal(ctrlPost.hasPendingSync(), true, "SQLite post-commit sync failure must schedule retry");
  assert.equal(persistedMetas.at(-1)?.dbEngine, "sqlite", "SQLite post-commit metadata must STILL persist even when file sync fails");
  ctrlPost.dispose();
});

test("22.3 workspace_db.js importExternalProject isolates imported repo from default project, persists OPFS, and rolls back on failure", async () => {
  const events = [];
  let persistedActive = null;

  const ctrl = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("phx_fullsync_list")) {
        const m = /PROJ_DIR='([^']+)'/.exec(cmd);
        events.push(`sync:${m ? m[1] : ""}`);
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes('rm -rf -- "$_entry"')) {
        events.push("clearWorkspace");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("importExternalProjectWrite") || cmd.includes('base64 -d > "$_tmp"')) {
        events.push("writeFiles");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) persistedActive = JSON.parse(Buffer.from(m[1], "base64").toString("utf8"));
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=0\nPG_RUN=0\nEXISTS=0\nSIZE=0\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await ctrl.initOpfsWorkspace();
  assert.equal(ctrl.getActiveProject().slug, "example_task_board");

  const enc = new TextEncoder();
  const res = await ctrl.importExternalProject({
    slug: "gh_owner_my_app",
    name: "owner/my_app",
    template: "git-phoenix",
    isPhoenix: true,
    files: [
      { relPath: "mix.exs", bytes: enc.encode("defmodule MyApp.MixProject do end\n") },
      { relPath: "lib/my_app_web/live/home_live.ex", bytes: enc.encode("defmodule MyAppWeb.HomeLive do end\n") },
    ],
  });

  assert.equal(res.ok, true);
  assert.equal(res.project.slug, "gh_owner_my_app");
  assert.equal(res.fileCount, 2);
  assert.equal(ctrl.getActiveProject().slug, "gh_owner_my_app");
  assert.equal(persistedActive?.slug, "gh_owner_my_app");
  const iSnapPrev = events.indexOf("sync:/data/projects/example_task_board");
  const iClear = events.indexOf("clearWorkspace");
  const iWrite = events.indexOf("writeFiles");
  const iSnapNext = events.indexOf("sync:/data/projects/gh_owner_my_app");
  assert.ok(
    iSnapPrev >= 0 && iSnapPrev < iClear && iClear < iWrite && iWrite < iSnapNext,
    `Unexpected lifecycle order: ${JSON.stringify(events)}`
  );
  ctrl.dispose();
});

test("22.5 HIGH-1: drifted deps/build persistence, non-demo otpApp .app_name, consolidated wipe, and base-dep reset on switch/template (real POSIX sh)", async () => {
  const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
  const customMixExs = 'defmodule BlogApp.MixProject do\n  use Mix.Project\n  def project, do: [app: :blog_app, deps: []]\nend\n';
  const captured = {
    persistScripts: [],
    resetDepsScripts: [],
    clearNextAppScripts: [],
    clearConsolidatedScripts: [],
  };

  const makeStream = (text) =>
    new ReadableStream({
      start(c) {
        if (text) c.enqueue(new TextEncoder().encode(text));
        c.close();
      },
    });

  const ctrl = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    spawnInVm: async () => ({
      stdout: makeStream("Compiled\n"),
      stderr: makeStream(""),
      ended: Promise.resolve({ type: "exit", code: 0 }),
      exitCode: 0,
    }),
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("MIX_EXS_B64")) {
        return { code: 0, stdout: `MIX_EXS_B64=${b64(customMixExs)}\n`, stderr: "" };
      }
      if (cmd.includes("_needs_dep_persist")) {
        captured.persistScripts.push(cmd);
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("_deps_reset=0")) {
        captured.resetDepsScripts.push(cmd);
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("_build/dev/lib/blog_app")) {
        captured.clearNextAppScripts.push(cmd);
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("_build/dev/consolidated")) {
        captured.clearConsolidatedScripts.push(cmd);
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=0\nPG_RUN=0\nEXISTS=0\nSIZE=0\n", stderr: "" };
      }
      if (cmd.includes("[ -f '/data/databases/sqlite/")) {
        return { code: 0, stdout: "YES\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await ctrl.initOpfsWorkspace();
  const enc = new TextEncoder();
  await ctrl.importExternalProject({
    slug: "gh_acme_blog_app",
    name: "acme/blog_app",
    template: "git-phoenix",
    isPhoenix: true,
    files: [
      { relPath: "mix.exs", bytes: enc.encode(customMixExs) },
      { relPath: "lib/blog_app.ex", bytes: enc.encode("defmodule BlogApp do end\n") },
    ],
  });
  assert.ok(captured.clearNextAppScripts.length >= 1, "importExternalProject must clear _build/dev/lib/blog_app");
  assert.ok(captured.clearConsolidatedScripts.length >= 1, "importExternalProject must clear _build/dev/consolidated");

  const rRes = await ctrl.restartPhoenix({ fetchDeps: true, needCompile: true });
  assert.equal(rRes.ok, true);
  assert.ok(captured.persistScripts.length >= 2);
  const appBuildPersist = captured.persistScripts.find((s) => s.includes("_APP_NAME='blog_app'"));
  assert.ok(appBuildPersist, "restartPhoenix must persist _APP_NAME='blog_app' rather than 'demo'");
  assert.ok(
    appBuildPersist.includes('if [ "$name" = "demo" ] || [ "$name" = \'blog_app\' ]; then continue; fi'),
    "persistExtraDepsToOpfs must exclude blog_app from extra dep loop"
  );

  await ctrl.switchProject("example_task_board", { restart: false });
  assert.ok(captured.resetDepsScripts.length >= 1, "switchProject must reset drifted base deps");
  const prevResetCount = captured.resetDepsScripts.length;
  await ctrl.applyTemplate("example-sqlite");
  assert.ok(captured.resetDepsScripts.length > prevResetCount, "applyTemplate must reset drifted base deps");
  ctrl.dispose();

  // Execute real POSIX shell scripts in temp sandbox
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-high1-drift-"));
  try {
    const realTmp = fs.realpathSync(tmpDir);
    const posixEnv = makePosixShEnv(realTmp);
    const wsApp = path.join(realTmp, "ws_app");
    const optApp = path.join(realTmp, "opt_app");
    const projDir = path.join(realTmp, "proj_opfs");
    fs.mkdirSync(path.join(wsApp, "deps/phoenix"), { recursive: true });
    fs.mkdirSync(path.join(wsApp, "deps/jason"), { recursive: true });
    fs.mkdirSync(path.join(wsApp, "_build/dev/lib/phoenix/ebin"), { recursive: true });
    fs.mkdirSync(path.join(wsApp, "_build/dev/lib/jason/ebin"), { recursive: true });
    fs.mkdirSync(path.join(wsApp, "_build/dev/lib/blog_app/ebin"), { recursive: true });
    fs.mkdirSync(path.join(wsApp, "_build/dev/consolidated"), { recursive: true });
    fs.mkdirSync(path.join(optApp, "deps/phoenix"), { recursive: true });
    fs.mkdirSync(path.join(optApp, "deps/jason"), { recursive: true });
    fs.mkdirSync(path.join(optApp, "_build/dev/lib/phoenix/ebin"), { recursive: true });
    fs.mkdirSync(path.join(optApp, "_build/dev/lib/jason/ebin"), { recursive: true });
    fs.mkdirSync(projDir, { recursive: true });

    fs.writeFileSync(path.join(wsApp, "mix.exs"), customMixExs);
    fs.writeFileSync(path.join(wsApp, "deps/phoenix/.hex"), "phoenix-1.7.14");
    fs.writeFileSync(path.join(optApp, "deps/phoenix/.hex"), "phoenix-1.8.0");
    fs.writeFileSync(path.join(wsApp, "_build/dev/lib/phoenix/ebin/phx.beam"), "v17");
    fs.writeFileSync(path.join(optApp, "_build/dev/lib/phoenix/ebin/phx.beam"), "v18");
    fs.writeFileSync(path.join(wsApp, "deps/jason/.hex"), "jason-1.4.4");
    fs.writeFileSync(path.join(optApp, "deps/jason/.hex"), "jason-1.4.4");
    fs.writeFileSync(path.join(wsApp, "_build/dev/lib/jason/ebin/jason.beam"), "j14");
    fs.writeFileSync(path.join(optApp, "_build/dev/lib/jason/ebin/jason.beam"), "j14");
    fs.writeFileSync(path.join(wsApp, "_build/dev/lib/blog_app/ebin/blog.beam"), "blog");
    fs.writeFileSync(path.join(wsApp, "_build/dev/consolidated/Elixir.String.Chars.beam"), "stale");

    const rewrittenPersist = appBuildPersist
      .replaceAll("/workspace/app", wsApp)
      .replaceAll("/opt/phx/app", optApp)
      .replaceAll("/data/projects/gh_acme_blog_app", projDir);
    const pRes = spawnSync("sh", ["-e", "-c", rewrittenPersist], { encoding: "utf8", env: posixEnv });
    assert.equal(pRes.status, 0, `persistExtraDepsToOpfs shell failed: ${pRes.stderr}`);
    assert.equal(
      fs.readFileSync(path.join(projDir, ".opfs_deps/phoenix/.hex"), "utf8"),
      "phoenix-1.7.14",
      "Drifted dep phoenix must be persisted to .opfs_deps"
    );
    assert.equal(
      fs.readFileSync(path.join(projDir, ".opfs_build/phoenix/ebin/phx.beam"), "utf8"),
      "v17",
      "Drifted dep phoenix build must be persisted to .opfs_build"
    );
    assert.equal(
      fs.existsSync(path.join(projDir, ".opfs_deps/jason")),
      false,
      "Unchanged base dep jason must not be duplicated in .opfs_deps"
    );
    assert.equal(
      fs.readFileSync(path.join(projDir, ".opfs_build/.app_name"), "utf8").trim(),
      "blog_app",
      "Non-demo app must persist .app_name = blog_app"
    );

    const rewrittenReset = captured.resetDepsScripts[0]
      .replaceAll("/workspace/app", wsApp)
      .replaceAll("/opt/phx/app", optApp);
    const rSh = spawnSync("sh", ["-e", "-c", rewrittenReset], { encoding: "utf8", env: posixEnv });
    assert.equal(rSh.status, 0, `resetDriftedBaseDeps shell failed: ${rSh.stderr}`);
    assert.equal(
      fs.readFileSync(path.join(wsApp, "deps/phoenix/.hex"), "utf8"),
      "phoenix-1.8.0",
      "Drifted phoenix dep must reset to base /opt/phx/app version"
    );
    assert.equal(
      fs.readFileSync(path.join(wsApp, "_build/dev/lib/phoenix/ebin/phx.beam"), "utf8"),
      "v18",
      "Drifted phoenix _build must reset to base /opt/phx/app build"
    );
    assert.equal(
      fs.existsSync(path.join(wsApp, "_build/dev/consolidated")),
      false,
      "_build/dev/consolidated must be cleared when a dep was reset"
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("22.6 MEDIUM-2: archive path-exclusion parity (mnt, metadata, non-managed *.db skipped; demo_dev.db* rejected) and upfront workspace_db validation", async () => {
  const parityGz = buildTarGz([
    { name: "repo-main/mix.exs", content: "defmodule App.MixProject do end\n" },
    { name: "repo-main/mnt/external.txt", content: "skip mnt" },
    { name: "repo-main/.phx_project.json", content: "{}" },
    { name: "repo-main/.seed_complete", content: "" },
    { name: "repo-main/lib/foo.ex.phx_tmp.123", content: "tmp" },
    { name: "repo-main/priv/fixtures/sample.db", content: "fixture sqlite" },
  ]);
  const ext = await extractTarGzArchive(parityGz);
  assert.deepEqual(ext.files.map((f) => f.relPath), ["mix.exs"]);
  assert.equal(ext.skipped, 5);

  for (const forbidden of [
    "repo-main/demo_dev.db",
    "repo-main/demo_dev.db-wal",
    "repo-main/priv/foo.db-shm",
    "repo-main/priv/foo.db-journal",
  ]) {
    const badGz = buildTarGz([
      { name: "repo-main/mix.exs", content: "defmodule A do end" },
      { name: forbidden, content: "bad" },
    ]);
    await assert.rejects(() => extractTarGzArchive(badGz), /managed SQLite/i);
  }

  let stoppedOrCleared = false;
  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("phx_restarting") || cmd.includes('rm -rf -- "$_entry"')) {
        stoppedOrCleared = true;
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const enc = new TextEncoder();
  for (const excludedPath of [
    "mnt/foo.txt",
    ".phx_project.json",
    ".seed_complete",
    "lib/a.ex.phx_tmp.9",
    "priv/sample.db",
  ]) {
    await assert.rejects(
      () =>
        ctrl.importExternalProject({
          slug: "gh_a_b",
          files: [{ relPath: excludedPath, bytes: enc.encode("x") }],
        }),
      /Excluded workspace file path/i,
      `Expected upfront rejection for ${excludedPath}`
    );
  }
  assert.equal(stoppedOrCleared, false, "Upfront exclusion check must fail BEFORE stopping Phoenix or clearing workspace");
  ctrl.dispose();
});

test("22.7 MEDIUM-3: temporary-mode backup/restore rollback, same-slug OPFS atomic rollback, and non-swallowed rollback failure", async () => {
  const enc = new TextEncoder();

  // A. Temporary memory mode (!opfsMounted)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-med3-tmp-"));
  try {
    const realTmp = fs.realpathSync(tmpDir);
    const posixEnv = makePosixShEnv(realTmp);
    const wsApp = path.join(realTmp, "ws_app");
    fs.mkdirSync(path.join(wsApp, "lib"), { recursive: true });
    fs.writeFileSync(path.join(wsApp, "mix.exs"), "ORIGINAL_MIX");
    fs.writeFileSync(path.join(wsApp, "lib/orig.ex"), "ORIGINAL_CODE");

    let backupCmd = "";
    let clearCmd = "";
    let restoreCmd = "";
    let cleanupCmd = "";
    const ctrlTmp = createWorkspaceDbController({
      isDataDiskPersistent: () => false,
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("OPFS_MOUNTED=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=0\n", stderr: "" };
        }
        if (cmd.includes("BACKUP_DIR='/tmp/phx_import_backup_") && cmd.includes('mkdir -p -- "$BACKUP_DIR"')) {
          backupCmd = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes('rm -rf -- "$_entry"') && !cmd.includes("BACKUP_DIR")) {
          clearCmd = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes('base64 -d > "$_tmp"')) {
          return { code: 1, stdout: "", stderr: "simulated disk write failure" };
        }
        if (cmd.includes('for _bak in "$BACKUP_DIR"')) {
          restoreCmd = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("rm -rf -- '/tmp/phx_import_backup_")) {
          cleanupCmd = cmd;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
          return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    await ctrlTmp.initOpfsWorkspace();
    await assert.rejects(
      () =>
        ctrlTmp.importExternalProject({
          slug: "gh_tmp_fail",
          files: [{ relPath: "mix.exs", bytes: enc.encode("NEW") }],
        }),
      /simulated disk write failure/
    );
    assert.ok(backupCmd && clearCmd && restoreCmd && cleanupCmd, "Temp-mode failure must backup, clear, restore, and clean up");
    ctrlTmp.dispose();

    const bakDir = path.join(realTmp, "bak_tmp");
    const rewrite = (c) =>
      c.replaceAll("/workspace/app", wsApp).replace(/\/tmp\/phx_import_backup_[0-9_]+/g, bakDir);
    assert.equal(spawnSync("sh", ["-e", "-c", rewrite(backupCmd)], { env: posixEnv }).status, 0);
    assert.equal(spawnSync("sh", ["-e", "-c", rewrite(clearCmd)], { env: posixEnv }).status, 0);
    assert.equal(fs.existsSync(path.join(wsApp, "mix.exs")), false);
    assert.equal(spawnSync("sh", ["-e", "-c", rewrite(restoreCmd)], { env: posixEnv }).status, 0);
    assert.equal(fs.readFileSync(path.join(wsApp, "mix.exs"), "utf8"), "ORIGINAL_MIX");
    assert.equal(fs.readFileSync(path.join(wsApp, "lib/orig.ex"), "utf8"), "ORIGINAL_CODE");
    assert.equal(spawnSync("sh", ["-e", "-c", rewrite(cleanupCmd)], { env: posixEnv }).status, 0);
    assert.equal(fs.existsSync(bakDir), false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // B. Same-slug OPFS re-import failure restores PROJ_DIR from .import_bak_, and rollback restore failure sets workspaceInitOk=false
  const sameSlugEvents = [];
  let failOpfsSync = false;
  let failRollbackRestore = false;
  let syncCalls = 0;
  const states = [];
  const ctrlSame2 = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    onServerState: (s) => states.push(s),
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("PROJ_BAK=") && cmd.includes('mv -- "$PROJ_DIR" "$PROJ_BAK"')) {
        sameSlugEvents.push("moveAside");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PROJ_BAK=") && cmd.includes('mv -- "$PROJ_BAK" "$PROJ_DIR"')) {
        sameSlugEvents.push("restoreAside");
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("phx_fullsync_list")) {
        syncCalls += 1;
        if (failOpfsSync && syncCalls === 2) {
          return { code: 1, stdout: "", stderr: "simulated OPFS sync failure" };
        }
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("phx_rollback_list")) {
        sameSlugEvents.push("restoreWorkspaceFromOpfs");
        if (failRollbackRestore) {
          return { code: 1, stdout: "", stderr: "simulated rollback restore failure" };
        }
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlSame2.initOpfsWorkspace();
  await ctrlSame2.importExternalProject({
    slug: "gh_owner_repo",
    files: [{ relPath: "mix.exs", bytes: enc.encode("v1") }],
  });
  syncCalls = 0;
  failOpfsSync = true;
  await assert.rejects(
    () =>
      ctrlSame2.importExternalProject({
        slug: "gh_owner_repo",
        files: [{ relPath: "mix.exs", bytes: enc.encode("v2") }],
      }),
    /simulated OPFS sync failure/
  );
  assert.deepEqual(sameSlugEvents, ["moveAside", "restoreAside", "restoreWorkspaceFromOpfs"]);
  assert.equal(ctrlSame2.isWorkspaceInitOk(), true);

  syncCalls = 0;
  failRollbackRestore = true;
  states.length = 0;
  await assert.rejects(
    () =>
      ctrlSame2.importExternalProject({
        slug: "gh_owner_repo",
        files: [{ relPath: "mix.exs", bytes: enc.encode("v3") }],
      }),
    /simulated OPFS sync failure/
  );
  assert.equal(ctrlSame2.isWorkspaceInitOk(), false, "Rollback restore failure must mark workspaceInitOk=false");
  assert.equal(states.at(-1), "error", "Rollback restore failure must emit error server state");
  ctrlSame2.dispose();
});

test("22.8 MEDIUM-4: reloading tab after importing non-Phoenix repo (template: git-repo) skips Phoenix restart and opens Terminal", async () => {
  const nonPhxMeta = JSON.stringify({
    slug: "gh_elixir_jason",
    name: "michalmuskala/jason",
    template: "git-repo",
    dbEngine: "sqlite",
    dbDeleted: false,
  });
  let stoppedPhoenix = false;
  let startedSupervisor = false;
  const ctrl = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("OPFS_MOUNTED=")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${nonPhxMeta}\n`, stderr: "" };
      }
      if (cmd.includes("touch '/tmp/phx_restarting'")) {
        stoppedPhoenix = true;
      }
      if (cmd.includes("phx-server-loop") && cmd.includes("nohup")) {
        startedSupervisor = true;
      }
      if (cmd.includes("MODE=SEEDED")) {
        assert.ok(cmd.includes("IS_NON_PHOENIX_REPO=1"), "initOpfsWorkspace shell must pass IS_NON_PHOENIX_REPO=1");
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=1\nMIX_FILES_CHANGED=1\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\nAPP_BUILD_HIT=0\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.isNonPhoenixRepo, true);
  assert.equal(initRes.needsRecompile, false);
  assert.equal(initRes.needsRestart, false);
  assert.equal(stoppedPhoenix, true, "Snapshot Phoenix process must be stopped when restoring git-repo");
  assert.equal(startedSupervisor, false, "Must NOT launch Phoenix supervisor for template=git-repo");
  ctrl.dispose();

  // Verify post_boot_hydrate.js handles initRes?.isNonPhoenixRepo by dismissing overlay and opening Terminal
  const postBootHydrateSrc = readIdeFile("vm/post_boot_hydrate.js");
  assert.match(
    postBootHydrateSrc,
    /if \(initRes\?\.isNonPhoenixRepo\)[\s\S]{0,600}resetPreviewBusyOverlay\?\.\(\);[\s\S]{0,600}openOrFocusTerminal\?\.\(\)/
  );
});

test("22.10 Phase 3 workspace_db attachRemoteClusterPostgres, setClusterCustomEnv, detachRemoteClusterPostgres, OPFS safety, and rollback", async () => {
  const baseRepoEx = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`;
  const baseDevExs = `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5\n`;
  const baseMixExs = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, version: "0.1.0", deps: deps()]\n  defp deps, do: [\n    {:phoenix, "~> 1.8"},\n    {:ecto_sqlite3, ">= 0.0.0"}\n  ]\nend\n`;

  const makeHarness = ({ failMigrate = false } = {}) => {
    const files = new Map([
      ["lib/demo/repo.ex", baseRepoEx],
      ["config/dev.exs", baseDevExs],
      ["mix.exs", baseMixExs],
    ]);
    let phxEnvContent = "";
    let opfsMetaWrites = 0;
    let mixCompileCalls = 0;
    let supervisorStarts = 0;

    const decodeB64Write = (cmd) => {
      const m = /printf '%s' '([^']+)' \| base64 -d > '([^']+)'/.exec(cmd);
      if (!m) return null;
      return { text: Buffer.from(m[1], "base64").toString("utf8"), target: m[2] };
    };

    const ctrl = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
          opfsMetaWrites += 1;
        }
        if (cmd.includes("/.phx_project.json") && cmd.includes("base64 -d")) {
          opfsMetaWrites += 1;
        }
        if (cmd.includes("'/tmp/phx_env.sh'") && cmd.includes("base64 -d")) {
          const w = decodeB64Write(cmd);
          if (w) phxEnvContent = w.text;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("mv -f --") && cmd.includes("base64 -d") && cmd.includes("/workspace/app/")) {
          const w = decodeB64Write(cmd);
          const dstM = /mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
          if (w && dstM) files.set(dstM[1], w.text);
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
          const out = [
            `MIX_EXS_B64=${b64(files.get("mix.exs") || "")}`,
            `DEV_EXS_B64=${b64(files.get("config/dev.exs") || "")}`,
            `TEST_EXS_B64=`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(files.get("lib/demo/repo.ex") || "")}`,
          ].join("\n") + "\n";
          return { code: 0, stdout: out, stderr: "" };
        }
        if (cmd.includes("PG_AVAIL=")) {
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
        }
        if (cmd.includes("mix do compile, ecto.migrate")) {
          mixCompileCalls += 1;
          if (failMigrate) return { code: 1, stdout: "", stderr: "remote pg unreachable" };
          return { code: 0, stdout: "Migrated\n", stderr: "" };
        }
        if (cmd.includes("phx-server-loop") && cmd.includes("setsid")) {
          supervisorStarts += 1;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
          return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    return {
      ctrl,
      files,
      getPhxEnv: () => phxEnvContent,
      getOpfsMetaWrites: () => opfsMetaWrites,
      getMixCompileCalls: () => mixCompileCalls,
      getSupervisorStarts: () => supervisorStarts,
    };
  };

  // A. Validation + full attach + fastPath switch + setClusterCustomEnv + detach revertToLocal
  const h = makeHarness();
  await assert.rejects(
    () => h.ctrl.attachRemoteClusterPostgres({ host: "10.0.0.2", port: 15432, dbName: "demo_dev" }),
    /loopback tunnel 127\.0\.0\.1:15432/i
  );
  await assert.rejects(
    () => h.ctrl.attachRemoteClusterPostgres({ host: "127.0.0.1", port: 5432, dbName: "demo_dev" }),
    /loopback tunnel 127\.0\.0\.1:15432/i
  );
  await assert.rejects(
    () => h.ctrl.attachRemoteClusterPostgres({ host: "127.0.0.1", port: 15432, dbName: "postgres" }),
    /Reserved PostgreSQL/i
  );

  const attachRes = await h.ctrl.attachRemoteClusterPostgres({
    host: "127.0.0.1",
    port: 15432,
    dbName: "demo_dev",
    providerNodeId: "aaaaaaaaaaaaaaaa",
    providerRole: "control",
    env: {
      APP_RELEASE: "green-v2",
      FEATURE_FLAG: "on",
      PATH: "/evil",
      LD_PRELOAD: "/evil.so",
      DATABASE_URL: "postgres://evil/db",
      PHX_SECRET_KEY_BASE: "bad",
      BAD_CTRL: "line1\nline2",
    },
  });
  assert.equal(attachRes.ok, true);
  assert.equal(attachRes.switched, true);
  assert.equal(h.getMixCompileCalls(), 1);
  assert.equal(h.getOpfsMetaWrites(), 0, "Remote cluster PG attach MUST remain in-memory only (zero OPFS metadata writes)");
  assert.ok(h.files.get("lib/demo/repo.ex").includes("Ecto.Adapters.Postgres"));
  assert.ok(h.files.get("config/dev.exs").includes('System.get_env("DATABASE_URL")'));
  assert.ok(h.files.get("mix.exs").includes(":postgrex"));
  assert.ok(
    h.getPhxEnv().includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:15432/demo_dev'"),
    `Expected tunnel DATABASE_URL in /tmp/phx_env.sh, got:\n${h.getPhxEnv()}`
  );
  assert.ok(h.getPhxEnv().includes('export PGPORT="15432"'));
  assert.ok(h.getPhxEnv().includes("export APP_RELEASE='green-v2'"));
  assert.ok(h.getPhxEnv().includes("export FEATURE_FLAG='on'"));
  assert.equal(h.getPhxEnv().includes("LD_PRELOAD"), false);
  assert.equal(h.getPhxEnv().includes("BAD_CTRL"), false);
  assert.equal(h.getPhxEnv().includes("postgres://evil/db"), false);
  assert.equal(h.ctrl.getRemoteClusterPg()?.providerNodeId, "aaaaaaaaaaaaaaaa");
  assert.equal(attachRes.db?.remoteClusterPg?.port, 15432);

  // Idempotent repeat attach does NOT restart
  const startsBeforeRepeat = h.getSupervisorStarts();
  const repeatRes = await h.ctrl.attachRemoteClusterPostgres({
    host: "127.0.0.1",
    port: 15432,
    dbName: "demo_dev",
    providerNodeId: "aaaaaaaaaaaaaaaa",
    providerRole: "control",
    env: { APP_RELEASE: "green-v2", FEATURE_FLAG: "on" },
  });
  assert.equal(repeatRes.alreadyActive, true);
  assert.equal(repeatRes.switched, false);
  assert.equal(h.getSupervisorStarts(), startsBeforeRepeat);

  // Fast-path switch while already compiled for Postgres
  const fastRes = await h.ctrl.attachRemoteClusterPostgres({
    host: "127.0.0.1",
    port: 15432,
    dbName: "staging_db",
    providerNodeId: "bbbbbbbbbbbbbbbb",
    providerRole: "db",
    env: { APP_RELEASE: "green-v3" },
  });
  assert.equal(fastRes.ok, true);
  assert.equal(fastRes.fastPath, true);
  assert.equal(h.getMixCompileCalls(), 1, "Fast-path PG provider switch must NOT re-run mix compile");
  assert.ok(h.getPhxEnv().includes("export DATABASE_URL='postgres://postgres:postgres@127.0.0.1:15432/staging_db'"));
  assert.ok(h.getPhxEnv().includes("export APP_RELEASE='green-v3'"));

  // setClusterCustomEnv updates /tmp/phx_env.sh, strips reserved keys, and restarts only when changed
  const startsBeforeEnv = h.getSupervisorStarts();
  const envRes1 = await h.ctrl.setClusterCustomEnv(
    { APP_RELEASE: "green-v4", PATH: "/bad", ERL_FLAGS: "-bad" },
    { restartIfChanged: true }
  );
  assert.equal(envRes1.changed, true);
  assert.deepEqual(envRes1.env, { APP_RELEASE: "green-v4" });
  assert.equal(h.getSupervisorStarts(), startsBeforeEnv + 1);
  assert.ok(h.getPhxEnv().includes("export APP_RELEASE='green-v4'"));
  assert.equal(h.getPhxEnv().includes("ERL_FLAGS"), false);

  const envRes2 = await h.ctrl.setClusterCustomEnv({ APP_RELEASE: "green-v4" }, { restartIfChanged: true });
  assert.equal(envRes2.changed, false);
  assert.equal(h.getSupervisorStarts(), startsBeforeEnv + 1);

  // detachRemoteClusterPostgres({ revertToLocal: true }) restores original SQLite files while preserving active slot env (HIGH-4)
  const detachRes = await h.ctrl.detachRemoteClusterPostgres({ revertToLocal: true });
  assert.equal(detachRes.ok, true);
  assert.equal(detachRes.detached, true);
  assert.equal(h.ctrl.getRemoteClusterPg(), null);
  assert.equal(h.files.get("lib/demo/repo.ex"), baseRepoEx);
  assert.equal(h.files.get("config/dev.exs"), baseDevExs);
  assert.equal(h.files.get("mix.exs"), baseMixExs);
  assert.ok(h.getPhxEnv().includes("unset DATABASE_URL"));
  assert.ok(h.getPhxEnv().includes("export APP_RELEASE='green-v4'"), "Temporary remote PG detach must preserve active slot env unless clearCustomEnv:true");
  assert.equal(h.getOpfsMetaWrites(), 0, "Detach must preserve OPFS metadata untouched");
  const clearedRes = await h.ctrl.setClusterCustomEnv({}, { restartIfChanged: false });
  assert.equal(clearedRes.changed, true);
  assert.equal(h.getPhxEnv().includes("APP_RELEASE"), false);
  h.ctrl.dispose();

  // B. Rollback on attach failure restores files, clears remoteClusterPg, and recovers local supervisor
  const hFail = makeHarness({ failMigrate: true });
  await assert.rejects(
    () =>
      hFail.ctrl.attachRemoteClusterPostgres({
        host: "127.0.0.1",
        port: 15432,
        dbName: "demo_dev",
        providerNodeId: "cccccccccccccccc",
        providerRole: "control",
        env: { APP_RELEASE: "broken" },
      }),
    /remote pg unreachable/i
  );
  assert.equal(hFail.ctrl.getRemoteClusterPg(), null, "Failed attach must roll back remoteClusterPg");
  assert.equal(hFail.ctrl.getActiveProject().dbEngine, "sqlite", "Failed attach must roll back activeProject.dbEngine");
  assert.equal(hFail.files.get("lib/demo/repo.ex"), baseRepoEx, "Failed attach must restore repo.ex");
  assert.equal(hFail.files.get("config/dev.exs"), baseDevExs, "Failed attach must restore config/dev.exs");
  assert.equal(hFail.files.get("mix.exs"), baseMixExs, "Failed attach must restore mix.exs");
  assert.ok(hFail.getPhxEnv().includes("unset DATABASE_URL"), "Failed attach must restore SQLite env");
  assert.equal(hFail.getSupervisorStarts(), 1, "Failed attach must restart local supervisor on rollback");
  assert.equal(hFail.getOpfsMetaWrites(), 0, "Failed attach must never touch OPFS metadata");
  hFail.ctrl.dispose();
});

test("Phase 3 POSIX /bin/sh injection regression: buildPhxEnvScript safely single-quotes hostile env values without command execution or PATH hijacking", async () => {
  const pwnFile = "/tmp/phx_env_pwn_test";
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-env-sh-test-"));
  const envScriptPath = path.join(tmpDir, "phx_env.sh");
  try {
    fs.rmSync(pwnFile, { force: true });

    const ctrl = createWorkspaceDbController({
      execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    });
    const hostileEnv = {
      A: "A;PATH=1",
      B: "'; export PATH=/evil; echo '",
      C: `$(touch ${pwnFile})`,
      D: "`id`",
      PATH: "/evil/path",
      CLUSTER_SLOT: "hijack",
      PHX_SECRET_KEY_BASE: "hijack",
      DATABASE_URL: "postgres://evil/db",
    };
    const setRes = await ctrl.setClusterCustomEnv(hostileEnv, { restartIfChanged: false });
    assert.equal(setRes.ok, true);
    assert.equal(setRes.changed, true);
    assert.deepEqual(setRes.env, {
      A: hostileEnv.A,
      B: hostileEnv.B,
      C: hostileEnv.C,
      D: hostileEnv.D,
    });
    assert.deepEqual(ctrl.getClusterCustomEnv(), setRes.env);

    const script = ctrl.buildPhxEnvScript();
    assert.equal(script.includes("CLUSTER_SLOT="), false, "Reserved CLUSTER_SLOT must be stripped");
    assert.equal(script.includes("PHX_SECRET_KEY_BASE="), false, "Reserved PHX_SECRET_KEY_BASE must be stripped");
    assert.equal(script.includes("/evil/path"), false, "Reserved PATH must be stripped");
    fs.writeFileSync(envScriptPath, script, { mode: 0o600 });

    const out = execFileSync(
      "/bin/sh",
      [
        "-eu",
        "-c",
        'ORIG_PATH="$PATH"; . "$1"; printf "%s\\0%s\\0%s\\0%s\\0%s\\0%s" "$A" "$B" "$C" "$D" "$PATH" "$ORIG_PATH"',
        "--",
        envScriptPath,
      ],
      { encoding: "utf8" }
    );
    const parts = out.split("\0");
    assert.equal(parts.length, 6, "Expected 6 NUL-delimited values from POSIX /bin/sh");
    assert.equal(parts[0], "A;PATH=1", "$A must equal literal A;PATH=1");
    assert.equal(parts[1], "'; export PATH=/evil; echo '", "$B must equal literal single-quote breakout attempt");
    assert.equal(parts[2], `$(touch ${pwnFile})`, "$C must equal literal command substitution payload");
    assert.equal(parts[3], "`id`", "$D must equal literal backtick payload");
    assert.equal(parts[4], parts[5], "$PATH must remain 100% unchanged after sourcing phx_env.sh");
    assert.equal(fs.existsSync(pwnFile), false, "Command substitution must NEVER execute /tmp/phx_env_pwn_test");
    ctrl.dispose();
  } finally {
    fs.rmSync(pwnFile, { force: true });
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("22.11 Phase 3 Cold Red Team Remediation (HIGH-3..6 and MEDIUM-7) in workspace_db.js", async () => {
  // HIGH-3: Comprehensive runtime env var denylist
  for (const blocked of [
    "LD_PRELOAD", "LD_ANY", "ERL_CRASH_DUMP", "ELIXIR_FOO", "MIX_BUILD_PATH", "HEX_API_KEY",
    "POSTGRES_INITDB_ARGS", "OPENSSL_CONF", "BASH_ENV", "SSL_CERT_DIR", "PHX_HOST", "RELEASE_NODE",
    "PGHOSTADDR", "PGOPTIONS", "PGSERVICE", "PGSERVICEFILE", "PGPASSFILE", "PGDATA", "PGSSLMODE",
    "PATH", "HOME", "SHELL", "USER", "IFS", "ENV", "PROMPT_COMMAND", "DATABASE_URL", "CLUSTER_SLOT",
    "NODE_OPTIONS", "BINDIR", "ROOTDIR", "EMU", "PROGNAME", "GCONV_PATH", "HOSTALIASES", "TMPDIR",
    "CDPATH", "SHELLOPTS", "PS4", "ZDOTDIR", "FPATH", "MAIL", "MAILPATH", "TERM",
  ]) {
    assert.equal(isReservedRuntimeEnvKey(blocked), true, `workspace_db must block ${blocked}`);
  }
  assert.equal(isReservedRuntimeEnvKey("APP_RELEASE"), false);
  assert.equal(isReservedRuntimeEnvKey("STRIPE_SECRET_KEY"), false);

  const sqliteRepoEx = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.SQLite3\nend\n`;
  const sqliteDevExs = `import Config\n\nconfig :demo, Demo.Repo,\n  database: System.get_env("PHX_DB_PATH") || Path.expand("../demo_dev.db", __DIR__),\n  pool_size: 5\n`;
  const sqliteMixExs = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, version: "0.1.0", deps: deps()]\n  defp deps, do: [\n    {:phoenix, "~> 1.8"},\n    {:ecto_sqlite3, ">= 0.0.0"}\n  ]\nend\n`;
  const pgRepoEx = `defmodule Demo.Repo do\n  use Ecto.Repo,\n    otp_app: :demo,\n    adapter: Ecto.Adapters.Postgres\nend\n`;
  const pgDevExs = `import Config\n\nconfig :demo, Demo.Repo,\n  url: System.get_env("DATABASE_URL"),\n  pool_size: 5\n`;
  const pgMixExs = `defmodule Demo.MixProject do\n  use Mix.Project\n  def project, do: [app: :demo, version: "0.1.0", deps: deps()]\n  defp deps, do: [\n    {:phoenix, "~> 1.8"},\n    {:postgrex, ">= 0.0.0"}\n  ]\nend\n`;

  const makeHarness = ({
    startAsPg = false,
    failFastPathRestartOnce = false,
    failStartPostgres = false,
  } = {}) => {
    const files = new Map([
      ["lib/demo/repo.ex", startAsPg ? pgRepoEx : sqliteRepoEx],
      ["config/dev.exs", startAsPg ? pgDevExs : sqliteDevExs],
      ["mix.exs", startAsPg ? pgMixExs : sqliteMixExs],
    ]);
    let phxEnvContent = "";
    let opfsMetaWrites = 0;
    let supervisorStarts = 0;
    let inspectCount = 0;
    let failedOnce = false;
    const syncCommands = [];

    const decodeB64Write = (cmd) => {
      const m = /printf '%s' '([^']+)' \| base64 -d > '([^']+)'/.exec(cmd);
      if (!m) return null;
      return { text: Buffer.from(m[1], "base64").toString("utf8"), target: m[2] };
    };

    const ctrl = createWorkspaceDbController({
      fetchImpl: async () => {
        throw new Error("offline");
      },
      execInVm: async (cmd) => {
        if (cmd.includes("OPFS_MOUNTED=") && cmd.includes("ACTIVE_PROJECT_JSON")) {
          const meta = JSON.stringify({
            slug: "example_task_board",
            name: "Task Board",
            template: startAsPg ? "example-postgres" : "example-sqlite",
            dbEngine: startAsPg ? "postgres" : "sqlite",
            dbDeleted: false,
          });
          return { code: 0, stdout: `OPFS_MOUNTED=1\n${meta}\n`, stderr: "" };
        }
        if (cmd.includes("MODE=SEEDED")) {
          return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=1\n", stderr: "" };
        }
        if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
          opfsMetaWrites += 1;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("/.phx_project.json") && cmd.includes("base64 -d")) {
          opfsMetaWrites += 1;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("'/tmp/phx_env.sh'") && cmd.includes("base64 -d")) {
          const w = decodeB64Write(cmd);
          if (w) phxEnvContent = w.text;
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("mv -f --") && cmd.includes("base64 -d") && cmd.includes("/workspace/app/")) {
          const w = decodeB64Write(cmd);
          const dstM = /mv -f -- '[^']+' '\/workspace\/app\/([^']+)'/.exec(cmd);
          if (w && dstM) files.set(dstM[1], w.text);
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("PROJ_DIR=") && (cmd.includes("copy_file_atomic_safe") || cmd.includes("is_ephemeral_remote_pg_rel"))) {
          syncCommands.push(cmd);
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("MIX_EXS_B64") && cmd.includes("REPO_FILE_B64=")) {
          const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
          const out = [
            `MIX_EXS_B64=${b64(files.get("mix.exs") || "")}`,
            `DEV_EXS_B64=${b64(files.get("config/dev.exs") || "")}`,
            `TEST_EXS_B64=`,
            `REPO_FILE_B64=${b64("lib/demo/repo.ex")}`,
            `REPO_CONTENT_B64=${b64(files.get("lib/demo/repo.ex") || "")}`,
          ].join("\n") + "\n";
          return { code: 0, stdout: out, stderr: "" };
        }
        if (cmd.includes("PG_OK")) {
          if (failStartPostgres) return { code: 1, stdout: "PG_MISSING\n", stderr: "PG image missing" };
          return { code: 0, stdout: "PG_OK\n", stderr: "" };
        }
        if (cmd.includes("PG_AVAIL=")) {
          inspectCount += 1;
          return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=4096\n", stderr: "" };
        }
        if (cmd.includes("mix do compile")) {
          return { code: 0, stdout: "Migrated\n", stderr: "" };
        }
        if (cmd.includes("phx-server-loop") && cmd.includes("setsid")) {
          supervisorStarts += 1;
          if (failFastPathRestartOnce && !failedOnce) {
            failedOnce = true;
            return { code: 1, stdout: "", stderr: "simulated supervisor start error" };
          }
          return { code: 0, stdout: "", stderr: "" };
        }
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
          return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    return {
      ctrl,
      files,
      syncCommands,
      getPhxEnv: () => phxEnvContent,
      getOpfsMetaWrites: () => opfsMetaWrites,
      getSupervisorStarts: () => supervisorStarts,
      getInspectCount: () => inspectCount,
    };
  };

  // 1. HIGH-5: Fast-path attach -> detach(revertToLocal:true) MUST restart Phoenix on local 5432
  {
    const h = makeHarness({ startAsPg: true });
    const att = await h.ctrl.attachRemoteClusterPostgres({
      host: "127.0.0.1",
      port: 15432,
      dbName: "staging_db",
      providerNodeId: "dddddddddddddddd",
      providerRole: "db",
      slot: "green",
      env: { APP_RELEASE: "fast-v1", PGOPTIONS: "-c evil=1", BINDIR: "/evil" },
    });
    assert.equal(att.ok, true);
    assert.equal(att.fastPath, true);
    assert.ok(h.getPhxEnv().includes("export CLUSTER_SLOT='green'"), "MEDIUM-7: attach must export CLUSTER_SLOT");
    assert.equal(h.getPhxEnv().includes("PGOPTIONS"), false);
    assert.equal(h.getPhxEnv().includes("BINDIR"), false);

    const startsBeforeDetach = h.getSupervisorStarts();
    const det = await h.ctrl.detachRemoteClusterPostgres({ revertToLocal: true, clearCustomEnv: true, clearSlot: true });
    assert.equal(det.ok, true);
    assert.equal(det.detached, true);
    assert.equal(h.getSupervisorStarts(), startsBeforeDetach + 1, "HIGH-5: Fast-path detach MUST restart Phoenix on local 5432");
    assert.ok(h.getPhxEnv().includes('export PGPORT="5432"'), "Fast-path detach must restore PGPORT=5432");
    assert.equal(h.getPhxEnv().includes("APP_RELEASE"), false, "clearCustomEnv:true must wipe APP_RELEASE");
    assert.ok(h.getPhxEnv().includes("unset CLUSTER_SLOT"), "clearSlot:true must unset CLUSTER_SLOT");
    h.ctrl.dispose();
  }

  // 2. HIGH-5: Fast-path attach failure rollback MUST restart Phoenix and inspect database
  {
    const h = makeHarness({ startAsPg: true, failFastPathRestartOnce: true });
    const inspectBefore = h.getInspectCount();
    await assert.rejects(
      () =>
        h.ctrl.attachRemoteClusterPostgres({
          host: "127.0.0.1",
          port: 15432,
          dbName: "staging_db",
          providerNodeId: "eeeeeeeeeeeeeeee",
          providerRole: "db",
          slot: "canary",
          env: { APP_RELEASE: "broken" },
        }),
      /simulated supervisor start error|Failed restarting Phoenix/i
    );
    assert.equal(h.ctrl.getRemoteClusterPg(), null, "Failed fast-path attach must revert remoteClusterPg");
    assert.equal(h.ctrl.getClusterSlot(), "", "Failed fast-path attach must revert clusterEffectiveSlot");
    assert.equal(h.getSupervisorStarts(), 2, "Failed fast-path attach must invoke rollback Phoenix restart");
    assert.ok(h.getInspectCount() > inspectBefore, "Failed fast-path attach must re-inspect database");
    h.ctrl.dispose();
  }

  // 3. HIGH-6: Local DB action guards, OPFS sync exclusion of ephemeral PG files, and switchDatabaseEngine recovery
  {
    const h = makeHarness({ startAsPg: false, failStartPostgres: true });
    await h.ctrl.initOpfsWorkspace();
    const metaWritesAfterInit = h.getOpfsMetaWrites();

    await h.ctrl.attachRemoteClusterPostgres({
      host: "127.0.0.1",
      port: 15432,
      dbName: "demo_dev",
      providerNodeId: "aaaaaaaaaaaaaaaa",
      providerRole: "control",
      slot: "green",
      env: { APP_RELEASE: "r1" },
    });
    assert.equal(h.getOpfsMetaWrites(), metaWritesAfterInit, "Attach must not write OPFS meta");

    await assert.rejects(() => h.ctrl.downloadDatabase(), /shared cluster PostgreSQL 17/i);
    await assert.rejects(() => h.ctrl.resetDatabase(), /shared cluster PostgreSQL 17/i);
    await assert.rejects(() => h.ctrl.deleteDatabase(), /shared cluster PostgreSQL 17/i);

    await assert.rejects(
      () => h.ctrl.switchProject("other_app"),
      /Cannot switch or replace workspace project while connected to shared cluster PostgreSQL 17/i
    );
    await assert.rejects(
      () => h.ctrl.applyTemplate("blank-sqlite"),
      /Cannot switch or replace workspace project while connected to shared cluster PostgreSQL 17/i
    );
    await assert.rejects(
      () =>
        h.ctrl.importExternalProject({
          slug: "imported_app",
          files: [{ relPath: "README.md", bytes: new TextEncoder().encode("hi") }],
        }),
      /Cannot switch or replace workspace project while connected to shared cluster PostgreSQL 17/i
    );

    for (const k of [
      "REBAR_PROFILE",
      "REBAR_CACHE_DIR",
      "PS0",
      "PS1",
      "PS2",
      "BASHOPTS",
      "GLIBC_TUNABLES",
      "SSLKEYLOGFILE",
      "HEART_COMMAND",
    ]) {
      assert.equal(isReservedRuntimeEnvKey(k), true, `workspace_db must block ${k}`);
    }

    const incOnlyPatched = await h.ctrl.syncWorkspaceToOpfs(["lib/demo/repo.ex", "config/dev.exs", "mix.exs"]);
    assert.equal(incOnlyPatched.synced, 0, "Incremental OPFS sync must skip ephemeral PG-patched files");
    const incMixed = await h.ctrl.syncWorkspaceToOpfs(["lib/demo/repo.ex", "lib/demo/custom.ex"]);
    assert.equal(incMixed.synced, 1, "Incremental OPFS sync must still sync unrelated user files");
    assert.equal(h.syncCommands.at(-1).includes("lib/demo/repo.ex"), false);
    assert.ok(h.syncCommands.at(-1).includes("lib/demo/custom.ex"));

    await h.ctrl.syncWorkspaceToOpfs(null);
    assert.ok(h.syncCommands.at(-1).includes("is_ephemeral_remote_pg_rel"));
    assert.ok(h.syncCommands.at(-1).includes("'lib/demo/repo.ex') return 0 ;;"));

    await assert.rejects(() => h.ctrl.switchDatabaseEngine("postgres"), /PostgreSQL|PG image/i);
    assert.equal(h.ctrl.getRemoteClusterPg()?.providerNodeId, "aaaaaaaaaaaaaaaa", "Failed local PG start must preserve remoteClusterPg");
    h.ctrl.dispose();
  }

  // 4. HIGH-6: switchDatabaseEngine("postgres") from ephemeral remoteClusterPg MUST NOT fast-return alreadyActive
  {
    const h = makeHarness({ startAsPg: false, failStartPostgres: false });
    await h.ctrl.initOpfsWorkspace();
    const metaBefore = h.getOpfsMetaWrites();
    await h.ctrl.attachRemoteClusterPostgres({
      host: "127.0.0.1",
      port: 15432,
      dbName: "demo_dev",
      providerNodeId: "aaaaaaaaaaaaaaaa",
      providerRole: "control",
    });
    const sw = await h.ctrl.switchDatabaseEngine("postgres");
    assert.equal(sw.ok, true);
    assert.equal(sw.alreadyActive, undefined, "Switching from remote PG to local PG MUST NOT fast-return alreadyActive");
    assert.equal(sw.switched, true);
    assert.equal(h.ctrl.getRemoteClusterPg(), null);
    assert.ok(h.getOpfsMetaWrites() > metaBefore, "Committed local PG switch must persist active_project.json to OPFS");
    assert.ok(h.getPhxEnv().includes('export PGPORT="5432"'));
    h.ctrl.dispose();
  }

  // 5. MEDIUM-7: setClusterSlot validated export in POSIX /bin/sh
  {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-slot-sh-"));
    try {
      const ctrl = createWorkspaceDbController({
        execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
      });
      await ctrl.setClusterSlot("canary", { restartIfChanged: false });
      const s1 = path.join(tmpDir, "env1.sh");
      fs.writeFileSync(s1, ctrl.buildPhxEnvScript(), { mode: 0o600 });
      const out1 = execFileSync("/bin/sh", ["-eu", "-c", '. "$1"; printf "%s" "$CLUSTER_SLOT"', "--", s1], { encoding: "utf8" });
      assert.equal(out1, "canary");

      await ctrl.setClusterSlot("green;touch /tmp/pwn", { restartIfChanged: false });
      assert.equal(ctrl.getClusterSlot(), "");
      const s2 = path.join(tmpDir, "env2.sh");
      fs.writeFileSync(s2, ctrl.buildPhxEnvScript(), { mode: 0o600 });
      const out2 = execFileSync("/bin/sh", ["-eu", "-c", 'export CLUSTER_SLOT=stale; . "$1"; printf "%s" "${CLUSTER_SLOT:-UNSET}"', "--", s2], { encoding: "utf8" });
      assert.equal(out2, "UNSET");
      ctrl.dispose();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});
