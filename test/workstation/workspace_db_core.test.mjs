import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_PROJECT,
  WORKSPACE_SYNC_HELPERS_SH,
  sanitizeSlug,
  slugToDbName,
  validatePostgresDbName,
  validateRelativeUploadPath,
  collectDroppedEntries,
  detectNifCompilerError,
  buildBlankRootHeex,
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

test("sanitizeSlug and slugToDbName enforce strict safe identifiers", () => {
  const slugRe = /^[a-z][a-z0-9_-]{0,40}$/;
  const dbRe = /^[a-z][a-z0-9_]{0,40}$/;

  assert.equal(sanitizeSlug("example_task_board"), "example_task_board");
  assert.equal(sanitizeSlug("my-app-2"), "my-app-2");
  assert.equal(sanitizeSlug("My Cool App!"), "my_cool_app");
  assert.equal(sanitizeSlug("123app"), "app");
  assert.equal(sanitizeSlug("12345"), "p_12345");
  assert.equal(sanitizeSlug(""), "project");
  assert.equal(sanitizeSlug("!!!"), "project");

  const hostile = [
    "../etc/passwd",
    "foo; DROP TABLE users;--",
    "A".repeat(100),
    "---___---",
    "\x00evil\nname",
  ];
  for (const h of hostile) {
    const s = sanitizeSlug(h);
    assert.match(s, slugRe, `sanitizeSlug(${JSON.stringify(h)}) = ${s}`);
    const db = slugToDbName(s);
    assert.match(db, dbRe, `slugToDbName(${s}) = ${db}`);
  }
  assert.equal(slugToDbName("my-app-2"), "my_app_2");
  assert.equal(DEFAULT_PROJECT.slug, "example_task_board");
});

test("validateRelativeUploadPath blocks traversal, junk dirs, control chars, and allows valid files", () => {
  const allowed = [
    "lib/foo/bar.ex",
    "priv/static/logo.png",
    "mix.exs",
    "config/dev.exs",
    "lib/demo_web/live/home_live.ex",
    "README.md",
  ];
  for (const p of allowed) {
    const res = validateRelativeUploadPath(p);
    assert.equal(res.ok, true, `Expected allowed: ${p} (${res.reason || ""})`);
    assert.equal(res.path, p);
  }

  const blocked = [
    "",
    ".",
    "..",
    "../secret.ex",
    "lib/../secret.ex",
    "lib/./foo.ex",
    "/etc/passwd",
    "lib/foo/",
    "lib//foo.ex",
    "lib\\foo\\bar.ex",
    "C:foo.ex",
    ".git/config",
    "sub/.git/HEAD",
    "_build/dev/lib/demo.beam",
    "deps/jason/mix.exs",
    "node_modules/pkg/index.js",
    ".elixir_ls/build",
    ".DS_Store",
    "lib/.DS_Store",
    "demo_dev.db-wal",
    "sub/app.db-shm",
    "lib/foo\x00bar.ex",
    "lib/foo\nbar.ex",
    "lib/foo\rbar.ex",
  ];
  for (const p of blocked) {
    const res = validateRelativeUploadPath(p);
    assert.equal(res.ok, false, `Expected blocked: ${JSON.stringify(p)}`);
  }
});

test("collectDroppedEntries traverses nested folders, skips junk, and enforces limits", async () => {
  const makeFileEntry = (name, text) => {
    const bytes = new TextEncoder().encode(text);
    return {
      isFile: true,
      isDirectory: false,
      name,
      file(cb) {
        cb({
          name,
          size: bytes.byteLength,
          async arrayBuffer() {
            return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          },
        });
      },
    };
  };

  const makeDirEntry = (name, children) => ({
    isFile: false,
    isDirectory: true,
    name,
    createReader() {
      // Simulate Chromium returning entries in small batches (1 at a time)
      let idx = 0;
      return {
        readEntries(cb) {
          if (idx >= children.length) {
            cb([]);
          } else {
            cb([children[idx++]]);
          }
        },
      };
    },
  });

  const tree = makeDirEntry("lib", [
    makeFileEntry("app.ex", "defmodule App do end"),
    makeFileEntry(".DS_Store", "junk"),
    makeFileEntry("test.db-wal", "wal"),
    makeDirEntry(".git", [makeFileEntry("config", "secret")]),
    makeDirEntry("_build", [makeFileEntry("x.beam", "beam")]),
    makeDirEntry("sub", [makeFileEntry("mod.ex", "defmodule Sub.Mod do end")]),
  ]);

  const dt = {
    items: [{ kind: "file", webkitGetAsEntry: () => tree }],
  };

  const collected = await collectDroppedEntries(dt);
  assert.deepEqual(
    collected.files.map((f) => f.relPath),
    ["lib/app.ex", "lib/sub/mod.ex"]
  );
  assert.equal(collected.skipped, 4); // .DS_Store, test.db-wal, .git dir, _build dir
  assert.equal(collected.totalBytes, "defmodule App do end".length + "defmodule Sub.Mod do end".length);

  // Enforce maxFiles cap
  await assert.rejects(() => collectDroppedEntries(dt, { maxFiles: 1 }), /maximum 1 files/i);

  // Enforce maxTotalBytes cap
  await assert.rejects(() => collectDroppedEntries(dt, { maxTotalBytes: 10 }), /size limit exceeded/i);

  // Pre-captured snapshot { rootEntries, fallbackFiles } extracted synchronously on drop
  const fallbackBytes = new TextEncoder().encode("fallback file");
  const snapshot = {
    rootEntries: [tree],
    fallbackFiles: [
      {
        name: "notes.md",
        webkitRelativePath: "",
        size: fallbackBytes.byteLength,
        async arrayBuffer() {
          return fallbackBytes.buffer.slice(
            fallbackBytes.byteOffset,
            fallbackBytes.byteOffset + fallbackBytes.byteLength
          );
        },
      },
    ],
  };
  const fromSnap = await collectDroppedEntries(snapshot);
  assert.deepEqual(
    fromSnap.files.map((f) => f.relPath),
    ["lib/app.ex", "lib/sub/mod.ex", "notes.md"]
  );
  assert.equal(fromSnap.skipped, 4);
});

test("buildBlankRootHeex strips <, >, &, quotes, and HEEx braces {}", () => {
  const heex = buildBlankRootHeex('My {System.cmd("id", [])} <App> & "Test"');
  assert.ok(heex.includes("<title>My System.cmd(id, []) App  Test</title>"));
  const titleMatch = /<title>([\s\S]*?)<\/title>/.exec(heex);
  assert.ok(titleMatch);
  assert.equal(/[<>&"{}]/.test(titleMatch[1]), false);
});

test("detectNifCompilerError recognizes C/Rust/Mix NIF failures", () => {
  assert.ok(detectNifCompilerError("sh: 1: gcc: not found"));
  assert.ok(detectNifCompilerError("error: cargo: not found while compiling rustler"));
  assert.ok(detectNifCompilerError("** (Mix) Could not compile dependency :bcrypt_elixir"));
  assert.equal(detectNifCompilerError("Compiled lib/demo_web/live/home_live.ex"), null);
});

test("createWorkspaceDbController orchestrates OPFS init, DB ops, and Phoenix restart", async () => {
  const cmds = [];
  const serverStates = [];
  const dbChanges = [];
  let pgRunning = false;

  const execInVm = async (cmd) => {
    cmds.push(cmd);
    if (cmd.includes("PG_AVAIL=")) {
      return {
        code: 0,
        stdout: `PG_AVAIL=1\nPG_RUN=${pgRunning ? 1 : 0}\nEXISTS=1\nSIZE=16384\n`,
        stderr: "",
      };
    }
    if (cmd.includes("MODE=SEEDED")) {
      return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nCODE_CHANGED=0\n", stderr: "" };
    }
    if (cmd.includes("PG_OK")) {
      pgRunning = true;
      return { code: 0, stdout: "PG_OK\n", stderr: "" };
    }
    if (cmd.includes("DB_NOT_FOUND")) {
      return { code: 0, stdout: "OK\n", stderr: "" };
    }
    if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
      return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  const makeStream = (chunks) =>
    new ReadableStream({
      start(controller) {
        for (const c of chunks) {
          controller.enqueue(typeof c === "string" ? new TextEncoder().encode(c) : c);
        }
        controller.close();
      },
    });

  let nextSpawnExit = 0;
  let nextSpawnStderr = "";
  const spawnInVm = async (file) => {
    if (file === "cat") {
      return {
        stdout: makeStream([new Uint8Array([83, 81, 76, 105, 116, 101])]),
        stderr: makeStream([]),
        ended: Promise.resolve({ type: "exit", code: 0 }),
        exitCode: 0,
      };
    }
    return {
      stdout: makeStream(["Resolving Hex dependencies...\n"]),
      stderr: makeStream(nextSpawnStderr ? [nextSpawnStderr] : []),
      ended: Promise.resolve({ type: "exit", code: nextSpawnExit }),
      exitCode: nextSpawnExit,
    };
  };

  const ctrl = createWorkspaceDbController({
    execInVm,
    spawnInVm,
    onDbChange: (info) => dbChanges.push(info),
    onServerState: (s) => serverStates.push(s),
  });

  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.restoredExisting, false);
  assert.equal(initRes.project.slug, "example_task_board");

  const dl = await ctrl.downloadDatabase();
  assert.equal(dl.filename, "example_task_board_dev.db");
  assert.equal(dl.mime, "application/x-sqlite3");
  assert.deepEqual(Array.from(dl.bytes), [83, 81, 76, 105, 116, 101]);

  // Test restartPhoenix with fetchDeps failure returning friendly NIF hint
  nextSpawnExit = 1;
  nextSpawnStderr = "sh: 1: gcc: not found\nCould not compile dependency :bcrypt_elixir";
  const failRes = await ctrl.restartPhoenix({ fetchDeps: true });
  assert.equal(failRes.ok, false);
  assert.ok(failRes.nifHint && failRes.nifHint.includes("compiler"));

  // Test successful restartPhoenix with streaming output
  nextSpawnExit = 0;
  nextSpawnStderr = "";
  let streamed = "";
  const okRes = await ctrl.restartPhoenix({
    fetchDeps: true,
    onOutput: (chunk) => {
      streamed += chunk;
    },
  });
  assert.equal(okRes.ok, true);
  assert.ok(streamed.includes("Resolving Hex dependencies"));
  assert.ok(serverStates.includes("ready"));
  assert.ok(dbChanges.length >= 1);

  ctrl.destroy();
});

test("SQLite Demo.Repo pause/resume during OPFS swap, WAL checkpoint download, and ghost DB delete", async () => {
  const timeline = [];
  let activeProjectJson = "";

  const mockFetch = async (url, init) => {
    assert.equal(url, "/__vm/4000/tidewave/mcp");
    const body = JSON.parse(init.body);
    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": "tw-ws-1" }),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
      };
    }
    const code = body.params.arguments.code;
    if (code.includes("Supervisor.restart_child(Demo.Supervisor, Demo.Repo)")) {
      timeline.push("mcp:resumeDemoRepo");
      assert.ok(code.includes('"/data/databases/sqlite/example_task_board_dev.db"'));
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify({ ok: true, status: "restarted" }) }) }],
            },
          }),
      };
    }
    if (code.includes("Supervisor.terminate_child(Demo.Supervisor, Demo.Repo)")) {
      timeline.push("mcp:pauseDemoRepo");
      assert.ok(code.includes("PRAGMA wal_checkpoint(TRUNCATE)"));
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ success: true, result: JSON.stringify({ ok: true, status: "terminated" }) }) }],
            },
          }),
      };
    }
    if (code.includes("PRAGMA wal_checkpoint(TRUNCATE)")) {
      timeline.push("mcp:walCheckpoint");
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ ok: true }) }],
            },
          }),
      };
    }
    throw new Error(`Unexpected project_eval: ${code}`);
  };

  const execInVm = async (cmd) => {
    if (cmd.includes("/tmp/phx_env.sh")) {
      timeline.push("shell:writePhxEnv");
    }
    if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
      const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
      if (m) activeProjectJson = Buffer.from(m[1], "base64").toString("utf8");
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("MODE=SEEDED")) {
      timeline.push("shell:opfsSwap");
      return {
        code: 0,
        stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=1\n",
        stderr: "",
      };
    }
    if (cmd.includes("DB_NOT_FOUND")) {
      timeline.push("shell:sqliteExport");
      return { code: 0, stdout: "OK\n", stderr: "" };
    }
    if (cmd.includes("demo_dev.db-shm") && cmd.includes("sync")) {
      timeline.push("shell:sqliteDelete");
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("PG_AVAIL=")) {
      return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=8192\n", stderr: "" };
    }
    if (cmd.includes("base64 '/tmp/phx_sqlite_export_")) {
      return { code: 0, stdout: Buffer.from("SQLite").toString("base64"), stderr: "" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  const ctrl = createWorkspaceDbController({ execInVm, fetchImpl: mockFetch });
  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.restoredExisting, true);
  assert.equal(initRes.dbRebound, true);
  assert.equal(initRes.needsRestart, false);
  assert.equal(initRes.configChanged, false);
  assert.equal(initRes.codeChanged, true);

  // Order MUST be: writePhxEnv -> pauseDemoRepo -> opfsSwap -> resumeDemoRepo
  const iEnv = timeline.indexOf("shell:writePhxEnv");
  const iPause = timeline.indexOf("mcp:pauseDemoRepo");
  const iSwap = timeline.indexOf("shell:opfsSwap");
  const iResume = timeline.indexOf("mcp:resumeDemoRepo");
  assert.ok(iEnv >= 0 && iEnv < iPause && iPause < iSwap && iSwap < iResume, `Wrong order: ${timeline}`);

  // downloadDatabase must checkpoint WAL via Demo.Repo BEFORE reading bytes
  timeline.length = 0;
  const dl = await ctrl.downloadDatabase();
  assert.equal(dl.filename, "example_task_board_dev.db");
  assert.ok(timeline.indexOf("mcp:walCheckpoint") < timeline.indexOf("shell:sqliteExport"));

  // deleteDatabase must pause Demo.Repo BEFORE unlinking demo_dev.db* and persist dbDeleted: true
  timeline.length = 0;
  await ctrl.deleteDatabase();
  assert.ok(timeline.indexOf("mcp:pauseDemoRepo") < timeline.indexOf("shell:sqliteDelete"));
  assert.equal(JSON.parse(activeProjectJson).dbDeleted, true);
  assert.equal(ctrl.getActiveProject().dbDeleted, true);

  ctrl.destroy();
});

test("Offline Tidewave sets needsRestart=true, configChanged sets needsRestart=true, and flushSync/cancelPendingSync work", async () => {
  const syncCalls = [];
  const execInVm = async (cmd) => {
    if (cmd.includes("MODE=SEEDED")) {
      return {
        code: 0,
        stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=1\nCODE_CHANGED=1\n",
        stderr: "",
      };
    }
    if (cmd.includes("PG_AVAIL=")) {
      return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
    }
    if (cmd.includes("phx_fullsync_list") || cmd.includes("copy_file_atomic_safe")) {
      syncCalls.push(cmd);
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  // Offline fetchImpl (rejects) -> dbRebound: false, needsRestart: true, configChanged: true
  const ctrl = createWorkspaceDbController({
    execInVm,
    fetchImpl: async () => {
      throw new Error("offline");
    },
  });

  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.dbRebound, false);
  assert.equal(initRes.configChanged, true);
  assert.equal(initRes.needsRestart, true);

  // scheduleSyncToOpfs + cancelPendingSync prevents timer from executing
  syncCalls.length = 0;
  ctrl.scheduleSyncToOpfs(["lib/demo/cancelled.ex"], 40);
  ctrl.cancelPendingSync();
  await new Promise((r) => setTimeout(r, 70));
  assert.equal(syncCalls.length, 0);

  // scheduleSyncToOpfs + flushSync immediately runs sync and cancels timer
  ctrl.scheduleSyncToOpfs(["lib/demo/flushed.ex"], 5000);
  const flushed = await ctrl.flushSync();
  assert.equal(flushed.flushed, true);
  assert.equal(flushed.synced, 1);
  assert.equal(syncCalls.length, 1);
  assert.ok(syncCalls[0].includes("lib/demo/flushed.ex"));

  // Second flushSync with nothing queued is a no-op
  const noop = await ctrl.flushSync();
  assert.equal(noop.flushed, false);
  assert.equal(noop.synced, 0);

  ctrl.destroy();
});

test("Postgres dbDeleted skips pg-ensure-db on reload and applyTemplate rolls back on PG_MISSING", async () => {
  let storedMeta = JSON.stringify({
    slug: "pg_app",
    name: "PG App",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: true,
  });
  let pgEnsureCalled = false;
  let pgStartCalled = false;
  let stopPhxCalled = false;
  let buildWiped = false;
  let restartFlagRemoved = false;
  const states = [];

  const execInVm = async (cmd) => {
    if (cmd.includes("cat '/data/active_project.json'")) {
      return { code: 0, stdout: storedMeta, stderr: "" };
    }
    if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
      const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
      if (m) storedMeta = Buffer.from(m[1], "base64").toString("utf8");
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("MODE=SEEDED")) {
      return {
        code: 0,
        stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\n",
        stderr: "",
      };
    }
    if (cmd.includes("PG_OK")) {
      pgStartCalled = true;
      if (cmd.includes("pg-ensure-db")) pgEnsureCalled = true;
      return { code: 0, stdout: "PG_OK\n", stderr: "" };
    }
    if (cmd.includes("PG_AVAIL=")) {
      return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=1\nEXISTS=0\nSIZE=0\n", stderr: "" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  // 1. Reload with Postgres dbDeleted=true must NOT run pg-ensure-db
  const ctrlPg = createWorkspaceDbController({ execInVm });
  const pgInit = await ctrlPg.initOpfsWorkspace();
  assert.equal(pgInit.project.dbEngine, "postgres");
  assert.equal(pgInit.project.dbDeleted, true);
  assert.equal(pgStartCalled, true);
  assert.equal(pgEnsureCalled, false, "Deleted Postgres DB must NOT be recreated on reload!");

  // 2. deleteDatabase() on Postgres persists dbDeleted: true
  storedMeta = JSON.stringify({
    slug: "pg_app",
    name: "PG App",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: false,
  });
  await ctrlPg.deleteDatabase();
  assert.equal(JSON.parse(storedMeta).dbDeleted, true);
  ctrlPg.destroy();

  // 3. applyTemplate("blank-postgres") when PG_MISSING must roll back BEFORE stopping Phoenix or wiping _build
  const ctrlRollback = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_MISSING\n", stderr: "" };
      if (cmd.includes("pkill -TERM")) stopPhxCalled = true;
      if (cmd.includes("_build/dev/lib/demo")) buildWiped = true;
      if (cmd.includes("rm -f '/tmp/phx_restarting'")) restartFlagRemoved = true;
      return { code: 0, stdout: "", stderr: "" };
    },
    onServerState: (s) => states.push(s),
  });

  const before = ctrlRollback.getActiveProject();
  await assert.rejects(() => ctrlRollback.applyTemplate("blank-postgres"), /PostgreSQL (?:17|18|19) disk/i);
  assert.equal(stopPhxCalled, false, "Phoenix must NOT be stopped when startPostgres fails!");
  assert.equal(buildWiped, false, "_build/dev/lib/demo must NOT be wiped when startPostgres fails!");
  assert.equal(restartFlagRemoved, true, "/tmp/phx_restarting must be cleaned up in finally!");
  assert.deepEqual(ctrlRollback.getActiveProject(), before, "activeProject must roll back!");
  assert.equal(
    states.at(-1),
    "ready",
    "Server state must remain ready (never stuck on restarting or red error) when preflight fails before stopping Phoenix!"
  );
  ctrlRollback.destroy();
});

test("BLOCKER-2: initOpfsWorkspace and deleteDatabase fall back to stopPhoenixProcess when pauseDemoRepo fails (including dbDeleted=true)", async () => {
  // Case A: initOpfsWorkspace with dbDeleted=true and offline Tidewave (pauseDemoRepo fails)
  const timelineA = [];
  const storedDeletedMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "sqlite",
    dbDeleted: true,
  });

  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("tidewave offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: storedDeletedMeta, stderr: "" };
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        timelineA.push("stopPhoenix");
      }
      if (cmd.includes("MODE=SEEDED")) {
        timelineA.push("opfsSwap");
        assert.ok(cmd.includes("DB_DELETED=1"), "Expected DB_DELETED=1 in opfs swap");
        assert.ok(cmd.includes("demo_dev.db-journal"), "Expected -journal cleanup in opfs swap");
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=0\nSIZE=0\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const initDeletedRes = await ctrlA.initOpfsWorkspace();
  assert.equal(
    initDeletedRes.needsRestart,
    true,
    "needsRestart MUST be true when stopPhoenixProcess fallback ran even with dbDeleted=true"
  );
  assert.equal(initDeletedRes.dbRebound, false);
  const idxStop = timelineA.indexOf("stopPhoenix");
  const idxSwap = timelineA.indexOf("opfsSwap");
  assert.ok(idxStop >= 0 && idxStop < idxSwap, `stopPhoenix MUST precede opfsSwap, got: ${timelineA}`);
  ctrlA.dispose();

  // Case B: deleteDatabase with SQLite when pauseDemoRepo fails -> stopPhoenix BEFORE unlink -> startPhoenixSupervisor
  const timelineB = [];
  let activeMetaWritten = "";
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("tidewave offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        timelineB.push("stopPhoenix");
      }
      if (cmd.includes("demo_dev.db-journal") && cmd.includes("sync")) {
        timelineB.push("unlinkSqlite");
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) activeMetaWritten = Buffer.from(m[1], "base64").toString("utf8");
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        timelineB.push("startSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        timelineB.push("pollReady");
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=0\nSIZE=0\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const delRes = await ctrlB.deleteDatabase({ timeoutMs: 1000 });
  assert.equal(delRes.ok, true);
  assert.equal(JSON.parse(activeMetaWritten).dbDeleted, true);
  const iStopB = timelineB.indexOf("stopPhoenix");
  const iUnlinkB = timelineB.indexOf("unlinkSqlite");
  const iStartB = timelineB.indexOf("startSupervisor");
  assert.ok(
    iStopB >= 0 && iStopB < iUnlinkB && iUnlinkB < iStartB,
    `Expected stopPhoenix -> unlinkSqlite -> startSupervisor, got: ${timelineB}`
  );
  ctrlB.dispose();
});

test("BLOCKER-3: mutex serializes concurrent lifecycle ops, dispose()/isStale() aborts stale VM work, and IDE modules wire waitForOpfsWorkspaceReady", async () => {
  // 1. Mutex serialization check (no overlap between concurrent initOpfsWorkspace and syncWorkspaceToOpfs)
  const events = [];
  let activeExecs = 0;
  let maxConcurrent = 0;

  const ctrlSerial = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      activeExecs += 1;
      maxConcurrent = Math.max(maxConcurrent, activeExecs);
      if (cmd.includes("MODE=SEEDED")) {
        events.push("init:start");
        await new Promise((r) => setTimeout(r, 40));
        events.push("init:end");
        activeExecs -= 1;
        return {
          code: 0,
          stdout: "MODE=SEEDED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("lib/demo/race.ex")) {
        events.push("sync:start");
        await new Promise((r) => setTimeout(r, 15));
        events.push("sync:end");
        activeExecs -= 1;
        return { code: 0, stdout: "", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        activeExecs -= 1;
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=1024\n", stderr: "" };
      }
      activeExecs -= 1;
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await Promise.all([
    ctrlSerial.initOpfsWorkspace(),
    ctrlSerial.syncWorkspaceToOpfs(["lib/demo/race.ex"]),
  ]);
  assert.equal(maxConcurrent, 1, "Mutex MUST prevent overlapping execInVm operations");
  assert.deepEqual(events, ["init:start", "init:end", "sync:start", "sync:end"]);
  ctrlSerial.dispose();

  // 2. Stale/disposed controller aborts mid-initOpfsWorkspace (during pauseDemoRepo) and NEVER touches new VM
  let staleFlag = false;
  let swapTouchedAfterDispose = false;
  let metaTouchedAfterDispose = false;
  let uiCallbacksAfterDispose = 0;
  let releasePause = null;

  const ctrlStale = createWorkspaceDbController({
    isStale: () => staleFlag,
    onDbChange: () => {
      if (staleFlag) uiCallbacksAfterDispose += 1;
    },
    onServerState: () => {
      if (staleFlag) uiCallbacksAfterDispose += 1;
    },
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "s1" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      await new Promise((r) => {
        releasePause = r;
      });
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    },
    execInVm: async (cmd) => {
      if (staleFlag && cmd.includes("MODE=SEEDED")) swapTouchedAfterDispose = true;
      if (staleFlag && cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        metaTouchedAfterDispose = true;
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const initPromise = ctrlStale.initOpfsWorkspace();
  for (let i = 0; i < 40 && !releasePause; i += 1) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.ok(releasePause, "pauseDemoRepo should be awaiting response");

  ctrlStale.scheduleSyncToOpfs(["lib/demo/stale.ex"], 20);
  staleFlag = true;
  ctrlStale.dispose();
  releasePause();

  await assert.rejects(() => initPromise, (err) => err?.code === "WORKSPACE_DISPOSED");
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(swapTouchedAfterDispose, false, "Disposed controller MUST NOT execute OPFS swap");
  assert.equal(metaTouchedAfterDispose, false, "Disposed controller MUST NOT write active_project.json");
  assert.equal(uiCallbacksAfterDispose, 0, "Disposed controller MUST NOT emit stale UI callbacks");

  // 3. Static wiring check in extracted IDE modules for disposal and waitForOpfsWorkspaceReady
  const moduleRegistrySrc = readIdeFile("core/module_registry.js");
  const vmTeardownSrc = readIdeFile("vm/vm_teardown.js");
  const postBootHydrateSrc = readIdeFile("vm/post_boot_hydrate.js");
  const externalImportFlowSrc = readIdeFile("import/external_import_flow.js");
  const workstationChromeSrc = readIdeFile("ui/workstation_chrome.js");
  const dbControlsSrc = readIdeFile("ui/db_controls.js");

  assert.ok(moduleRegistrySrc.includes("function disposeWorkspaceDbInstance()"), "module_registry.js must expose disposeWorkspaceDbInstance");
  assert.ok(vmTeardownSrc.includes("disposeWorkspaceDbInstance()"), "vm_teardown.js must dispose old workspaceDb controller");
  assert.ok(
    postBootHydrateSrc.includes("skipWaitWorkspaceInit: true"),
    "Boot-time restartPhoenixServer in post_boot_hydrate.js must pass skipWaitWorkspaceInit to prevent deadlock"
  );
  assert.match(
    externalImportFlowSrc,
    /async function awaitWorkspaceReadyForGen[\s\S]{0,160}await ctx\.modules\.waitForOpfsWorkspaceReady\(activeGen\)/
  );
  assert.match(
    externalImportFlowSrc,
    /btnImportConfirm\?\.addEventListener\("click",[\s\S]{0,900}await awaitWorkspaceReadyForGen\(myGen\)/
  );
  assert.match(
    workstationChromeSrc,
    /async function applyProjectTemplate[\s\S]{0,900}await ctx\.modules\.waitForOpfsWorkspaceReady\(myGen\)/
  );
  assert.match(
    dbControlsSrc,
    /async function runDbOp[\s\S]{0,500}await modules\.waitForOpfsWorkspaceReady\(myGen\)/
  );
  assert.match(dbControlsSrc, /async function executeResetDatabase[\s\S]{0,120}await runDbOp\(/);
  assert.match(dbControlsSrc, /async function executeDeleteDatabase[\s\S]{0,120}await runDbOp\(/);
});

test("MEDIUM-1: startPostgres strictly validates dbName and prevents command/SQL injection", async () => {
  const validNames = ["example_task_board_dev", "a", "my_app_123"];
  for (const name of validNames) {
    assert.equal(validatePostgresDbName(name), name);
  }

  const maliciousNames = [
    "",
    "foo'; rm -rf / #",
    "foo$(id)",
    "foo`id`",
    "foo; DROP DATABASE postgres;--",
    "UPPER_CASE",
    "1starts_with_digit",
    "has-hyphen",
    "has space",
    "a".repeat(64),
    "foo\nbar",
  ];
  for (const bad of maliciousNames) {
    assert.throws(() => validatePostgresDbName(bad), /Invalid PostgreSQL database name/i);
  }

  let execCount = 0;
  const seenCmds = [];
  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      execCount += 1;
      seenCmds.push(cmd);
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=1024\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(
    () => ctrl.startPostgres({ dbName: "foo'; rm -rf / #" }),
    /Invalid PostgreSQL database name/i
  );
  assert.equal(execCount, 0, "Invalid dbName MUST be rejected BEFORE calling execInVm");

  const ok = await ctrl.startPostgres({ dbName: "clean_app_dev" });
  assert.equal(ok.ok, true);
  assert.ok(seenCmds[0].includes("TARGET_DB='clean_app_dev'"), "Expected shell-quoted TARGET_DB");
  assert.ok(seenCmds[0].includes('-v "dbname=$TARGET_DB"'), "Expected parameterized psql variable binding");
  assert.equal(
    seenCmds[0].includes("datname = 'clean_app_dev'"),
    false,
    "Must NOT interpolate dbName directly into SQL string literal"
  );
  ctrl.dispose();
});

test("MEDIUM-2: fetchInVm forwards second argument init for Tidewave MCP POST calls", async () => {
  const seenCalls = [];
  const ctrl = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
    fetchInVm: async (url, init) => {
      seenCalls.push({ url, init });
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "vm-sid-1" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true, status: "terminated" }) }] },
          }),
      };
    },
  });

  const res = await ctrl.pauseDemoRepo();
  assert.equal(res.ok, true);
  assert.equal(seenCalls.length, 2);
  assert.equal(seenCalls[0].url, "http://127.0.0.1:4000/tidewave/mcp");
  assert.equal(seenCalls[0].init?.method, "POST");
  assert.ok(typeof seenCalls[0].init?.body === "string" && seenCalls[0].init.body.includes("initialize"));
  assert.equal(seenCalls[1].init?.headers?.["Mcp-Session-Id"], "vm-sid-1");
  ctrl.dispose();

  // Verify core/module_registry.js forwards init to expectedVm.fetch(url, init)
  const moduleRegistrySrc = readIdeFile("core/module_registry.js");
  assert.match(
    moduleRegistrySrc,
    /fetchInVm:\s*async\s*\(url,\s*init\)\s*=>[\s\S]{0,160}expectedVm\.fetch\(url,\s*init\)/,
    "module_registry.js fetchInVm MUST forward init argument to vm.fetch(url, init)"
  );
});

test("MEDIUM-3: restartPhoenixServer accepts and forwards needCompile cleanly", async () => {
  const launchCmds = [];
  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("phx-server-loop") && cmd.includes("phx_need_compile")) {
        launchCmds.push(cmd);
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const r1 = await ctrl.restartPhoenix({ fetchDeps: false, needCompile: true });
  assert.equal(r1.ok, true);
  assert.ok(launchCmds[0].includes("touch '/tmp/phx_need_compile'"));

  const r2 = await ctrl.restartPhoenix({ fetchDeps: false, needCompile: false });
  assert.equal(r2.ok, true);
  assert.ok(launchCmds[1].includes("rm -f '/tmp/phx_need_compile'"));
  ctrl.dispose();

  const lifecycleSrc = readIdeFile("vm/phoenix_lifecycle.js");
  const hydrateSrc = readIdeFile("vm/post_boot_hydrate.js");
  assert.match(
    lifecycleSrc,
    /async function restartPhoenixServerUnlocked\(\{[\s\S]{0,160}needCompile = false[\s\S]{0,2400}wdb\.restartPhoenix\(\{[\s\S]{0,200}needCompile: Boolean\(needCompile \|\| fetchDeps\)/
  );
  assert.match(
    lifecycleSrc,
    /ctx\.\$\("btn-restart-server"\)\?\.addEventListener\("click",[\s\S]{0,140}needCompile: true/
  );
  assert.match(
    lifecycleSrc,
    /ctx\.\$\("btn-mp-restart-phoenix"\)\?\.addEventListener\("click",[\s\S]{0,160}needCompile: true/
  );
  assert.match(
    hydrateSrc,
    /const needCompile = initRes\.appBuildCached\s*\?\s*Boolean\(initRes\.needsRecompile\)\s*:\s*Boolean\(initRes\.needsRecompile \|\| initRes\.configChanged \|\| initRes\.codeChanged\)/
  );
});

test("MEDIUM-4: applyTemplate and resetDatabase roll back cleanly and restart supervisor on post-stop failure", async () => {
  // 1. applyTemplate("blank-sqlite") post-stop failure (mix ecto.migrate fails)
  const tplActions = [];
  const ctrlTpl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("phx_fullsync_list")) tplActions.push("syncPrevToOpfs");
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) tplActions.push("stopPhoenix");
      if (cmd.includes("rm -rf /workspace/app/lib ") || cmd.includes('rm -rf -- "$WORKSPACE_APP/lib"')) tplActions.push("wipeAllLib");
      if (cmd.includes("phx_rollback_list")) tplActions.push("rollbackRestoreFromOpfs");
      if (cmd.includes("touch '/tmp/phx_need_compile'") && cmd.includes("rm -f '/tmp/phx_restarting'")) {
        tplActions.push("rollbackStartSupervisorWithCompile");
      }
      if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("mix ecto.create && mix ecto.migrate")) {
        tplActions.push("migrateFail");
        return { code: 1, stdout: "", stderr: "migration boom" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const beforeTpl = ctrlTpl.getActiveProject();
  await ctrlTpl.initOpfsWorkspace();
  tplActions.length = 0;
  await assert.rejects(() => ctrlTpl.applyTemplate("blank-sqlite"), /migration boom/);
  assert.deepEqual(ctrlTpl.getActiveProject(), beforeTpl, "activeProject must revert to prevProject");
  assert.ok(tplActions.includes("syncPrevToOpfs"), "Must sync prevProject to OPFS before stopping Phoenix");
  assert.ok(tplActions.includes("wipeAllLib"), "Inline blank template must wipe all of /workspace/app/lib");
  assert.ok(tplActions.includes("rollbackRestoreFromOpfs"), "Post-stop failure must restore workspace from prevProject OPFS");
  assert.ok(
    tplActions.includes("rollbackStartSupervisorWithCompile"),
    "Post-stop failure must clear PHX_RESTART_FLAG and restart Phoenix supervisor with needCompile=true"
  );
  assert.ok(
    tplActions.indexOf("migrateFail") < tplActions.indexOf("rollbackRestoreFromOpfs") &&
      tplActions.indexOf("rollbackRestoreFromOpfs") < tplActions.indexOf("rollbackStartSupervisorWithCompile"),
    `Wrong rollback order: ${tplActions}`
  );
  ctrlTpl.dispose();

  // 2. resetDatabase() post-stop failure (mix ecto.migrate fails)
  const resetActions = [];
  const ctrlReset = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) resetActions.push("stopPhoenix");
      if (cmd.includes("ecto.create") && cmd.includes("ecto.migrate")) {
        resetActions.push("migrateFail");
        return { code: 1, stdout: "", stderr: "seed crash" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        resetActions.push("restartSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(() => ctrlReset.resetDatabase(), /seed crash/);
  assert.ok(
    resetActions.indexOf("stopPhoenix") >= 0 &&
      resetActions.indexOf("stopPhoenix") < resetActions.indexOf("migrateFail") &&
      resetActions.indexOf("migrateFail") < resetActions.indexOf("restartSupervisor"),
    `Expected stopPhoenix -> migrateFail -> restartSupervisor, got: ${resetActions}`
  );
  ctrlReset.dispose();

  // 3. Real POSIX sh -e test proving inline blank template prep wipes arbitrary stale modules under lib/demo and lib/demo_web
  const tmpBlank = fs.mkdtempSync(path.join(os.tmpdir(), "phx-blank-wipe-"));
  try {
    const ws = path.join(tmpBlank, "workspace", "app");
    fs.mkdirSync(path.join(ws, "lib", "demo", "custom_ctx"), { recursive: true });
    fs.mkdirSync(path.join(ws, "lib", "other_ns"), { recursive: true });
    fs.mkdirSync(path.join(ws, "lib", "demo_web", "live"), { recursive: true });
    fs.mkdirSync(path.join(ws, "lib", "demo_web", "controllers"), { recursive: true });
    fs.mkdirSync(path.join(ws, "lib", "demo_web", "components", "layouts"), { recursive: true });
    fs.mkdirSync(path.join(ws, "priv", "repo", "migrations"), { recursive: true });
    fs.writeFileSync(path.join(ws, "lib", "demo_web.ex"), "defmodule DemoWeb do end");
    fs.writeFileSync(path.join(ws, "lib", "demo_web", "endpoint.ex"), "defmodule DemoWeb.Endpoint do end");
    fs.writeFileSync(path.join(ws, "lib", "demo_web", "router.ex"), "defmodule DemoWeb.Router do end");
    fs.writeFileSync(path.join(ws, "lib", "demo", "custom_ctx", "stale.ex"), "defmodule Demo.Stale do end");
    fs.writeFileSync(path.join(ws, "lib", "other_ns", "stale.ex"), "defmodule OtherNs.Stale do end");
    fs.writeFileSync(path.join(ws, "lib", "demo_web", "live", "stale_live.ex"), "defmodule DemoWeb.StaleLive do end");
    fs.writeFileSync(path.join(ws, "priv", "repo", "migrations", "001_old.exs"), "# old");

    let capturedPrepScript = "";
    const ctrlCapture = createWorkspaceDbController({
      execInVm: async (cmd) => {
        if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
        if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
          return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
        }
        if (cmd.includes('_keep_tmp="/tmp/phx_blank_keep.$$"')) {
          capturedPrepScript = cmd;
          return { code: 1, stdout: "", stderr: "stop after capture" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    await assert.rejects(() => ctrlCapture.applyTemplate("blank-sqlite"), /stop after capture/);
    ctrlCapture.dispose();
    assert.ok(capturedPrepScript.length > 0, "Expected to capture inline blank prep script");

    const sandboxed = capturedPrepScript
      .replaceAll("/opt/phx/app", path.join(tmpBlank, "no_opt_phx_app"))
      .replaceAll("/workspace/app", ws);
    const runRes = spawnSync("sh", ["-e", "-c", sandboxed], { encoding: "utf8" });
    assert.equal(runRes.status, 0, `Inline blank prep script failed: ${runRes.stderr}`);
    assert.equal(fs.existsSync(path.join(ws, "lib", "demo", "custom_ctx", "stale.ex")), false);
    assert.equal(fs.existsSync(path.join(ws, "lib", "other_ns", "stale.ex")), false);
    assert.equal(fs.existsSync(path.join(ws, "lib", "demo_web", "live", "stale_live.ex")), false);
    assert.equal(fs.existsSync(path.join(ws, "priv", "repo", "migrations", "001_old.exs")), false);
    assert.equal(fs.existsSync(path.join(ws, "lib", "demo_web.ex")), true);
    assert.equal(fs.existsSync(path.join(ws, "lib", "demo_web", "endpoint.ex")), true);
    assert.equal(fs.existsSync(path.join(ws, "lib", "demo_web", "router.ex")), true);
  } finally {
    fs.rmSync(tmpBlank, { recursive: true, force: true });
  }
});

test("MEDIUM-5: ensure_dir_replacing_files handles file-to-dir and dir-to-file replacement under real POSIX sh -e", () => {
  const opfsSyncSrc = readIdeFile("workspace/opfs_sync.js");
  const opfsSeedShSrc = readIdeFile("workspace/opfs_seed_sh.js");
  assert.ok(
    opfsSyncSrc.includes('ensure_dir_replacing_files "$WORKSPACE_APP" "$_rel"') &&
      opfsSeedShSrc.includes('ensure_dir_replacing_files "$WORKSPACE_APP" "$_rel"')
  );
  assert.ok(opfsSyncSrc.includes('ensure_dir_replacing_files "$PROJ_DIR" "$_rel"'));

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-medium5-"));
  try {
    const realTmp = fs.realpathSync(tmpRoot);
    const srcRoot = path.join(realTmp, "src");
    const dstRoot = path.join(realTmp, "dst");
    const outsideRoot = path.join(realTmp, "outside");
    fs.mkdirSync(srcRoot, { recursive: true });
    fs.mkdirSync(dstRoot, { recursive: true });
    fs.mkdirSync(outsideRoot, { recursive: true });

    // Scenario 1: File-to-Directory replacement
    fs.mkdirSync(path.join(dstRoot, "lib"), { recursive: true });
    fs.writeFileSync(path.join(dstRoot, "lib", "foo"), "OLD_REGULAR_FILE");
    fs.mkdirSync(path.join(srcRoot, "lib", "foo", "sub"), { recursive: true });
    fs.writeFileSync(path.join(srcRoot, "lib", "foo", "sub", "bar.ex"), "defmodule Bar do end");

    // Scenario 2: Directory-to-File replacement
    fs.mkdirSync(path.join(dstRoot, "lib", "baz", "nested"), { recursive: true });
    fs.writeFileSync(path.join(dstRoot, "lib", "baz", "nested", "old.ex"), "OLD_DIR_CHILD");
    fs.writeFileSync(path.join(srcRoot, "lib", "baz"), "NOW_A_REGULAR_FILE");

    // Scenario 3: Symlink inside dst pointing outside MUST NOT be traversed or modify outside dir
    fs.writeFileSync(path.join(outsideRoot, "keep.txt"), "UNTOUCHED");
    fs.symlinkSync(outsideRoot, path.join(dstRoot, "lib", "evil_link"));
    fs.mkdirSync(path.join(srcRoot, "lib", "evil_link", "nested"), { recursive: true });
    fs.writeFileSync(path.join(srcRoot, "lib", "evil_link", "nested", "pwn.ex"), "BAD");

    const env = makePosixShEnv(realTmp);
    const syncScript = `
      set -e
      SRC=${JSON.stringify(srcRoot)}
      DST=${JSON.stringify(dstRoot)}
      ${WORKSPACE_SYNC_HELPERS_SH}

      _list="/tmp/phx_m5_test_$$"
      trap 'rm -f "$_list"' EXIT

      list_project_dirs "$SRC" > "$_list"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if is_safe_contained_path "$SRC" "$_rel" && is_safe_contained_path "$DST" "$_rel"; then
          ensure_dir_replacing_files "$DST" "$_rel"
        fi
      done < "$_list"

      list_project_files "$SRC" > "$_list"
      while IFS= read -r _entry; do
        _rel="\${_entry#./}"
        [ -n "$_rel" ] || continue
        if is_excluded_rel "$_rel"; then continue; fi
        if ! is_safe_contained_path "$SRC" "$_rel" || ! is_safe_contained_path "$DST" "$_rel"; then
          continue
        fi
        copy_file_atomic_safe "$SRC" "$DST" "$_rel" || true
      done < "$_list"

      rm -f "$_list"
      trap - EXIT
    `;

    const res = spawnSync("sh", ["-e", "-c", syncScript], { env, encoding: "utf8" });
    assert.equal(res.status, 0, `POSIX sh -e sync script failed: ${res.stderr}`);

    assert.equal(fs.statSync(path.join(dstRoot, "lib", "foo")).isDirectory(), true);
    assert.equal(
      fs.readFileSync(path.join(dstRoot, "lib", "foo", "sub", "bar.ex"), "utf8"),
      "defmodule Bar do end"
    );
    assert.equal(fs.statSync(path.join(dstRoot, "lib", "baz")).isFile(), true);
    assert.equal(fs.readFileSync(path.join(dstRoot, "lib", "baz"), "utf8"), "NOW_A_REGULAR_FILE");
    assert.equal(fs.existsSync(path.join(outsideRoot, "nested")), false);
    assert.equal(fs.readFileSync(path.join(outsideRoot, "keep.txt"), "utf8"), "UNTOUCHED");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("R3 COLD BLOCKER-1 + LOW-3: non-default template / edited application.ex / pruned .ex forces pre-stop, _build/demo wipe, needsRestart and needsRecompile", async () => {
  // Case A: return visit with blank-sqlite (non-default template) stops Phoenix BEFORE restore
  const timelineA = [];
  const blankMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Blank LiveView App",
    template: "blank-sqlite",
    dbEngine: "sqlite",
    dbDeleted: false,
  });
  let pauseCalledA = false;
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => {
      pauseCalledA = true;
      throw new Error("should not call pauseDemoRepo when Phoenix stopped before restore");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: blankMeta, stderr: "" };
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        timelineA.push("stopPhoenix");
      }
      if (cmd.includes("MODE=SEEDED")) {
        timelineA.push("opfsRestore");
        assert.ok(cmd.includes("NON_DEFAULT_TPL=1"), "Expected NON_DEFAULT_TPL=1 for blank-sqlite");
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (cmd.includes("rm -rf /workspace/app/_build/dev/lib/demo")) {
        timelineA.push("wipeDemoBuild");
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const resA = await ctrlA.initOpfsWorkspace();
  assert.equal(pauseCalledA, false, "Should stop Phoenix directly rather than pausing Demo.Repo on non-default template");
  assert.equal(resA.needsRecompile, true);
  assert.equal(resA.needsRestart, true);
  assert.equal(resA.supervisionChanged, true);
  assert.equal(resA.stoppedPhoenixBeforeRestore, true);
  assert.deepEqual(
    timelineA,
    ["stopPhoenix", "opfsRestore", "wipeDemoBuild"],
    `Expected stopPhoenix -> opfsRestore -> wipeDemoBuild, got: ${timelineA}`
  );
  ctrlA.dispose();

  // Case B: default example-sqlite where SUPERVISION_CHANGED=1 is discovered during restore
  const timelineB = [];
  let resumeCalledB = false;
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "r3-b1" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      const code = body.params?.arguments?.code || "";
      if (code.includes("terminate_child")) timelineB.push("pauseDemoRepo");
      if (code.includes("restart_child")) resumeCalledB = true;
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        timelineB.push("opfsRestore");
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        timelineB.push("stopPhoenix");
      }
      if (cmd.includes("rm -rf /workspace/app/_build/dev/lib/demo")) {
        timelineB.push("wipeDemoBuild");
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const resB = await ctrlB.initOpfsWorkspace();
  assert.equal(resB.supervisionChanged, true);
  assert.equal(resB.needsRecompile, true);
  assert.equal(resB.needsRestart, true);
  assert.equal(resumeCalledB, false, "Must NOT call resumeDemoRepo after stopping Phoenix for supervision change");
  assert.deepEqual(
    timelineB,
    ["pauseDemoRepo", "opfsRestore", "stopPhoenix", "wipeDemoBuild"],
    `Expected pauseDemoRepo -> opfsRestore -> stopPhoenix -> wipeDemoBuild, got: ${timelineB}`
  );
  ctrlB.dispose();

  // Case C: Real POSIX sh -e test proving restore script sets SUPERVISION_CHANGED=1 on application.ex edit or pruned .ex
  let capturedRestoreScript = "";
  const ctrlCapture = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        capturedRestoreScript = cmd;
        return {
          code: 0,
          stdout: "MODE=SEEDED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=0\nSIZE=0\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlCapture.initOpfsWorkspace();
  ctrlCapture.dispose();
  assert.ok(capturedRestoreScript.length > 0, "Expected to capture OPFS restore shell script");

  const tmpSup = fs.mkdtempSync(path.join(os.tmpdir(), "phx-r3-sup-"));
  try {
    const realTmp = fs.realpathSync(tmpSup);
    const env = makePosixShEnv(realTmp);
    const runRestoreScenario = (setupFn) => {
      const caseDir = fs.mkdtempSync(path.join(realTmp, "case-"));
      const ws = path.join(caseDir, "ws");
      const proj = path.join(caseDir, "proj");
      const sqlDir = path.join(caseDir, "sqlite");
      const sqlDb = path.join(sqlDir, "demo.db");
      fs.mkdirSync(path.join(ws, "lib", "demo"), { recursive: true });
      fs.mkdirSync(path.join(ws, "lib", "demo_web", "live"), { recursive: true });
      fs.mkdirSync(path.join(proj, "lib", "demo"), { recursive: true });
      fs.mkdirSync(path.join(proj, "lib", "demo_web", "live"), { recursive: true });
      fs.mkdirSync(sqlDir, { recursive: true });
      fs.writeFileSync(path.join(ws, "mix.exs"), "mix1");
      fs.writeFileSync(path.join(proj, "mix.exs"), "mix1");
      fs.writeFileSync(path.join(ws, "lib", "demo", "application.ex"), "app_v1");
      fs.writeFileSync(path.join(proj, "lib", "demo", "application.ex"), "app_v1");
      fs.writeFileSync(path.join(ws, "lib", "demo", "board_state.ex"), "board_v1");
      fs.writeFileSync(path.join(proj, "lib", "demo", "board_state.ex"), "board_v1");
      fs.writeFileSync(path.join(ws, "lib", "demo_web", "live", "home_live.ex"), "home_v1");
      fs.writeFileSync(path.join(proj, "lib", "demo_web", "live", "home_live.ex"), "home_v1");
      setupFn({ ws, proj });
      const sandboxed = capturedRestoreScript
        .replaceAll("'/workspace/app'", JSON.stringify(ws))
        .replaceAll("'/data/projects/example_task_board'", JSON.stringify(proj))
        .replaceAll("'/data/databases/sqlite/example_task_board_dev.db'", JSON.stringify(sqlDb))
        .replaceAll("'/data/databases/sqlite'", JSON.stringify(sqlDir))
        .replaceAll("/opt/phx/app/mix.exs", path.join(caseDir, "no_opt_mix.exs"));
      const r = spawnSync("sh", ["-e", "-c", sandboxed], { env, encoding: "utf8" });
      assert.equal(r.status, 0, `Restore script failed: ${r.stderr}`);
      return r.stdout;
    };

    const outHomeOnly = runRestoreScenario(({ proj }) => {
      fs.writeFileSync(path.join(proj, "lib", "demo_web", "live", "home_live.ex"), "home_v2");
    });
    assert.ok(outHomeOnly.includes("CODE_CHANGED=1"));
    assert.ok(outHomeOnly.includes("SUPERVISION_CHANGED=0"), `Regular LiveView edit should keep SUPERVISION_CHANGED=0: ${outHomeOnly}`);

    const outAppEdit = runRestoreScenario(({ proj }) => {
      fs.writeFileSync(path.join(proj, "lib", "demo", "application.ex"), "app_v2");
    });
    assert.ok(outAppEdit.includes("SUPERVISION_CHANGED=1"), `Editing application.ex must set SUPERVISION_CHANGED=1: ${outAppEdit}`);

    const outPrunedEx = runRestoreScenario(({ proj }) => {
      fs.rmSync(path.join(proj, "lib", "demo", "board_state.ex"));
    });
    assert.ok(outPrunedEx.includes("SUPERVISION_CHANGED=1"), `Pruning lib/demo/board_state.ex must set SUPERVISION_CHANGED=1: ${outPrunedEx}`);
  } finally {
    fs.rmSync(tmpSup, { recursive: true, force: true });
  }
});

test("R3 CONTEXT M-1: initOpfsWorkspace failure in persistActiveProjectMeta restarts Phoenix supervisor or resumes Demo.Repo cleanly", async () => {
  // Case A: stopPhoenixForSqlite ran, then persistActiveProjectMeta fails -> restart supervisor and clear PHX_RESTART_FLAG
  const actionsA = [];
  const ctrlA = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        actionsA.push("stopPhoenix");
      }
      if (cmd.includes("MODE=SEEDED")) {
        actionsA.push("opfsSwap");
        return {
          code: 0,
          stdout: "MODE=SEEDED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        actionsA.push("persistMetaFail");
        return { code: 1, stdout: "", stderr: "disk full on active_project.json" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        actionsA.push("recoverStartSupervisor");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(() => ctrlA.initOpfsWorkspace(), /disk full on active_project\.json/);
  assert.deepEqual(
    actionsA,
    ["stopPhoenix", "opfsSwap", "persistMetaFail", "stopPhoenix", "recoverStartSupervisor"],
    `Expected defensive stopPhoenix + supervisor recovery after persistActiveProjectMeta failure, got: ${actionsA}`
  );
  ctrlA.dispose();

  // Case B: repoPaused succeeded, resumeDemoRepo failed (dbRebound=false), then persistActiveProjectMeta threw -> retry resumeDemoRepo in catch
  let resumeAttempts = 0;
  const ctrlB = createWorkspaceDbController({
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "r3-m1" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      const code = body.params?.arguments?.code || "";
      if (code.includes("restart_child")) {
        resumeAttempts += 1;
        if (resumeAttempts === 1) {
          throw new Error("transient mcp glitch");
        }
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    },
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=SEEDED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        return { code: 1, stdout: "", stderr: "meta write failed" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(() => ctrlB.initOpfsWorkspace(), /meta write failed/);
  assert.equal(resumeAttempts, 2, "Catch block must retry resumeDemoRepo when repoPaused && !dbRebound");
  ctrlB.dispose();
});

test("R3 COLD BLOCKER-2 + CONTEXT M-2 + COLD MEDIUM-5 + COLD LOW-2: atomic template commit-after-restart, WAL backup, standalone restart recovery, and switchProject rollback", async () => {
  // 1. applyTemplate failing during _restartPhoenixInternal
  const timeline = [];
  let wroteNextProjectMeta = false;
  let syncedNextTemplateToOpfs = false;
  let afterDepsFail = false;

  const ctrlTplFail = createWorkspaceDbController({
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "r3-b2" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      const code = body.params?.arguments?.code || "";
      if (code.includes("PRAGMA wal_checkpoint(TRUNCATE)")) {
        timeline.push("checkpointSqliteViaRepo");
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    },
    execInVm: async (cmd) => {
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=2048\n", stderr: "" };
      }
      if (cmd.includes("phx_fullsync_list")) {
        if (afterDepsFail) syncedNextTemplateToOpfs = true;
        timeline.push("syncToOpfs");
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        timeline.push("stopPhoenix");
      }
      if (cmd.includes('sqlite3 "$SRC" ".backup')) {
        timeline.push("sqliteWalBackup");
      }
      if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (cmd.includes("[ -d /workspace/app/deps/postgrex ]")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (/mix (?:do )?deps\.get/.test(cmd) && cmd.includes("compile")) {
        timeline.push("depsGetFail");
        afterDepsFail = true;
        return { code: 1, stdout: "", stderr: "hex offline boom" };
      }
      if (cmd.includes("phx_rollback_list")) {
        timeline.push("rollbackRestoreFromOpfs");
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) {
          const meta = JSON.parse(Buffer.from(m[1], "base64").toString("utf8"));
          if (meta.template === "blank-postgres") wroteNextProjectMeta = true;
          timeline.push(`persistMeta:${meta.template}`);
        }
      }
      if (cmd.includes("touch '/tmp/phx_need_compile'") && cmd.includes("rm -f '/tmp/phx_restarting'")) {
        timeline.push("rollbackStartSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const prevProj = ctrlTplFail.getActiveProject();
  await assert.rejects(() => ctrlTplFail.applyTemplate("blank-postgres"), /mix deps\.get \/ compile exited with code 1/);
  assert.deepEqual(ctrlTplFail.getActiveProject(), prevProj, "activeProject must revert to prevProject");
  assert.equal(wroteNextProjectMeta, false, "MUST NOT persist nextProject meta before restart succeeds");
  assert.equal(syncedNextTemplateToOpfs, false, "MUST NOT overwrite OPFS project dir with failed template");
  assert.ok(timeline.includes("checkpointSqliteViaRepo"), "Must checkpoint SQLite WAL before stopping Phoenix");
  assert.ok(timeline.includes("sqliteWalBackup"), "Must take sqlite3 .backup after stopping Phoenix");
  assert.ok(
    timeline.indexOf("checkpointSqliteViaRepo") < timeline.indexOf("stopPhoenix") &&
      timeline.indexOf("stopPhoenix") < timeline.indexOf("sqliteWalBackup") &&
      timeline.indexOf("depsGetFail") < timeline.indexOf("rollbackRestoreFromOpfs") &&
      timeline.indexOf("rollbackRestoreFromOpfs") < timeline.indexOf("rollbackStartSupervisor"),
    `Unexpected timeline order: ${timeline}`
  );
  ctrlTplFail.dispose();

  // 2. applyTemplate failing in _syncWorkspaceToOpfsInternal BEFORE committed = true (Cold L-3)
  let syncCalls = 0;
  let supervisorStarts = 0;
  const ctrlPostCommit = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (cmd.includes("phx_fullsync_list")) {
        syncCalls += 1;
        if (syncCalls === 2) {
          return { code: 1, stdout: "", stderr: "opfs sync quota error" };
        }
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        supervisorStarts += 1;
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=1024\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlPostCommit.initOpfsWorkspace();
  syncCalls = 0;
  supervisorStarts = 0;
  await assert.rejects(() => ctrlPostCommit.applyTemplate("blank-sqlite"), /opfs sync quota error/);
  assert.equal(
    ctrlPostCommit.getActiveProject().template,
    "example-sqlite",
    "activeProject must revert to prevProject when post-restart OPFS sync fails before commit"
  );
  assert.equal(
    supervisorStarts,
    2,
    "Rollback after OPFS sync failure must stop next template and restart prevProject supervisor cleanly"
  );
  ctrlPostCommit.dispose();

  // 3. Standalone restartPhoenix failure on mix deps.get must restart supervisor best-effort
  const standaloneEvents = [];
  const standaloneStates = [];
  const ctrlStandalone = createWorkspaceDbController({
    onServerState: (s) => standaloneStates.push(s),
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) standaloneEvents.push("stopPhoenix");
      if (/mix (?:do )?deps\.get/.test(cmd) && cmd.includes("compile")) {
        standaloneEvents.push("depsFail");
        return { code: 1, stdout: "", stderr: "compile error" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        standaloneEvents.push("recoverSupervisor");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const failRestart = await ctrlStandalone.restartPhoenix({ fetchDeps: true });
  assert.equal(failRestart.ok, false);
  assert.equal(standaloneStates[standaloneStates.length - 1], "error");
  assert.deepEqual(
    standaloneEvents,
    ["stopPhoenix", "depsFail", "stopPhoenix", "recoverSupervisor"],
    `Standalone restartPhoenix failure must defensively stop and recover supervisor: ${standaloneEvents}`
  );
  ctrlStandalone.dispose();

  // 4. switchProject (Context M-1): stops Phoenix before wiping _build, defers active_project.json commit, reverts cleanly
  const swEvents = [];
  const ctrlSw = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) swEvents.push("stopPhoenix");
      if (cmd.includes("rm -rf /workspace/app/_build/dev/lib/demo")) swEvents.push("wipeDemoBuild");
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) {
          const meta = JSON.parse(Buffer.from(m[1], "base64").toString("utf8"));
          swEvents.push(`meta:${meta.slug}`);
        }
      }
      if (cmd.includes("MODE=SEEDED")) {
        swEvents.push("initFail");
        return { code: 1, stdout: "", stderr: "corrupt target project" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        swEvents.push("restartSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await assert.rejects(() => ctrlSw.switchProject("other_app"), /corrupt target project/);
  assert.equal(ctrlSw.getActiveProject().slug, "example_task_board");
  assert.equal(
    swEvents.includes("meta:other_app"),
    false,
    `switchProject must NOT write target active_project.json before restart succeeds: ${swEvents}`
  );
  assert.equal(
    swEvents.filter((e) => e === "restartSupervisor").length,
    1,
    `switchProject failure must spawn exactly ONE rollback supervisor (zero dual supervisor): ${swEvents}`
  );
  assert.ok(
    swEvents.indexOf("stopPhoenix") >= 0 &&
      swEvents.indexOf("stopPhoenix") < swEvents.indexOf("wipeDemoBuild") &&
      swEvents.indexOf("wipeDemoBuild") < swEvents.indexOf("initFail") &&
      swEvents.indexOf("initFail") < swEvents.indexOf("meta:example_task_board") &&
      swEvents.indexOf("meta:example_task_board") < swEvents.lastIndexOf("restartSupervisor"),
    `Unexpected switchProject rollback order: ${swEvents}`
  );
  ctrlSw.dispose();
});

test("R3 COLD MEDIUM-1 and MEDIUM-2: blank-postgres backs up and drops+recreates DB; deleted Postgres DB is never resurrected", async () => {
  // Case A: Re-applying blank-postgres on an existing Postgres project dumps backup -> drops+recreates -> restores on failure -> cleans backup in finally
  const pgTimeline = [];
  const pgMeta = JSON.stringify({
    slug: "my_pg_app",
    name: "PG App",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: false,
  });

  const ctrlPg = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: pgMeta, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      if (cmd.includes("pg_dump") && cmd.includes("/tmp/phx_prev_pg_backup.sql")) {
        pgTimeline.push("pgDumpBackup");
      } else if (cmd.includes("pg-drop-db") && cmd.includes("pg-ensure-db") && !cmd.includes("/tmp/phx_prev_pg_backup.sql")) {
        pgTimeline.push("pgDropAndRecreate");
      } else if (cmd.includes("psql") && cmd.includes("-d \"$TARGET_DB\" -f '/tmp/phx_prev_pg_backup.sql'")) {
        pgTimeline.push("pgRollbackRestore");
      } else if (cmd.includes("rm -f") && cmd.includes("'/tmp/phx_prev_pg_backup.sql'")) {
        pgTimeline.push("pgBackupCleanup");
      }
      if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (cmd.includes("[ -d /workspace/app/deps/postgrex ]")) return { code: 0, stdout: "YES\n", stderr: "" };
      if (cmd.includes("mix compile && mix ecto.migrate")) {
        pgTimeline.push("pgMigrateFail");
        return { code: 1, stdout: "", stderr: "pg migration boom" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await ctrlPg.initOpfsWorkspace();
  await assert.rejects(() => ctrlPg.applyTemplate("blank-postgres"), /pg migration boom/);
  assert.deepEqual(
    pgTimeline,
    ["pgDumpBackup", "pgDropAndRecreate", "pgMigrateFail", "pgRollbackRestore", "pgBackupCleanup"],
    `Expected pgDumpBackup -> pgDropAndRecreate -> pgMigrateFail -> pgRollbackRestore -> pgBackupCleanup, got: ${pgTimeline}`
  );
  ctrlPg.dispose();

  // Case B: Deleted Postgres DB MUST NOT be resurrected by startPostgres() or downloadDatabase()
  const deletedPgMeta = JSON.stringify({
    slug: "my_pg_app",
    name: "PG App",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: true,
  });
  let sawEnsureDb = false;
  let startPgCalledDuringDownload = false;
  let inDownloadPhase = false;

  const ctrlDelPg = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: deletedPgMeta, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) {
        if (inDownloadPhase) startPgCalledDuringDownload = true;
        if (cmd.includes("pg-ensure-db")) sawEnsureDb = true;
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=0\nSIZE=0\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await ctrlDelPg.initOpfsWorkspace();
  await ctrlDelPg.startPostgres();
  assert.equal(sawEnsureDb, false, "startPostgres() with default args MUST NOT run pg-ensure-db when dbDeleted=true");

  inDownloadPhase = true;
  await assert.rejects(() => ctrlDelPg.downloadDatabase(), /Database has been deleted/);
  assert.equal(startPgCalledDuringDownload, false, "downloadDatabase() MUST throw immediately without starting Postgres when dbDeleted=true");
  ctrlDelPg.dispose();

  const dbControlsSrc = readIdeFile("ui/db_controls.js");
  assert.ok(
    dbControlsSrc.includes("wdb.switchDatabaseEngine(targetEngine") ||
      dbControlsSrc.includes("wdb.startPostgres({ ensureDb: !wdb.getActiveProject?.()?.dbDeleted })"),
    "db_controls.js database switch wiring must route through wdb.switchDatabaseEngine or guarded wdb.startPostgres"
  );
});

test("Context M-1: _switchProjectInternal defers active_project.json commit, rolls back cleanly on restart failure, and never spawns dual supervisors", async () => {
  const events = [];
  const states = [];
  const targetMetaJson = JSON.stringify({
    slug: "target_proj",
    name: "Target App",
    template: "blank-sqlite",
    dbEngine: "sqlite",
    dbDeleted: false,
  });

  const ctrl = createWorkspaceDbController({
    onServerState: (s) => states.push(s),
    execInVm: async (cmd) => {
      if (cmd.includes("target_proj/.phx_project.json")) {
        return { code: 0, stdout: targetMetaJson, stderr: "" };
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        events.push("stopPhoenix");
      }
      if (cmd.includes("MODE=SEEDED")) {
        events.push("initOpfsTarget");
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=1\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (/mix (?:do )?deps\.get/.test(cmd) && cmd.includes("compile")) {
        events.push("targetDepsFail");
        return { code: 1, stdout: "", stderr: "target deps failure" };
      }
      if (cmd.includes("phx_rollback_list")) {
        events.push("rollbackRestorePrev");
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        const m = /printf '%s' '([^']+)' \| base64 -d/.exec(cmd);
        if (m) {
          const meta = JSON.parse(Buffer.from(m[1], "base64").toString("utf8"));
          events.push(`persistMeta:${meta.slug}`);
        }
      }
      if (cmd.includes("touch '/tmp/phx_need_compile'") && cmd.includes("rm -f '/tmp/phx_restarting'")) {
        events.push("startSupervisorWithCompile");
      } else if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        events.push("startSupervisorNoCompile");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(() => ctrl.switchProject("target_proj"), /mix deps\.get \/ compile exited with code 1/);
  assert.equal(ctrl.getActiveProject().slug, "example_task_board");
  assert.equal(events.includes("persistMeta:target_proj"), false, "Must NEVER persist targetMeta before restart succeeds");
  assert.equal(
    events.filter((e) => e === "startSupervisorWithCompile" || e === "startSupervisorNoCompile").length,
    1,
    `Must spawn exactly 1 rollback supervisor (no dual supervisor): ${events}`
  );
  assert.ok(
    events.indexOf("targetDepsFail") < events.indexOf("rollbackRestorePrev") &&
      events.indexOf("rollbackRestorePrev") < events.indexOf("persistMeta:example_task_board") &&
      events.indexOf("persistMeta:example_task_board") < events.indexOf("startSupervisorWithCompile"),
    `Unexpected rollback timeline: ${events}`
  );
  assert.equal(states.at(-1), "ready", "Recovered Phoenix must transition server state back to ready");
  ctrl.dispose();
});

test("Context M-2: _initOpfsWorkspaceInternal sets needCompile=true when _build/dev/lib/demo was wiped before persistActiveProjectMeta failure", async () => {
  const events = [];
  const meta = JSON.stringify({
    slug: "custom_tpl_app",
    name: "Custom App",
    template: "blank-sqlite",
    dbEngine: "sqlite",
    dbDeleted: false,
  });

  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: meta, stderr: "" };
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        events.push("stopPhoenix");
      }
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (cmd.includes("rm -rf /workspace/app/_build/dev/lib/demo")) {
        events.push("wipeDemoBuild");
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        events.push("persistMetaFail");
        return { code: 1, stdout: "", stderr: "quota exceeded" };
      }
      if (cmd.includes("touch '/tmp/phx_need_compile'") && cmd.includes("rm -f '/tmp/phx_restarting'")) {
        events.push("recoverWithNeedCompile");
      } else if (cmd.includes("rm -f '/tmp/phx_need_compile'") && cmd.includes("rm -f '/tmp/phx_restarting'")) {
        events.push("recoverWithoutCompile");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await assert.rejects(() => ctrl.initOpfsWorkspace(), /quota exceeded/);
  assert.ok(events.includes("wipeDemoBuild"), "Should wipe stale demo build on non-default template");
  assert.ok(events.includes("recoverWithNeedCompile"), `Must restart supervisor with needCompile=true after wipeDemoBuild: ${events}`);
  assert.equal(events.includes("recoverWithoutCompile"), false);
  ctrl.dispose();

  // Also verify failed stopPhoenixProcess triggers PHX_RESTART_FLAG cleanup / recovery
  const stopFailEvents = [];
  const ctrlStopFail = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: meta, stderr: "" };
      }
      if (cmd.includes("pkill -TERM") && cmd.includes("phx_restarting")) {
        stopFailEvents.push("stopFail");
        throw new Error("stop command interrupted");
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'")) {
        stopFailEvents.push("restartFlagCleaned");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await assert.rejects(() => ctrlStopFail.initOpfsWorkspace(), /stop command interrupted/);
  assert.deepEqual(stopFailEvents, ["stopFail", "stopFail", "restartFlagCleaned"]);
  ctrlStopFail.dispose();
});

test("Cold M-5 and Cold L-2: deleted SQLite rollback stays deleted + emits ready; Postgres deleteDatabase fails if client binaries missing", async () => {
  const deletedMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "sqlite",
    dbDeleted: true,
  });

  // 1. resetDatabase rollback when prevProject.dbDeleted === true
  const resetEvents = [];
  const resetStates = [];
  const ctrlReset = createWorkspaceDbController({
    onServerState: (s) => resetStates.push(s),
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "cold-m5-reset" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      const code = body.params?.arguments?.code || "";
      if (code.includes("terminate_child")) resetEvents.push("pauseDemoRepo");
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: deletedMeta, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("ecto.create") && cmd.includes("ecto.migrate")) {
        resetEvents.push("migrateFail");
        return { code: 1, stdout: "", stderr: "migrate failed" };
      }
      if (cmd.includes("rm -f '/data/databases/sqlite/example_task_board_dev.db'") && cmd.includes("demo_dev.db")) {
        resetEvents.push("unlinkDeletedSqlite");
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        resetEvents.push("restartSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        resetEvents.push("pollReadyOk");
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  await ctrlReset.initOpfsWorkspace();
  resetEvents.length = 0;
  resetStates.length = 0;
  await assert.rejects(() => ctrlReset.resetDatabase({ rollbackTimeoutMs: 2000 }), /migrate failed/);
  assert.equal(ctrlReset.getActiveProject().dbDeleted, true);
  assert.equal(resetStates.at(-1), "ready", `Recovered Phoenix must emit ready, got: ${resetStates}`);
  const failIdx = resetEvents.indexOf("migrateFail");
  const supIdx = resetEvents.indexOf("restartSupervisor");
  const postPauseIdx = resetEvents.lastIndexOf("pauseDemoRepo");
  const postUnlinkIdx = resetEvents.lastIndexOf("unlinkDeletedSqlite");
  assert.ok(
    failIdx >= 0 &&
      resetEvents.indexOf("unlinkDeletedSqlite", failIdx) > failIdx &&
      resetEvents.indexOf("unlinkDeletedSqlite", failIdx) < supIdx &&
      supIdx < postPauseIdx &&
      postPauseIdx < postUnlinkIdx,
    `Expected pre-restart unlink -> supervisor -> poll -> pauseDemoRepo -> post-unlink, got: ${resetEvents}`
  );
  ctrlReset.dispose();

  // 2. applyTemplate rollback when prevProject.dbDeleted === true
  const tplEvents = [];
  const tplStates = [];
  const ctrlTpl = createWorkspaceDbController({
    onServerState: (s) => tplStates.push(s),
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ "mcp-session-id": "cold-m5-tpl" }),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      const code = body.params?.arguments?.code || "";
      if (code.includes("terminate_child")) tplEvents.push("pauseDemoRepo");
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
          }),
      };
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) {
        return { code: 0, stdout: deletedMeta, stderr: "" };
      }
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (cmd.includes("mix ecto.create && mix ecto.migrate")) {
        tplEvents.push("tplMigrateFail");
        return { code: 1, stdout: "", stderr: "tpl boom" };
      }
      if (cmd.includes("rm -f '/data/databases/sqlite/example_task_board_dev.db'") && cmd.includes("demo_dev.db")) {
        tplEvents.push("unlinkDeletedSqlite");
      }
      if (cmd.includes("touch '/tmp/phx_need_compile'") && cmd.includes("rm -f '/tmp/phx_restarting'")) {
        tplEvents.push("restartSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlTpl.initOpfsWorkspace();
  tplEvents.length = 0;
  tplStates.length = 0;
  await assert.rejects(() => ctrlTpl.applyTemplate("blank-sqlite", { rollbackTimeoutMs: 2000 }), /tpl boom/);
  assert.equal(ctrlTpl.getActiveProject().dbDeleted, true);
  assert.equal(tplStates.at(-1), "ready", `Recovered Phoenix after applyTemplate rollback must emit ready, got: ${tplStates}`);
  assert.ok(
    tplEvents.indexOf("restartSupervisor") < tplEvents.lastIndexOf("pauseDemoRepo") &&
      tplEvents.lastIndexOf("pauseDemoRepo") < tplEvents.lastIndexOf("unlinkDeletedSqlite"),
    `Expected post-restart pauseDemoRepo -> unlinkDeletedSqlite, got: ${tplEvents}`
  );
  ctrlTpl.dispose();

  // 3. Cold L-2: Real sh execution proving deleteDatabase Postgres branch exits 1 when /opt/postgres is absent
  const pgDaemonSrc = readIdeFile("workspace/pg_daemon.js");
  assert.ok(
    pgDaemonSrc.includes('echo "PostgreSQL client unavailable" >&2') && pgDaemonSrc.includes("exit 1"),
    "Postgres deleteDatabase branch in pg_daemon.js must exit 1 when PostgreSQL client binaries are missing"
  );
  let capturedPgDropScript = "";
  const pgMeta = JSON.stringify({
    slug: "pg_missing_bin",
    name: "PG",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: false,
  });
  const ctrlPgDrop = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) return { code: 0, stdout: pgMeta, stderr: "" };
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PostgreSQL client unavailable")) {
        capturedPgDropScript = cmd;
        const fakeSh = cmd.replaceAll("/opt/postgres", "/nonexistent_opt_postgres_dir_test");
        const shRes = spawnSync("sh", ["-c", fakeSh], { encoding: "utf8" });
        return { code: shRes.status ?? 1, stdout: shRes.stdout || "", stderr: shRes.stderr || "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlPgDrop.initOpfsWorkspace();
  await assert.rejects(() => ctrlPgDrop.deleteDatabase(), /PostgreSQL client unavailable/);
  assert.ok(capturedPgDropScript.length > 0);
  ctrlPgDrop.dispose();
});

test("R5 Cold M-3 + Context L-2, L-3 + Cold L-1: rollback wipes _build/dev/lib/demo and touches sources, stopPhoenixProcess kills phx-server-loop, preflight error keeps ready, switchProject persists extra deps", async () => {
  const phoenixRuntimeSrc = readIdeFile("workspace/phoenix_runtime.js");

  // 1. Cold L-1: stopPhoenixProcess polls and SIGKILLs BOTH [p]hx-server-loop AND [p]hx\.server
  const stopFnMatch = phoenixRuntimeSrc.match(/async function stopPhoenixProcess\(\) \{[\s\S]*?\n  \}/);
  assert.ok(stopFnMatch);
  assert.ok(
    stopFnMatch[0].includes('! pgrep -f "[p]hx-server-loop"') &&
      stopFnMatch[0].includes('! pgrep -f "[p]hx\\\\.server"'),
    "stopPhoenixProcess poll loop must check both phx-server-loop and phx.server"
  );
  assert.ok(
    stopFnMatch[0].includes('if pgrep -f "[p]hx-server-loop"') &&
      stopFnMatch[0].includes('pgrep -f "[p]hx\\\\.server"'),
    "stopPhoenixProcess SIGKILL guard must check both phx-server-loop and phx.server"
  );

  // 2. Cold M-3: restoreWorkspaceFromProjectOpfs wipes _build/dev/lib/demo and touches lib + config sources under real sh -e
  let capturedRollbackCmd = "";
  const ctrlRb = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("phx_rollback_list")) {
        capturedRollbackCmd = cmd;
      }
      if (cmd.includes("[ -d '/opt/phx/templates/")) return { code: 0, stdout: "NO\n", stderr: "" };
      if (cmd.includes("mix ecto.create && mix ecto.migrate")) {
        return { code: 1, stdout: "", stderr: "trigger rollback" };
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await assert.rejects(() => ctrlRb.applyTemplate("blank-sqlite", { rollbackTimeoutMs: 2000 }), /trigger rollback/);
  ctrlRb.dispose();
  assert.ok(capturedRollbackCmd.includes('rm -rf "$WORKSPACE_APP/_build/dev/lib/demo"'));
  assert.ok(capturedRollbackCmd.includes('find -P "$WORKSPACE_APP/lib" "$WORKSPACE_APP/config"'));

  const tmpRb = fs.mkdtempSync(path.join(os.tmpdir(), "phx-r5-rollback-"));
  try {
    const realTmp = fs.realpathSync(tmpRb);
    const ws = path.join(realTmp, "workspace", "app");
    const proj = path.join(realTmp, "data", "projects", "example_task_board");
    const sqliteDir = path.join(realTmp, "data", "databases", "sqlite");
    fs.mkdirSync(path.join(ws, "_build", "dev", "lib", "demo", "ebin"), { recursive: true });
    fs.mkdirSync(path.join(ws, "lib", "demo"), { recursive: true });
    fs.mkdirSync(path.join(ws, "config"), { recursive: true });
    fs.mkdirSync(path.join(proj, "lib", "demo"), { recursive: true });
    fs.mkdirSync(path.join(proj, "config"), { recursive: true });
    fs.mkdirSync(sqliteDir, { recursive: true });
    fs.writeFileSync(path.join(ws, "_build", "dev", "lib", "demo", "ebin", "stale.beam"), "stale");
    const srcEx = path.join(proj, "lib", "demo", "app.ex");
    const cfgExs = path.join(proj, "config", "dev.exs");
    fs.writeFileSync(srcEx, "defmodule Demo.App do end\n");
    fs.writeFileSync(cfgExs, "import Config\n");
    const oldTime = new Date("2020-01-01T00:00:00Z");
    fs.utimesSync(srcEx, oldTime, oldTime);
    fs.utimesSync(cfgExs, oldTime, oldTime);

    const sandboxed = capturedRollbackCmd
      .replaceAll("'/workspace/app'", `'${ws}'`)
      .replaceAll("'/data/projects/example_task_board'", `'${proj}'`)
      .replaceAll("'/data/databases/sqlite/example_task_board_dev.db'", `'${path.join(sqliteDir, "example_task_board_dev.db")}'`)
      .replaceAll("'/data/databases/sqlite'", `'${sqliteDir}'`);
    const shRes = spawnSync("sh", ["-e", "-c", sandboxed], {
      env: makePosixShEnv(realTmp),
      encoding: "utf8",
    });
    assert.equal(shRes.status, 0, `Rollback shell script failed: ${shRes.stderr}`);
    assert.equal(
      fs.existsSync(path.join(ws, "_build", "dev", "lib", "demo")),
      false,
      "Rollback MUST delete stale _build/dev/lib/demo"
    );
    const wsAppStat = fs.statSync(path.join(ws, "lib", "demo", "app.ex"));
    const wsCfgStat = fs.statSync(path.join(ws, "config", "dev.exs"));
    assert.ok(wsAppStat.mtimeMs > oldTime.getTime() + 60_000, "Restored lib/*.ex must be touched");
    assert.ok(wsCfgStat.mtimeMs > oldTime.getTime() + 60_000, "Restored config/*.exs must be touched");
  } finally {
    fs.rmSync(tmpRb, { recursive: true, force: true });
  }

  // 3. Context L-2: _resetDatabaseInternal failing in Postgres preflight does NOT emit restarting or error
  const resetPreflightStates = [];
  let resetStoppedPhx = false;
  const pgMeta = JSON.stringify({
    slug: "pg_preflight",
    name: "PG Preflight",
    template: "blank-postgres",
    dbEngine: "postgres",
    dbDeleted: false,
  });
  const ctrlResetPg = createWorkspaceDbController({
    onServerState: (s) => resetPreflightStates.push(s),
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) return { code: 0, stdout: pgMeta, stderr: "" };
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_MISSING\n", stderr: "" };
      if (cmd.includes("pkill -TERM")) resetStoppedPhx = true;
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlResetPg.initOpfsWorkspace();
  resetPreflightStates.length = 0;
  resetStoppedPhx = false;
  await assert.rejects(() => ctrlResetPg.resetDatabase(), /PostgreSQL (?:17|18|19) disk/i);
  assert.equal(resetStoppedPhx, false, "resetDatabase preflight failure must not stop Phoenix");
  assert.equal(resetPreflightStates.includes("restarting"), false, "Must not emit restarting before preflight succeeds");
  assert.equal(resetPreflightStates.at(-1), "ready", "Server state must stay ready when Phoenix was never stopped");
  ctrlResetPg.dispose();

  // 4. Context L-3: _switchProjectInternal calls persistExtraDepsToOpfs when mixExsChanged && restartRes.ok
  let persistedExtraDeps = false;
  const ctrlSwDeps = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=1\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=1\n",
          stderr: "",
        };
      }
      if (cmd.includes(".opfs_deps") && cmd.includes(".opfs_build")) {
        persistedExtraDeps = true;
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const swOk = await ctrlSwDeps.switchProject("proj_with_deps");
  assert.equal(swOk.restart.ok, true);
  assert.equal(persistedExtraDeps, true, "_switchProjectInternal must persist extra deps to OPFS when mixExsChanged && restartRes.ok");
  ctrlSwDeps.dispose();
});

test("R6 MEDIUM-3: enforceDeletedSqliteAfterBoot guards restartPhoenix error recovery, initOpfsWorkspace catch recovery, and switchProject({ restart: false })", async () => {
  const makeMcpFetch = (events) => async (_url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === "initialize") {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ "mcp-session-id": "r6-m3-sess" }),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
      };
    }
    const code = body.params?.arguments?.code || "";
    if (code.includes("terminate_child")) events.push("pauseDemoRepo");
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] },
        }),
    };
  };

  const deletedMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "sqlite",
    dbDeleted: true,
  });

  // 1. _restartPhoenixInternal error recovery (mix deps.get fails while dbDeleted === true)
  const rEvents = [];
  const ctrlRestart = createWorkspaceDbController({
    fetchImpl: makeMcpFetch(rEvents),
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) return { code: 0, stdout: deletedMeta, stderr: "" };
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (/mix (?:do )?deps\.get/.test(cmd)) {
        rEvents.push("depsFail");
        return { code: 1, stdout: "", stderr: "hex timeout" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        rEvents.push("startSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        rEvents.push("pollReady");
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("rm -f '/data/databases/sqlite/example_task_board_dev.db'") && cmd.includes("demo_dev.db")) {
        rEvents.push("unlinkDeletedSqlite");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await ctrlRestart.initOpfsWorkspace();
  rEvents.length = 0;
  const rFail = await ctrlRestart.restartPhoenix({ fetchDeps: true, timeoutMs: 2000 });
  assert.equal(rFail.ok, false);
  assert.ok(
    rEvents.indexOf("depsFail") < rEvents.indexOf("startSupervisor") &&
      rEvents.indexOf("startSupervisor") < rEvents.indexOf("pollReady") &&
      rEvents.indexOf("pollReady") < rEvents.lastIndexOf("pauseDemoRepo") &&
      rEvents.lastIndexOf("pauseDemoRepo") < rEvents.lastIndexOf("unlinkDeletedSqlite"),
    `Expected restartPhoenix recovery to enforce deleted SQLite after boot, got: ${rEvents}`
  );
  ctrlRestart.dispose();

  // 2. _initOpfsWorkspaceInternal catch recovery (persistActiveProjectMeta fails after stopPhoenixForSqlite with dbDeleted === true)
  const iEvents = [];
  let initPhase = "pre";
  const ctrlInit = createWorkspaceDbController({
    fetchImpl: async (url, init) => {
      if (initPhase === "pre") throw new Error("tidewave offline before boot");
      return makeMcpFetch(iEvents)(url, init);
    },
    execInVm: async (cmd) => {
      if (cmd.includes("cat '/data/active_project.json'")) return { code: 0, stdout: deletedMeta, stderr: "" };
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        iEvents.push("persistMetaFail");
        initPhase = "recover";
        return { code: 1, stdout: "", stderr: "disk full" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        iEvents.push("startSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        iEvents.push("pollReady");
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("rm -f '/data/databases/sqlite/example_task_board_dev.db'") && cmd.includes("demo_dev.db")) {
        iEvents.push("unlinkDeletedSqlite");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  await assert.rejects(() => ctrlInit.initOpfsWorkspace(), /disk full/);
  assert.ok(
    iEvents.indexOf("persistMetaFail") < iEvents.indexOf("startSupervisor") &&
      iEvents.indexOf("startSupervisor") < iEvents.indexOf("pollReady") &&
      iEvents.indexOf("pollReady") < iEvents.lastIndexOf("pauseDemoRepo") &&
      iEvents.lastIndexOf("pauseDemoRepo") < iEvents.lastIndexOf("unlinkDeletedSqlite"),
    `Expected initOpfsWorkspace catch recovery to enforce deleted SQLite after boot, got: ${iEvents}`
  );
  ctrlInit.dispose();

  // 3. _switchProjectInternal({ restart: false }) when target project has dbDeleted === true
  const sEvents = [];
  const targetDeletedMeta = JSON.stringify({
    slug: "deleted_target",
    name: "Deleted Target",
    template: "example-sqlite",
    dbEngine: "sqlite",
    dbDeleted: true,
  });
  const ctrlSw = createWorkspaceDbController({
    fetchImpl: makeMcpFetch(sEvents),
    execInVm: async (cmd) => {
      if (cmd.includes("deleted_target/.phx_project.json")) return { code: 0, stdout: targetDeletedMeta, stderr: "" };
      if (cmd.includes("MODE=SEEDED")) {
        return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
      }
      if (cmd.includes("rm -f '/tmp/phx_restarting'") && cmd.includes("phx-server-loop")) {
        sEvents.push("startSupervisor");
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        sEvents.push("pollReady");
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      if (cmd.includes("rm -f '/data/databases/sqlite/deleted_target_dev.db'") && cmd.includes("demo_dev.db")) {
        sEvents.push("unlinkDeletedSqlite");
      }
      if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
        sEvents.push("persistActiveMeta");
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const swRes = await ctrlSw.switchProject("deleted_target", { restart: false, rollbackTimeoutMs: 2000 });
  assert.equal(swRes.project.slug, "deleted_target");
  assert.equal(swRes.project.dbDeleted, true);
  assert.ok(
    sEvents.indexOf("startSupervisor") >= 0 &&
      sEvents.indexOf("startSupervisor") < sEvents.indexOf("pollReady") &&
      sEvents.indexOf("pollReady") < sEvents.lastIndexOf("pauseDemoRepo") &&
      sEvents.lastIndexOf("pauseDemoRepo") < sEvents.lastIndexOf("unlinkDeletedSqlite") &&
      sEvents.lastIndexOf("unlinkDeletedSqlite") < sEvents.lastIndexOf("persistActiveMeta"),
    `Expected switchProject({ restart: false }) to enforce deleted SQLite after boot, got: ${sEvents}`
  );
  ctrlSw.dispose();
});

test("Round 8 BLOCKER-1: postMcpRpc prefers fetchInVm over globalThis.fetch so pauseDemoRepo succeeds even when SW returns 502 during teardown", async () => {
  const prevLocation = globalThis.location;
  const prevFetch = globalThis.fetch;
  let swFetchCalls = 0;
  let fetchInVmCalls = 0;
  try {
    Object.defineProperty(globalThis, "location", {
      value: { origin: "https://phx.page" },
      configurable: true,
      writable: true,
    });
    globalThis.fetch = async () => {
      swFetchCalls++;
      return {
        ok: false,
        status: 502,
        headers: { get: () => null },
        text: async () => "VM is not running yet",
      };
    };

    const ctrl = createWorkspaceDbController({
      execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
      fetchInVm: async (url, init) => {
        fetchInVmCalls++;
        assert.equal(url, "http://127.0.0.1:4000/tidewave/mcp");
        assert.equal(init.method, "POST");
        const body = JSON.parse(init.body);
        if (body.method === "initialize") {
          return {
            ok: true,
            status: 200,
            headers: { get: (h) => (h.toLowerCase() === "mcp-session-id" ? "sess-r8" : null) },
            text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-03-26" } }),
          };
        }
        return {
          ok: true,
          status: 200,
          headers: { get: () => null },
          text: async () =>
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: { content: [{ type: "text", text: JSON.stringify({ ok: true, status: "terminated" }) }] },
            }),
        };
      },
    });

    const res = await ctrl.pauseDemoRepo();
    assert.equal(res.ok, true, `pauseDemoRepo must succeed via fetchInVm, got: ${JSON.stringify(res)}`);
    assert.equal(swFetchCalls, 0, "postMcpRpc must NOT hit globalThis.fetch / SW when fetchInVm is available");
    assert.ok(fetchInVmCalls >= 2, "postMcpRpc must invoke fetchInVm for initialize + project_eval");
    ctrl.dispose();
  } finally {
    if (prevLocation === undefined) delete globalThis.location;
    else Object.defineProperty(globalThis, "location", { value: prevLocation, configurable: true, writable: true });
    globalThis.fetch = prevFetch;
  }
});

test("Round 8 MEDIUM-1: deleteDatabase resumes Demo.Repo on Postgres drop failure (without overwriting :database) and on SQLite unlink failure", async () => {
  // Case A: PostgreSQL drop fails after pauseDemoRepo() succeeded -> calls resumeDemoRepo(null)
  const pgEvalCodes = [];
  const pgCtrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("/data/active_project.json") && cmd.includes("cat ")) {
        return {
          code: 0,
          stdout: JSON.stringify({ slug: "pg_demo", name: "PG Demo", template: "blank-postgres", dbEngine: "postgres", dbDeleted: false }),
          stderr: "",
        };
      }
      if (cmd.includes("pg-drop-db") || cmd.includes("dropdb")) {
        return { code: 1, stdout: "", stderr: "PostgreSQL is stopped" };
      }
      if (cmd.includes("mountpoint")) return { code: 0, stdout: "", stderr: "" };
      return { code: 0, stdout: "EXIST=0\n", stderr: "" };
    },
    fetchInVm: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return { ok: true, status: 200, headers: { get: () => "pg-sess" }, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }) };
      }
      const code = body.params?.arguments?.code || "";
      pgEvalCodes.push(code);
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] } }),
      };
    },
  });
  await pgCtrl.initOpfsWorkspace();
  pgEvalCodes.length = 0;
  await assert.rejects(() => pgCtrl.deleteDatabase(), /PostgreSQL is stopped/);
  assert.ok(pgEvalCodes.some((c) => c.includes("Supervisor.terminate_child")), "Postgres delete must pause Demo.Repo");
  const resumePgCode = pgEvalCodes.find((c) => c.includes("Supervisor.restart_child"));
  assert.ok(resumePgCode, "Failed Postgres delete must resume Demo.Repo via Supervisor.restart_child");
  assert.ok(resumePgCode.includes("sqlite_path = nil"), "Postgres resumeDemoRepo(null) must pass nil so :database config is not overwritten");
  pgCtrl.dispose();

  // Case B: SQLite unlink fails after pauseDemoRepo() succeeded -> calls resumeDemoRepo(sqlitePath)
  const sqEvalCodes = [];
  const sqCtrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("rm -f") && cmd.includes("demo_dev.db")) {
        return { code: 1, stdout: "", stderr: "simulated unlink EIO" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
    fetchInVm: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return { ok: true, status: 200, headers: { get: () => "sq-sess" }, text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }) };
      }
      const code = body.params?.arguments?.code || "";
      sqEvalCodes.push(code);
      return {
        ok: true,
        status: 200,
        headers: { get: () => null },
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] } }),
      };
    },
  });
  await assert.rejects(() => sqCtrl.deleteDatabase(), /simulated unlink EIO/);
  const resumeSqCode = sqEvalCodes.find((c) => c.includes("Supervisor.restart_child"));
  assert.ok(resumeSqCode, "Failed SQLite delete after pauseDemoRepo must resume Demo.Repo");
  assert.ok(resumeSqCode.includes("/data/databases/sqlite/"), "SQLite rollback resumeDemoRepo must pass sqlitePath");
  sqCtrl.dispose();
});

test("Round 9 MEDIUM-3: failed resetDatabase and applyTemplate on a deleted PostgreSQL DB drop the temporary DB during rollback", async () => {
  // Case A: resetDatabase on deleted PG DB fails during migrate -> drops pgdel_dev
  const resetDropCmds = [];
  const pgResetCtrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("/data/active_project.json") && cmd.includes("cat ")) {
        return {
          code: 0,
          stdout: JSON.stringify({ slug: "pgdel", name: "PG Del", template: "blank-postgres", dbEngine: "postgres", dbDeleted: true }),
          stderr: "",
        };
      }
      if (cmd.includes("mix ecto.migrate")) {
        return { code: 1, stdout: "", stderr: "simulated migrate failure" };
      }
      if (cmd.includes("pg-drop-db") || cmd.includes("dropdb")) {
        resetDropCmds.push(cmd);
      }
      if (cmd.includes("pg-start") || cmd.includes("pg_isready")) {
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("mountpoint")) return { code: 0, stdout: "", stderr: "" };
      return { code: 0, stdout: "EXIST=0\n", stderr: "" };
    },
    fetchInVm: async () => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => "ok" }),
  });
  await pgResetCtrl.initOpfsWorkspace();
  resetDropCmds.length = 0;
  await assert.rejects(() => pgResetCtrl.resetDatabase({ rollbackTimeoutMs: 50 }), /simulated migrate failure/);
  assert.ok(
    resetDropCmds.length >= 2 &&
      resetDropCmds[resetDropCmds.length - 1].includes("TARGET_DB='pgdel_dev'") &&
      !resetDropCmds[resetDropCmds.length - 1].includes("pg-ensure-db"),
    `Failed resetDatabase rollback on deleted PG DB must drop pgdel_dev without recreating it, got: ${JSON.stringify(resetDropCmds)}`
  );
  pgResetCtrl.dispose();

  // Case B: applyTemplate("blank-postgres") on same-slug deleted PG DB fails during compile/restart -> drops pgdel_dev
  const tplDropCmds = [];
  const pgTplCtrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("/data/active_project.json") && cmd.includes("cat ")) {
        return {
          code: 0,
          stdout: JSON.stringify({ slug: "pgdel", name: "PG Del", template: "blank-postgres", dbEngine: "postgres", dbDeleted: true }),
          stderr: "",
        };
      }
      if (/mix (?:do )?deps\.get/.test(cmd) || cmd.includes("mix compile") || cmd.includes("mix ecto.migrate")) {
        return { code: 1, stdout: "", stderr: "simulated compile failure" };
      }
      if (cmd.includes("pg-drop-db") || cmd.includes("dropdb")) {
        tplDropCmds.push(cmd);
      }
      if (cmd.includes("pg-start") || cmd.includes("pg_isready")) {
        return { code: 0, stdout: "PG_OK\n", stderr: "" };
      }
      if (cmd.includes("mountpoint")) return { code: 0, stdout: "", stderr: "" };
      return { code: 0, stdout: "EXIST=0\n", stderr: "" };
    },
    fetchInVm: async () => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => "ok" }),
  });
  await pgTplCtrl.initOpfsWorkspace();
  tplDropCmds.length = 0;
  await assert.rejects(
    () => pgTplCtrl.applyTemplate("blank-postgres", { rollbackTimeoutMs: 50 }),
    /mix deps\.get|compile|restart/i
  );
  assert.ok(
    tplDropCmds.length >= 2 &&
      tplDropCmds[tplDropCmds.length - 1].includes("TARGET_DB='pgdel_dev'") &&
      !tplDropCmds[tplDropCmds.length - 1].includes("pg-ensure-db"),
    `Failed applyTemplate rollback on deleted PG DB must drop temporary pgdel_dev without recreating it, got ${tplDropCmds.length} drop calls`
  );
  pgTplCtrl.dispose();
});

test("Subagent B: atomic first-visit seed, workspaceInitOk guard, failed sync requeue, .mix_sha cache, fast sync, Postgres same-slug backup guard", async () => {
  const seedShSrc = readIdeFile("workspace/opfs_seed_sh.js");
  const controllerSrc = readIdeFile("workspace/controller.js");
  const opfsSyncSrc = readIdeFile("workspace/opfs_sync.js");
  const depsCacheSrc = readIdeFile("workspace/opfs_deps_cache.js");
  const posixSyncShSrc = readIdeFile("workspace/posix_sync_sh.js");
  const applyTplSrc = readIdeFile("workspace/project_apply_template.js");
  const pgDaemonSrc = readIdeFile("workspace/pg_daemon.js");

  assert.ok(seedShSrc.includes("_SEED_TMP=") && seedShSrc.includes(".seed_complete"), "opfs_seed_sh.js must seed atomically into .seed.$$ with .seed_complete");
  assert.ok(controllerSrc.includes("workspaceInitOk: false") && opfsSyncSrc.includes("hasPendingSync"), "workspace controller must track workspaceInitOk and expose hasPendingSync()");
  assert.ok(depsCacheSrc.includes(".mix_sha") && posixSyncShSrc.includes("compute_mix_sha"), "workspace modules must cache .mix_sha to skip redundant mix deps.get");
  assert.ok(posixSyncShSrc.includes("resolve_root_realpath"), "posix_sync_sh.js must cache root realpath to eliminate per-file realpath forks");
  assert.ok(
    (applyTplSrc.includes("ON_ERROR_STOP=1") || pgDaemonSrc.includes("ON_ERROR_STOP=1")) &&
      applyTplSrc.includes("willOverwritePrevPgDb"),
    "project_apply_template.js must guard PG backup/restore strictly to same-slug overwrites with ON_ERROR_STOP=1"
  );
  assert.ok(opfsSyncSrc.includes("OPFS backup directory missing"), "restoreWorkspaceFromProjectOpfs must fail loudly on missing OPFS backup dir");

  // Live behavioral test: B2 refuses pre-init full sync
  const ctrl = createWorkspaceDbController({
    execInVm: async () => ({ code: 0, stdout: "", stderr: "" }),
  });
  assert.equal(ctrl.isWorkspaceInitOk(), false, "workspaceInitOk starts false before init");
  const skipped = await ctrl.syncWorkspaceToOpfs(null);
  assert.equal(skipped.skipped, true, "Full sync before initOpfsWorkspace must be refused");
  ctrl.dispose();

  // Live behavioral test: M2 failed flushSync restores paths so hasPendingSync remains true
  let failSync = true;
  const ctrl2 = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (failSync && cmd.includes("home_live.ex")) {
        return { code: 1, stdout: "", stderr: "transient EIO" };
      }
      if (cmd.includes("mountpoint")) return { code: 0, stdout: "", stderr: "" };
      return { code: 0, stdout: "RESTORED\n", stderr: "" };
    },
    fetchInVm: async () => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => "ok" }),
  });
  await ctrl2.initOpfsWorkspace();
  assert.equal(ctrl2.isWorkspaceInitOk(), true, "workspaceInitOk must become true after init");
  ctrl2.scheduleSyncToOpfs(["lib/demo_web/live/home_live.ex"], 60000);
  assert.equal(ctrl2.hasPendingSync(), true, "hasPendingSync must be true when paths queued");
  await assert.rejects(() => ctrl2.flushSync(), /transient EIO|failed/i);
  assert.equal(ctrl2.hasPendingSync(), true, "Failed flushSync must re-queue paths so edits are never dropped");
  ctrl2.dispose();
});

test("16.5 Fable MEDIUM-1 + Fable LOW: workspaceInitOk blocks incremental sync and persistExtraDepsToOpfs, broken partial dir recovers cleanly, and vanished source does not abort copy", async () => {
  // A. Before initOpfsWorkspace(), incremental sync and persistExtraDepsToOpfs are skipped cleanly
  const execLog = [];
  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      execLog.push(cmd);
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const incSkip = await ctrl.syncWorkspaceToOpfs(["lib/demo/foo.ex"]);
  assert.equal(incSkip.ok, false);
  assert.equal(incSkip.skipped, true, "Incremental sync before initOpfsWorkspace must be skipped");
  assert.equal(execLog.length, 0, "Skipped incremental sync must invoke zero VM commands");

  ctrl.scheduleSyncToOpfs(["lib/demo/foo.ex"], 60000);
  const flushedSkip = await ctrl.flushSync();
  assert.equal(flushedSkip.skipped, true);
  assert.equal(flushedSkip.flushed, false);
  assert.equal(ctrl.hasPendingSync(), true, "Skipped flushSync must restore pending incremental paths");

  await ctrl.restartPhoenix({ fetchDeps: true, timeoutMs: 200 });
  assert.ok(
    !execLog.some((c) => c.includes(".opfs_deps") && c.includes(".mix_sha")),
    "persistExtraDepsToOpfs must be skipped before workspaceInitOk is true"
  );
  ctrl.dispose();

  // Static check: incremental sync and persistExtraDepsToOpfs assert [ ! -d "$PROJ_DIR" ] instead of mkdir -p "$PROJ_DIR"
  const opfsSyncSrc = readIdeFile("workspace/opfs_sync.js");
  const incIdx = opfsSyncSrc.indexOf("if (isIncremental) {");
  assert.ok(incIdx > 0, "opfs_sync.js must contain if (isIncremental) branch");
  const incSlice = opfsSyncSrc.slice(incIdx, incIdx + 900);
  assert.ok(incSlice.includes('[ ! -d "$PROJ_DIR" ]'), "Incremental sync must assert $PROJ_DIR exists");
  assert.ok(!incSlice.includes('mkdir -p "$PROJ_DIR"'), "Incremental sync must not mkdir -p $PROJ_DIR");

  const depsCacheSrc = readIdeFile("workspace/opfs_deps_cache.js");
  const persistIdx = depsCacheSrc.indexOf("async function persistExtraDepsToOpfs(");
  assert.ok(persistIdx > 0, "opfs_deps_cache.js must define persistExtraDepsToOpfs");
  const persistSlice = depsCacheSrc.slice(persistIdx, persistIdx + 8000);
  assert.ok(persistSlice.includes("if (!ctx.state.workspaceInitOk && !force)"), "persistExtraDepsToOpfs must gate on workspaceInitOk");
  assert.ok(persistSlice.includes('[ ! -d "$PROJ_DIR" ]'), "persistExtraDepsToOpfs must assert $PROJ_DIR exists");
  assert.ok(!persistSlice.includes('mkdir -p "$PROJ_DIR" '), "persistExtraDepsToOpfs must not mkdir -p $PROJ_DIR");

  // B. Real POSIX sh -e test: vanished source in copy_file_atomic_safe returns 0 AND broken partial dir recovers
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-fable-guard-"));
  try {
    const realTmp = fs.realpathSync(tmpRoot);
    const wsDir = path.join(realTmp, "ws");
    const projDir = path.join(realTmp, "proj");
    fs.mkdirSync(path.join(wsDir, "lib"), { recursive: true });
    fs.writeFileSync(path.join(wsDir, "mix.exs"), "defmodule Demo.MixProject do end\n");
    fs.writeFileSync(path.join(wsDir, "lib", "app.ex"), "defmodule Demo do end\n");
    // Broken partial projDir: exists, has only .opfs_deps, NO .seed_complete and NO mix.exs
    fs.mkdirSync(path.join(projDir, ".opfs_deps"), { recursive: true });

    const env = makePosixShEnv(realTmp);
    const vanishedRes = spawnSync(
      "sh",
      [
        "-e",
        "-c",
        `
        ${WORKSPACE_SYNC_HELPERS_SH}
        resolve_root_realpath ${JSON.stringify(wsDir)}
        resolve_root_realpath ${JSON.stringify(projDir)}
        copy_file_atomic_safe ${JSON.stringify(wsDir)} ${JSON.stringify(projDir)} "lib/vanished.ex"
        echo "VANISHED_OK"
      `,
      ],
      { env, encoding: "utf8" }
    );
    assert.equal(vanishedRes.status, 0, `Vanished source must return 0 under sh -e: ${vanishedRes.stderr}`);
    assert.ok(vanishedRes.stdout.includes("VANISHED_OK"));

    // Extract actual initOpfsWorkspace shell logic and test broken partial dir recovery
    let capturedInitSh = "";
    const captureCtrl = createWorkspaceDbController({
      execInVm: async (cmd) => {
        if (cmd.includes("MODE=SEEDED") && cmd.includes("MODE=RESTORED")) {
          capturedInitSh = cmd;
          return { code: 0, stdout: "MODE=SEEDED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
      fetchImpl: async () => {
        throw new Error("offline");
      },
    });
    await captureCtrl.initOpfsWorkspace();
    captureCtrl.dispose();
    assert.ok(capturedInitSh.includes('if [ -d "$PROJ_DIR" ] && [ ! -f "$PROJ_DIR/.seed_complete" ] && [ ! -f "$PROJ_DIR/mix.exs" ]'));

    const sandboxedInit = capturedInitSh
      .replace(/WORKSPACE_APP='[^']*'/, `WORKSPACE_APP=${JSON.stringify(wsDir)}`)
      .replace(/PROJ_DIR='[^']*'/, `PROJ_DIR=${JSON.stringify(projDir)}`)
      .replace(/SQLITE_DB='[^']*'/, `SQLITE_DB=${JSON.stringify(path.join(realTmp, "demo.db"))}`)
      .replace(/mkdir -p '\/data\/databases\/sqlite'/, `mkdir -p ${JSON.stringify(realTmp)}`);
    const partialRes = spawnSync("sh", ["-e", "-c", sandboxedInit], { env, encoding: "utf8" });
    assert.equal(partialRes.status, 0, `Broken partial dir recovery failed: ${partialRes.stderr}`);
    assert.ok(partialRes.stdout.includes("MODE=SEEDED"), "Broken partial dir without .seed_complete/mix.exs must re-seed cleanly");
    assert.equal(fs.existsSync(path.join(wsDir, "mix.exs")), true, "Workspace mix.exs must NOT be pruned");
    assert.equal(fs.existsSync(path.join(projDir, ".seed_complete")), true, "Re-seeded projDir must have .seed_complete");
    assert.equal(fs.existsSync(path.join(projDir, "mix.exs")), true, "Re-seeded projDir must have mix.exs");
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("16.6 Fable MEDIUM-2: mixFilesChanged triggers needsRecompile and needsRestart on .mix_sha hit without setting mixExsChanged", async () => {
  // A. Controller behavioral test
  const ctrl = createWorkspaceDbController({
    execInVm: async (cmd) => {
      if (cmd.includes("MODE=SEEDED") && cmd.includes("MODE=RESTORED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=1\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "PG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=4096\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return { ok: true, status: 200, headers: new Headers({ "mcp-session-id": "s-mix" }), text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }) };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: JSON.stringify({ ok: true }) }] } }),
      };
    },
  });

  const initRes = await ctrl.initOpfsWorkspace();
  assert.equal(initRes.restoredExisting, true);
  assert.equal(initRes.mixExsChanged, false, "Cached .mix_sha hit must keep mixExsChanged=false (skip mix deps.get)");
  assert.equal(initRes.mixFilesChanged, true, "Restored differing mix.exs/mix.lock must set mixFilesChanged=true");
  assert.equal(initRes.needsRecompile, true, "mixFilesChanged must set needsRecompile=true");
  assert.equal(initRes.needsRestart, true, "mixFilesChanged must set needsRestart=true so BEAM reloads mix.lock");
  ctrl.dispose();

  // B. Real POSIX sh -e test verifying .mix_sha hit produces MIX_CHANGED=0 and MIX_FILES_CHANGED=1
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "phx-mix-files-"));
  try {
    const realTmp = fs.realpathSync(tmpRoot);
    const wsDir = path.join(realTmp, "ws");
    const projDir = path.join(realTmp, "proj");
    fs.mkdirSync(wsDir, { recursive: true });
    fs.mkdirSync(path.join(projDir, ".opfs_deps"), { recursive: true });
    fs.writeFileSync(path.join(wsDir, "mix.exs"), "defmodule Demo.MixProject do def deps, do: [] end\n");
    fs.writeFileSync(path.join(wsDir, "mix.lock"), "%{}\n");
    fs.writeFileSync(path.join(projDir, "mix.exs"), 'defmodule Demo.MixProject do def deps, do: [{:jason, "~> 1.4"}] end\n');
    fs.writeFileSync(path.join(projDir, "mix.lock"), '%{"jason" => {:hex, :jason, "1.4.4"}}\n');
    fs.writeFileSync(path.join(projDir, ".seed_complete"), "");

    const env = makePosixShEnv(realTmp);
    const shaRes = spawnSync(
      "sh",
      ["-e", "-c", `${WORKSPACE_SYNC_HELPERS_SH}\ncompute_mix_sha ${JSON.stringify(projDir)}`],
      { env, encoding: "utf8" }
    );
    assert.equal(shaRes.status, 0, `compute_mix_sha failed: ${shaRes.stderr}`);
    fs.writeFileSync(path.join(projDir, ".opfs_deps", ".mix_sha"), shaRes.stdout.trim() + "\n");

    let capturedInitSh = "";
    const captureCtrl = createWorkspaceDbController({
      execInVm: async (cmd) => {
        if (cmd.includes("MODE=SEEDED") && cmd.includes("MODE=RESTORED")) {
          capturedInitSh = cmd;
          return { code: 0, stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=1\nCONFIG_CHANGED=0\nCODE_CHANGED=1\nSUPERVISION_CHANGED=0\n", stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
      fetchImpl: async () => {
        throw new Error("offline");
      },
    });
    await captureCtrl.initOpfsWorkspace();
    captureCtrl.dispose();

    const sandboxedRestore = capturedInitSh
      .replace(/WORKSPACE_APP='[^']*'/, `WORKSPACE_APP=${JSON.stringify(wsDir)}`)
      .replace(/PROJ_DIR='[^']*'/, `PROJ_DIR=${JSON.stringify(projDir)}`)
      .replace(/SQLITE_DB='[^']*'/, `SQLITE_DB=${JSON.stringify(path.join(realTmp, "demo.db"))}`)
      .replaceAll("mkdir -p '/data/databases/sqlite'", `mkdir -p ${JSON.stringify(realTmp)}`);
    const shRes = spawnSync("sh", ["-e", "-c", sandboxedRestore], { env, encoding: "utf8" });
    assert.equal(shRes.status, 0, `POSIX restore failed: ${shRes.stderr}`);
    assert.ok(shRes.stdout.includes("MODE=RESTORED"));
    assert.ok(shRes.stdout.includes("MIX_CHANGED=0"), `Expected MIX_CHANGED=0 on .mix_sha hit, got:\n${shRes.stdout}`);
    assert.ok(shRes.stdout.includes("MIX_FILES_CHANGED=1"), `Expected MIX_FILES_CHANGED=1 on restored mix files, got:\n${shRes.stdout}`);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("21.3 reseedSessionEntropy mixes /dev/urandom, rotates default secret_key_base via Endpoint.config_change, sets chmod 600 on phx_env.sh, and rejects bad inputs", async () => {
  const secret = "a1b2c3d4".repeat(16); // 128 hex chars
  const entropyB64 = Buffer.alloc(64, 0x5a).toString("base64");
  const execCmds = [];
  const evalCodes = [];
  const logs = [];
  const ctrl = createWorkspaceDbController({
    sessionSecretKeyBase: secret,
    logVm: (m) => logs.push(String(m)),
    execInVm: async (cmd) => {
      execCmds.push(cmd);
      if (cmd.includes("KERNEL_MIXED=1")) {
        return { code: 0, stdout: "KERNEL_MIXED=1\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Map([["mcp-session-id", "sid-sec"]]),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      evalCodes.push(body.params.arguments.code);
      return {
        ok: true,
        status: 200,
        headers: new Map(),
        text: async () =>
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { content: [{ type: "text", text: '{"ok":true,"rotated":true}' }] },
          }),
      };
    },
  });

  const res = await ctrl.reseedSessionEntropy({
    entropyB64,
    secretKeyBase: secret,
    seedWords: [111, 222, 333],
  });
  assert.equal(res.ok, true);
  assert.equal(res.kernelMixed, true);
  assert.equal(res.beamReseeded, true);
  assert.equal(res.secretRotated, true);
  assert.ok(execCmds.some((c) => c.includes("> /dev/urandom") && c.includes(entropyB64)));
  assert.ok(
    evalCodes.some(
      (c) =>
        c.includes(":rand.seed(:exsss") &&
        c.includes("DemoWeb.Endpoint.config_change([{DemoWeb.Endpoint, new_cfg}], [])") &&
        c.includes(secret)
    )
  );
  assert.equal(logs.some((l) => l.includes(secret)), false, "Session secret_key_base must NEVER be logged");

  // Reject injection payloads cleanly
  execCmds.length = 0;
  const badRes = await ctrl.reseedSessionEntropy({
    entropyB64: "abc'; id #",
    secretKeyBase: 'bad"; System.cmd("id", [])',
    skipBeam: true,
  });
  assert.equal(badRes.kernelMixed, false, "Malformed entropyB64 must be rejected");
  assert.equal(execCmds.length, 0);

  // Verify writePhxEnvFile exports PHX_SECRET_KEY_BASE with chmod 600
  await ctrl.initOpfsWorkspace().catch(() => {});
  const envWriteCmd = execCmds.find((c) => c.includes("/tmp/phx_env.sh") && c.includes("chmod 600"));
  assert.ok(envWriteCmd, "writePhxEnvFile must apply chmod 600 on /tmp/phx_env.sh");
  const mB64 = /printf '%s' '([^']+)' \| base64 -d/.exec(envWriteCmd);
  assert.ok(mB64);
  const decodedEnv = Buffer.from(mB64[1], "base64").toString("utf8");
  assert.ok(decodedEnv.includes(`export PHX_SECRET_KEY_BASE='${secret}'`));
  ctrl.dispose();
});

test("21.4 Plan A compute_app_src_sha invalidation (real POSIX sh) + Plan B PG preboot hot resumeDemoRepoPg with ZERO BEAM restart", async () => {
  // A. Real POSIX sh test for compute_app_src_sha
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "phx-plan-a-sha-"));
  try {
    const realTmp = fs.realpathSync(tmpDir);
    const posixEnv = makePosixShEnv(realTmp);
    fs.mkdirSync(path.join(realTmp, "config"), { recursive: true });
    fs.mkdirSync(path.join(realTmp, "lib/demo"), { recursive: true });
    fs.writeFileSync(path.join(realTmp, "mix.exs"), "defmodule Demo.MixProject do end\n");
    fs.writeFileSync(path.join(realTmp, "config/dev.exs"), "import Config\n");
    fs.writeFileSync(path.join(realTmp, "lib/demo/repo.ex"), "defmodule Demo.Repo do end\n");

    const runSha = (engine) => {
      const r = spawnSync(
        "sh",
        ["-e", "-c", `${WORKSPACE_SYNC_HELPERS_SH}\ncompute_app_src_sha ${JSON.stringify(realTmp)} ${JSON.stringify(engine)}`],
        { encoding: "utf8", env: posixEnv }
      );
      assert.equal(r.status, 0, `compute_app_src_sha failed: ${r.stderr}`);
      return r.stdout.trim();
    };

    const pgSha1 = runSha("postgres");
    const pgSha2 = runSha("postgres");
    const sqSha = runSha("sqlite");
    assert.ok(/^[a-f0-9]{64}$/.test(pgSha1), `Expected 64-hex sha256, got ${pgSha1}`);
    assert.equal(pgSha1, pgSha2, "compute_app_src_sha must be deterministic");
    assert.notEqual(pgSha1, sqSha, "compute_app_src_sha must differ between postgres and sqlite engines");

    fs.writeFileSync(path.join(realTmp, "lib/demo/repo.ex"), "defmodule Demo.Repo do # edited\nend\n");
    const pgShaEdited = runSha("postgres");
    assert.notEqual(pgSha1, pgShaEdited, "1-byte .ex edit must immediately invalidate app build cache SHA");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // B. Plan B: prebootDbEngine='postgres' hot-resumes Demo.Repo with ZERO stopPhoenixProcess()
  const pgMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "postgres",
  });
  let stoppedPhoenixCalled = false;
  let resumedPgRepo = false;
  const ctrlPgPreboot = createWorkspaceDbController({
    prebootDbEngine: "postgres",
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("hx-server-loop")) {
        stoppedPhoenixCalled = true;
      }
      if (cmd.includes("OPFS_MOUNTED=$OPFS_MOUNTED")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${pgMeta}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=RESTORED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_OK")) return { code: 0, stdout: "PG_OK\n", stderr: "" };
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=1\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(init.body);
      if (body.method === "initialize") {
        return {
          ok: true,
          status: 200,
          headers: new Map([["mcp-session-id", "sid-pg"]]),
          text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }),
        };
      }
      if (body.params.arguments.code.includes("Ecto.Adapters.Postgres") && body.params.arguments.code.includes("Supervisor.restart_child")) {
        resumedPgRepo = true;
        return {
          ok: true,
          status: 200,
          headers: new Map(),
          text: async () =>
            JSON.stringify({
              jsonrpc: "2.0",
              id: body.id,
              result: { content: [{ type: "text", text: '{"ok":true,"status":"restarted"}' }] },
            }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Map(),
        text: async () => JSON.stringify({ jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: '{"ok":true}' }] } }),
      };
    },
  });

  const pgInit = await ctrlPgPreboot.initOpfsWorkspace();
  assert.equal(stoppedPhoenixCalled, false, "PG preboot snapshot matching PG project must NOT kill prebooted BEAM");
  assert.equal(resumedPgRepo, true, "PG preboot snapshot must hot-resume Demo.Repo via resumeDemoRepoPg");
  assert.equal(pgInit.dbRebound, true);
  assert.equal(pgInit.needsRecompile, false);
  assert.equal(pgInit.needsRestart, false);
  ctrlPgPreboot.dispose();

  // C. Plan B self-healing: PG preboot booted when OPFS actually holds SQLite project MUST stop and switch cleanly
  let healedStopped = false;
  const sqMeta = JSON.stringify({
    slug: "example_task_board",
    name: "Task Board",
    template: "example-sqlite",
    dbEngine: "sqlite",
  });
  const ctrlHeal = createWorkspaceDbController({
    prebootDbEngine: "postgres",
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: async (cmd) => {
      if (cmd.includes("pkill -TERM") && cmd.includes("hx-server-loop")) {
        healedStopped = true;
      }
      if (cmd.includes("OPFS_MOUNTED=$OPFS_MOUNTED")) {
        return { code: 0, stdout: `OPFS_MOUNTED=1\n${sqMeta}\n`, stderr: "" };
      }
      if (cmd.includes("MODE=RESTORED")) {
        return {
          code: 0,
          stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=1\nCODE_CHANGED=1\nSUPERVISION_CHANGED=0\nAPP_BUILD_HIT=0\n",
          stderr: "",
        };
      }
      if (cmd.includes("PG_AVAIL=")) {
        return { code: 0, stdout: "OPFS_MOUNTED=1\nPG_AVAIL=1\nPG_RUN=0\nEXISTS=1\nSIZE=8192\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });
  const healInit = await ctrlHeal.initOpfsWorkspace();
  assert.equal(healedStopped, true, "Stale PG preboot hint on SQLite OPFS project must stop PG BEAM and self-heal");
  assert.equal(healInit.needsRestart, true);
  ctrlHeal.dispose();
});

test("25.1 Stage 2 workspace_db preferredClusterId round-trip, persistence reasons, and clear on template switch or external import", async () => {
  const validCidA = "aaaaaaaaaaaaaaaaaaaaaaaaaa";
  const validCidB = "bbbbbbbbbbbbbbbbbbbbbbbbbb";
  let activeJson = "";
  const projJsonBySlug = new Map();

  const makeMockVmExec = (opfsFlag = "1") => async (cmd) => {
    if (cmd.includes("cat '/data/active_project.json'")) {
      const body = activeJson ? `${activeJson}\n` : "";
      return { code: 0, stdout: `OPFS_MOUNTED=${opfsFlag}\n${body}`, stderr: "" };
    }
    const perProjRead = /cat '\/data\/projects\/([a-z0-9_-]+)\/\.phx_project\.json'/.exec(cmd);
    if (perProjRead) {
      return { code: 0, stdout: projJsonBySlug.get(perProjRead[1]) || "", stderr: "" };
    }
    if (cmd.includes("/data/active_project.json") && cmd.includes("base64 -d")) {
      const m = /'([A-Za-z0-9+/=]+)'\s*\|\s*base64 -d/.exec(cmd);
      if (m) activeJson = Buffer.from(m[1], "base64").toString("utf8");
      return { code: 0, stdout: "", stderr: "" };
    }
    const perProjWrite = /\/data\/projects\/([a-z0-9_-]+)\/\.phx_project\.json/.exec(cmd);
    if (perProjWrite && cmd.includes("base64 -d")) {
      const m = /'([A-Za-z0-9+/=]+)'\s*\|\s*base64 -d/.exec(cmd);
      if (m) projJsonBySlug.set(perProjWrite[1], Buffer.from(m[1], "base64").toString("utf8"));
      return { code: 0, stdout: "", stderr: "" };
    }
    if (cmd.includes("MODE=SEEDED")) {
      return {
        code: 0,
        stdout: "MODE=RESTORED\nMIX_CHANGED=0\nMIX_FILES_CHANGED=0\nCONFIG_CHANGED=0\nCODE_CHANGED=0\nSUPERVISION_CHANGED=0\n",
        stderr: "",
      };
    }
    if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
      return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
    }
    return { code: 0, stdout: "", stderr: "" };
  };

  // 1. Set, validate, persist to active_project.json and .phx_project.json, and hydrate after reload
  const ctrl1 = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: makeMockVmExec("1"),
  });
  await ctrl1.initOpfsWorkspace();
  assert.equal(ctrl1.getPreferredClusterId(), null);

  const badRes = await ctrl1.setPreferredClusterId("not-a-cluster-id!");
  assert.equal(badRes.ok, false);
  assert.equal(badRes.persisted, false);
  assert.equal(badRes.reason, "invalid_cluster_id");

  const okRes = await ctrl1.setPreferredClusterId(validCidA);
  assert.equal(okRes.ok, true);
  assert.equal(okRes.persisted, true);
  assert.equal(okRes.reason, null);
  assert.equal(ctrl1.getPreferredClusterId(), validCidA);
  assert.equal(JSON.parse(activeJson).preferredClusterId, validCidA);
  assert.equal(JSON.parse(projJsonBySlug.get("example_task_board")).preferredClusterId, validCidA);
  ctrl1.dispose();

  // 2. Reload hydrates preferredClusterId from /data/active_project.json
  const ctrl2 = createWorkspaceDbController({
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: makeMockVmExec("1"),
  });
  await ctrl2.initOpfsWorkspace();
  assert.equal(ctrl2.getPreferredClusterId(), validCidA);
  assert.equal(ctrl2.getActiveProject().preferredClusterId, validCidA);

  // 3. Switching projects hydrates target project's own preferredClusterId
  projJsonBySlug.set(
    "second_proj",
    JSON.stringify({
      slug: "second_proj",
      name: "Second Project",
      template: "example-sqlite",
      dbEngine: "sqlite",
      dbDeleted: false,
      preferredClusterId: validCidB,
    })
  );
  await ctrl2.switchProject("second_proj", { restart: false });
  assert.equal(ctrl2.getPreferredClusterId(), validCidB);
  assert.equal(JSON.parse(activeJson).preferredClusterId, validCidB);

  // 4. Applying a template clears preferredClusterId cleanly
  await ctrl2.applyTemplate("blank-sqlite");
  assert.equal(ctrl2.getPreferredClusterId(), null);
  assert.equal(JSON.parse(activeJson).preferredClusterId, undefined);
  ctrl2.dispose();

  // 5. Unmounted OPFS returns ok true with persisted false and reason opfs_unmounted
  const ctrlTemp = createWorkspaceDbController({
    isDataDiskPersistent: () => false,
    fetchImpl: async () => {
      throw new Error("offline");
    },
    execInVm: makeMockVmExec("0"),
  });
  await ctrlTemp.initOpfsWorkspace();
  const unmountedRes = await ctrlTemp.setPreferredClusterId(validCidA);
  assert.equal(unmountedRes.ok, true);
  assert.equal(unmountedRes.persisted, false);
  assert.equal(unmountedRes.reason, "opfs_unmounted");
  assert.equal(ctrlTemp.getPreferredClusterId(), validCidA);
  ctrlTemp.dispose();
});

test("Wave 7c restartPhoenix({ fetchDeps: true }) guards mix deps.get behind local mix deps.loadpaths --no-compile", async () => {
  const ranShells = [];
  const ctrl = createWorkspaceDbController({
    fetchInVm: async () => ({
      ok: true,
      status: 200,
      headers: new Map(),
      async text() {
        return "<html>Task Board</html>";
      },
      async json() {
        return {};
      },
    }),
    execInVm: async (cmd) => {
      if (cmd.includes("mix deps.loadpaths")) {
        ranShells.push(cmd);
      }
      if (cmd.includes("/dev/tcp/127.0.0.1/4000")) {
        return { code: 0, stdout: "HTTP/1.0 200 OK\r\n", stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  const res = await ctrl.restartPhoenix({ fetchDeps: true, needCompile: true, skipStop: true });
  assert.equal(res.ok, true);
  assert.equal(ranShells.length, 1, "restartPhoenix({ fetchDeps: true }) must execute dependency check shell");
  assert.ok(
    ranShells[0].includes("if ! mix deps.loadpaths --no-compile >/dev/null 2>&1; then") &&
      ranShells[0].includes('echo "PHX_RAN_DEPS_GET=1"') &&
      ranShells[0].includes("mix do deps.get, compile") &&
      ranShells[0].includes('echo "PHX_DEPS_OK_SKIP_PRECOMPILE=1"'),
    "fetchDeps shell must skip network mix deps.get when local baked deps already satisfy mix.exs + mix.lock, defer compile to Phoenix supervisor, and batch deps.get + compile in one BEAM when fetching"
  );
  ctrl.dispose();
});

test("restartPhoenix single-BEAM forceDepsGet and cleanUnusedDeps skip redundant BEAM boots and pass --no-compile on supervisor start", async () => {
  const ranShells = [];
  const supervisorCmds = [];
  const ctrl = createWorkspaceDbController({
    fetchInVm: async () => ({
      ok: true,
      status: 200,
      headers: new Map(),
      async text() {
        return "<html>Task Board</html>";
      },
      async json() {
        return {};
      },
    }),
    execInVm: async (cmd) => {
      if (cmd.includes("mix do ")) ranShells.push(cmd);
      if (cmd.includes("phx-server-loop")) supervisorCmds.push(cmd);
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  // 1. forceDepsGet skips mix deps.loadpaths probe and batches deps.get + compile in one BEAM
  const rForce = await ctrl.restartPhoenix({
    fetchDeps: true,
    forceDepsGet: true,
    needCompile: true,
    skipStop: true,
  });
  assert.equal(rForce.ok, true);
  assert.equal(ranShells.length, 1);
  assert.equal(ranShells[0].includes("deps.loadpaths"), false, "forceDepsGet must skip redundant loadpaths probe");
  assert.ok(ranShells[0].includes("mix do deps.get, compile"));
  assert.ok(
    supervisorCmds[0].includes("rm -f '/tmp/phx_need_compile'"),
    "Supervisor must launch with --no-compile right after mix compile succeeded"
  );

  // 2. cleanUnusedDeps batches unlock + clean + compile in one BEAM
  const rClean = await ctrl.restartPhoenix({
    fetchDeps: false,
    cleanUnusedDeps: true,
    needCompile: true,
    skipStop: true,
  });
  assert.equal(rClean.ok, true);
  assert.equal(ranShells.length, 2);
  assert.ok(ranShells[1].includes("mix do deps.unlock --unused, deps.clean --unused --build, compile"));
  assert.ok(supervisorCmds[1].includes("rm -f '/tmp/phx_need_compile'"));

  // 3. Combined add + remove batches all 4 Mix tasks in one single BEAM
  const rBoth = await ctrl.restartPhoenix({
    fetchDeps: true,
    forceDepsGet: true,
    cleanUnusedDeps: true,
    needCompile: true,
    skipStop: true,
  });
  assert.equal(rBoth.ok, true);
  assert.equal(ranShells.length, 3);
  assert.ok(ranShells[2].includes("mix do deps.get, deps.unlock --unused, deps.clean --unused --build, compile"));

  // 4. OPFS seed script uses .phx_seed_ok sentinel and buildPhxEnvScript falls back to writable /tmp/phx_hex_home
  const envScript = ctrl.buildPhxEnvScript();
  assert.ok(envScript.includes("/data/mix/.phx_seed_ok"));
  assert.ok(envScript.includes("/tmp/phx_hex_home"));

  ctrl.dispose();
});
